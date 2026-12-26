use crate::{
    activation::Artifact,
    config::{CommandSpec, Config, ReloadMode},
    storage::{install_candidate, write_candidate, Store, Traffic},
    store::ActivityState,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashSet},
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    time::timeout,
};
use tonic::transport::Endpoint;

pub(crate) mod rpc {
    tonic::include_proto!("v2ray.core.app.stats.command");
}

fn list<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Vec<T>, D::Error> {
    Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
}

#[derive(Deserialize, Clone)]
pub struct Desired {
    core_type: String,
    #[serde(default = "listen_stats")]
    stats_listen: String,
    log_level: String,
    #[serde(default)]
    pub security_policy: SecurityPolicy,
    #[serde(deserialize_with = "list")]
    inbounds: Vec<Inbound>,
    #[serde(default, deserialize_with = "list")]
    relays: Vec<RelayForward>,
    #[serde(default, deserialize_with = "list")]
    egress_outbounds: Vec<EgressOutbound>,
}

#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
struct EgressOutbound {
    tag: String,
    protocol: String,
    server: String,
    server_port: u16,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    tls_enabled: bool,
    #[serde(default)]
    tls_sni: String,
}

#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
struct RelayForward {
    tag: String,
    listen_addr: String,
    listen_port: u16,
    network: String,
    target_host: String,
    target_port: u16,
}

#[derive(Deserialize, Clone, Debug, Default)]
pub struct SecurityPolicy {
    #[serde(default)]
    pub block_private_egress: bool,
    #[serde(default)]
    pub block_smtp_egress: bool,
    #[serde(default)]
    pub block_bt_egress: bool,
    #[serde(default)]
    pub track_active_ips: bool,
}

fn listen_stats() -> String {
    "127.0.0.1:10085".into()
}
fn direct() -> String {
    "direct".into()
}
fn https_port() -> u16 {
    443
}

#[derive(Deserialize, Clone)]
struct Inbound {
    protocol: String,
    tag: String,
    #[serde(default = "direct")]
    tag_suffix: String,
    listen: String,
    listen_port: u16,
    #[serde(default)]
    tls_sni: String,
    #[serde(default)]
    tls_cert_pem: String,
    #[serde(default)]
    tls_key_pem: String,
    #[serde(default, deserialize_with = "list")]
    tls_alpn: Vec<String>,
    #[serde(default, deserialize_with = "list")]
    anytls_padding_scheme: Vec<String>,
    #[serde(default)]
    reality_private_key: String,
    #[serde(default)]
    reality_short_id: String,
    #[serde(default, deserialize_with = "list")]
    reality_short_ids: Vec<String>,
    #[serde(default)]
    reality_handshake_server: String,
    #[serde(default = "https_port")]
    reality_handshake_port: u16,
    #[serde(default, alias = "vless_flow")]
    flow: String,
    #[serde(default)]
    hy2_obfs: String,
    #[serde(default)]
    hy2_obfs_password: String,
    #[serde(default)]
    hy2_up_mbps: i64,
    #[serde(default)]
    hy2_down_mbps: i64,
    #[serde(default)]
    egress_tag: String,
    #[serde(default)]
    egress_blocked: bool,
    #[serde(deserialize_with = "list")]
    users: Vec<User>,
}

#[derive(Deserialize, Clone)]
struct User {
    uid: String,
    #[serde(default)]
    uuid: String,
    #[serde(default)]
    password: String,
}

fn valid_component(name: &str) -> bool {
    !name.is_empty() && !name.contains(['#', '>']) && !name.chars().any(char::is_control)
}

fn valid_reality_short_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 16
        && s.len() % 2 == 0
        && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_relay_target(host: &str) -> bool {
    if host.is_empty()
        || host.chars().count() > 253
        || host.contains('/')
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let ip = if host.contains(':') {
        let Ok(ip) = host.parse::<std::net::Ipv6Addr>() else {
            return false;
        };
        IpAddr::V6(ip).to_canonical()
    } else {
        // Normalize domain spelling and numeric IPv4 aliases before checking exclusions.
        match url::Host::parse(host) {
            Ok(url::Host::Domain(name)) => {
                let name = name.trim_end_matches('.');
                return !name.is_empty()
                    && name != "localhost"
                    && !name.ends_with(".localhost")
                    && name != "metadata.google.internal";
            }
            Ok(url::Host::Ipv4(ip)) => IpAddr::V4(ip),
            _ => return false,
        }
    };
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(v4) => {
                !v4.is_link_local()
                    && !v4.is_broadcast()
                    && v4.octets()[0] != 0
                    && v4 != std::net::Ipv4Addr::new(100, 100, 100, 200)
            }
            IpAddr::V6(v6) => {
                !v6.is_unicast_link_local()
                    && v6 != "fd00:ec2::254".parse::<std::net::Ipv6Addr>().unwrap()
            }
        }
}

fn valid_egress_server(host: &str) -> bool {
    if !valid_relay_target(host) {
        return false;
    }
    let ip = if host.contains(':') {
        let Ok(v6) = host.parse::<std::net::Ipv6Addr>() else {
            return false;
        };
        IpAddr::V6(v6).to_canonical()
    } else {
        match url::Host::parse(host) {
            Ok(url::Host::Domain(_)) => return true,
            Ok(url::Host::Ipv4(v4)) => IpAddr::V4(v4),
            _ => return false,
        }
    };
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
            !v4.is_private() && !is_cgnat
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let is_ula = (seg[0] & 0xfe00) == 0xfc00;
            let is_nat64_wk = seg[0] == 0x0064
                && seg[1] == 0xff9b
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0;
            let is_nat64_local = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001;
            !is_ula && !is_nat64_wk && !is_nat64_local
        }
    }
}

fn parse_stat(name: &str, value: i64) -> Option<Traffic> {
    let value = u64::try_from(value).ok().filter(|v| *v != 0)?;
    let (user, direction) = name.strip_prefix("user>>>")?.split_once(">>>traffic>>>")?;
    let (uid, suffix) = user.split_once('#').unwrap_or((user, "direct"));
    if !valid_component(uid) || !valid_component(suffix) {
        return None;
    }
    let (up, down) = match direction {
        "uplink" => (value, 0),
        "downlink" => (0, value),
        _ => return None,
    };
    Some(Traffic {
        uid: uid.into(),
        tag_suffix: suffix.into(),
        up,
        down,
    })
}

pub async fn collect(config: &Config) -> Result<Vec<Traffic>> {
    let endpoint = Endpoint::from_shared(config.singbox_stats_addr.clone())?
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5));
    let mut client = rpc::stats_service_client::StatsServiceClient::connect(endpoint).await?;
    let stats = client
        .query_stats(rpc::QueryStatsRequest {
            pattern: "user>>>".into(),
            reset: true,
            patterns: vec!["user>>>".into()],
            ..Default::default()
        })
        .await?
        .into_inner()
        .stat;
    Ok(stats
        .into_iter()
        .filter_map(|stat| parse_stat(&stat.name, stat.value))
        .collect())
}

pub(crate) async fn confirm_stats(config: &Config) -> Result<()> {
    let endpoint = Endpoint::from_shared(config.singbox_stats_addr.clone())?
        .connect_timeout(Duration::from_secs(1))
        .timeout(Duration::from_secs(2));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let result: Result<()> = async {
            let mut client =
                rpc::stats_service_client::StatsServiceClient::connect(endpoint.clone()).await?;
            client
                .query_stats(rpc::QueryStatsRequest {
                    pattern: "singfleet-agent-health".into(),
                    patterns: vec!["singfleet-agent-health".into()],
                    reset: false,
                    ..Default::default()
                })
                .await?;
            Ok(())
        }
        .await;
        if result.is_ok() || tokio::time::Instant::now() >= deadline {
            return result.context("post-activation sing-box stats check");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

const ACCESS_LOG: &str = "/var/lib/sing-box/access.log";

pub fn installed_log_path(config: &Config) -> Option<PathBuf> {
    #[derive(Deserialize)]
    struct Installed {
        log: Log,
    }
    #[derive(Deserialize)]
    struct Log {
        output: PathBuf,
    }
    if !fs::symlink_metadata(&config.singbox_config_path)
        .ok()?
        .is_file()
    {
        return None;
    }
    let file = fs::File::open(&config.singbox_config_path).ok()?;
    let installed: Installed = serde_json::from_reader(std::io::BufReader::new(file)).ok()?;
    let output = installed.log.output;
    // Only files the agent itself provisions may be truncated by the tracker.
    [
        PathBuf::from(ACCESS_LOG),
        config.state_dir.join("singbox-access.log"),
        config
            .singbox_config_path
            .with_file_name("singbox-access.log"),
    ]
    .into_iter()
    .find(|managed| managed == &output)
}

#[cfg(target_os = "linux")]
fn log_dir_is_traversable(dir: &Path, uid: u32, gid: Option<u32>) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(path) = std::path::absolute(dir) else {
        return false;
    };
    path.ancestors().all(|parent| {
        fs::metadata(parent).is_ok_and(|m| {
            let search_bit = if m.uid() == uid {
                0o100
            } else if Some(m.gid()) == gid {
                0o010
            } else {
                0o001
            };
            m.is_dir() && (uid == 0 || m.mode() & search_bit != 0)
        })
    })
}

#[cfg(target_os = "linux")]
fn service_account(passwd: &str) -> Option<(u32, u32)> {
    for name in ["sing-box", "singbox"] {
        if let Some(ids) = passwd.lines().find_map(|line| {
            let mut fields = line.split(':');
            if fields.next()? != name {
                return None;
            }
            fields.next()?;
            Some((fields.next()?.parse().ok()?, fields.next()?.parse().ok()?))
        }) {
            return Some(ids);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn log_owner(dir: &Path, config_path: &Path, passwd: &str) -> std::io::Result<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    let directory = fs::metadata(dir)?;
    if directory.uid() != 0 {
        return Ok((directory.uid(), directory.gid()));
    }
    if let Some(ids) = service_account(passwd) {
        return Ok(ids);
    }
    match fs::metadata(config_path) {
        Ok(meta) => Ok((meta.uid(), meta.gid())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok((directory.uid(), directory.gid()))
        }
        Err(e) => Err(e),
    }
}

pub fn default_access_log_path(config: &Config) -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
        let usable = |dir: &Path| {
            log_owner(dir, &config.singbox_config_path, &passwd)
                .is_ok_and(|(uid, gid)| log_dir_is_traversable(dir, uid, Some(gid)))
        };
        #[cfg(not(test))]
        {
            let dir = Path::new("/var/lib/sing-box");
            if fs::create_dir_all(dir).is_ok() && usable(dir) {
                return dir.join("access.log");
            }
        }
        // Installations with UMask=0077 can have a root-only state directory.
        // Place the log beside the service-readable config in that case.
        if !usable(&config.state_dir) {
            return config
                .singbox_config_path
                .with_file_name("singbox-access.log");
        }
    }
    config.state_dir.join("singbox-access.log")
}

fn prepare_access_log(config: &Config, path: &Path) -> Result<ActivityState> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o640);
    }
    let file = crate::activity::open_log(path, &mut options)
        .with_context(|| format!("open sing-box access log {}", path.display()))?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::{fchown, MetadataExt, PermissionsExt};
        let dir = std::path::absolute(path)?;
        let dir = dir.parent().context("missing access log directory")?;
        let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
        let (uid, gid) = log_owner(dir, &config.singbox_config_path, &passwd)?;
        ensure!(
            log_dir_is_traversable(dir, uid, Some(gid)),
            "service cannot traverse {}",
            dir.display()
        );
        let old = file.metadata()?;
        if (old.uid(), old.gid()) != (uid, gid) {
            fchown(&file, Some(uid), Some(gid))?;
        }
        let mode = if uid == 0 { 0o600 } else { 0o640 };
        if old.mode() & 0o7777 != mode {
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(ActivityState::at_end(path, &file.metadata()?))
}

fn render(desired: &Desired, mut base: Value, access_log_path: Option<&Path>) -> Result<Value> {
    let addr: std::net::SocketAddr = desired
        .stats_listen
        .parse()
        .context("stats_listen must be a loopback socket address")?;
    ensure!(addr.ip().is_loopback(), "stats_listen must be loopback");
    ensure!(desired.core_type == "singbox", "unsupported core type");
    ensure!(base.is_object(), "sing-box base config must be an object");
    let mut tracked = BTreeSet::new();
    let mut tags = BTreeSet::new();
    let mut listeners = BTreeSet::new();
    let mut inbounds = Vec::with_capacity(desired.inbounds.len() + desired.relays.len());
    for input in &desired.inbounds {
        let protocol = input.protocol.as_str();
        ensure!(
            matches!(protocol, "vless" | "hysteria2" | "anytls"),
            "unsupported protocol on inbound {}",
            input.tag
        );
        let vless = protocol == "vless";
        ensure!(
            tags.insert(&input.tag),
            "duplicate inbound tag {}",
            input.tag
        );
        listeners.insert((
            input.listen_port,
            if protocol == "hysteria2" {
                "udp"
            } else {
                "tcp"
            },
        ));
        ensure!(valid_component(&input.tag_suffix), "invalid traffic suffix");
        let mut users = Vec::with_capacity(input.users.len());
        for user in &input.users {
            ensure!(valid_component(&user.uid), "invalid user identifier");
            let name = format!("{}#{}", user.uid, input.tag_suffix);
            let credential = if vless {
                ensure!(!user.uuid.is_empty(), "missing VLESS UUID on {}", input.tag);
                json!({"name":name,"uuid":user.uuid,"flow":input.flow})
            } else {
                ensure!(
                    !user.password.is_empty(),
                    "missing {} password on {}",
                    protocol,
                    input.tag
                );
                json!({"name":name,"password":user.password})
            };
            users.push(credential);
            tracked.insert(name);
        }
        let mut tls = json!({"enabled":true});
        if protocol != "anytls" || !input.tls_sni.is_empty() {
            tls["server_name"] = json!(input.tls_sni);
        }
        if vless && !input.reality_private_key.is_empty() {
            let short_ids = if !input.reality_short_ids.is_empty() {
                let mut seen = HashSet::new();
                let mut ids = Vec::with_capacity(input.reality_short_ids.len());
                for raw in &input.reality_short_ids {
                    if !valid_reality_short_id(raw) {
                        bail!("invalid reality_short_id {:?} on {}", raw, input.tag);
                    }
                    let normalized = raw.to_ascii_lowercase();
                    if seen.insert(normalized.clone()) {
                        ids.push(normalized);
                    }
                }
                ensure!(
                    !ids.is_empty(),
                    "missing reality short_id on {}",
                    input.tag
                );
                ids
            } else {
                vec![input.reality_short_id.clone()]
            };
            tls["reality"] = json!({
                "enabled":true, "private_key":input.reality_private_key, "short_id":short_ids,
                "handshake":{"server":input.reality_handshake_server,"server_port":input.reality_handshake_port}
            });
        } else if protocol == "anytls"
            || !input.tls_cert_pem.is_empty()
            || !input.tls_key_pem.is_empty()
        {
            ensure!(
                !input.tls_cert_pem.trim().is_empty() && !input.tls_key_pem.trim().is_empty(),
                "incomplete TLS key pair on {}",
                input.tag
            );
            tls["certificate"] = json!(input.tls_cert_pem);
            tls["key"] = json!(input.tls_key_pem);
        }
        if !input.tls_alpn.is_empty() {
            tls["alpn"] = json!(input.tls_alpn);
        } else if protocol == "hysteria2" {
            tls["alpn"] = json!(["h3"]);
        }
        let mut inbound = json!({
            "type":input.protocol,"tag":input.tag,"listen":input.listen,"listen_port":input.listen_port,
            "users":users,"tls":tls
        });
        if protocol == "anytls" && !input.anytls_padding_scheme.is_empty() {
            inbound["padding_scheme"] = json!(input.anytls_padding_scheme);
        }
        if protocol == "hysteria2" {
            if !input.hy2_obfs.is_empty() {
                inbound["obfs"] = json!({"type":input.hy2_obfs,"password":input.hy2_obfs_password});
            }
            if input.hy2_up_mbps > 0 {
                inbound["up_mbps"] = json!(input.hy2_up_mbps);
            }
            if input.hy2_down_mbps > 0 {
                inbound["down_mbps"] = json!(input.hy2_down_mbps);
            }
        }
        inbounds.push(inbound);
    }
    for relay in &desired.relays {
        ensure!(
            relay.tag.starts_with("singfleet-relay-") && valid_component(&relay.tag),
            "invalid relay tag"
        );
        ensure!(
            tags.insert(&relay.tag),
            "duplicate inbound tag {}",
            relay.tag
        );
        ensure!(
            matches!(relay.network.as_str(), "tcp" | "udp"),
            "invalid relay network on {}",
            relay.tag
        );
        ensure!(
            relay.listen_addr.parse::<IpAddr>().is_ok(),
            "invalid relay listen address on {}",
            relay.tag
        );
        ensure!(
            relay.listen_port > 0 && relay.target_port > 0,
            "invalid relay port on {}",
            relay.tag
        );
        ensure!(
            listeners.insert((relay.listen_port, relay.network.as_str())),
            "relay listener collision on {}/{}",
            relay.listen_port,
            relay.network
        );
        let host = relay.target_host.trim();
        ensure!(
            valid_relay_target(host),
            "invalid relay target on {}",
            relay.tag
        );
        inbounds.push(json!({
            "type":"direct","tag":relay.tag,"listen":relay.listen_addr,"listen_port":relay.listen_port,
            "network":relay.network,"override_address":host,"override_port":relay.target_port
        }));
    }
    let obj = base.as_object_mut().unwrap();
    obj.insert("inbounds".into(), inbounds.into());
    obj.insert(
        "log".into(),
        if let Some(path) = access_log_path {
            json!({"level":"info","output":path,"timestamp":true})
        } else {
            json!({"level":desired.log_level,"timestamp":true})
        },
    );
    let outbounds = obj
        .entry("outbounds")
        .or_insert_with(|| json!([{"type":"direct","tag":"direct"}]));
    let mut egress_tags = HashSet::new();
    if !desired.relays.is_empty() || !desired.egress_outbounds.is_empty() {
        let outbounds = outbounds
            .as_array_mut()
            .context("base outbounds must be an array")?;
        if !desired.relays.is_empty() {
            match outbounds
                .iter()
                .find(|outbound| outbound["tag"] == "direct")
            {
                Some(outbound) => ensure!(
                    outbound["type"] == "direct",
                    "relay outbound direct must have type direct"
                ),
                None => outbounds.push(json!({"type":"direct","tag":"direct"})),
            }
        }
        let mut existing_tags: HashSet<String> = outbounds
            .iter()
            .filter_map(|o| o["tag"].as_str().map(str::to_owned))
            .collect();
        for egress in &desired.egress_outbounds {
            ensure!(
                egress.tag.starts_with("singfleet-egress-") && valid_component(&egress.tag),
                "invalid egress outbound tag"
            );
            ensure!(
                existing_tags.insert(egress.tag.clone()),
                "duplicate outbound tag {}",
                egress.tag
            );
            ensure!(
                egress.server_port > 0,
                "invalid egress outbound port on {}",
                egress.tag
            );
            let server = egress.server.trim();
            ensure!(
                valid_egress_server(server),
                "invalid egress outbound server on {}",
                egress.tag
            );
            let mut ob = match egress.protocol.as_str() {
                "socks5" => {
                    ensure!(
                        !egress.tls_enabled,
                        "TLS is not supported on socks5 egress outbound {}",
                        egress.tag
                    );
                    json!({
                        "type": "socks",
                        "tag": egress.tag,
                        "server": server,
                        "server_port": egress.server_port,
                        "version": "5"
                    })
                }
                "http" => {
                    let mut obj = json!({
                        "type": "http",
                        "tag": egress.tag,
                        "server": server,
                        "server_port": egress.server_port
                    });
                    if egress.tls_enabled {
                        let sni = if egress.tls_sni.trim().is_empty() {
                            server
                        } else {
                            egress.tls_sni.trim()
                        };
                        obj["tls"] = json!({"enabled": true, "server_name": sni});
                    }
                    obj
                }
                other => bail!("unsupported egress outbound protocol {other:?} on {}", egress.tag),
            };
            if !egress.username.is_empty() {
                ob["username"] = json!(egress.username);
            }
            if !egress.password.is_empty() {
                ob["password"] = json!(egress.password);
            }
            outbounds.push(ob);
            egress_tags.insert(egress.tag.as_str());
        }
    }
    let mut blocked_egress_inbounds: Vec<&str> = Vec::new();
    let mut pinned_egress_routes: Vec<(&str, &str)> = Vec::new();
    for input in &desired.inbounds {
        if input.egress_blocked {
            blocked_egress_inbounds.push(&input.tag);
        } else if !input.egress_tag.is_empty() {
            ensure!(
                egress_tags.contains(input.egress_tag.as_str()),
                "inbound {} references unknown egress outbound {}",
                input.tag,
                input.egress_tag
            );
            pinned_egress_routes.push((&input.tag, &input.egress_tag));
        }
    }
    let route = obj
        .entry("route")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("base route must be an object")?;
    route.entry("final").or_insert_with(|| json!("direct"));
    let policy = &desired.security_policy;
    if policy.block_bt_egress
        || policy.block_private_egress
        || policy.block_smtp_egress
        || !desired.relays.is_empty()
        || !blocked_egress_inbounds.is_empty()
        || !pinned_egress_routes.is_empty()
    {
        let rules = route
            .entry("rules")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .context("base route rules must be an array")?;
        // Strict fail-closed isolation against operator base_config_json routes:
        // base routing rules (rules targeting an outbound, e.g. stealth direct routes)
        // must never match egress-blocked or egress-pinned inbounds.
        if !blocked_egress_inbounds.is_empty() || !pinned_egress_routes.is_empty() {
            let egress_inbound_set: HashSet<&str> = blocked_egress_inbounds
                .iter()
                .copied()
                .chain(pinned_egress_routes.iter().map(|(tag, _)| *tag))
                .collect();
            let non_egress_inbounds: Vec<&str> = desired
                .inbounds
                .iter()
                .map(|ib| ib.tag.as_str())
                .filter(|tag| !egress_inbound_set.contains(tag))
                .chain(desired.relays.iter().map(|relay| relay.tag.as_str()))
                .collect();
            let mut filtered_base = Vec::with_capacity(rules.len());
            for mut rule in rules.drain(..) {
                let is_routing = rule.get("outbound").is_some()
                    || rule.get("action").and_then(Value::as_str) == Some("route");
                if is_routing {
                    if let Some(inbounds) = rule.get("inbound") {
                        let touches_egress = match inbounds {
                            Value::String(tag) => egress_inbound_set.contains(tag.as_str()),
                            Value::Array(items) => items.iter().any(|v| {
                                v.as_str()
                                    .is_some_and(|tag| egress_inbound_set.contains(tag))
                            }),
                            _ => false,
                        };
                        ensure!(
                            !touches_egress,
                            "base route rule cannot override fail-closed egress inbound"
                        );
                        filtered_base.push(rule);
                    } else if !non_egress_inbounds.is_empty() {
                        if let Some(obj) = rule.as_object_mut() {
                            obj.insert("inbound".into(), json!(non_egress_inbounds));
                        }
                        filtered_base.push(rule);
                    }
                } else {
                    filtered_base.push(rule);
                }
            }
            *rules = filtered_base;
            if !blocked_egress_inbounds.is_empty() {
                // Prepend ahead of all base_config_json rules so disabled egress proxies
                // reject immediately with zero chance of escaping to direct.
                rules.insert(
                    0,
                    json!({"inbound": blocked_egress_inbounds, "action": "reject"}),
                );
            }
        }
        // The operator's routes, including the explicit loopback panel route, run first.
        if policy.block_private_egress {
            rules.push(json!({"action":"resolve"}));
        }
        if !desired.relays.is_empty() {
            let relay_tags: Vec<_> = desired.relays.iter().map(|relay| &relay.tag).collect();
            if policy.block_private_egress {
                // Guard admin-configured relay domains against DNS rebinding toward loopback,
                // link-local, or cloud IMDS endpoints while allowing RFC1918 and CGNAT
                // (100.64.0.0/10) private/mesh relay targets.
                rules.push(json!({
                    "inbound": relay_tags,
                    "ip_cidr": [
                        "127.0.0.0/8",
                        "0.0.0.0/8",
                        "169.254.0.0/16",
                        "100.100.100.200/32",
                        "::1/128",
                        "fe80::/10",
                        "fd00:ec2::254/128"
                    ],
                    "action": "reject"
                }));
            }
            rules.push(json!({"inbound":relay_tags,"outbound":"direct"}));
        }
        if policy.block_private_egress {
            rules.push(json!({"ip_is_private":true,"action":"reject"}));
            rules.push(
                json!({"ip_cidr":["169.254.0.0/16","100.64.0.0/10","fe80::/10"],"action":"reject"}),
            );
        }
        if policy.block_bt_egress {
            // A port- or TLS-specific sniff cannot detect BitTorrent on other traffic.
            let global_sniff = rules.iter().any(|rule| {
                rule["action"] == "sniff"
                    && rule.as_object().is_some_and(|fields| {
                        fields
                            .keys()
                            .all(|key| matches!(key.as_str(), "action" | "timeout"))
                    })
            });
            if !global_sniff {
                rules.push(json!({"action":"sniff"}));
            }
            rules.push(json!({"protocol":["bittorrent"],"action":"reject"}));
        }
        if policy.block_smtp_egress {
            rules.push(json!({"port":[25,465,587,2525],"action":"reject"}));
        }
        // Fail-closed third-party SOCKS5/HTTP egress pinning runs after security
        // reject guards and before route.final="direct", so traffic never falls
        // back to direct when the egress proxy is unreachable.
        for (inbound_tag, egress_tag) in pinned_egress_routes {
            rules.push(json!({"inbound": [inbound_tag], "outbound": egress_tag}));
        }
    }
    let experimental = obj
        .entry("experimental")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("base experimental must be an object")?;
    experimental.insert(
        "v2ray_api".into(),
        json!({"listen":desired.stats_listen,"stats":{"enabled":true,"users":tracked,"inbounds":tags}}),
    );
    Ok(base)
}

// Drain both pipes even for verbose config errors, keeping only their diagnostic prefixes.
async fn output_prefix(mut pipe: impl AsyncRead + Unpin) -> std::io::Result<Vec<u8>> {
    let mut saved = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = pipe.read(&mut buf).await?;
        if n == 0 {
            return Ok(saved);
        }
        saved.extend_from_slice(&buf[..n.min(8192 - saved.len())]);
    }
}

pub(crate) async fn run(mut command: Command, label: &str) -> Result<Vec<u8>> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // A concurrent fork can briefly retain the staged executable's write descriptor.
    let mut result = command.spawn();
    for delay in [10, 30, 90] {
        if !matches!(&result, Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(delay)).await;
        result = command.spawn();
    }
    let mut child = result.with_context(|| format!("execute {label}"))?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let (status, stdout, stderr) = timeout(Duration::from_secs(45), async {
        tokio::try_join!(child.wait(), output_prefix(stdout), output_prefix(stderr))
    })
    .await
    .with_context(|| format!("{label} timed out"))?
    .with_context(|| format!("execute {label}"))?;
    if !status.success() {
        let detail = if stderr.is_empty() { &stdout } else { &stderr };
        let detail = String::from_utf8_lossy(detail);
        bail!(
            "{label} exited with {}: {}",
            status,
            detail.trim().chars().take(1000).collect::<String>()
        );
    }
    Ok(stdout)
}

fn command(name: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new(name);
    cmd.args(args);
    cmd
}

pub(crate) fn core_pids(config: &Config, match_name: bool) -> Result<Vec<u32>> {
    // Use executable identity where possible, including renamed/deleted executables.
    let executable =
        fs::canonicalize(&config.singbox_bin).unwrap_or_else(|_| config.singbox_bin.clone());
    let mut deleted = executable.as_os_str().to_owned();
    deleted.push(" (deleted)");
    let mut matches = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|v| v.parse::<u32>().ok())
        else {
            continue;
        };
        let dir = entry.path();
        let same_exe = fs::read_link(dir.join("exe"))
            .is_ok_and(|p| p == executable || p.as_os_str() == deleted);
        if same_exe
            || (match_name
                && fs::read_to_string(dir.join("comm")).is_ok_and(|s| s.trim_end() == "sing-box"))
        {
            matches.push(pid);
        }
    }
    Ok(matches)
}

fn can_bootstrap(config: &Config) -> bool {
    if core_pids(config, true).is_ok_and(|pids| pids.is_empty()) {
        return true;
    }
    // An existing core without an enabled stats service has no counters to drain.
    fs::read(&config.singbox_config_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .filter(Value::is_object)
        .is_some_and(|old| {
            old.pointer("/experimental/v2ray_api/stats/enabled") != Some(&Value::Bool(true))
        })
}

fn configured_command(spec: &CommandSpec) -> Result<Command> {
    Ok(match spec {
        CommandSpec::Shell(script) if !script.trim().is_empty() => {
            command("/bin/sh", &["-c", script])
        }
        CommandSpec::Args(argv) if !argv.is_empty() => {
            let mut cmd = Command::new(&argv[0]);
            cmd.args(&argv[1..]);
            cmd
        }
        _ => bail!("service command is empty"),
    })
}

pub(crate) async fn stop(config: &Config) -> Result<()> {
    let cmd = match &config.stop_command {
        Some(spec) => configured_command(spec)?,
        None if Path::new("/sbin/rc-service").exists() => {
            command("/sbin/rc-service", &["sing-box", "stop"])
        }
        None => command("systemctl", &["stop", "sing-box"]),
    };
    run(cmd, "stop sing-box during rollback").await?;
    ensure!(
        core_pids(config, false)?.is_empty(),
        "sing-box still running after rollback stop"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) async fn confirm_running_binary(config: &Config) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let pid = if Path::new("/sbin/rc-service").exists() {
        let pids = core_pids(config, true)?;
        ensure!(
            pids.len() == 1,
            "could not identify activated sing-box process"
        );
        pids[0]
    } else {
        let output = run(
            command(
                "systemctl",
                &["show", "-p", "MainPID", "--value", "sing-box"],
            ),
            "get sing-box service PID",
        )
        .await?;
        std::str::from_utf8(&output)?.trim().parse::<u32>()?
    };
    let running = fs::metadata(format!("/proc/{pid}/exe"))?;
    let installed = fs::metadata(&config.singbox_bin)?;
    ensure!(
        (running.dev(), running.ino()) == (installed.dev(), installed.ino()),
        "running service did not activate installed sing-box binary"
    );
    Ok(())
}

// Artifact owns the activation journal. Retry the reduced config within its restart
// step so even a previous config that uses the broken log cannot block withdrawal.
struct WithdrawalLogRetry {
    expected_digest: String,
    log_level: String,
    fallback: Option<(String, String)>,
}

tokio::task_local! {
    static WITHDRAWAL_LOG: std::cell::RefCell<WithdrawalLogRetry>;
}

pub(crate) async fn reload(config: &Config, mode: &ReloadMode) -> Result<()> {
    let Err(error) = reload_service(config, mode).await else {
        return Ok(());
    };
    let Ok((expected, level)) = WITHDRAWAL_LOG.try_with(|retry| {
        let mut retry = retry.borrow_mut();
        (
            std::mem::take(&mut retry.expected_digest),
            retry.log_level.clone(),
        )
    }) else {
        return Err(error);
    };
    let path = &config.singbox_config_path;
    let bytes = fs::read(path)?;
    if format!("{:x}", base16ct::HexDisplay(&Sha256::digest(&bytes))) != expected {
        return Err(error);
    }
    let mut candidate: Value = serde_json::from_slice(&bytes)?;
    candidate["log"] = json!({"level":level,"timestamp":true});
    let (tmp, digest) = stage_checked_json(config, &candidate).await?;
    set_config_permissions(path, &tmp)?;
    install_candidate(&tmp, path)?;
    reload_service(config, mode)
        .await
        .with_context(|| format!("stderr fallback after logged withdrawal failed: {error:#}"))?;
    let warning = format!("degraded telemetry: credential withdrawal activated with stderr logging after service restart with access log failed: {error:#}");
    WITHDRAWAL_LOG.with(|retry| retry.borrow_mut().fallback = Some((digest, warning)));
    Ok(())
}

async fn reload_service(config: &Config, mode: &ReloadMode) -> Result<()> {
    if config.reload_command.is_none()
        && matches!(mode, ReloadMode::Restart)
        && Path::new("/sbin/rc-service").exists()
    {
        let dead_before = core_pids(config, true).is_ok_and(|pids| pids.is_empty());
        if dead_before {
            // OpenRC leaves a stale pidfile in [ crashed ] state; zap clears it before start.
            let _ = run(
                command("/sbin/rc-service", &["sing-box", "zap"]),
                "zap crashed sing-box service",
            )
            .await;
            run(
                command("/sbin/rc-service", &["sing-box", "start"]),
                "start sing-box",
            )
            .await?;
        } else if let Err(restart_err) = run(
            command("/sbin/rc-service", &["sing-box", "restart"]),
            "reload sing-box",
        )
        .await
        {
            if core_pids(config, true).is_ok_and(|pids| pids.is_empty()) {
                let _ = run(
                    command("/sbin/rc-service", &["sing-box", "zap"]),
                    "zap crashed sing-box service",
                )
                .await;
                run(
                    command("/sbin/rc-service", &["sing-box", "start"]),
                    "start sing-box after crashed restart",
                )
                .await
                .with_context(|| {
                    format!("fallback start after OpenRC restart failed: {restart_err:#}")
                })?;
            } else {
                return Err(restart_err);
            }
        }
        run(
            command("/sbin/rc-service", &["sing-box", "status"]),
            "check sing-box service after activation",
        )
        .await?;
        return Ok(());
    }
    let cmd = match &config.reload_command {
        Some(spec) => configured_command(spec)?,
        None => match mode {
            ReloadMode::Restart => command("systemctl", &["restart", "sing-box"]),
            ReloadMode::Sighup => {
                let pids = core_pids(config, true)?;
                ensure!(
                    pids.len() == 1,
                    "SIGHUP needs exactly one running sing-box process"
                );
                command("kill", &["-HUP", &pids[0].to_string()])
            }
        },
    };
    run(cmd, "reload sing-box").await?;
    if config.reload_command.is_none() && matches!(mode, ReloadMode::Restart) {
        run(
            command("systemctl", &["is-active", "--quiet", "sing-box"]),
            "check sing-box service after activation",
        )
        .await?;
    }
    Ok(())
}

pub(crate) async fn check_installed_config(config: &Config) -> Result<()> {
    let mut check = Command::new(&config.singbox_bin);
    check
        .arg("check")
        .arg("-c")
        .arg(&config.singbox_config_path);
    run(check, "sing-box check installed config").await?;
    Ok(())
}

pub(crate) async fn recover_core(config: &Config) -> Result<()> {
    check_installed_config(config)
        .await
        .context("validate installed sing-box config before recovery")?;
    reload(config, &ReloadMode::Restart)
        .await
        .context("restart sing-box during watchdog recovery")?;
    confirm_stats(config)
        .await
        .context("confirm sing-box stats after watchdog recovery")?;
    Ok(())
}

pub(crate) async fn flush_before_change(
    config: &Config,
    store: &mut Store,
    withdrawal: bool,
) -> Result<()> {
    store.flush()?;
    match collect(config).await {
        Ok(delta) => store.merge(delta),
        Err(error) if withdrawal => {
            let gap = format!("accounting gap: traffic counters unavailable during credential withdrawal: {error:#}");
            eprintln!("singfleet-agent: {gap}");
            store.set_text("last_error", &gap)
        }
        Err(error)
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused)
            }) && can_bootstrap(config) =>
        {
            Ok(())
        }
        Err(error) => Err(anyhow!(
            "flush sing-box traffic before replacement: {error:#}"
        )),
    }
}

pub fn load_base(config: &Config) -> Result<(Value, String)> {
    let Some(path) = &config.base_config_path else {
        return Ok((json!({}), String::new()));
    };
    let bytes = fs::read(path).with_context(|| format!("read base config {}", path.display()))?;
    let base: Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse base config {}", path.display()))?;
    ensure!(base.is_object(), "sing-box base config must be an object");
    Ok((
        base,
        format!("{:x}", base16ct::HexDisplay(&Sha256::digest(bytes))),
    ))
}

pub const UNAVAILABLE_BASE: &str = "unavailable-during-withdrawal";

pub fn installed_matches(config: &Config, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let path = &config.singbox_config_path;
    if !fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        return false;
    }
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut hash = Sha256::new();
    let mut buf = [0; 16384];
    loop {
        match std::io::Read::read(&mut file, &mut buf) {
            Ok(0) => return format!("{:x}", base16ct::HexDisplay(&hash.finalize())) == expected,
            Ok(n) => hash.update(&buf[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct Credential<'a> {
    tag: Option<&'a str>,
    name: Option<&'a str>,
    uuid: Option<&'a str>,
    password: Option<&'a str>,
}

fn credentials(config: &Value) -> BTreeSet<Credential<'_>> {
    let mut credentials = BTreeSet::new();
    for inbound in config["inbounds"].as_array().into_iter().flatten() {
        for user in inbound["users"].as_array().into_iter().flatten() {
            credentials.insert(Credential {
                tag: inbound["tag"].as_str(),
                name: user["name"].as_str(),
                uuid: user["uuid"].as_str(),
                password: user["password"].as_str(),
            });
        }
    }
    credentials
}

fn reality_short_ids(config: &Value) -> BTreeSet<(Option<&str>, String)> {
    let mut ids = BTreeSet::new();
    for inbound in config["inbounds"].as_array().into_iter().flatten() {
        let Some(reality) = inbound.pointer("/tls/reality") else {
            continue;
        };
        if reality.get("enabled") == Some(&Value::Bool(false)) {
            continue;
        }
        let tag = inbound["tag"].as_str();
        match reality.get("short_id") {
            Some(Value::Array(items)) => {
                for item in items {
                    if let Some(id) = item.as_str() {
                        ids.insert((tag, id.to_ascii_lowercase()));
                    }
                }
            }
            Some(Value::String(id)) => {
                ids.insert((tag, id.to_ascii_lowercase()));
            }
            _ => {}
        }
    }
    ids
}

fn removes_credentials(path: &Path, candidate: &Value) -> bool {
    if !fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()) {
        return false;
    }
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .is_some_and(|old| {
            !credentials(&old).is_subset(&credentials(candidate))
                || !managed_relays(&old).is_subset(&managed_relays(candidate))
                || !reality_short_ids(&old).is_subset(&reality_short_ids(candidate))
                || egress_policy_tightened(&old, candidate)
        })
}

fn egress_outbounds(config: &Value) -> HashSet<&Value> {
    config["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|ob| {
            ob["tag"]
                .as_str()
                .is_some_and(|tag| tag.starts_with("singfleet-egress-"))
        })
        .collect()
}

fn inbound_egress_modes(config: &Value) -> std::collections::BTreeMap<String, String> {
    let mut modes = std::collections::BTreeMap::new();
    for rule in config["route"]["rules"].as_array().into_iter().flatten() {
        let Some(inbounds) = rule.get("inbound").and_then(Value::as_array) else {
            continue;
        };
        if rule.get("action").and_then(Value::as_str) == Some("reject")
            && rule.get("ip_cidr").is_none()
            && rule.get("ip_is_private").is_none()
        {
            for ib in inbounds {
                if let Some(tag) = ib.as_str() {
                    modes.insert(tag.to_string(), "reject".to_string());
                }
            }
        } else if let Some(outbound) = rule.get("outbound").and_then(Value::as_str) {
            if outbound.starts_with("singfleet-egress-") {
                for ib in inbounds {
                    if let Some(tag) = ib.as_str() {
                        modes
                            .entry(tag.to_string())
                            .or_insert_with(|| format!("egress:{outbound}"));
                    }
                }
            }
        }
    }
    modes
}

fn egress_policy_tightened(old: &Value, candidate: &Value) -> bool {
    if !egress_outbounds(old).is_subset(&egress_outbounds(candidate)) {
        return true;
    }
    let old_modes = inbound_egress_modes(old);
    let new_modes = inbound_egress_modes(candidate);
    for (tag, new_mode) in &new_modes {
        if old_modes.get(tag) != Some(new_mode) {
            return true;
        }
    }
    false
}

fn managed_relays(config: &Value) -> HashSet<&Value> {
    config["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|inbound| {
            inbound["type"] == "direct"
                && inbound["tag"]
                    .as_str()
                    .is_some_and(|tag| tag.starts_with("singfleet-relay-"))
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn pem_reader(config: &Config) -> Result<u32> {
    use std::os::unix::fs::MetadataExt;
    // The config may be root:sing-box 0640; a 0600 PEM needs the service UID.
    let meta = match fs::metadata(&config.singbox_config_path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::metadata(
            std::path::absolute(&config.singbox_config_path)?
                .parent()
                .context("missing config directory")?,
        )?,
        Err(e) => return Err(e.into()),
    };
    if meta.uid() == 0 && meta.gid() != 0 {
        // The packaged service has a dedicated account in the config's reader group.
        let passwd = fs::read_to_string("/etc/passwd")?;
        for line in passwd.lines() {
            let fields: Vec<_> = line.split(':').collect();
            if fields.len() >= 4
                && fields[0] == "sing-box"
                && fields[3].parse::<u32>().ok() == Some(meta.gid())
            {
                return Ok(fields[2].parse()?);
            }
        }
    }
    Ok(meta.uid())
}

fn anytls_pem_path(config_path: &Path, field: &str, bytes: &[u8]) -> PathBuf {
    let mut name = config_path.as_os_str().to_owned();
    name.push(format!(
        ".anytls-{}-{field}.pem",
        base16ct::HexDisplay(&Sha256::digest(bytes))
    ));
    name.into()
}

fn materialize_anytls_pems(config: &Config, candidate: &mut Value) -> Result<BTreeSet<PathBuf>> {
    #[cfg(target_os = "linux")]
    let mut reader = None;
    let config_path = std::path::absolute(&config.singbox_config_path)?;
    let mut used = BTreeSet::new();
    for inbound in candidate["inbounds"]
        .as_array_mut()
        .context("missing inbounds")?
    {
        if inbound["type"] != "anytls" {
            continue;
        }
        let tls = inbound["tls"]
            .as_object_mut()
            .context("missing AnyTLS TLS settings")?;
        for field in ["certificate", "key"] {
            let value = tls.remove(field).context("missing AnyTLS PEM")?;
            let bytes = value.as_str().context("invalid AnyTLS PEM")?.as_bytes();
            // Distinct content-addressed files let the old config survive failed rotations.
            let path = anytls_pem_path(&config_path, field, bytes);
            tls.insert(format!("{field}_path"), json!(path));
            if !used.insert(path.clone()) {
                continue;
            }
            let tmp = tempfile::TempPath::try_from_path(write_candidate(&path, bytes)?)?;
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::{fchown, MetadataExt};
                let uid = match reader {
                    Some(uid) => uid,
                    None => *reader.insert(pem_reader(config)?),
                };
                let file = fs::File::open(&tmp)?;
                if uid != file.metadata()?.uid() {
                    fchown(&file, Some(uid), None)?;
                    file.sync_all()?;
                }
            }
            install_candidate(&tmp, &path)?;
        }
    }
    Ok(used)
}

// Rotations and interrupted attempts can leave old private keys. Reclaim only
// our generated names, after activation has settled and no rollback needs them.
fn prune_anytls_pems(config_path: &Path, active: &BTreeSet<PathBuf>) -> Result<()> {
    let path = std::path::absolute(config_path)?;
    let dir = path.parent().context("missing config directory")?;
    let name = path
        .file_name()
        .context("missing config filename")?
        .to_string_lossy();
    let prefix = format!("{name}.anytls-");
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let filename = entry.file_name();
        let Some(suffix) = filename.to_str().and_then(|s| s.strip_prefix(&prefix)) else {
            continue;
        };
        let digest = suffix
            .strip_suffix("-certificate.pem")
            .or_else(|| suffix.strip_suffix("-key.pem"));
        if digest.is_some_and(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()))
            && !active.contains(&entry.path())
            && entry.file_type()?.is_file()
        {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

async fn checked_config(
    config: &Config,
    mut candidate: Value,
) -> Result<(tempfile::TempPath, String, BTreeSet<PathBuf>)> {
    let pems = materialize_anytls_pems(config, &mut candidate)?;
    let (tmp, digest) = stage_checked_json(config, &candidate).await?;
    Ok((tmp, digest, pems))
}

async fn stage_checked_json(
    config: &Config,
    candidate: &Value,
) -> Result<(tempfile::TempPath, String)> {
    let bytes = serde_json::to_vec(candidate)?;
    let digest = format!("{:x}", base16ct::HexDisplay(&Sha256::digest(&bytes)));
    let tmp =
        tempfile::TempPath::try_from_path(write_candidate(&config.singbox_config_path, &bytes)?)?;
    let mut check = Command::new(&config.singbox_bin);
    check.arg("check").arg("-c").arg(&tmp);
    run(check, "sing-box check").await?;
    Ok((tmp, digest))
}

pub async fn apply(
    config: &Config,
    store: &mut Store,
    desired: &Desired,
    hash: &str,
) -> Result<ActivityState> {
    ensure!(!hash.is_empty(), "missing desired config hash");
    let full_withdrawal = desired.inbounds.is_empty() && desired.relays.is_empty();
    let (base, digest) = match load_base(config) {
        Err(_) if full_withdrawal => (json!({}), UNAVAILABLE_BASE.to_owned()),
        base => base?,
    };
    let path = &config.singbox_config_path;
    let has_base = base != json!({});
    let log_path = desired
        .security_policy
        .track_active_ips
        .then(|| default_access_log_path(config));
    let mut candidate = render(desired, base.clone(), log_path.as_deref());
    let withdrawal = full_withdrawal
        || candidate
            .as_ref()
            .is_ok_and(|new| removes_credentials(path, new));
    flush_before_change(config, store, withdrawal).await?;
    let mut telemetry_warning = String::new();
    let mut start = match log_path
        .as_deref()
        .map(|p| prepare_access_log(config, p))
        .transpose()
    {
        Ok(start) => start.unwrap_or_default(),
        Err(error) if withdrawal => {
            telemetry_warning = format!("degraded telemetry: active IP tracking disabled during credential withdrawal: {error:#}");
            candidate = render(desired, base.clone(), None);
            ActivityState::default()
        }
        Err(error) => return Err(error),
    };
    let (tmp, mut config_digest, pems) = loop {
        let checked = match candidate {
            Ok(new) => checked_config(config, new).await,
            Err(error) => Err(error),
        };
        match checked {
            Err(error) if withdrawal && start.path.is_some() => {
                telemetry_warning = format!("degraded telemetry: validating credential withdrawal with stderr logging after access log config check failed: {error:#}");
                start = ActivityState::default();
                candidate = render(desired, base.clone(), None);
            }
            Err(error) if full_withdrawal && has_base => {
                eprintln!("singfleet-agent: withdrawing with minimal config after base validation failure: {error:#}");
                break checked_config(config, render(desired, json!({}), start.path.as_deref())?)
                    .await?;
            }
            other => break other?,
        }
    };
    // Validation may take seconds on a small node. Capture traffic during the check too.
    flush_before_change(config, store, withdrawal).await?;
    set_config_permissions(path, &tmp)?;
    store.set_text("current_hash", "")?;
    if withdrawal && start.path.is_some() {
        let retry = WithdrawalLogRetry {
            expected_digest: config_digest.clone(),
            log_level: desired.log_level.clone(),
            fallback: None,
        };
        let fallback = WITHDRAWAL_LOG
            .scope(std::cell::RefCell::new(retry), async {
                Artifact::Withdrawal
                    .install(config, store, &tmp, None)
                    .await?;
                Ok::<_, anyhow::Error>(
                    WITHDRAWAL_LOG.with(|retry| retry.borrow_mut().fallback.take()),
                )
            })
            .await?;
        if let Some((digest, warning)) = fallback {
            config_digest = digest;
            telemetry_warning = warning;
            start = ActivityState::default();
        }
    } else {
        let artifact = if withdrawal {
            Artifact::Withdrawal
        } else {
            Artifact::Config
        };
        artifact.install(config, store, &tmp, None).await?;
    }
    if !telemetry_warning.is_empty() {
        eprintln!("singfleet-agent: {telemetry_warning}");
    }
    store.set_text("activity_warning", &telemetry_warning)?;
    prune_anytls_pems(path, &pems)?;
    store.set_text("current_config_sha256", &config_digest)?;
    store.set_text("current_base_sha256", &digest)?;
    store.set_applied_agent_version(env!("CARGO_PKG_VERSION"))?;
    store.set_text("current_hash", hash)?;
    Ok(start)
}

fn set_config_permissions(path: &Path, tmp: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{fchown, MetadataExt, PermissionsExt};
        let file = fs::File::open(tmp)?;
        let staged = file.metadata()?;
        let (uid, gid) = match fs::metadata(path) {
            Ok(original) => (original.uid(), original.gid()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let parent = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                let gid = fs::metadata(parent)?.gid();
                (if gid == 0 { 0 } else { staged.uid() }, gid)
            }
            Err(e) => return Err(e.into()),
        };
        if (uid, gid) != (staged.uid(), staged.gid()) {
            fchown(&file, Some(uid), Some(gid))?;
        }
        let mode = if gid == 0 { 0o600 } else { 0o640 };
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn starts_candidate_when_transient_writer_closes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let candidate = dir.path().join("candidate");
        fs::copy("/bin/true", &candidate)?;
        let writer = fs::OpenOptions::new().write(true).open(&candidate)?;
        let (result, ()) = tokio::join!(biased;
            run(Command::new(candidate), "candidate"),
            async { drop(writer) }
        );
        result?;
        Ok(())
    }

    fn render(desired: &Desired, base: Value) -> Result<Value> {
        super::render(
            desired,
            base,
            desired
                .security_policy
                .track_active_ips
                .then_some(Path::new(ACCESS_LOG)),
        )
    }

    #[test]
    fn individual_security_toggles_emit_only_their_rules() -> Result<()> {
        for (policy, rules) in [
            (
                json!({"block_private_egress":true}),
                json!([
                    {"action":"resolve"},
                    {"ip_is_private":true,"action":"reject"},
                    {"ip_cidr":["169.254.0.0/16","100.64.0.0/10","fe80::/10"],"action":"reject"}
                ]),
            ),
            (
                json!({"block_smtp_egress":true}),
                json!([{"port":[25,465,587,2525],"action":"reject"}]),
            ),
            (
                json!({"block_bt_egress":true}),
                json!([{"action":"sniff"},{"protocol":["bittorrent"],"action":"reject"}]),
            ),
        ] {
            let desired: Desired = serde_json::from_value(json!({
                "core_type":"singbox","log_level":"error","inbounds":[],"security_policy":policy
            }))?;
            let result = render(&desired, json!({}))?;
            assert_eq!(result["route"], json!({"final":"direct","rules":rules}));
            assert_eq!(result["log"], json!({"level":"error","timestamp":true}));
        }
        Ok(())
    }

    fn stealth_rules() -> Value {
        json!([
            {"network":"tcp","port":[443],"ip_cidr":["0.0.0.0/0","::/0"],"action":"sniff","sniffer":["tls"]},
            {"network":"tcp","domain":["dash.example.com"],"port":[443],"action":"route","outbound":"direct",
             "override_address":"127.0.0.2","override_port":18443},
            {"ip_is_private":true,"action":"reject"},
            {"action":"resolve"},
            {"ip_is_private":true,"action":"reject"},
            {"ip_cidr":["0.0.0.0/8","100.64.0.0/10","192.0.2.0/24","2001:db8::/64"],"action":"reject"}
        ])
    }

    #[test]
    fn relay_rules_follow_base_and_private_rejections_with_all_security_enabled() -> Result<()> {
        let mut desired = desired(json!([]));
        desired.relays = relay_forwards();
        desired.security_policy = SecurityPolicy {
            block_private_egress: true,
            block_bt_egress: true,
            block_smtp_egress: true,
            track_active_ips: true,
        };
        for base in [json!({}), json!({"route":{"rules":stealth_rules()}})] {
            let mut expected = base["route"]["rules"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            expected.extend([
                json!({"action":"resolve"}),
                json!({
                    "inbound":["singfleet-relay-1","singfleet-relay-2","singfleet-relay-3"],
                    "ip_cidr":[
                        "127.0.0.0/8",
                        "0.0.0.0/8",
                        "169.254.0.0/16",
                        "100.100.100.200/32",
                        "::1/128",
                        "fe80::/10",
                        "fd00:ec2::254/128"
                    ],
                    "action":"reject"
                }),
                json!({"inbound":["singfleet-relay-1","singfleet-relay-2","singfleet-relay-3"],"outbound":"direct"}),
                json!({"ip_is_private":true,"action":"reject"}),
                json!({"ip_cidr":["169.254.0.0/16","100.64.0.0/10","fe80::/10"],"action":"reject"}),
                json!({"action":"sniff"}),
                json!({"protocol":["bittorrent"],"action":"reject"}),
                json!({"port":[25,465,587,2525],"action":"reject"})
            ]);
            let result = render(&desired, base)?;
            assert_eq!(result["log"]["output"], ACCESS_LOG);
            assert_eq!(result["route"]["rules"], json!(expected));
        }
        Ok(())
    }

    #[test]
    fn relay_allows_private_and_cgnat_targets_while_blocking_imds_and_regular_proxy_private_egress()
    -> Result<()> {
        let mut desired = desired(json!([{
            "protocol":"vless","tag":"in-vless","listen":"::","listen_port":443,
            "tls_sni":"cdn.example","reality_handshake_server":"cdn.example",
            "reality_private_key":"priv","reality_short_id":"a1b2",
            "users":[{"uid":"u1","uuid":"11111111-1111-4111-8111-111111111111"}]
        }]));
        desired.relays = vec![
            RelayForward {
                tag: "singfleet-relay-mesh".into(),
                listen_addr: "::".into(),
                listen_port: 8443,
                network: "tcp".into(),
                target_host: "100.64.10.2".into(),
                target_port: 443,
            },
            RelayForward {
                tag: "singfleet-relay-lan".into(),
                listen_addr: "::".into(),
                listen_port: 8444,
                network: "tcp".into(),
                target_host: "10.10.10.5".into(),
                target_port: 443,
            },
        ];
        desired.security_policy.block_private_egress = true;
        let rendered = render(&desired, json!({}))?;
        let rules = rendered["route"]["rules"].as_array().unwrap();

        // Simulate sing-box first-match evaluation for a given (inbound, resolved_ip).
        let eval = |inbound: &str, ip: std::net::IpAddr| -> &'static str {
            for rule in rules {
                if rule.get("action").and_then(|v| v.as_str()) == Some("resolve") {
                    continue;
                }
                if let Some(inbounds) = rule.get("inbound").and_then(|v| v.as_array()) {
                    if !inbounds.iter().any(|v| v.as_str() == Some(inbound)) {
                        continue;
                    }
                }
                if rule.get("ip_is_private").and_then(|v| v.as_bool()) == Some(true) {
                    let is_private = match ip {
                        std::net::IpAddr::V4(v4) => {
                            v4.is_private() || v4.is_loopback() || v4.is_link_local()
                        }
                        std::net::IpAddr::V6(v6) => {
                            v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00
                        }
                    };
                    if !is_private {
                        continue;
                    }
                }
                if let Some(cidrs) = rule.get("ip_cidr").and_then(|v| v.as_array()) {
                    let matched = cidrs.iter().filter_map(|v| v.as_str()).any(|cidr| {
                        let (net, bits) = cidr.split_once('/').unwrap();
                        let prefix: u32 = bits.parse().unwrap();
                        match (net.parse::<std::net::IpAddr>().unwrap(), ip) {
                            (std::net::IpAddr::V4(n), std::net::IpAddr::V4(a)) => {
                                let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
                                (u32::from(n) & mask) == (u32::from(a) & mask)
                            }
                            (std::net::IpAddr::V6(n), std::net::IpAddr::V6(a)) => {
                                let mask = if prefix == 0 { 0 } else { !0u128 << (128 - prefix) };
                                (u128::from(n) & mask) == (u128::from(a) & mask)
                            }
                            _ => false,
                        }
                    });
                    if !matched {
                        continue;
                    }
                }
                if rule.get("action").and_then(|v| v.as_str()) == Some("reject") {
                    return "reject";
                }
                if rule.get("outbound").and_then(|v| v.as_str()) == Some("direct") {
                    return "direct";
                }
            }
            "direct"
        };

        // Managed relays allow CGNAT (100.64.x.x) and RFC1918 (10.x.x.x) targets.
        assert_eq!(
            eval("singfleet-relay-mesh", "100.64.10.2".parse().unwrap()),
            "direct"
        );
        assert_eq!(
            eval("singfleet-relay-lan", "10.10.10.5".parse().unwrap()),
            "direct"
        );
        // Managed relays still reject loopback and cloud IMDS endpoints.
        assert_eq!(
            eval("singfleet-relay-mesh", "127.0.0.1".parse().unwrap()),
            "reject"
        );
        assert_eq!(
            eval("singfleet-relay-mesh", "169.254.169.254".parse().unwrap()),
            "reject"
        );
        assert_eq!(
            eval("singfleet-relay-mesh", "100.100.100.200".parse().unwrap()),
            "reject"
        );
        assert_eq!(
            eval("singfleet-relay-mesh", "::1".parse().unwrap()),
            "reject"
        );
        assert_eq!(
            eval("singfleet-relay-mesh", "fd00:ec2::254".parse().unwrap()),
            "reject"
        );
        // Regular proxy users remain blocked from RFC1918, CGNAT, loopback, and IMDS.
        assert_eq!(eval("in-vless", "10.10.10.5".parse().unwrap()), "reject");
        assert_eq!(eval("in-vless", "100.64.10.2".parse().unwrap()), "reject");
        assert_eq!(eval("in-vless", "127.0.0.1".parse().unwrap()), "reject");
        assert_eq!(
            eval("in-vless", "169.254.169.254".parse().unwrap()),
            "reject"
        );
        assert_eq!(eval("in-vless", "203.0.113.10".parse().unwrap()), "direct");
        Ok(())
    }

    #[test]
    fn egress_outbounds_pin_socks5_and_http_fail_closed() -> Result<()> {
        let mut state = desired(json!([
            {
                "protocol":"vless","tag":"in-vless-socks","listen":"::","listen_port":443,
                "tls_sni":"cdn.example","reality_handshake_server":"cdn.example",
                "reality_private_key":"priv","reality_short_id":"a1b2",
                "egress_tag":"singfleet-egress-1",
                "users":[{"uid":"u1","uuid":"11111111-1111-4111-8111-111111111111"}]
            },
            {
                "protocol":"anytls","tag":"in-anytls-http","listen":"::","listen_port":8443,
                "tls_sni":"any.example","tls_cert_pem":"CERT","tls_key_pem":"KEY",
                "egress_tag":"singfleet-egress-2",
                "users":[{"uid":"u1","password":"secret"}]
            },
            {
                "protocol":"hysteria2","tag":"in-hy2-blocked","listen":"::","listen_port":9443,
                "tls_sni":"hy2.example","tls_cert_pem":"CERT","tls_key_pem":"KEY",
                "egress_blocked":true,
                "users":[{"uid":"u1","password":"secret"}]
            }
        ]));
        state.egress_outbounds = vec![
            EgressOutbound {
                tag: "singfleet-egress-1".into(),
                protocol: "socks5".into(),
                server: "203.0.113.10".into(),
                server_port: 1080,
                username: "resuser".into(),
                password: "respass".into(),
                tls_enabled: false,
                tls_sni: String::new(),
            },
            EgressOutbound {
                tag: "singfleet-egress-2".into(),
                protocol: "http".into(),
                server: "proxy.example.com".into(),
                server_port: 8443,
                username: "httpuser".into(),
                password: "httppass".into(),
                tls_enabled: true,
                tls_sni: "sni.example.com".into(),
            },
        ];
        state.security_policy.block_private_egress = true;
        state.security_policy.block_smtp_egress = true;
        let rendered = render(&state, json!({}))?;

        let outbounds = rendered["outbounds"].as_array().unwrap();
        assert_eq!(outbounds.len(), 3);
        assert_eq!(outbounds[1], json!({
            "type":"socks","tag":"singfleet-egress-1","server":"203.0.113.10","server_port":1080,
            "version":"5","username":"resuser","password":"respass"
        }));
        assert_eq!(outbounds[2], json!({
            "type":"http","tag":"singfleet-egress-2","server":"proxy.example.com","server_port":8443,
            "username":"httpuser","password":"httppass",
            "tls":{"enabled":true,"server_name":"sni.example.com"}
        }));

        let rules = rendered["route"]["rules"].as_array().unwrap();
        assert_eq!(
            rules[0],
            json!({"inbound":["in-hy2-blocked"],"action":"reject"})
        );
        assert_eq!(
            &rules[rules.len() - 2..],
            &[
                json!({"inbound":["in-vless-socks"],"outbound":"singfleet-egress-1"}),
                json!({"inbound":["in-anytls-http"],"outbound":"singfleet-egress-2"}),
            ]
        );

        // Verify base_config_json direct stealth routes cannot bypass fail-closed egress_blocked
        // or egress_tag inbounds, while normal inbounds still keep the base stealth rule.
        let mut mixed = state.clone();
        mixed.inbounds.push(serde_json::from_value(json!({
            "protocol":"vless","tag":"in-vless-direct","listen":"::","listen_port":20446,
            "tls_sni":"cdn.example","reality_handshake_server":"cdn.example",
            "reality_private_key":"priv","reality_short_id":"a1b2",
            "users":[{"uid":"u1","uuid":"11111111-1111-4111-8111-111111111111"}]
        }))?);
        let with_stealth = render(&mixed, json!({"route":{"rules":stealth_rules()}}))?;
        let stealth_out = with_stealth["route"]["rules"].as_array().unwrap();
        assert_eq!(
            stealth_out[0],
            json!({"inbound":["in-hy2-blocked"],"action":"reject"})
        );
        let dash_rule = stealth_out
            .iter()
            .find(|r| r.get("domain") == Some(&json!(["dash.example.com"])))
            .expect("dash.example.com rule retained for non-egress inbound");
        assert_eq!(dash_rule["inbound"], json!(["in-vless-direct"]));

        // Verify egress tightening (disabling proxy or pinning direct inbound) triggers withdrawal.
        let installed = tempfile::NamedTempFile::new()?;
        fs::write(installed.path(), serde_json::to_vec(&rendered)?)?;
        let mut disabled = state.clone();
        disabled.inbounds[0].egress_blocked = true;
        disabled.inbounds[0].egress_tag.clear();
        let disabled_rendered = render(&disabled, json!({}))?;
        assert!(removes_credentials(installed.path(), &disabled_rendered));

        // Unknown egress_tag must fail rendering rather than falling back to direct.
        state.egress_outbounds.pop();
        assert!(render(&state, json!({})).is_err());

        // Forbidden IMDS / loopback / private / CGNAT / NAT64 egress servers must be rejected.
        for bad_server in [
            "100.100.100.200",
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.10",
            "100.64.10.2",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::10",
            "fc00::1",
        ] {
            state.egress_outbounds = vec![EgressOutbound {
                tag: "singfleet-egress-1".into(),
                protocol: "socks5".into(),
                server: bad_server.into(),
                server_port: 1080,
                username: String::new(),
                password: String::new(),
                tls_enabled: false,
                tls_sni: String::new(),
            }];
            state.inbounds.truncate(1);
            assert!(render(&state, json!({})).is_err(), "{bad_server}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bundled_core_checks_minimal_and_custom_configs_with_security_enabled() -> Result<()> {
        let bin = match std::env::var_os("SINGFLEET_TEST_SINGBOX") {
            Some(path) => PathBuf::from(path),
            None => {
                let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
                    "../dist/sing-box/sing-box-v1.14.3-linux-{}-static",
                    crate::client::release_arch()
                ));
                if !path.exists() {
                    eprintln!("bundled sing-box unavailable at {}", path.display());
                    return Ok(());
                }
                path
            }
        };
        let dir = tempfile::tempdir()?;
        let config: Config = serde_json::from_value(json!({
            "panel_url":"http://localhost","node_token":"test","singbox_bin":bin,
            "singbox_config_path":dir.path().join("config.json"),"state_dir":dir.path()
        }))?;
        use base64::Engine;
        let mut state = desired(json!([{
            "protocol":"vless","tag":"entry","listen":"127.0.0.1","listen_port":19443,
            "tls_sni":"example.org","reality_handshake_server":"example.org",
            "reality_private_key":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([42u8;32]),
            "reality_short_id":"1234","users":[{"uid":"test","uuid":"24680ace-2468-4ace-8246-111111111111"}]
        }]));
        state.security_policy.block_private_egress = true;
        checked_config(&config, render(&state, json!({}))?).await?;
        state.relays = relay_forwards();
        state.security_policy.block_smtp_egress = true;
        state.security_policy.block_bt_egress = true;
        state.security_policy.track_active_ips = true;
        let base = json!({"route":{"rules":stealth_rules(),"final":"direct"},
            "outbounds":[{"type":"direct","tag":"direct","tcp_fast_open":true}]});
        let path = default_access_log_path(&config);
        prepare_access_log(&config, &path)?;
        for base in [json!({}), base] {
            checked_config(&config, super::render(&state, base, Some(&path))?).await?;
        }
        // Also verify third-party static SOCKS5/HTTP egress outbounds and fail-closed reject rule
        // against the real sing-box v1.14.3 binary.
        let mut egress_state = desired(json!([
            {
                "protocol":"vless","tag":"entry-socks","listen":"127.0.0.1","listen_port":19444,
                "tls_sni":"example.org","reality_handshake_server":"example.org",
                "reality_private_key":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([43u8;32]),
                "reality_short_id":"1234",
                "egress_tag":"singfleet-egress-1",
                "users":[{"uid":"test","uuid":"24680ace-2468-4ace-8246-111111111111"}]
            },
            {
                "protocol":"vless","tag":"entry-http","listen":"127.0.0.1","listen_port":19445,
                "tls_sni":"example.org","reality_handshake_server":"example.org",
                "reality_private_key":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([44u8;32]),
                "reality_short_id":"5678",
                "egress_tag":"singfleet-egress-2",
                "users":[{"uid":"test","uuid":"24680ace-2468-4ace-8246-111111111111"}]
            },
            {
                "protocol":"vless","tag":"entry-blocked","listen":"127.0.0.1","listen_port":19446,
                "tls_sni":"example.org","reality_handshake_server":"example.org",
                "reality_private_key":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([45u8;32]),
                "reality_short_id":"9abc",
                "egress_blocked":true,
                "users":[{"uid":"test","uuid":"24680ace-2468-4ace-8246-111111111111"}]
            }
        ]));
        egress_state.security_policy.block_private_egress = true;
        egress_state.security_policy.block_bt_egress = true;
        egress_state.security_policy.block_smtp_egress = true;
        egress_state.egress_outbounds = vec![
            EgressOutbound {
                tag: "singfleet-egress-1".into(),
                protocol: "socks5".into(),
                server: "203.0.113.10".into(),
                server_port: 1080,
                username: "u".into(),
                password: "p".into(),
                tls_enabled: false,
                tls_sni: String::new(),
            },
            EgressOutbound {
                tag: "singfleet-egress-2".into(),
                protocol: "http".into(),
                server: "proxy.example.com".into(),
                server_port: 8443,
                username: "hu".into(),
                password: "hp".into(),
                tls_enabled: true,
                tls_sni: "sni.example.com".into(),
            },
        ];
        checked_config(&config, render(&egress_state, json!({}))?).await?;
        Ok(())
    }

    #[test]
    fn bt_reuses_existing_global_sniff_rule() -> Result<()> {
        let mut desired = desired(json!([]));
        desired.security_policy.block_bt_egress = true;
        let result = render(&desired, json!({"route":{"rules":[{"action":"sniff"}]}}))?;
        assert_eq!(
            result["route"]["rules"],
            json!([{"action":"sniff"},{"protocol":["bittorrent"],"action":"reject"}])
        );
        Ok(())
    }

    #[test]
    fn tracking_changes_only_the_log_and_honors_its_path() -> Result<()> {
        let mut desired = desired(json!([]));
        let old = render(&desired, json!({}))?;
        desired.security_policy.track_active_ips = true;
        let default = render(&desired, json!({}))?;
        assert_eq!(
            default["log"],
            json!({"level":"info","timestamp":true,"output":"/var/lib/sing-box/access.log"})
        );
        let mut tracked = super::render(&desired, json!({}), Some(Path::new("state/access.log")))?;
        assert_eq!(
            tracked["log"],
            json!({"level":"info","timestamp":true,"output":"state/access.log"})
        );
        tracked["log"] = old["log"].clone();
        assert_eq!(tracked, old);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn log_owner_prefers_directory_then_service_account_then_config() -> Result<()> {
        use std::os::unix::fs::{chown, MetadataExt};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("config.json");
        fs::write(&path, "{}")?;
        let meta = fs::metadata(&path)?;
        if meta.uid() == 0 {
            chown(dir.path(), Some(987), Some(988))?;
        }
        let directory = fs::metadata(dir.path())?;
        let passwd = "singbox:x:901:902::/:/bin/false\nsing-box:x:987:987::/:/bin/false";
        assert_eq!(
            log_owner(dir.path(), &path, passwd)?,
            (directory.uid(), directory.gid())
        );
        assert_eq!(log_owner(Path::new("/"), &path, passwd)?, (987, 987));
        assert_eq!(
            log_owner(Path::new("/"), &path, passwd.lines().next().unwrap())?,
            (901, 902)
        );
        assert_eq!(
            log_owner(Path::new("/"), &path, "root:x:0:0")?,
            (meta.uid(), meta.gid())
        );
        let config: Config = serde_json::from_value(json!({
            "panel_url":"http://localhost","node_token":"test","singbox_config_path":path
        }))?;
        if meta.uid() == 0 {
            chown(&path, Some(0), Some(directory.gid()))?;
        }
        let log = dir.path().join("access.log");
        fs::write(&log, "existing log")?;
        prepare_access_log(&config, &log)?;
        let log_meta = fs::metadata(&log)?;
        assert_eq!(
            (log_meta.uid(), log_meta.gid()),
            (directory.uid(), directory.gid())
        );
        assert_eq!(log_meta.mode() & 0o7777, 0o640);
        assert_eq!(fs::read_to_string(log)?, "existing log");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn log_path_selection_respects_private_service_directories() -> Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir()?;
        let info = fs::metadata(dir.path())?;
        let other_uid = u32::MAX - 1;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        assert!(log_dir_is_traversable(
            dir.path(),
            info.uid(),
            Some(info.gid())
        ));
        assert!(!log_dir_is_traversable(
            dir.path(),
            other_uid,
            Some(info.gid())
        ));
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o710))?;
        assert!(log_dir_is_traversable(
            dir.path(),
            other_uid,
            Some(info.gid())
        ));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn apply_prepares_private_writable_log_before_config_check() -> Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir()?;
        let mut store = Store::open(dir.path())?;
        let config: Config = serde_json::from_value(json!({
            "panel_url":"http://localhost","node_token":"test","singbox_bin":dir.path().join("check"),
            "singbox_config_path":dir.path().join("config.json"),"state_dir":dir.path(),
            "singbox_stats_addr":"http://127.0.0.1:0"
        }))?;
        let path = default_access_log_path(&config);
        assert_eq!(path, dir.path().join("singbox-access.log"));
        fs::write(&config.singbox_bin, "#!/bin/sh\ntest -f \"$(dirname \"$3\")/singbox-access.log\" && echo log-ready >&2\nexit 41\n")?;
        fs::set_permissions(&config.singbox_bin, fs::Permissions::from_mode(0o700))?;
        let mut state = desired(json!([]));
        state.security_policy.track_active_ips = true;
        let err = apply(&config, &mut store, &state, "test")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("log-ready"), "{err:#}");
        let meta = fs::metadata(&path)?;
        let (uid, gid) = log_owner(
            dir.path(),
            &config.singbox_config_path,
            &fs::read_to_string("/etc/passwd")?,
        )?;
        let mode = if uid == 0 { 0o600 } else { 0o640 };
        assert_eq!(meta.mode() & 0o7777, mode);
        assert_eq!((meta.uid(), meta.gid()), (uid, gid));
        fs::write(&path, "already logged")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        prepare_access_log(&config, &path)?;
        assert_eq!(fs::read_to_string(&path)?, "already logged");
        assert_eq!(fs::metadata(&path)?.mode() & 0o7777, mode);
        Ok(())
    }

    #[test]
    fn stats_distinguish_relay_endpoints_and_legacy_direct_names() {
        for (user, tag) in [
            ("u1#direct", "direct"),
            ("u1#jp1", "jp1"),
            ("u1#jp3", "jp3"),
            ("u1", "direct"),
        ] {
            for (name, up, down) in [("uplink", 23, 0), ("downlink", 0, 23)] {
                let row = parse_stat(&format!("user>>>{user}>>>traffic>>>{name}"), 23).unwrap();
                assert_eq!(
                    (row.uid.as_str(), row.tag_suffix.as_str(), row.up, row.down),
                    ("u1", tag, up, down)
                );
            }
        }
    }

    #[test]
    fn malformed_and_nonpositive_stats_are_ignored() {
        for name in [
            "inbound>>>u1>>>traffic>>>uplink",
            "user>>>>>>traffic>>>uplink",
            "user>>>#jp1>>>traffic>>>uplink",
            "user>>>u1#>>>traffic>>>uplink",
            "user>>>u1#jp1#a>>>traffic>>>uplink",
            "user>>>u1>>>traffic>>>other",
            "user>>>u1>>>other>>>traffic>>>uplink",
            "user>>>u1>>>traffic>>>downlink>>>extra",
            "user>>>u1#jp1",
            "u1",
            "",
        ] {
            assert!(parse_stat(name, 12).is_none(), "{name}");
        }
        for value in [-1, 0] {
            assert!(parse_stat("user>>>u1>>>traffic>>>uplink", value).is_none());
        }
    }

    fn desired(inbounds: Value) -> Desired {
        serde_json::from_value(
            json!({"core_type":"singbox","log_level":"warn","inbounds":inbounds}),
        )
        .unwrap()
    }

    fn hy2() -> Value {
        json!({
            "protocol":"hysteria2","tag":"quic","tag_suffix":"direct","listen":"::","listen_port":8443,
            "tls_sni":"node.example","tls_cert_pem":"cert\nline\n","tls_key_pem":"key\nline\n",
            "users":[{"uid":"u2","password":"example"}],"hy2_up_mbps":0,"hy2_down_mbps":0,"hy2_obfs":""
        })
    }

    fn anytls() -> Value {
        json!({
            "protocol":"anytls","tag":"tls","tag_suffix":"eu","listen":"::","listen_port":8443,
            "tls_cert_pem":"cert\nline\n","tls_key_pem":"private-key\n",
            "users":[{"uid":"a","password":"first"},{"uid":"b","password":"second"}]
        })
    }

    fn relay_forwards() -> Vec<RelayForward> {
        serde_json::from_value(json!([
            {"tag":"singfleet-relay-1","listen_addr":"::","listen_port":8445,"network":"tcp","target_host":"tw1.example.com","target_port":30001},
            {"tag":"singfleet-relay-2","listen_addr":"0.0.0.0","listen_port":8446,"network":"tcp","target_host":"203.0.113.7","target_port":25},
            {"tag":"singfleet-relay-3","listen_addr":"::","listen_port":8445,"network":"udp","target_host":"2001:db8::1","target_port":30003}
        ])).unwrap()
    }

    #[test]
    fn relays_render_alongside_protocol_inbounds_without_billed_users() -> Result<()> {
        let vless = json!({"protocol":"vless","tag":"vision","listen":"::","listen_port":443,
            "users":[{"uid":"v","uuid":"test"}]});
        let mut state = desired(json!([vless, anytls(), hy2()]));
        state.relays = relay_forwards();
        let base =
            json!({"outbounds":[{"type":"direct","tag":"custom"}],"route":{"final":"custom"}});
        let result = render(&state, base)?;
        let inbounds = result["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 6);
        assert_eq!(
            inbounds[3],
            json!({"type":"direct","tag":"singfleet-relay-1","listen":"::","listen_port":8445,
            "network":"tcp","override_address":"tw1.example.com","override_port":30001})
        );
        assert_eq!(
            inbounds[4],
            json!({"type":"direct","tag":"singfleet-relay-2","listen":"0.0.0.0","listen_port":8446,
            "network":"tcp","override_address":"203.0.113.7","override_port":25})
        );
        assert_eq!(
            inbounds[5],
            json!({"type":"direct","tag":"singfleet-relay-3","listen":"::","listen_port":8445,
            "network":"udp","override_address":"2001:db8::1","override_port":30003})
        );
        assert_eq!(
            result["experimental"]["v2ray_api"]["stats"]["users"],
            json!(["a#eu", "b#eu", "u2#direct", "v#direct"])
        );
        assert_eq!(
            result["route"]["rules"],
            json!([{"inbound":["singfleet-relay-1","singfleet-relay-2","singfleet-relay-3"],"outbound":"direct"}])
        );
        assert_eq!(result["route"]["final"], "custom");
        assert_eq!(
            result["outbounds"][1],
            json!({"type":"direct","tag":"direct"})
        );
        let empty: Desired = serde_json::from_value(
            json!({"core_type":"singbox","log_level":"warn","inbounds":null,"relays":null}),
        )?;
        assert!(empty.relays.is_empty());
        Ok(())
    }

    #[test]
    fn relay_targets_reject_local_and_malformed_destinations() {
        let mut state = desired(json!([]));
        state.relays = relay_forwards();
        for host in [
            "",
            "  ",
            "127.0.0.1",
            "127.99.88.77",
            "127.1",
            "2130706433",
            "0x7f000001",
            "::1",
            "::ffff:127.0.0.2",
            "0.0.0.0",
            "::",
            "169.254.169.254",
            "fe80::1",
            "febf::1",
            "localhost",
            "NODE.LocalHost.",
            "LOCALHOST.",
            "node。localhost",
            "metadata.google.internal",
            "Metadata.Google.Internal.",
            "127.1.2.3.",
            "2001:db8::bad::1",
            "bad/host",
            "bad:port",
            "bad host",
            "bad\x00host",
            &"a".repeat(254),
        ] {
            state.relays[0].target_host = host.into();
            assert!(
                render(&state, json!({}))
                    .unwrap_err()
                    .to_string()
                    .contains("relay target"),
                "{host:?}"
            );
        }
        state.relays[0].target_host = "  tw1.example.com  ".into();
        assert_eq!(
            render(&state, json!({})).unwrap()["inbounds"][0]["override_address"],
            "tw1.example.com"
        );
    }

    #[test]
    fn relays_require_valid_unique_tags_and_listeners() {
        let vless = json!({"protocol":"vless","tag":"singfleet-relay-taken","listen":"::","listen_port":443,"users":[]});
        let mut state = desired(json!([vless, hy2(), anytls()]));
        let relays = relay_forwards();
        for (field, value, error) in [
            ("tag", json!("relay-1"), "invalid relay tag"),
            ("tag", json!("singfleet-relay-#1"), "invalid relay tag"),
            (
                "tag",
                json!("singfleet-relay-taken"),
                "duplicate inbound tag",
            ),
            ("tag", json!("singfleet-relay-1"), "duplicate inbound tag"),
            ("listen_addr", json!("localhost"), "listen address"),
            ("listen_port", json!(0), "relay port"),
            ("target_port", json!(0), "relay port"),
            ("network", json!("both"), "relay network"),
            ("listen_port", json!(443), "listener collision"),
            ("listen_port", json!(8443), "listener collision"),
            ("listen_port", json!(8445), "listener collision"),
        ] {
            let mut input = json!({"tag":"singfleet-relay-extra","listen_addr":"127.0.0.1","listen_port":9444,"network":"tcp","target_host":"node.example","target_port":1234});
            input[field] = value;
            state.relays = relays.clone();
            state.relays.push(serde_json::from_value(input).unwrap());
            assert!(
                render(&state, json!({}))
                    .unwrap_err()
                    .to_string()
                    .contains(error),
                "{field}"
            );
        }
        state.relays = relays;
        state.relays[2].listen_port = 8443;
        assert!(render(&state, json!({}))
            .unwrap_err()
            .to_string()
            .contains("listener collision"));
    }

    #[test]
    fn relay_withdrawal_detects_removed_or_changed_forwards() -> Result<()> {
        let mut state = desired(json!([]));
        state.relays = relay_forwards();
        let original = render(&state, json!({}))?;
        let installed = tempfile::NamedTempFile::new()?;
        fs::write(installed.path(), serde_json::to_vec(&original)?)?;
        for (key, value) in [
            ("tag", json!("singfleet-relay-new")),
            ("listen", json!("127.0.0.1")),
            ("listen_port", json!(9123)),
            ("network", json!("udp")),
            ("override_address", json!("new.example")),
            ("override_port", json!(40000)),
        ] {
            let mut changed = original.clone();
            changed["inbounds"][0][key] = value;
            assert!(removes_credentials(installed.path(), &changed), "{key}");
        }
        state.relays.pop();
        let reduced = render(&state, json!({}))?;
        assert!(removes_credentials(installed.path(), &reduced));
        fs::write(installed.path(), serde_json::to_vec(&reduced)?)?;
        assert!(!removes_credentials(installed.path(), &original));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn relay_withdrawal_activates_when_log_preparation_fails() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut store = Store::open(dir.path())?;
        let path = dir.path().join("config.json");
        let active_path = dir.path().join("reloaded.json");
        let config: Config = serde_json::from_value(json!({
            "panel_url":"http://localhost","node_token":"test","singbox_bin":"/bin/true",
            "singbox_config_path":path,"state_dir":dir.path(),"singbox_stats_addr":crate::ota::tests::mock_stats().await?,
            "reload_command":["cp",path,active_path]
        }))?;
        let mut state = desired(json!([]));
        state.relays = relay_forwards();
        state.security_policy.track_active_ips = true;
        fs::create_dir(default_access_log_path(&config))?;
        // Adding relay-only service must still pass normal telemetry checks.
        assert!(apply(&config, &mut store, &state, "add")
            .await
            .unwrap_err()
            .to_string()
            .contains("access log"));
        fs::write(&path, serde_json::to_vec(&render(&state, json!({}))?)?)?;
        state.relays.pop();
        apply(&config, &mut store, &state, "reduced").await?;
        let active: Value = serde_json::from_slice(&fs::read(active_path)?)?;
        assert_eq!(active, super::render(&state, json!({}), None)?);
        assert_eq!(store.text("current_hash")?, "reduced");
        assert!(store
            .text("activity_warning")?
            .contains("degraded telemetry"));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn anytls_candidate_writes_private_pems_and_registers_stats() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let config: Config = serde_json::from_value(json!({
            "panel_url":"http://localhost","node_token":"test","singbox_bin":dir.path().join("sing-box"),
            "singbox_config_path":dir.path().join("config.json"),
        }))?;
        std::os::unix::fs::symlink("/bin/true", &config.singbox_bin)?;
        let mut explicit = anytls();
        explicit["tag"] = json!("second-tls");
        explicit["tag_suffix"] = json!("us");
        explicit["listen_port"] = json!(8444);
        explicit["tls_key_pem"] = json!("rotated-key\n");
        explicit["tls_alpn"] = json!(["h2", "http/1.1"]);
        explicit["tls_sni"] = json!("node.example");
        explicit["anytls_padding_scheme"] = json!(["stop=8", "0=30-30"]);
        explicit["hy2_obfs"] = json!("salamander");
        let mut defaults = anytls();
        defaults["tls_alpn"] = Value::Null;
        defaults["anytls_padding_scheme"] = Value::Null;
        let candidate = render(&desired(json!([defaults, explicit, hy2()])), json!({}))?;
        let (tmp, _, pems) = checked_config(&config, candidate).await?;
        let checked: Value = serde_json::from_slice(&fs::read(tmp)?)?;
        let first = &checked["inbounds"][0];
        assert_eq!(first["type"], "anytls");
        assert_eq!(first["listen"], "::");
        assert_eq!(first["listen_port"], 8443);
        assert_eq!(
            first["users"],
            json!([{"name":"a#eu","password":"first"},{"name":"b#eu","password":"second"}])
        );
        assert_eq!(first["tls"]["enabled"], true);
        assert!(first.get("padding_scheme").is_none());
        for field in ["alpn", "server_name", "certificate", "key"] {
            assert!(first["tls"].get(field).is_none());
        }
        let second = &checked["inbounds"][1];
        assert_eq!(second["padding_scheme"], json!(["stop=8", "0=30-30"]));
        assert_eq!(second["tls"]["alpn"], json!(["h2", "http/1.1"]));
        assert_eq!(second["tls"]["server_name"], "node.example");
        assert!(second.get("obfs").is_none());
        for (inbound, field, expected) in [
            (first, "certificate_path", "cert\nline\n"),
            (first, "key_path", "private-key\n"),
            (second, "certificate_path", "cert\nline\n"),
            (second, "key_path", "rotated-key\n"),
        ] {
            let path = Path::new(inbound["tls"][field].as_str().unwrap());
            assert_eq!(path.parent(), Some(dir.path()));
            assert_eq!(fs::read_to_string(path)?, expected);
            assert_eq!(fs::metadata(path)?.permissions().mode() & 0o777, 0o600);
        }
        let stats = &checked["experimental"]["v2ray_api"]["stats"];
        assert_eq!(stats["inbounds"], json!(["quic", "second-tls", "tls"]));
        assert_eq!(
            stats["users"],
            json!(["a#eu", "a#us", "b#eu", "b#us", "u2#direct"])
        );
        let stale = anytls_pem_path(&config.singbox_config_path, "key", b"superseded");
        let unrelated = dir.path().join("manual.key.pem");
        fs::write(&stale, "superseded")?;
        fs::write(&unrelated, "manual")?;
        prune_anytls_pems(&config.singbox_config_path, &pems)?;
        assert!(!stale.exists());
        assert!(unrelated.exists());
        assert!(pems.iter().all(|p| p.is_file()));
        Ok(())
    }

    #[test]
    fn anytls_rejects_missing_pem_or_password() {
        for field in ["tls_cert_pem", "tls_key_pem"] {
            let mut input = anytls();
            input.as_object_mut().unwrap().remove(field);
            assert!(render(&desired(json!([input])), json!({}))
                .unwrap_err()
                .to_string()
                .contains("TLS key pair"));
        }
        let mut input = anytls();
        input["users"][0]["password"] = json!("");
        assert!(render(&desired(json!([input])), json!({}))
            .unwrap_err()
            .to_string()
            .contains("password"));
    }

    #[test]
    fn credential_comparison_detects_rotations_and_allows_additions() -> Result<()> {
        let installed = tempfile::NamedTempFile::new()?;
        let original = json!({"inbounds":[
            {"tag":"tcp","users":[{"name":"alice","uuid":"uuid1"}]},
            {"tag":"quic","users":[{"name":"alice","password":"pass1"}]}
        ]});
        fs::write(installed.path(), serde_json::to_vec(&original)?)?;
        for pointer in [
            "/inbounds/0/tag",
            "/inbounds/0/users/0/name",
            "/inbounds/0/users/0/uuid",
            "/inbounds/1/users/0/password",
        ] {
            let mut changed = original.clone();
            *changed.pointer_mut(pointer).unwrap() = json!("changed");
            assert!(removes_credentials(installed.path(), &changed), "{pointer}");
        }
        let mut additive = original;
        additive["inbounds"].as_array_mut().unwrap().reverse();
        additive["inbounds"][0]["users"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"bob","password":"pass2"}));
        assert!(!removes_credentials(installed.path(), &additive));
        Ok(())
    }

    #[test]
    fn removes_credentials_detects_reality_short_id_removal() -> Result<()> {
        let installed = tempfile::NamedTempFile::new()?;
        let original = json!({"inbounds":[
            {
                "type":"vless",
                "tag":"vision",
                "users":[{"name":"alice#jp1","uuid":"uuid1"}],
                "tls":{
                    "enabled":true,
                    "reality":{
                        "enabled":true,
                        "private_key":"reality-key",
                        "short_id":["aabb","ccdd"]
                    }
                }
            }
        ]});
        fs::write(installed.path(), serde_json::to_vec(&original)?)?;

        // Removing a legacy short_id while keeping all users identical is a credential withdrawal.
        let mut shrunk = original.clone();
        shrunk["inbounds"][0]["tls"]["reality"]["short_id"] = json!(["aabb"]);
        assert!(removes_credentials(installed.path(), &shrunk));

        // Replacing a short_id with a different one also removes the old short_id.
        let mut rotated = original.clone();
        rotated["inbounds"][0]["tls"]["reality"]["short_id"] = json!(["aabb", "eeff"]);
        assert!(removes_credentials(installed.path(), &rotated));

        // Moving a short_id to another inbound tag still removes it from the original inbound.
        let mut moved = shrunk.clone();
        moved["inbounds"].as_array_mut().unwrap().push(json!({
            "type":"vless",
            "tag":"vision-2",
            "users":[],
            "tls":{"enabled":true,"reality":{"enabled":true,"short_id":["ccdd"]}}
        }));
        assert!(removes_credentials(installed.path(), &moved));

        // Adding a new short_id (even with uppercase hex for existing entries) is additive, not a withdrawal.
        let mut additive = original;
        additive["inbounds"][0]["tls"]["reality"]["short_id"] = json!(["AABB", "ccdd", "eeff"]);
        assert!(!removes_credentials(installed.path(), &additive));
        Ok(())
    }

    #[test]
    fn render_preserves_panel_routes_and_outbounds_across_syncs() -> Result<()> {
        let route = json!({
            "final":"direct",
            "rules":stealth_rules()
        });
        let outbounds = json!([{"type":"direct","tag":"direct","tcp_fast_open":true}]);
        let base = json!({
            "route":route,"outbounds":outbounds,
            "inbounds":[{"tag":"old"}],
            "experimental":{"v2ray_api":{"listen":"127.0.0.1:1","stats":{"users":["old"]}}}
        });

        let active = render(&desired(json!([hy2()])), base)?;
        assert_eq!(active["route"], route);
        assert_eq!(active["outbounds"], outbounds);
        assert_eq!(active["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(active["inbounds"][0]["tag"], "quic");
        assert_eq!(
            active["experimental"]["v2ray_api"],
            json!({"listen":"127.0.0.1:10085","stats":{"enabled":true,"users":["u2#direct"],"inbounds":["quic"]}})
        );

        let paused = render(&desired(json!([])), active)?;
        assert_eq!(paused["route"], route);
        assert_eq!(paused["outbounds"], outbounds);
        assert_eq!(paused["inbounds"], json!([]));
        assert_eq!(
            paused["experimental"]["v2ray_api"]["stats"]["users"],
            json!([])
        );
        Ok(())
    }

    #[test]
    fn reality_inline_pem_and_deduplicated_user_stats_match() -> Result<()> {
        let vless = json!({
            "protocol":"vless","tag":"vision","tag_suffix":"jp1","listen":"::","listen_port":1234,
            "tls_sni":"hello.example","flow":"xtls-rprx-vision","reality_private_key":"reality-key",
            "reality_short_id":"abcd","reality_handshake_server":"hello.example","reality_handshake_port":444,
            "users":[{"uid":"u1","uuid":"uuid1"},{"uid":"u2","uuid":"uuid2"}]
        });
        let mut duplicate = hy2();
        duplicate["tag"] = json!("second");
        duplicate["listen_port"] = json!(8444);
        let config = render(
            &desired(json!([vless, hy2(), duplicate])),
            json!({
                "dns":{"servers":[]},"experimental":{"cache_file":{"enabled":true}},
                "outbounds":[{"type":"direct","tag":"egress"}],"route":{"final":"egress"}
            }),
        )?;
        let inbounds = config["inbounds"].as_array().unwrap();
        assert_eq!(
            inbounds[0]["users"][0],
            json!({"name":"u1#jp1","uuid":"uuid1","flow":"xtls-rprx-vision"})
        );
        assert_eq!(
            inbounds[0]["tls"],
            json!({"enabled":true,"server_name":"hello.example","reality":{
                "enabled":true,"private_key":"reality-key","short_id":["abcd"],"handshake":{"server":"hello.example","server_port":444}
            }})
        );
        assert_eq!(inbounds[1]["listen_port"], 8443);
        assert_eq!(
            inbounds[1]["users"][0],
            json!({"name":"u2#direct","password":"example"})
        );
        assert_eq!(
            inbounds[1]["tls"],
            json!({"enabled":true,"server_name":"node.example","certificate":"cert\nline\n","key":"key\nline\n","alpn":["h3"]})
        );
        for key in ["obfs", "up_mbps", "down_mbps"] {
            assert!(inbounds[1].get(key).is_none());
        }
        let names: BTreeSet<_> = inbounds
            .iter()
            .flat_map(|i| i["users"].as_array().unwrap())
            .map(|u| u["name"].as_str().unwrap())
            .collect();
        let api = &config["experimental"]["v2ray_api"];
        assert_eq!(api["stats"]["users"], json!(names));
        assert_eq!(api["listen"], "127.0.0.1:10085");
        assert_eq!(api["stats"]["enabled"], true);
        assert_eq!(config["route"]["final"], "egress");
        assert_eq!(config["outbounds"][0]["tag"], "egress");
        assert_eq!(config["log"], json!({"level":"warn","timestamp":true}));
        assert_eq!(config["experimental"]["cache_file"]["enabled"], true);
        assert_eq!(config["dns"]["servers"], json!([]));
        Ok(())
    }

    #[test]
    fn reality_short_ids_normalize_deduplicate_and_preserve_legacy_fallback() -> Result<()> {
        let base_vless = json!({
            "protocol":"vless","tag":"vision","tag_suffix":"jp1","listen":"::","listen_port":1234,
            "tls_sni":"hello.example","flow":"xtls-rprx-vision","reality_private_key":"reality-key",
            "reality_short_id":"abcd","reality_handshake_server":"hello.example","reality_handshake_port":444,
            "users":[{"uid":"u1","uuid":"uuid1"}]
        });

        // Multi-short_id normalizes to lowercase and deduplicates while preserving order.
        let mut multi = base_vless.clone();
        multi["reality_short_ids"] =
            json!(["AABB", "1234", "aabb", "0123456789ABCDEF", "1234", "ef"]);
        let config = render(&desired(json!([multi])), json!({}))?;
        assert_eq!(
            config["inbounds"][0]["tls"]["reality"]["short_id"],
            json!(["aabb", "1234", "0123456789abcdef", "ef"])
        );

        // Legacy fallback when reality_short_ids is omitted, empty, or null.
        for fallback in [None, Some(json!([])), Some(Value::Null)] {
            let mut legacy = base_vless.clone();
            if let Some(value) = fallback {
                legacy["reality_short_ids"] = value;
            }
            let config = render(&desired(json!([legacy])), json!({}))?;
            assert_eq!(
                config["inbounds"][0]["tls"]["reality"]["short_id"],
                json!(["abcd"])
            );
        }
        Ok(())
    }

    #[test]
    fn reality_short_ids_reject_invalid_entries() {
        for bad in [
            json!([""]),
            json!(["abc"]),
            json!(["zzzz"]),
            json!(["0123456789abcdef00"]),
            json!(["ab cd"]),
            json!(["abcd", "bad!"]),
            json!(["abcd", "123"]),
            json!(["abcd", ""]),
        ] {
            let vless = json!({
                "protocol":"vless","tag":"vision","listen":"::","listen_port":1234,
                "tls_sni":"hello.example","reality_private_key":"reality-key",
                "reality_short_id":"abcd","reality_short_ids":bad,
                "reality_handshake_server":"hello.example","reality_handshake_port":444,
                "users":[{"uid":"u1","uuid":"uuid1"}]
            });
            let err = render(&desired(json!([vless])), json!({}))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("invalid reality_short_id"),
                "expected invalid reality_short_id error for {bad}, got: {err}"
            );
        }
    }

    #[test]
    fn hysteria_options_and_vless_plain_tls() -> Result<()> {
        let mut input = hy2();
        input["hy2_up_mbps"] = json!(8);
        input["hy2_down_mbps"] = json!(10);
        input["hy2_obfs"] = json!("salamander");
        input["hy2_obfs_password"] = json!("obfs-pass");
        input["tls_alpn"] = json!(["custom"]);
        let mut tls = input.clone();
        tls["protocol"] = json!("vless");
        tls["tag"] = json!("vless");
        tls["users"] = json!([{"uid":"u2","uuid":"uuid"}]);
        let config = render(&desired(json!([input, tls])), json!({}))?;
        let quic = &config["inbounds"][0];
        assert_eq!(
            quic["obfs"],
            json!({"type":"salamander","password":"obfs-pass"})
        );
        assert_eq!(quic["up_mbps"], 8);
        assert_eq!(quic["down_mbps"], 10);
        assert_eq!(quic["tls"]["alpn"], json!(["custom"]));
        let plain = &config["inbounds"][1]["tls"];
        assert!(plain.get("reality").is_none());
        assert_eq!(plain["certificate"], "cert\nline\n");
        assert_eq!(plain["key"], "key\nline\n");
        Ok(())
    }

    #[test]
    fn paused_node_clears_stale_inbounds_and_stats() -> Result<()> {
        let config = render(
            &desired(json!([])),
            json!({"inbounds":[{}],"experimental":{"v2ray_api":{"stats":{"users":["stale"]}}}}),
        )?;
        assert_eq!(config["inbounds"], json!([]));
        assert_eq!(
            config["experimental"]["v2ray_api"]["stats"]["users"],
            json!([])
        );
        assert_eq!(
            config["outbounds"],
            json!([{"type":"direct","tag":"direct"}])
        );
        assert_eq!(config["route"], json!({"final":"direct"}));
        Ok(())
    }

    #[test]
    fn stats_listener_requires_a_numeric_loopback_socket() {
        let mut state = desired(json!([]));
        for address in [
            "0.0.0.0:10085",
            "[::]:10085",
            "192.0.2.1:80",
            "localhost:10085",
            "127.0.0.1",
        ] {
            state.stats_listen = address.into();
            assert!(render(&state, json!({}))
                .unwrap_err()
                .to_string()
                .contains("loopback"));
        }
        for address in ["127.0.0.1:10085", "127.0.0.2:80", "[::1]:10085"] {
            state.stats_listen = address.into();
            assert_eq!(
                render(&state, json!({})).unwrap()["experimental"]["v2ray_api"]["listen"],
                address
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn check_and_restart_gate_file_replacement_and_hash() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let mut store = Store::open(&dir)?;
        let bin = dir.join("sing-box");
        let path = dir.join("config.json");
        fs::write(&path, "{}")?;
        store.set_text("current_hash", "original")?;
        fs::write(&bin, "#!/bin/sh\necho invalid-candidate >&2\nexit 41\n")?;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;
        let mut config: Config = serde_json::from_value(json!({
            "panel_url":"http://localhost","node_token":"test","singbox_bin":bin,
            "singbox_config_path":path,"singbox_stats_addr":"http://127.0.0.1:0","reload_command":["/bin/false"]
        }))?;
        let desired = desired(json!([]));
        let err = apply(&config, &mut store, &desired, "new")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("invalid-candidate"));
        assert_eq!(fs::read_to_string(&path)?, "{}");
        assert_eq!(store.text("current_hash")?, "original");
        fs::write(
            &bin,
            "#!/bin/sh\ntest \"$1\" = check && test \"$2\" = -c && test -s \"$3\"\n",
        )?;
        assert!(apply(&config, &mut store, &desired, "new").await.is_err());
        assert_eq!(store.text("current_hash")?, "");
        // Simulate a stopped legacy core without relying on the host's process list.
        assert_eq!(fs::read_to_string(&path)?, "{}");
        assert_eq!(
            fs::metadata(dir.join("config-activation.backup"))?
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        config.singbox_stats_addr = crate::ota::tests::mock_stats().await?;
        config.reload_command = Some(CommandSpec::Args(vec!["/bin/true".into()]));
        apply(&config, &mut store, &desired, "new").await?;
        assert_eq!(store.text("current_hash")?, "new");
        assert_eq!(store.applied_agent_version()?, env!("CARGO_PKG_VERSION"));
        drop(store);
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
