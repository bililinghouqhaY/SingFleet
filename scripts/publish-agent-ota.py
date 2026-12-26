#!/usr/bin/env python3
"""Offline Ed25519 signer and optional SSH publisher for singplane-agent OTA releases.

Signing format (must match agent/src/agent_ota.rs verify_signature):
    singplane-agent-ota-v1\n<arch>\n<version>\n<sha256_lowercase>\n

Private key is stored locally (~/.ssh/singplane_agent_ota_ed25519.key) as a
32-byte raw seed in hex and must NEVER leave the operator workstation.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import pathlib
import re
import shlex
import subprocess
from typing import Dict

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

DEFAULT_KEY_PATH = pathlib.Path.home() / ".ssh" / "singplane_agent_ota_ed25519.key"
DEFAULT_DOWNLOADS_DIR = "/var/www/singplane-downloads"
DEFAULT_DB_PATH = "/var/lib/singplane/singplane.db"
SIGNING_CONTEXT = "singplane-agent-ota-v1"
SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def restrict_key_permissions(path: pathlib.Path) -> None:
    if os.name == "nt":
        user = os.environ.get("USERNAME", "")
        if user:
            subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(R,W)"],
                check=True,
                capture_output=True,
            )
    else:
        os.chmod(path, 0o600)


def init_key(key_path: pathlib.Path) -> str:
    pub_path = key_path.with_suffix(".pub")
    if key_path.exists():
        raise SystemExit(f"Refusing to overwrite existing private key: {key_path}")
    key_path.parent.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    raw_priv = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    raw_pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    key_path.write_text(raw_priv.hex() + "\n", encoding="ascii")
    restrict_key_permissions(key_path)
    pub_hex = raw_pub.hex()
    pub_path.write_text(pub_hex + "\n", encoding="ascii")
    print(f"Created offline private key: {key_path}")
    print(f"Created public key:          {pub_path}")
    print(f"ota_public_key (hex):        {pub_hex}")
    return pub_hex


def load_private_key(key_path: pathlib.Path) -> tuple[Ed25519PrivateKey, str]:
    if not key_path.exists():
        raise SystemExit(
            f"Private key not found: {key_path}\n"
            "Run with --init-key once to generate an offline Ed25519 keypair."
        )
    raw = bytes.fromhex(key_path.read_text(encoding="ascii").strip())
    if len(raw) != 32:
        raise SystemExit(f"Expected 32-byte Ed25519 seed in {key_path}, got {len(raw)} bytes")
    priv = Ed25519PrivateKey.from_private_bytes(raw)
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return priv, pub_hex


def sign_artifact(
    priv: Ed25519PrivateKey, pub_hex: str, arch: str, version: str, sha256_hex: str
) -> str:
    if arch not in ("amd64", "arm64"):
        raise ValueError(f"unsupported arch: {arch}")
    message = f"{SIGNING_CONTEXT}\n{arch}\n{version}\n{sha256_hex}\n".encode("ascii")
    sig = priv.sign(message)
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(sig, message)
    return sig.hex()


def build_ssh_cmd(
    target: str, ssh_config: pathlib.Path | None, jump: str | None
) -> list[str]:
    cmd = ["ssh", "-o", "ConnectTimeout=12"]
    if ssh_config is not None:
        cmd += ["-F", str(ssh_config)]
    if jump:
        cmd += ["-J", jump]
    cmd.append(target)
    return cmd


def publish_over_ssh(
    ssh_cmd: list[str],
    version: str,
    artifacts: Dict[str, dict],
    pub_hex: str,
    downloads_dir: str,
    db_path: str,
    upload_binaries: bool,
    set_fleet_target: bool,
) -> None:
    if upload_binaries:
        q_dir = shlex.quote(downloads_dir)
        for arch, info in artifacts.items():
            local_path = pathlib.Path(info["path"])
            remote_ver = shlex.quote(f"{downloads_dir}/singplane-agent-{version}-linux-{arch}")
            remote_latest = shlex.quote(f"{downloads_dir}/singplane-agent-linux-{arch}")
            remote_tmp = shlex.quote(f"{downloads_dir}/singplane-agent-{version}-linux-{arch}.tmp")
            gz = gzip.compress(local_path.read_bytes(), compresslevel=6)
            print(f"Uploading {local_path.name} ({len(gz)} B gz) -> {downloads_dir}/singplane-agent-{version}-linux-{arch}")
            r = subprocess.run(
                ssh_cmd
                + [
                    f"mkdir -p {q_dir} && gzip -dc > {remote_tmp} && chmod 644 {remote_tmp} "
                    f"&& mv -f {remote_tmp} {remote_ver} "
                    f"&& cp -f {remote_ver} {remote_latest}"
                ],
                input=gz,
                capture_output=True,
                timeout=120,
            )
            if r.returncode != 0:
                raise RuntimeError(r.stderr.decode(errors="replace"))

        sums_script = f"""set -eu
cd {q_dir}
set --
for f in singplane-agent-linux-* singplane-agent-*-linux-* sing-box-v*-linux-* realm-linux-*; do
    [ -f "$f" ] && set -- "$@" "$f"
done
[ "$#" -gt 0 ] || exit 1
sha256sum "$@" > SHA256SUMS.tmp
chmod 644 SHA256SUMS.tmp
mv -f SHA256SUMS.tmp SHA256SUMS
"""
        r = subprocess.run(
            ssh_cmd + ["sh -s"], input=sums_script.encode("utf-8"), capture_output=True, timeout=30
        )
        if r.returncode != 0:
            raise RuntimeError(r.stderr.decode(errors="replace"))

    payload = {
        "db_path": db_path,
        "version": version,
        "pub_hex": pub_hex,
        "artifacts": {
            arch: {"sha256": info["sha256"], "signature": info["signature"]}
            for arch, info in artifacts.items()
        },
        "set_fleet_target": set_fleet_target,
    }
    remote_py = f"""import json, sqlite3
data = json.loads({json.dumps(json.dumps(payload))})
conn = sqlite3.connect(data['db_path'])
cur = conn.cursor()
cur.execute(
    "INSERT INTO system_settings(key,value) VALUES('agent_ota_public_key',?) "
    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
    (data['pub_hex'],),
)
for arch, info in data['artifacts'].items():
    col = 'signature_' + arch
    cur.execute(
        f"INSERT INTO agent_releases(version,arch,sha256,{{col}}) VALUES(?,?,?,?) "
        f"ON CONFLICT(version,arch) DO UPDATE SET sha256=excluded.sha256,{{col}}=excluded.{{col}}",
        (data['version'], arch, info['sha256'], info['signature']),
    )
    if data['set_fleet_target']:
        cur.execute(
            "INSERT INTO system_settings(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            ('agent_sha256_' + arch, info['sha256']),
        )
if data['set_fleet_target']:
    cur.execute(
        "INSERT INTO system_settings(key,value) VALUES('agent_target_version',?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (data['version'],),
    )
    cur.execute("UPDATE nodes SET desired_agent_version=''")
conn.commit()
for row in cur.execute("SELECT version, arch, substr(sha256,1,12), substr(signature_amd64,1,12), substr(signature_arm64,1,12) FROM agent_releases ORDER BY created_at DESC LIMIT 6"):
    print('RELEASE:', row)
"""
    r = subprocess.run(
        ssh_cmd + ["python3 -"], input=remote_py.encode("utf-8"), capture_output=True, timeout=30
    )
    if r.returncode != 0:
        raise RuntimeError(r.stderr.decode(errors="replace"))
    print(r.stdout.decode(errors="replace").strip())


def main() -> None:
    parser = argparse.ArgumentParser(description="Sign and publish singplane-agent OTA releases")
    parser.add_argument("--key", type=pathlib.Path, default=DEFAULT_KEY_PATH)
    parser.add_argument("--init-key", action="store_true", help="Generate offline Ed25519 keypair")
    parser.add_argument("--show-pub", action="store_true", help="Print 64-char hex public key")
    parser.add_argument("--version", help="Release semver without v prefix, e.g. 1.3.0")
    parser.add_argument(
        "--amd64", type=pathlib.Path, help="Path to singplane-agent linux-amd64 binary"
    )
    parser.add_argument(
        "--arm64", type=pathlib.Path, help="Path to singplane-agent linux-arm64 binary"
    )
    parser.add_argument(
        "--json", action="store_true", help="Output signed release manifest as JSON"
    )
    parser.add_argument(
        "--publish",
        action="store_true",
        help="Register release in the panel SQLite database over SSH",
    )
    parser.add_argument(
        "--ssh-target",
        help="SSH destination for --publish (e.g. root@panel.example.com or SSH config host alias)",
    )
    parser.add_argument(
        "--ssh-config",
        type=pathlib.Path,
        help="Optional SSH config file passed to ssh -F",
    )
    parser.add_argument(
        "--jump",
        default="",
        help="Optional SSH jump host passed to ssh -J (empty for direct connection)",
    )
    parser.add_argument(
        "--downloads-dir",
        default=DEFAULT_DOWNLOADS_DIR,
        help=f"Remote downloads directory on panel host (default: {DEFAULT_DOWNLOADS_DIR})",
    )
    parser.add_argument(
        "--db-path",
        default=DEFAULT_DB_PATH,
        help=f"Remote SQLite database path on panel host (default: {DEFAULT_DB_PATH})",
    )
    parser.add_argument(
        "--upload-binaries",
        action="store_true",
        help="Also upload binaries and refresh SHA256SUMS in --downloads-dir",
    )
    parser.add_argument(
        "--set-fleet-target",
        action="store_true",
        help="Also set agent_target_version on the panel to trigger fleet-wide OTA",
    )
    args = parser.parse_args()

    if args.init_key:
        init_key(args.key)
        return

    priv, pub_hex = load_private_key(args.key)
    if args.show_pub:
        print(pub_hex)
        return

    if not args.version:
        parser.error("--version is required (or pass --init-key / --show-pub)")
    version = args.version.lstrip("v")
    if not SEMVER_RE.match(version):
        raise SystemExit(f"Invalid semver: {args.version}")

    artifacts: Dict[str, dict] = {}
    for arch, path in (("amd64", args.amd64), ("arm64", args.arm64)):
        if path is None:
            continue
        if not path.is_file():
            raise SystemExit(f"Missing {arch} binary: {path}")
        digest = sha256_file(path)
        sig = sign_artifact(priv, pub_hex, arch, version, digest)
        artifacts[arch] = {"path": str(path), "sha256": digest, "signature": sig}

    if not artifacts:
        parser.error("Provide at least one of --amd64 or --arm64")

    if args.json:
        manifest = {
            "version": version,
            "ota_public_key": pub_hex,
            "artifacts": {
                arch: {"sha256": info["sha256"], "signature": info["signature"]}
                for arch, info in artifacts.items()
            },
        }
        print(json.dumps(manifest, indent=2))
    else:
        print(f"version:        {version}")
        print(f"ota_public_key: {pub_hex}")
        for arch, info in artifacts.items():
            print(f"sha256_{arch}:   {info['sha256']}")
            print(f"signature_{arch}: {info['signature']}")

    if args.publish:
        if not args.ssh_target:
            parser.error("--ssh-target is required when --publish is set")
        jump = args.jump.strip() or None
        publish_over_ssh(
            build_ssh_cmd(args.ssh_target, args.ssh_config, jump),
            version,
            artifacts,
            pub_hex,
            downloads_dir=args.downloads_dir,
            db_path=args.db_path,
            upload_binaries=args.upload_binaries,
            set_fleet_target=args.set_fleet_target,
        )


if __name__ == "__main__":
    main()
