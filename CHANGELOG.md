# 更新日志

本文件记录影响部署者、成员和客户端的变更。条目按版本倒序排列，日期采用年-月-日。[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) · [Semantic Versioning 2.0.0](https://semver.org/lang/zh-CN/spec/v2.0.0.html)

## [Unreleased]

**路线图**（待实现，发行时间未定）

- 继续扩展入站协议，候选包括 TUIC。

## [1.3.2] - 2026-12-27

### 新增（Added）

- **ACME Cloudflare DNS-01 证书中心** · 管理台新增「证书与出口」视图（`/api/v1/admin/certs`），内置 RFC 8555 ACME 客户端（支持 Cloudflare DNS-01 签发、自动后台续期、手动 PEM 证书上传与私钥校验），支持直接绑定至端点并在配置同步时自动下发至节点，自签名托管证书自动支持客户端指纹固定；敏感私钥通过 `singfleet-vault-v1` AES-256-GCM 密库加密落库，并完整纳入加密快照备份与恢复。
- **Fail-Closed SOCKS5 / HTTP 静态出口代理** · 新增第三方静态 IP 出口代理管理（`/api/v1/admin/egress-proxies`），支持服务端反 SSRF 校验与连通性握手探测，端点绑定后由 Agent 渲染 `singfleet-egress-*` 出站与严格 Fail-Closed 路由隔离（停用代理、Vault 解密故障或旧版 `< 1.3.2` Agent 均拒绝回落直连）；代理密码密库加密存储并支持加密备份还原。
- **9 项可选 Telegram 告警分类开关** · 系统设置新增 9 项细粒度 Telegram 通知分类开关（支持全选/清空），并新增 Agent OTA 自动回滚事件（`agent-ota-rollback`）告警通知。

### 改进（Changed）

- **品牌全面更名为 SingFleet** · 首个以 `SingFleet`（`singfleet-server`、`singfleet-agent`、`singfleet-console`、`SINGFLEET_*`、`singfleet-ota-v1`、`singfleet-agent-ota-v1`、`singfleet-backup-v1`）发布的完整双架构发行版。

## [1.3.1] - 2026-12-26

### 安全（Security）

- **完整备份强制加密与 Passkey 还原** · 导出或下载 `full` 范围备份/快照强制要求 ≥8 位口令并以 `AES-256-GCM` 加密（`.enc.json`），禁止明文下载；完整快照现包含管理员与成员 Passkey 凭据，恢复后自动清理失效会话与节点令牌缓存，并兼容旧版无 Passkey 备份的安全提示与回退。
- **Agent 同步与 Cloudflare 边缘 IP 防误封加固** · 已认证的 `POST /api/v1/agent/sync` 节点通过内存令牌缓存绕过 IP 封禁过滤并切入独立 `node:<id>` 限流桶，免受限流与超大包误触发安全封禁；主动防御中心将 Cloudflare 官方边缘 IPv4/IPv6 网段纳入封禁豁免。
- **中转路由私网与 IMDS 隔离加固** · 启用 `block_private_egress` 时，Agent 在放行托管中转（`singfleet-relay-*`）直连前优先拦截回环、链路本地与云元数据地址（`127.0.0.0/8`、`169.254.0.0/16`、`100.100.100.200/32`、`fe80::/10`、`fd00:ec2::254/128` 等），常规代理流量继续全量禁止私网出站。
- **Nginx 源站双向 TLS 模板** · [nginx.conf.example](scripts/nginx.conf.example) 补充可选的 Cloudflare Authenticated Origin Pulls（mTLS）注释模板，便于一键阻断绕过 CDN 直连 443 源站。

### 改进（Changed）

- **Agent OTA 试运行窗口与崩溃自动回滚** · `singfleet-agent` 新增 OTA 试运行状态跟踪，首次同步成功自动转正，启动崩溃循环或连续同步失败则校验 `.bak` 摘要自动回滚并拉黑问题版本；[install-agent.sh](scripts/install-agent.sh) 为 systemd 单元补齐 `StartLimitIntervalSec=120` / `StartLimitBurst=10` 避免试运行窗口提前触发重启熔断。
- **SQLite WAL 读写池分离与热路径瘦身** · 控制面为 SQLite 启用 `_txlock=immediate` 写连接与独立 8 连接只读 WAL 池（`mode=ro` + `query_only=ON`），订阅渲染、分析与安全概览走只读池；将历史表清理从节点同步热路径剥离至后台定时维护。
- **发行流水线前置测试门禁** · [release-singfleet.yml](.github/workflows/release-singfleet.yml) 在构建 Server 与 Agent 双架构发行产物前新增 `test-server`、`test-agent`、`test-web` 自动化测试门禁。

## [1.3.0] - 2026-12-26

### 新增（Added）

- **仪表盘物理节点流量池、自定义 Bento 布局与外观工作室** · 仪表盘新增物理节点流量池总览与 12 列 Windows 磁贴风格可拖拽/缩放 Bento 网格（支持布局持久化）。新增侧滑外观工作室（Appearance Studio）与 `/api/v1/ui-appearance` 公共配置接口，支持实时切换主题配色、品牌图标与站点名称。
- **可复用 MRS / 标准订阅叠加图层（Overlay Layers）** · 在 MRS Studio 与标准订阅工作台新增可复用叠加图层（`mrs_layers` / `user_mrs_layers`），支持按成员勾选绑定、叠加预览及完整配置快照备份与恢复。
- **沙箱化 `mihomo -t` 内核校验** · 在 MRS 与标准订阅保存和预览时自动调用沙箱化 `mihomo -t` 对渲染结果执行内核级语法与配置校验（支持 `SINGFLEET_MIHOMO_BIN` 与 `SINGFLEET_MIHOMO_GEODATA_DIR`），提前拦截无效配置并在预览弹窗展示诊断信息。
- **Agent 自愈 Watchdog 与离线 Ed25519 OTA 签名脚本** · `singfleet-agent` 新增指数退避 `sing-box` 自愈看门狗（`watchdog.rs`，支持崩溃/假死检测与 OpenRC `zap` + `start` 恢复），[install-agent.sh](scripts/install-agent.sh) 升级 Alpine OpenRC 为带重启限流的 `supervise-daemon`。新增 [publish-agent-ota.py](scripts/publish-agent-ota.py) 离线 Ed25519 密钥生成与 `singfleet-agent-ota-v1` 签名发布工具，配置 `agent_ota_public_key` 后安装命令自动附带 `--ota-public-key`，控制台升级弹窗支持预签名版本一键下发。
- **安全与订阅审计全量 IP 脱敏眼开关** · 安全防御中心（`SecurityView`）与订阅审计（`SubAuditView`）默认继续脱敏展示来源 IP，管理员可按需点击眼睛图标临时查看完整 IP（服务端支持 `reveal_ip=1` 并配合前端自动重新隐藏）。

### 改进（Changed）

- **Mihomo YAML 排版、DNS 策略排序与 UTF-8 保留** · 重构 MRS 与标准订阅 YAML 序列化输出，统一 2 空格缩进、区块顺序与紧凑流式列表，保留原始 UTF-8 Emoji 与国旗字符不再转义；序列化前按特异性优先排序 `nameserver-policy` 与 `proxy-server-nameserver-policy` 键。
- **MRS 健康检查地址与 Hysteria2 端点参数** · 策略组健康检查 URL 允许 RFC1918 / ULA 私网地址，同时继续禁止回环、链路本地与云元数据地址。端点编辑支持清空 Hysteria2 带宽限制与混淆口令，未设置时订阅渲染自动省略对应字段。
- **前端弹窗稳定性与滚动性能** · 加固通用 `Modal` 顶层恢复机制与 `AgentUpgradeModal` 生命周期（打开期间暂停节点列表自动刷新）；移除长列表滚动玻璃卡片的 `backdrop-filter` 卡顿开销，并仅在页面激活时运行 `SecurityView` 定时器。

### 安全（Security）

- **每用户独立 Reality ShortID 与全量代理凭证轮换** · 引入 Scheme 1 每用户独立 Reality ShortID（Agent 支持多 ShortID 列表下发、校验与升级强制重推），并提供 `proxy` / `all` 范围的全量代理凭证轮换（成员门户支持带 60 秒冷却的紧急重置，管理台支持旧版共享 ShortID 兼容开关与安全回填校验）。
- **双栈 IPv4/IPv6 并发共享检测去重** · 并发共享账号识别改为按 `max(IPv4 网段数, IPv6 网段数)` 计算有效网段，避免单设备双栈同时在线触发误报。
- **依赖安全更新** · 升级 Rust Agent 依赖锁定版本以消除上游 RustSec 安全公告与撤回版本告警，`cargo audit` 保持零漏洞零警告。

## [1.2.0] - 2026-12-06

### 新增（Added）

- **标准订阅工作台（Standard Subscription Studio）** · 在 `/admin` 的 MRS Studio 上方新增“标准订阅”视图。管理员可通过工作台或 `/api/v1/admin/sub-config` 下的接口维护普通订阅的全局基线和成员覆写。首次配置时自动载入已有的 `clash_template_yaml`，sing-box 订阅支持面板路由规则。标准订阅配置可单独创建和恢复快照，也包含在全量快照中。

### 改进（Changed）

- **Mihomo DNS** · 标准订阅与 MRS 工作台补齐 Mihomo DNS 配置字段，可分别指定节点域名与直连域名的解析服务器，并配置 Hosts、Fake-IP 和解析策略。修复工作台右侧表单和操作按钮被裁切的问题。
- **两阶段节点下线（Two-Phase Node Retirement）** · 解除端点引用后，删除已上报过的节点会进入可撤销的宽限期。控制面将其从订阅中摘除，拒绝新的端点分配，重置流量时也会保留下线状态。Agent 确认空配置后才会自动删除节点，此前可通过 `POST /api/v1/admin/nodes/{id}/cancel-retire` 撤销。

### 安全（Security）

- **IPv6 暴力破解自动封禁** · `rateLimitIP` 按 IPv6 `/64` 分桶，`clientIP` 向安全事件提供可解析的客户端源地址。系统可正确记录脱敏告警，并在达到策略阈值时封禁对应的 `/64`。
- **安全审计与回归测试** · 加固认证会话、Passkey 登录与恢复、成员门户、加密备份及恢复校验，并补充订阅隔离和节点资源边界的回归测试。Nginx 示例启用 `limit_req_status 429;`，订阅请求触发限流时返回 `429 Too Many Requests`。[Nginx 配置示例](scripts/nginx.conf.example)

## [1.1.0] - 2026-12-05

### 新增（Added）

- **多格式订阅与门户** · 普通订阅默认输出 Mihomo YAML，也可用 `?format=singbox` 获取 sing-box JSON、`?format=uri` 获取节点链接列表、`?format=base64` 获取其 Base64 编码。普通订阅和 MRS 继续使用各自的令牌。成员门户在浏览器本地生成订阅二维码并弹窗显示，订阅地址无需发送给第三方。
- **协议与中转** · 端点支持 AnyTLS 入站。中转节点可由 sing-box 原生托管 TCP 或 UDP 转发，控制台按线路列出中转、落地节点的防火墙放行端口和 NAT 映射。
- **Agent 自升级与解锁探测** · `singfleet-agent` 支持 Ed25519 签名自升级。Agent 使用独立签名域 `singfleet-agent-ota-v1`，sing-box 内核使用 `singfleet-ota-v1`。控制台新增按节点和服务展示的流媒体／AI 解锁矩阵，支持手动探测和默认每 6 小时一次的巡检，周期随心跳动态下发。YouTube 和 Claude 探测的判定逻辑已调优。

### 改进（Changed）

- **节点拓扑工作台（Node Workbench）** · 管理员可在中转、直连两张画布上无限平移、缩放，从节点素材库拖入独立卡片，用可视分组框整理线路，通过四步向导创建端点。画布保护已绑定线路的卡片，自动补回缺失卡片。布局调整支持撤销、重做和显式保存。从卡片或连线标签删除线路时需再次确认。端点列表也支持拖拽排序。
- **MRS Studio** · 在 `inherit` 模式中，全局与成员自定义的策略组合并排序，静态代理也可分别在合并后的列表中排序。策略组可在客户端面板隐藏。管理员可为单个成员独立启停继承的外部代理集合（Provider）和规则集（Rule-Provider）。

### 安全（Security）

- **主动防御与订阅审计** · `/admin` 新增安全防御中心。Agent 实时采集节点 TCP/UDP 活跃连接数并随心跳上报。控制面按活跃来源网段识别疑似共享账号，自动排除中转与内网前缀。管理员可查看活跃设备、管理 IP 和成员封禁、接收中文 Telegram 安全告警，并通过 `sub-audit` 按成员核查订阅访问。
- **审计加固** · 加强认证会话校验，补齐备份与恢复的配置字段，收紧 YAML 解析、安全策略参数、通知配置和中转目标地址校验。

## [1.0.0] - 2026-12-04

### 新增（Added）

- **核心架构** · Go 控制面 `singfleet-server` 将 Vue 3 双门户嵌入单个二进制，使用启用 WAL 的 SQLite 持久化。静态 musl Rust 程序 `singfleet-agent` 主动同步，节点无需开放管理入站端口。Agent 通过本机 gRPC 采集 sing-box 用量并执行内核 OTA。Server 与 Agent 均发布 `linux/amd64` 和 `linux/arm64` 产物。
- **订阅与分流** · MRS 以全局模板为基线，成员可用 `inherit` 叠加个人规则，或用 `custom` 维护完整模板。普通订阅与 MRS 各用独立令牌，可分别轮换。Studio 支持实时脱敏预览、跨成员按区块复制，以及为支持的公开规则集改写 CDN 镜像地址。端点分别授权给标准版、进阶版和旗舰版节点池。
- **控制面与观测** · 成员从 `/`、管理员从 `/admin` 使用 Passkey（WebAuthn/FIDO2）登录。Stealth Panel 将双门户与公开订阅主机隔离。状态页采用 DeepSeek 风格的可用性条，展示近 60 小时和 30 天的采样。流量分析支持近 24 小时、7 天和 30 天，可按成员和线路查看用量。中转与落地节点分别累计计费用量。控制台支持拖拽节点并保存顺序。
- **安全与容灾** · 配置快照支持 gzip JSON（`.json.gz`）和 scrypt 派生密钥、AES-256-GCM 认证加密的 `.enc.json`。恢复前自动保存安全快照并保护目标机已有 Passkey。MRS 并发保存冲突返回 HTTP 409。服务端限制 YAML 解码规模与别名展开，并对会话写请求校验 Origin 或 Referer。内核 OTA 限定同源下载、禁用重定向并验证签名与摘要。CI 运行仓库脱敏检查。
- **部署与发行** · `install-server.sh` 支持安装、升级失败自动回滚和卸载，`install-agent.sh` 负责接入节点。多阶段 Dockerfile、Compose 基础配置和 Caddy 叠加配置支持双域部署。CI 检查 Go、Rust 与 Web，发行流水线生成双架构产物及 `SHA256SUMS`。[控制面安装脚本](scripts/install-server.sh) · [节点安装脚本](scripts/install-agent.sh) · [部署手册](docs/DEPLOYMENT.md) · [发行流程](docs/RELEASE_PROCESS.md)
