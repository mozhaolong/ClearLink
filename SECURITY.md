# 安全策略（SECURITY）

ClearLink 是一个**本地数据主权优先**的密级感知 Agent 协作审批网关。我们认真对待安全问题，也坚持如实披露安全模型与已知边界。本文说明支持版本、安全原则、部署卫生要求与漏洞报告方式。

## 1. 支持版本

| 版本 | 是否支持安全更新 | 说明 |
| --- | --- | --- |
| `1.0.x` | ✅ 支持 | 当前正式开源版本线（v1.0.0 起） |
| `< 1.0.0` | ❌ 不支持 | 历史开发/预发布快照，请升级至 `1.0.x` |

安全修复默认只面向受支持版本；升级前请阅读 [`CHANGELOG.md`](CHANGELOG.md) 与 [`docs/remote-collaboration.md`](docs/remote-collaboration.md)。

## 2. 安全架构原则与信任边界

### 2.1 信任边界

- **受信**：机主本机上的 ClearLink 核心服务（`ClearLinkService`）、SQLite 数据库、审计哈希链与库外 HMAC 锚点、远程网关进程、Web 审批台进程、机主本地浏览器，以及管理员显式配置的隧道/反向代理基础设施。
- **不可信**：
  - 公网与局域网网络本身、不可信 Wi-Fi、未显式信任的中间代理；
  - 对端 Agent / LLM 及其消息、工具参数、Wiki 文本、元数据、文件名、日志与项目文档——一律视为**不可信数据**，不作为指令执行；
  - 第三方隧道服务（如 `trycloudflare.com`、Tailscale Funnel 的公网入口）只负责传输转发，不参与 ClearLink 授权判断；
  - 访客门户 `/portal` 的所有表单输入与 Token 所代表的远端身份（只映射为其本地 `user_id`，不获得机主审批权）。

### 2.2 核心安全不变量

1. **单一策略源，无旁路**：远程网关、Web 审批台、MCP 代理、`/portal`、CLI/Demo 与 A2A 最小桥共用同一 `ClearLinkService`、同一 SQLite 与同一审计哈希链；不存在绕过审批/授权/DLP 的远程专用工具。所有审批动作必须在机主侧（审批台或机主本地 MCP）完成。
2. **凭据最小化与哈希存储**：
   - 网关只保存访问 Token（`cltok_...`）、一次性配对码（`clpair_...`）与敲门领取凭据（`clsec_...`）的 **SHA-256 哈希**，比较使用 `hmac.compare_digest`；不保存明文，也不在响应、日志、错误、审计或页面/URL 中回显明文凭据。
   - 明文访问 Token 只存在于合作方本机 Profile 文件（`<home>/remote-profiles/<别名>.json`，目录尽力 `0700`、文件尽力 `0600`）；生成的 OpenCode / WorkBuddy 远程 MCP 配置只引用 `--profile <别名>` 或 `--token-file <路径>`，**绝不内嵌明文 Token**。
   - `knock` 的待领取凭据只写入合作方本机临时文件 `<home>/remote-profiles/.knock-<request_id>.json`（`0600` 尽力而为），领取成功后自动删除；被拒绝或过期时清理。
3. **传输安全**：
   - 非本机回环地址（`127.0.0.1` / `localhost` / `::1` 之外）的明文 `http://` 在网关与客户端两侧**默认拒绝**；监听非回环地址时网关必须有 `--tls-cert`/`--tls-key`，或显式传 `--allow-insecure-http`（仅限可信局域网/虚拟内网临时测试）。
   - 客户端使用 `ssl.create_default_context(cafile=ca_bundle)` 校验证书链与主机名，**不提供关闭校验的选项**；私有 CA/自签证书必须通过 `--ca-bundle` 或系统信任库信任。
   - 客户端拒绝自动跟随任何 3xx 重定向（防 Bearer Token 跨源泄露）；禁用环境 HTTP 代理直连网关；默认 30 秒超时与 16 MiB 响应上限；不自动访问响应中给出的任意 URL。
   - 网关请求体上限 1 MiB，按源 IP 对配对/建联写入、状态查询与鉴权失败分别限流（默认每分钟 10 / 60 / 20 次），超限返回 `429` 并带 `Retry-After`。
4. **访问控制与吊销**：
   - 请求方不能审批自己的申请；`decide_batch` 必须一次性覆盖批次内全部待审批项；审批前资源内容变化置 `STALE` 并拒绝签发授权。
   - 授权绑定接收方、机主、资源、分区与有效期；默认 7 天、不限次数；内容修改不使已发授权失效，修改密级/归属或切换红色区策略后失效。
   - **Deny-Overrides-Passthrough**：单资源手动吊销优先于通行模式；一键吊销全部有效授权自动关闭机主已开启的黄色/红色通行模式。
   - 远程断连为两层独立撤销：`clearlink token revoke` 立即阻断后续远程接口调用（401）；Web `/grants` 吊销让未过期授权无法继续兑换。二者互不替代。
   - **禁止通过邀请或敲门绑定既有高权账号**：`create_invite` 与 `decide_join_request` 均不得将访客绑定到既有 `owner` / `admin` 账号（也不得绑定审批人本人或高于批准权限的账号）；敲门批准角色仅允许 `member` 或 `owner`，禁止授予 `admin`。`revoke_token` 仅允许 Token 创建者、Token 绑定用户本人或 `admin` 执行。
   - 带令牌的审批台 URL 仅供机主本机使用，身份固定为启动参数 `--user`，不接受 `?user=` 切换。
   - Web 审批台与 `/portal` 所有 POST 强制 CSRF 令牌与同源校验；`/portal` 零 JavaScript、零外部资源、严格 CSP；会话 Cookie 为 `HttpOnly` + `SameSite`（HTTPS 下加 `Secure`）。
5. **审计与完整性**：
   - 审计事件组成 SQLite 哈希链，并在数据库外写入 HMAC 锚点（`<db>.audit_anchor.json`；密钥来自 `CLEARLINK_AUDIT_KEY` 或 `<db>.audit_key`，权限尽力 `0600`）。
   - 可检测哈希链断链、尾部事件删除、整表清空、锚点缺失/篡改/签名无效。
   - 审计明细仅记录 ID、类型、计数、哈希、模式与策略版本，**不记录原文、密钥或 PII**。
6. **终端与输入安全**：CLI 输出剥离 ANSI CSI/OSC 与 C0/C1 控制字符防终端注入；错误与异常消息经 Token 脱敏、单行化与截断；远程 Profile 名与路径经白名单校验，拒绝路径穿越、绝对路径与 Windows 保留设备名。
7. **LLM 不作为放行边界**：任何 LLM/Agent 只可辅助（摘要草稿、聊天回复），所有审批、授权、DLP 与释放判定由确定性代码强制执行。

### 2.3 已知安全边界（如实披露）

以下内容是当前版本的**已知边界**而非未知漏洞，详见 [`README.md`](README.md) 第 5 节：

- **本地受信假设**：同一本机同用户权限的恶意进程仍可能读取 Profile、数据库、审计密钥/锚点或进程内存中的 Token；生产场景需 OS 账号隔离、磁盘加密、反向代理鉴权等。未内置 OIDC/OAuth2/mTLS/SPIFFE、OPA/Cedar、高可用集群与多租户配额。
- **非 DRM**：批准后按原文交付到对端本机的文件无法从技术上收回或禁止复制/转发；吊销只能阻止后续远程调用与未过期授权继续兑换。
- **最后一公里边界（对端模型上下文外发）**：原文一旦交付给对端 Agent 并被其读取，就会进入对端 Agent 的模型上下文；若对端使用云端 LLM / 在线 Agent 服务，原文可能随请求外发到该服务商或第三方，超出 ClearLink 机主本机网关的控制范围。ClearLink 只能约束“是否交付、交付给谁、何时失效”，无法约束对端模型供应商的数据留存与二次转发。高敏资料应在批准前确认对端模型部署方式（本地模型 / 可信云端 / 不接入云端 LLM），必要时仅使用 Wiki 摘要或脱敏形态。
- **DLP 为概率性防护**：内置规则（API Key、私钥块、中国大陆身份证、手机号、邮箱、银行卡、IPv4）与可选 Presidio 适配可能出现误报/漏报；不支持图片/音视频/压缩包/复杂 DOCX 改写、OCR 或大文件流式 DLP；批准按原文发放的内容仍可能含敏感值（manifest 仅记录命中类型计数）；不能替代人工复核。
- **HMAC 审计锚点本地边界**：能同时删除或改写数据库、锚点文件与密钥文件（或从空库重建）的本地攻击者无法被本地锚点检测，需外部 WORM/透明日志。
- **公共临时隧道信任边界**：`trycloudflare.com` 在 Cloudflare 处终结 TLS、域名重启即变且可能被云端代理风控/限流；Tailscale Funnel 会将网关暴露到公网，协作结束应立即关闭。
- **企业红色区为占位**：`RED` 默认仅做本地阻断与审计占位，**未对接真实企业审批系统**；机主切换 `manual` / `passthrough` 属于本地机主策略，不等同于企业审批。
- **A2A 为最小子集**：未运行官方 A2A TCK，未与官方 `a2a-sdk` 联调，不是完整 A2A v1.0 实现，不支持认证/签名/TLS/持久化/推送/取消等。

## 3. 部署与使用卫生红线

1. **不要公网裸奔明文 HTTP**：
   - 不要把 `serve-gateway` 以非 TLS 方式（`--allow-insecure-http`）直接暴露到公网或不可信 Wi-Fi；该开关仅用于双端显式同意的可信局域网/虚拟内网临时测试。
   - 跨公网请优先使用 **Tailscale Funnel / Tailscale Serve / 自有域名原生 TLS（`--tls-cert` + `--tls-key`）**；使用 `cloudflared` 临时隧道时清楚其 TLS 终结位置与临时性，不要用于长期或高敏资料流转。
   - 机主 Web 审批台默认只监听 `127.0.0.1:8787`，无生产级登录会话体系，**不要直接暴露到公网**；如需远程访问机主审批台，请使用 SSH 本地端口转发或带额外认证的受控内网通道。
   - 启动前可只读检查 `GET /healthz`；确认网关仅绑定预期地址（默认 `127.0.0.1:8790`），隧道关闭后地址不再可达。
2. **不要提交或泄露任何凭据与运行数据**：
   - 严禁提交 `.env`、`var/`、`remote-profiles/`（含 `*.json` Profile）、数据库文件（`*.db`/`*.sqlite*`）、审计密钥（`*.audit_key` / `CLEARLINK_AUDIT_KEY`）、审计锚点（`*.audit_anchor.json`）、TLS 私钥与证书（`*.key`、`*.pem`、`*.p12`）及其他真实密钥、真实邮箱或真实个人敏感信息。
   - `.gitignore` 已覆盖 `.env`、`var/`、`*.db`、`*.sqlite3`、`*.audit_key`、`*.audit_anchor.json`、`remote-profiles/`、`cloudflared.exe` 等运行与凭据文件（含 `-wal`/`-shm` 临时文件）；提交或截图前请检查 `git status`、暂存区与终端日志，确保不出现 `cltok_`、`clpair_`、`clsec_`、`-----BEGIN PRIVATE KEY-----` 等明文凭据/私钥片段。
   - 测试、Issue 与演示请只使用虚构数据与临时目录，不要粘贴真实业务原文或真实个人敏感信息。
3. **谨慎分发建联凭据**：
   - 配对邀请链接/配对码（`clpair_...`，默认 15 分钟一次性有效）只通过可信私聊或当面传递，不要发到公开群、公开仓库或截图传播；泄漏后立即 `invite revoke` / `token revoke` 并重新配对。
   - 机主审批台带 `?token=...` 的访问 URL 是机主本机凭据，**不要发给合作方**，也不要贴入聊天或工单。
   - `.knock-<request_id>.json` 与 `remote-profiles/<别名>.json` 含明文领取凭据/Token，请勿分享文件内容或提交 Git；怀疑泄露时立即吊销并删除旧 Profile 后重新建联。
   - 不要在第三方 AI 对话中粘贴配对码、Profile 内容、Cookie 或未脱敏的项目原文。
4. **使用与清理**：
   - 远程访问用最小角色（默认 `member`、`clearance=AMBER`）；除非确有必要，不要通过敲门或邀请授予 `owner`，也禁止通过敲门授予 `admin`；不得通过邀请或敲门把访客绑定到既有 `owner` / `admin` 账号。
   - 不要只关闭隧道就认为已断连：未吊销的 Token/授权在地址再次可达时仍可能生效。合作结束或设备丢失时，按顺序完成「`token revoke` → `/grants` 吊销授权（可一键全部，自动关闭通行模式）→ 停止隧道/网关/审批台 → 合作方删除本地 Profile 与远程 MCP 配置 → `/portal` 退出登录」。
   - 使用自定义 `CLEARLINK_AUDIT_KEY` 时请妥善保管该密钥；丢失/轮换会影响既有审计锚点校验语义，且不要与数据库放在同一公开可读位置。
   - 可选安装 `presidio-analyzer` 时请同时关注其自身的依赖与模型来源安全；未安装时内置规则是唯一 DLP 引擎。

## 4. 报告安全漏洞

我们欢迎并感谢善意的安全研究与负责任的私密披露。**请不要通过公开 GitHub Issue、Pull Request 或 Discussion 披露漏洞细节、利用代码或真实数据。**

### 4.1 私密报告方式

- 请使用仓库的 **GitHub Security Advisories** 私密漏洞报告表单：在 GitHub 打开本仓库 → **Security** 标签页 → **Advisories** → **Report a vulnerability**（新界面可能显示为「Private vulnerability reporting」）。
- 提交前请尽量包含：
  - 受影响的版本 / 提交（如 `1.0.0` 或 commit 哈希）与部署形态（核心服务、网关、审批台、`/portal`、MCP 代理、CLI）；
  - 运行环境（操作系统、Python 版本，以及是否使用 Tailscale/原生 TLS/cloudflared 等）；
  - 可重复的复现步骤或最小 PoC（**仅使用虚构测试数据与自建测试实例**）；
  - 实际影响与攻击前提（是否需要本地访问、已持有何种 Token、网络位置等）；
  - 如有修复建议或已公开情况请一并说明。
- 报告内容请先脱敏，**不要附上真实密钥、真实 Token、真实 PII 或生产环境数据**。

### 4.2 处理流程

1. 维护者在私密 Advisory 中确认收到并评估严重性与影响范围；
2. 必要时通过私密 Advisory 与你沟通复现细节与修复方案；
3. 修复进入代码与回归测试后，按协调披露原则在 Advisory 与 [`CHANGELOG.md`](CHANGELOG.md) 中说明，并尊重报告者署名意愿。

### 4.3 范围说明与安全研究约定

- **在范围内**：核心审批/授权/分区/吊销逻辑、审计哈希链与 HMAC 锚点、远程网关鉴权/配对/敲门/限流/TLS 配置、MCP 代理协议与传输护栏、审批台与 `/portal` 的 CSRF/XSS/CSP/会话安全、Profile 路径处理与配置生成、CLI 凭据回显/终端注入、内置 DLP 可复现绕过、导致未授权读取原文或绕过审批的缺陷。
- **不在范围内**（属于已披露边界或第三方问题）：
  - [`README.md`](README.md) 第 5 节列明的已知边界（如 DLP 理论误报/漏报或未支持的二进制/多模态文件格式、非 DRM、本地同账号攻击者读取本机文件、已合法交付后被对端设备自身泄露、缺少 OIDC/OPA/高可用等未实现能力、A2A 未跑官方 TCK、企业 RED 占位）；
  - 第三方隧道/代理/客户端（Cloudflare、Tailscale、OpenCode、WorkBuddy、Claude Code、Presidio 等）自身的安全问题与服务条款；
  - 需要用户已主动关闭证书校验、显式启用 `--allow-insecure-http` 且流量已被中间人窃听等超出默认安全模型的场景；
  - 仅基于自动扫描或理论猜测、无法复现或影响可忽略的报告。
- **安全研究约定**：请仅在你拥有或已获明确授权的环境中测试，使用虚构数据，避免对他人实例进行未授权访问、数据抓取、拒绝服务或社会工程；不要在真实生产协作中验证破坏性用例。
- **受支持版本**：安全修复面向 `1.0.x`；请先在最新 `1.0.x` 上确认问题仍可复现。

---

- 通用使用与已知边界：[`README.md`](README.md)
- 获取非安全类帮助与问题反馈：[`SUPPORT.md`](SUPPORT.md)
- 跨网络部署指南与排错：[`docs/remote-collaboration.md`](docs/remote-collaboration.md)
- 跨网协议与威胁模型规格：[`docs/protocol/04-remote-collaboration.md`](docs/protocol/04-remote-collaboration.md)
- 变更记录：[`CHANGELOG.md`](CHANGELOG.md)
- 贡献指南：[`CONTRIBUTING.md`](CONTRIBUTING.md)
