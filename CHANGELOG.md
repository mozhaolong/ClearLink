# 更新日志

本文件记录 ClearLink 项目的所有重要变更。

格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [未发布]

暂无。

## [1.0.0] - 2026-12-26

首个正式开源版本（v1.0）：从单机演示测试床升级为**密级感知的跨网络双人协作审批网关**。核心、CLI、远程网关、审批台、访客门户、MCP 代理与测试保持零第三方依赖（Python 3.10+ 标准库 + SQLite）。

### Added

#### 三色分区与审批引擎

- **三级数据分区**：`GREEN` 绿色自由区（目录可见、成员直接读取）、`AMBER` 黄色机主审批区（仅展示 Wiki 摘要，需机主审批）、`RED` 红色企业审批区（默认不进入普通目录并对本地请求阻断占位）。
- **Wiki 摘要机制**：仅资源机主可发布/更新 Wiki（`publish_wiki`），发布前经 DLP 检查敏感值；支持确定性 `draft_wiki` 安全草稿生成；审批条目保留申请时的 Wiki 版本快照；未发布 Wiki 的 AMBER 资源返回 `BLOCKED_WIKI_MISSING`。
- **批量申请与一次性审批**：`request_access` 将同一机主的多个资源自动合并为一个审批批次；`list_approvals` 返回待审批批次与 Wiki/哈希快照；`decide_batch` 要求一次性覆盖全部待审批项，支持逐项批准/拒绝；请求方不能审批自己的申请。
- **审批前防调包**：申请提交后、审批前资源内容哈希变化时，待审批项置 `STALE` 并拒绝发放授权。
- **原文授权与机主自选有效期**：AMBER（及红色区 `manual` 模式）条目批准后统一按原文（`original`）发放；grant 默认 7 天有效（604800 秒）、不限次数（`uses_left = -1`）；审批台预设 1 / 3 / 7 / 14 / 30 天有效期，API/CLI 支持 60 秒~90 天；与资源内容后续修改解耦，兑换时返回最新原文。
- **授权生命周期与吊销**：支持查看已发授权、单条吊销、多选批量吊销与一键吊销全部有效授权（Web `/grants` 与 MCP `clearlink_revoke_grant`）；过期、资源不存在、归属变化、分区变化、红色区策略切换或手动吊销时授权失效。
- **机主访问策略（通行模式）**：每个机主独立配置 `amber_mode ∈ {approval, passthrough}` 与 `red_mode ∈ {company, manual, passthrough}`，保存在 `access_policies` 并写审计；`passthrough` 下合作方免审批直读原文；红色区 `manual` 走与黄色区一致的批量审批 + 原文 grant；`company` 保持本地阻断。
- **Deny-Overrides-Passthrough**：单资源手动吊销优先于通行模式，被吊销资源立即拒绝通行直读并写审计 `resource_read_denied`，目录与 Wiki 同步提示需重新审批；`revoke_all_active=true` 在同一事务内自动关闭机主已开启的黄色/红色通行模式并记录策略变更审计。
- **保留的释放形态库**：`release.py` 保留 `summary` / `excerpt` / `redacted` / `original` 四种形态及 manifest（`content_hash`、`release_hash`、`dlp_findings`、`no_forward`）供库调用与兼容。
- **申请通知触达**：申请创建后写入 `notifications` 表并支持未读通知查询/标已读；Web 审批台轮询 `/api/notifications` 显示未读横幅、标题栏角标与可选浏览器桌面通知/Webhook（外部通知失败静默降级，不影响申请创建）。

#### 跨网络协作正式能力

- **远程 MCP 网关 `serve-gateway`**：默认只监听 `127.0.0.1:8790`；提供 `GET /healthz`、`GET /api/whoami`、`POST /pair/claim`、`POST /pair/request`、`POST /pair/status`、`POST /mcp`（JSON-RPC 2.0）与 `/portal*` 门户路由；网关复用同一 `ClearLinkService` 与 SQLite，不复制或旁路策略。
- **原生 TLS 与传输护栏**：支持 `--tls-cert` / `--tls-key` 启用原生 HTTPS（TLS 1.2+）；监听非回环地址时默认必须 TLS，明文 HTTP 必须显式传 `--allow-insecure-http`（仅限可信局域网/虚拟内网临时测试）；网关与客户端均默认拒绝非本机 `http://` 地址。
- **按 IP 限流与请求上限**：`/pair/claim` 与 `/pair/request` 默认每 IP 每分钟 10 次（`--pair-rate-limit` 可调，`0` 为不限流），`/pair/status` 默认每 IP 每分钟 60 次，鉴权失败默认每 IP 每分钟 20 次；超限返回 `429` 并带 `Retry-After`；请求体上限 1 MiB；网关日志与错误不回显明文凭据。
- **方式 1：机主主动邀请（一次性配对码）**：`invite create --user <合作方ID> --url <网关URL>` 生成 `clearlink-invite://v1?url=...&code=clpair_...` 邀请链接（邀请默认 900 秒 / 15 分钟有效、兑换一次即失效；兑换后个人访问 Token 默认 2592000 秒 / 30 天有效）；支持 `invite list`、`invite revoke`、`join`（兑换 Token → `whoami` 验证 → 保存本地 Profile）与 `profiles` 摘要查看。
- **方式 2：合作方主动敲门申请（`join_requests` 状态机）**：新增 `POST /pair/request`、`POST /pair/status` 与 `join_requests` 数据表（`PENDING → APPROVED → CLAIMED` / `DENIED` / `EXPIRED`）；支持 CLI `knock`（可选 `--wait` 轮询自动领取）、`knock-claim`、`knock-list`、`knock-approve`、`knock-deny`，以及审批台 `/remote` 等价审批。
  - 批准角色仅允许 `member` 或 `owner`，禁止通过敲门授予 `admin`；已有用户保持原有角色/密级/显示名，不降权也不覆盖；未指定用户时自动生成 `guest_<8位hex>`；
  - 申请默认 24 小时（86400 秒）过期，Token 有效期支持 60 秒~365 天（默认 30 天，审批台预设 7 / 30 / 90 天）；
  - 领取凭据 `clsec_...` 仅以 SHA-256 哈希存于服务端；合作方 `knock` 将其写入本机临时文件 `<home>/remote-profiles/.knock-<request_id>.json`（目录 `0700`、文件尽力 `0600`），领取成功后自动删除，被拒绝/过期清理，stdout/stderr 不打印明文领取凭据或 Token。
- **远程 MCP stdio↔HTTPS 透明代理**：`scripts/run_mcp.py --profile <别名>`（或 `--token-file <Profile路径>`、`--remote <URL>` 配合环境变量 `CLEARLINK_REMOTE_TOKEN`）把 MCP stdio 每行 JSON-RPC 2.0 转发到网关 `POST /mcp`；暴露与本地一致的 **15 个标准 MCP 工具**（`clearlink_whoami`、`clearlink_search_catalog`、`clearlink_get_wiki`、`clearlink_read_resource`、`clearlink_request_access`、`clearlink_check_request`、`clearlink_list_approvals`、`clearlink_decide_batch`、`clearlink_fetch_grant`、`clearlink_publish_wiki`、`clearlink_draft_wiki`、`clearlink_audit_tail`、`clearlink_list_grants`、`clearlink_revoke_grant`、`clearlink_list_notifications`），不新增绕过审批的远端工具。
  - 代理协议护栏：非法 JSON 返回 `-32700`、非法请求返回 `-32600`、401/403 返回 `-32001`、网络/限流/5xx/重定向/非 JSON/响应过大返回 `-32002`；通知类消息照常转发但绝不写响应；循环在失败后继续处理下一行。
- **客户端远程 Profile 与本机 Secret 保护**：网关只存 Token 哈希（`token_hash`），Token 明文只在合作方本机 `remote-profiles/<别名>.json`（白名单文件名校验、拒绝路径穿越与 Windows 保留名、`mkstemp` 原子写入、目录 `0700`、文件尽力 `0600`）；`profiles` 与 `list_profiles` 不返回明文 Token；支持 `--ca-bundle` 信任私有 CA。
- **OpenCode / WorkBuddy 远程配置生成**：`build_opencode_remote_config` 输出 `mcp.clearlink`（带 `CLEARLINK_HOME`），`build_workbuddy_remote_config` 输出 `mcpServers.clearlink`；配置只含 `--profile <别名>` 或 `--token-file <路径>`，**绝不含明文 Token**；`join` / `knock` / `knock-claim` 成功时直接打印可直接复制的配置。
- **远程 Token 管理与断连**：`token list` 仅显示 `id` / `token_prefix` / `user_id` / `status` / `expires_at` / `last_used_at`；`token revoke` 立即吊销并记录审计，后续远程调用返回 401；Token 吊销与 Grant 吊销为两层独立撤销，互不替代。
- **访客门户 `/portal`（无 MCP 客户端 / 手机浏览器）**：零依赖纯 HTML 表单、零 JavaScript、零外部资源、移动端优先、严格 CSP；支持配对码/邀请链接兑换（`/portal/claim`）、主动敲门（`/portal/knock`、`/portal/knock-status`、`/portal/knock-claim`）、目录与 Wiki 搜索、绿色区直读、批量申请（`/portal/request-access`）、查看「我的申请与原文」（`/portal/requests`）、凭有效授权读取已批准原文（`/portal/redeem`、`/portal/resource`）与退出登录（`/portal/logout`）；Token 仅保存于服务端会话 Cookie，不显示于页面或 URL。
- **隧道与网络助手**：`remote_client.detect_network_hints()` 零依赖探测局域网 IPv4 与 `cloudflared` / `tailscale` 可用性，并在 `serve-gateway` 启动前打印不含凭证的跨网命令提示；`join` / `knock` 提供 `--ca-bundle`、`--allow-insecure-http` 等显式安全开关。

#### 机主 Web 审批台（5+1 视图）

- `/` 待审批首页：默认全选批准、逐项可改批准/拒绝、**鼠标划过高亮审阅追踪**（未划过条目保持偏暗提醒）、机主自选授权有效期、访问策略卡片（黄色/红色通行模式切换）、未读通知横幅与实时新申请轮询。
- `/remote` 远程协作页：审批主动敲门建联申请、发起一次性配对邀请（明文配对码/邀请链接仅在直接 200 响应页展示一次，不走重定向）、查看并吊销远程 Token。
- `/grants` 已发授权页：按状态查看授权，单条吊销、多选批量吊销、一键吊销全部有效授权（自动关闭通行模式），并展示通行模式告警横幅。
- `/history` 审批历史页、`/catalog` 数据目录页、`/audit` 审计日志与哈希链/HMAC 锚点校验页。
- 安全加固：身份固定为启动参数 `--user`（拒绝 `?user=` 切换）、访问令牌 `?token=...` 下发布尔 Cookie、全部 POST 校验随机 CSRF 令牌与同源 `Origin`/`Referer`、每响应随机 nonce CSP、动态文本全量转义；默认只监听本机。

#### 虚拟分区映射与预分级 Skill

- **虚拟分区映射 `.clearlink/zones.yaml`**（缺失时回退 `.clearlink/zones.json`，`version: 1`）：路径 Glob 规则 + 单文件 `overrides` + 忽略列表 `ignore`；匹配优先级 `ignore` > `overrides` > `rules`（自上而下首次命中）> `defaults.unmatched_zone`；未命中规则默认 `UNCLASSIFIED`（Fail-Closed，拒绝公开）。
- **原地索引导入 `scripts/load_zones.py`**：只读扫描项目文件并写入 ClearLink 数据库，**绝不移动、重命名、修改或删除项目原文件**；支持 `--project`、`--manifest`、`--home`、`--db`、`--reset`、`--dry-run`；自动发现 `.clearlink/wiki/*.wiki.json` 草稿并校验。
- **可分发纯 Skill `clearlink-classify`**：`skills/clearlink-classify/SKILL.md` 与 `references/zones-schema.md`、`references/industry-profiles.md`、`references/safe-cli-checks.md`；引导机主 Agent 完成「零读正文盘点 → 只读 CLI 确定性初筛（仅 `path | size | hit_types_count`）→ 规则收敛与怀疑即升密 → 机主分诊确认后落盘 zones.yaml 与 AMBER Wiki 草稿 → 增量维护」，不读取 RED 强红文件正文、不回显敏感原文、不替代审批或企业审批系统。

#### DLP、审计与可选 A2A

- **内置零依赖 DLP**：检测 `api_key`、`private_key`、`id_card`、`bank_card`、`phone`、`email`、`ipv4`；支持全角数字/常见零宽字符归一化、重叠命中合并、常见分隔符变体与校验位/Luhn；`redact` 输出 `[REDACTED:<TYPE>]`；可选 `CLEARLINK_DLP_ENGINE=presidio` + `presidio-analyzer` 适配，未安装时静默回退内置规则。
- **审计哈希链与库外 HMAC 锚点**：每次事务提交后更新 `<db>.audit_anchor.json`（HMAC 密钥来自 `CLEARLINK_AUDIT_KEY` 或 `<db>.audit_key`，权限 `0600`），`verify_audit_chain` 可检测哈希链断链、尾部事件删除、整表清空与锚点篡改/签名无效；审计明细仅含 ID、类型、计数、哈希、模式与策略版本，不含原文、密钥或 PII。
- **可选 A2A 能力**：A2A v1.0 风格数据治理扩展草案（`docs/protocol/02-a2a-data-governance-extension.md` + `python -m clearlink.a2a` 最小 HTTP 桥，支持 Agent Card、`message/send`、`tasks/get`）；双 Agent A2A 实时聊天最小子集（`scripts/a2a_chat_demo.py`，支持真实 OpenCode CLI 或 `--brain echo` 演示，JSON-RPC `message/stream` + SSE）。两者均明确标注未运行官方 A2A TCK、非完整 A2A 实现。
- **CLI 统一入口**：`init-demo`、`demo`、`print-opencode-config`、`serve-ui`、`mcp`、`serve-gateway`、`invite create/list/revoke`、`token list/revoke`、`join`、`profiles`、`knock`、`knock-claim`、`knock-list`、`knock-approve`、`knock-deny`；`scripts/clearlink.py` 与 `scripts/run_mcp.py` 无需预先安装或设置 `PYTHONPATH`。
- **项目文档与社区健康文件**：重写开源 `README.md`，新增 `CHANGELOG.md`、`SECURITY.md`、`CONTRIBUTING.md`；配套跨网络实战指南 `docs/remote-collaboration.md`、核心与跨网规格 `docs/protocol/01~04`、OpenCode 快速上手与示例配置。
- **自动化测试**：25 个测试文件、377 项 `unittest` 用例（当前环境 1 项按条件跳过），覆盖核心审批/授权/DLP/审计、Web 审批台与门户、远程网关、客户端与 MCP 代理、双向建联、安全回归与 CLI 端到端；全部零第三方依赖。

### Changed

- 项目正式版本号定为 `1.0.0`，定位由单机 MVP 演示版升级为跨网络双人协作正式开源版。
- 审批与授权语义统一：批准后统一按原文发放、默认 7 天不限次数、资源内容修改不失效、机主可自选授权有效期并随时单条/批量/一键吊销；`release.py` 四种形态保留为库兼容能力。
- 远程网关、审批台、访客门户与 MCP 代理全部复用既有 `ClearLinkService`、SQLite 数据库与审计哈希链，不维护第二套策略。
- 文档面向公开 GitHub 读者：移除个人本机路径、用户名与真实凭据示例，统一使用相对路径与占位符。

### Security

- 网关端仅保存访问 Token、配对码与敲门领取凭据的 SHA-256 哈希，比较使用 `hmac.compare_digest`；任何响应、日志、错误或审计均不输出明文凭据。
- 客户端默认强制 HTTPS 且证书校验不可关闭，可显式指定 `--ca-bundle` 信任私有 CA；拒绝 3xx 重定向（防跨源 Token 泄露）；禁用环境 HTTP 代理；响应大小上限 16 MiB、默认 30 秒超时；不自动访问响应中给出的任意 URL。
- 远程 Profile 文件名与路径白名单校验，拒绝路径穿越、绝对路径与 Windows 保留设备名；原子写入并尽力设置 `0600` 权限；配置生成不内嵌明文 Token。
- 审批台固定身份、访问令牌 + CSRF + 同源校验 + CSP nonce；`/portal` 零脚本严格 CSP + HttpOnly/SameSite Cookie + CSRF 校验；所有页面动态文本转义。
- CLI 输出剥离 ANSI CSI/OSC 序列与 C0/C1 控制字符，防终端注入；错误信息与异常文本经 Token 脱敏与截断。
- `decide_batch` 校验资源归属与分区绑定，防转移归属后的旧申请/旧授权继续生效；`publish_wiki` 仅资源机主可调用并强制 DLP 检查；低密级用户（`clearance < AMBER`）在 `passthrough`、`manual` 与 `fetch_grant` 路径上均强制拦截，避免通过策略切换或降级绕过密级控制。
- 网关在提前拒绝 POST 请求（401 / 403 / 404 / 413 / 429）前排空有界未读请求体，避免 Windows 下触发客户端 TCP RST。
- 审计哈希链 + 数据库外 HMAC 锚点可检测尾部截断、整表清空与锚点篡改；测试包含独立安全回归用例（`tests/test_security_regressions.py`、`tests/test_security_invariants.py`、`tests/test_remote_gateway.py`、`tests/test_join_requests.py` 等）。
- 已知安全边界（DLP 概率性、非 DRM、本地受信假设、隧道信任、HMAC 锚点本地边界、企业 RED 占位、A2A 最小子集等）已在 [`README.md`](README.md) 与 [`SECURITY.md`](SECURITY.md) 中如实披露。
