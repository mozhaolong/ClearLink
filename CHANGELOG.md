# 更新日志

本文件记录 ClearLink 项目的所有重要变更。

格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [未发布]

暂无。

## [1.1.0] - 2026-12-29

v1.1「60 秒首胜 · 极速落地版」：本版本整合 **Phase 4.9 安全与并发加固**、**Phase 5 v1.1 极速落地功能**、**Phase 5.1 双机公网 E2E 实测修复** 与 **Phase 5.2 一键托管隧道部署**；核心、CLI、网关、审批台、门户、MCP 代理与测试继续保持零第三方依赖（Python 3.10+ 标准库 + SQLite）。

### Added

#### Phase 5.2 一键托管隧道部署与 AI Agent 部署手册

- **`clearlink up` 托管公网隧道**：新增 `--tunnel {none,auto,cloudflare}`（默认 `none` 保持向后兼容；`auto` 检测不到 `cloudflared` 时清晰提示并安全降级仅本机）、`--tunnel-timeout`（等待隧道 URL 的超时秒数，默认 30，合法范围 3~180）、`--state-file PATH`（原子写出 UTF-8 无 BOM 的**公开运行状态 JSON**：`status`、`owner`、`home`、`project_root`、`gateway_port`、`ui_port`、`local_gateway_url`、`public_url`、`portal_url`、`tunnel_mode`、`tunnel_active`、`pid`、`started_at`，绝不包含 `ui_token`、`access_token`、`?token=` 或任何私钥/凭据）、`--trust-proxy-cidrs`、`--trust-proxy-header`；`cloudflare` 模式自动默认 `trusted_proxies=127.0.0.1/32` 与 `trusted_proxy_header=cf-connecting-ip`。
- **安全子进程托管**：`cloudflared` 自动在 `PATH`、项目/仓库/当前目录 `./bin/cloudflared(.exe)` 中定位；无 `shell=True` 启动 `tunnel --url http://127.0.0.1:<gateway_port> --no-autoupdate`，解析并二次校验 `https://<随机名>.trycloudflare.com` 后立刻注入 `serve-ui` 的 `public_url` 并更新状态面板/状态文件；拿到 URL 后继续由后台线程消费输出防管道阻塞；退出/超时/失败在 `finally` 中可靠回收隧道子进程与本地服务。
- **新增 [`docs/agent-deploy.md`](docs/agent-deploy.md)**：机主端/合作方端 3 行提示词（适配 Claude Code / OpenCode / WorkBuddy / Cursor）、3 种部署方案速选表（Cloudflare 临时隧道、Tailscale Funnel / Cloudflare Named Tunnel 固定域名、Linux systemd + Caddy/Nginx 反向代理）、AI Agent 确定性部署协议（机主 5 步 / 合作方 4 步 / 零安装 `/portal` 浏览器路径）与故障自愈速查表。
- **README / CHANGELOG / [`docs/remote-collaboration.md`](docs/remote-collaboration.md) 升级至 v1.1.0**：首屏新增「🤖 让你的 AI Agent 一键自动部署」快捷卡片，更新 `clearlink up --tunnel cloudflare` 一键启动、方案与排错说明。

#### Phase 5 / Phase 4.9 极速 CLI 与运维能力

- **`clearlink init`**：写入项目级 `.clearlink/runtime.json`（`home`、`owner`、`gateway_port`、`ui_port`、可选 `public_url`）；缺省 `--home` 基于项目目录 `var/lab`，显式相对路径按当前工作目录解析为绝对路径，避免双重嵌套；支持 `--demo` 同步写入演示数据；未显式 `--home` 统一按 `CLEARLINK_HOME > .clearlink/runtime.json > var` 解析。
- **`clearlink scan`**：零依赖项目三色体检，终端输出脱敏统计 + 可分享 HTML 报告 `--report PATH`；`--write` / `--overwrite` 生成 `.clearlink/zones.yaml` 与 AMBER Wiki 草稿；`--json` 与 `--json-out PATH`（UTF-8 无 BOM 原子写入，拒绝目标及任意祖先符号链接/重解析点，规避 Windows PowerShell 5.1 重定向生成 UTF-16LE）。
- **`clearlink quickstart`**：60 秒单人双角色演练，同进程启动机主审批台与访客网关门户，生成 `quickstart.html` / `quickstart.json` 与预填一次性邀请码的 `/portal?invite=...` 链接；支持 `--home`、`--port-ui`、`--port-gateway`、`--no-open`、`--once`。
- **`clearlink up`**：单命令线程启动远程网关 + 机主审批台，读取 `.clearlink/runtime.json`，探测网络/隧道并输出机主与访客分区状态面板；支持 `--project`、`--owner`、`--home`、`--gateway-port`、`--ui-port`、`--public-url`、`--open`、`--once` 以及 Phase 5.2 隧道参数。
- **`clearlink connect <opencode|workbuddy|claude|cursor>`**：自动备份并幂等合并 MCP 配置，支持 `--profile`（远程）与 `--local-user`（本地）二选一、`--project`、`--target`、`--home`、`--dry-run`、`--prompt`（打印可复制给合作方 Agent 的任务模板）；`action=unchanged` 时零改动、不重写、不生成多余 `.bak`；`--help` 列明四客户端默认路径与模式。
- **`clearlink doctor`**：全链路只读健康诊断（Python 版本、runtime 配置、数据库与审计链、端口、隧道工具含本地 `bin/cloudflared(.exe)`、远程 Profile 完整性、MCP 配置），支持 `--project`、`--home`、`--db`、`--profile`、`--json`；存在 `error` 项返回非 0。
- **`clearlink stats`**：只读聚合本地数据库统计（用户角色、三区资源、审批状态、授权状态、审计链有效性、通行模式开启情况），支持 `--json`，不含标题敏感值或正文。
- **`clearlink backup --out DIR`**：SQLite Online Backup API 生成一致性快照，校验快照与库外 HMAC 锚点一致（最多重试 3 次），复制锚点并生成 `backup-manifest.json`；默认不复制审计密钥，`--include-audit-key` 显式开启（0600 + 强安全警告）；拒绝输出目录与源库目录相同。
- **`scripts/run_mcp.py --help`**：统一输出本地模式与远程代理模式完整参数及 OpenCode / WorkBuddy / Claude Code 示例；远程解析器新增 `--timeout`（默认 30 秒）。

#### 审批释放策略、通行模式与审批台体验

- **分级释放、单次授权与版本锁定**：`decide_batch` 与审批台逐项支持 `approved_mode`（缺省 `original` 保持低摩擦默认；显式 `redacted` / `excerpt` / `summary` 按所选形态签发并降级释放）、`one_time`（`uses_left=1`，兑换一次后置 `USED`）、`pin_content_hash`（锁定审批时内容哈希，内容变更时置 `REVOKED` 并审计 `grant_revoked_content_changed`）。
- **审批台 DLP 与防误触**：新增本机正文预览右侧抽屉（`textContent` 安全渲染、敏感位置标红、独立只读接口与元数据审计）、DLP 风险徽标、高敏信息条目**默认不预选批准**（强制机主显式选择）、提交前汇总确认 Modal；保留鼠标划过高亮审阅追踪与逐项备注。
- **通行模式定时自动过期**：`set_access_policy` / Web 策略表单支持 `expires_in_seconds`（审批台 1 小时 / 4 小时 / 24 小时 / 手动关闭；API/CLI 校验范围 60 秒~7 天），持久化 `access_policies.expires_at`，到期自动回退正常审批/公司审批；全站顶部展示通行模式警告横幅与实时倒计时，支持一键立即关闭。
- **机主治理接口**：新增 `get_resource_dlp_summary`、`get_resource_preview_for_owner`、`update_resource_zone`（严格校验资源归属本人与 owner/admin 角色并写脱敏审计）；`search_catalog` / `list_approvals` / `list_grants` 支持 `limit`/`offset` 分页并返回 `total`/`returned`/`has_more`；`request_access` 的 `DENIED_PURPOSE` 附带 `allowed_purposes` 与 `hint`；MCP 错误响应补充 `retryable` 与 `hint`。

#### 零依赖办公文档解析与门户/远程体验

- **办公文档正文抽取与隐藏泄漏体检**：新增 `src/clearlink/doc_parser.py`，标准库解析纯文本（UTF-8-SIG/GB18030）、DOCX / XLSX / PPTX，检测隐藏/veryHidden 工作表、批注、修订（含 `moveFrom`/`moveTo` 与孤立 `delText`）、演讲者备注与作者元数据；限制 ZIP 解压总量与 XML 大小防 ZIP 炸弹，拒绝 DOCTYPE/ENTITY；XLSX 工作表映射 Fail-Closed（缺失/歧义关系一律归入隐藏文本）；PDF 可选 `pypdf` 降级为仅元数据。
- **隐藏内容严格隔离**：可见正文与隐藏正文分别抽取；安全分类与 DLP 同时扫描两者，隐藏内容命中敏感信息照常升级风险；AMBER Wiki 草稿**只使用可见正文**，隐藏内容/批注/修订/备注绝不进入草稿或报告，可见正文为空但有隐藏内容时使用安全占位摘要并保留风险标记。
- **`/portal` 访客门户升级**：
  - 已有个人 Token 直接登录：登录页新增「已有访问令牌（Token）直接登录」卡片，提交到 `POST /portal/login`（CSRF、Origin 校验、独立鉴权失败限流、有效后 303 到 `/portal` 并下发 `HttpOnly; SameSite=Strict` Cookie，经 HTTPS/可信反代加 `Secure`）。
  - 主动敲门状态页定时刷新、最多保留最近 3 条敲门记录可切换查看；新增「放弃当前等待」提交 `POST /portal/knock-cancel`（配套 `POST /pair/cancel`），服务端将 `PENDING` 原子置为 `CANCELLED` 并写脱敏审计 `join_request_cancelled`（旧库 `join_requests` CHECK 约束无损迁移支持 `CANCELLED`）。
  - `POST /portal/redeem` 改为 PRG：只做只读预检（不提前消耗次数/不写审计/不缓存正文），303 跳转 `GET /portal/read/<grant_id>` 阅读页；阅读页与下载 `GET /portal/download/<grant_id>` 每次都实时 `fetch_grant` 校验吊销/过期/单次授权/锁定版本。
  - 阅读页外层包裹 `<!--email_off-->...<!--/email_off-->` 防止 Cloudflare 邮箱混淆；Markdown 资源支持纯服务端安全渲染与 raw/pretty 切换；新增原生下载响应（`Content-Disposition` 附件头防注入/路径穿越、`nosniff`、纯中文标题回退语义化 ASCII 文件名）。
- **`/remote` 公网地址与二维码**：`serve-ui --public-url` / `CLEARLINK_PUBLIC_URL` 或 `up --public-url` 注入后，`/remote` 自动预填公网地址并展示仅含公开 `<public_url>/portal` 的原生 SVG 二维码（`src/clearlink/qrcode_svg.py` 零第三方依赖生成）；`invite create --public-url/--url` 生成邀请链接。
- **网关可观测与反代信任**：每请求输出单行结构化脱敏访问日志（JSON 字段 + key=value 摘要：`timestamp`、`event`、`request_id`、`client_ip`、`method`、去 query 且清洗凭据片段的 `path`、`status`、`duration_ms`），响应带 `X-Request-Id`；`serve-gateway` / `up` 新增 `--trust-proxy-cidrs` 与 `--trust-proxy-header`（仅允许 `auto` / `cf-connecting-ip` / `x-real-ip` / `x-forwarded-for`），按受信来源解析真实客户端 IP 用于限流与日志。

### Changed

- 项目版本统一升级为 **`1.1.0`**；MCP `serverInfo.version`、网关 `/healthz`、`User-Agent` 与 A2A Agent Card 统一引用 `clearlink.__version__`（不再硬编码 `1.0.0`）。
- `clearlink` 顶层帮助按「快速上手 / 机主管理 / 合作方接入 / 兼容命令」分组展示全部子命令；`serve-ui`、`serve-gateway` 与 `up` 参数与文档同步。
- 审批释放语义：默认批准原文（`original`）保持不变；显式传入合法 `approved_mode` 时按所选形态签发并降级释放；`one_time` / `pin_content_hash` 为逐项可选开关；`release.py` 四种形态全部接入服务层释放路径。
- `connect` 幂等合并：目标配置与合并结果完全等价时 `action=unchanged`、`written=False`、`backup_path=None`，跳过 `.bak.<timestamp>` 备份与重写。
- `knock --wait` 首轮及之后每 10 秒向 stderr 输出简洁进度心跳；超时退出码改为 `3`（保留临时待领取文件并提示 `knock-claim` 续跑），遇到 429 自动指数退避。
- `doctor` 端口自动解析：显式参数 > `.clearlink/runtime.json` 的 `gateway_port`/`ui_port` > 默认 `8790`/`8787`；显式 `--home` 且数据库健康时对缺少 runtime 配置降级为提示。
- 文档面向公开开源读者：`README.md` 升级为 v1.1，补充 `docs/agent-deploy.md` 与 v1.1.0 用法，移除内部过程文档引用；`docs/remote-collaboration.md` 同步一键启动、`--trust-proxy-cidrs`、`--public-url`、`/portal/login`、`/portal/knock-cancel` 与 Cloudflare 公网实测注意事项。

### Fixed

- **Phase 5.1 双机公网 E2E 实测修复**：
  - 隐藏文档内容不再进入 Wiki 草稿（仅可见正文生成摘要；全隐藏/未映射工作表生成安全占位摘要）；
  - 批量申请与审批结果保持入库提交顺序（`get_items_for_request` / `list_pending_items` 按 rowid 稳定排序）；
  - 红色区无权/阻断响应不再回显敏感资源标题（统一泛化标题）；
  - `init` 显式相对 `--home` 按当前工作目录解析为绝对路径，修复双重嵌套；
  - `serve-gateway` 严格校验反代参数且显式空/非法值不回落环境变量；`serve-ui --public-url` 严格校验 URL 并禁止 userinfo/query/fragment/控制字符；远程 POST 303 重定向去除 `?token=`；
  - `scan --json-out` 拒绝符号链接/重解析点并保证 stdout 与输出文件一致；
  - `connect` 空闲场景不再产生多余 `.bak`；`doctor` 支持本地 `bin/cloudflared(.exe)` 探测与端口智能解析；`run_mcp.py --help` 补全远程参数。
- 修复备份快照与审计锚点一致性重试、锚点/密钥私有原子写与清单校验；修复 `backup --out` 指向源库目录覆盖风险。
- 修复门户经 HTTPS/可信反代下会话 Cookie 的 `Secure` 判定、会话失效统一 303 到 `/portal?notice=session_expired`、失效/受限 POST 与已过期/已取消敲门取消的优雅降级。
- 修复下载附件纯中文标题退化为无意义 `txt.txt` 的问题，回退为 `clearlink-<safe_resource_id>.txt` 并保留 UTF-8 文件名。
- 修复 `fetch_grant` 在事务内重新校验有效期/授权状态并即时落盘吊销与单次消费状态；门户 POST→GET 间隔内吊销授权可立即阻断读取/下载。

### Security

- **Phase 4.9 安全与并发加固**：SQLite 并发与锁超时、`grants`/`access_policies` 无损迁移、库外 HMAC 锚点单调保护与原子密钥修复、热点查询索引；网关并发信号量与请求体上限、按源 IP/Token 限流；CLI 输出剥离 ANSI CSI/OSC 与 C0/C1 控制字符、错误文本终端净化、JSON 输出递归净化；原子文件写入拒绝符号链接/Windows junction 与重解析点；`init-demo --reset` 清理锚点/锁/临时文件。
- **反代与限流防绕过**：`--trust-proxy-cidrs` 严格 CIDR 校验；`X-Forwarded-For` 改为从右向左遍历并跳过受信代理，取第一个非受信地址，防伪造头绕过限流；仅信任 TCP 来源命中的受信代理，非受信对端完全不信任转发头。
- **门户认证加固**：`/portal/login` 在调用 Token 校验前先预检限流，超限直接 429（不触发鉴权、不下发 Cookie）；PRG 阅读彻底移除内存正文缓存，每次实时重新鉴权；令牌不回显、不进入 URL/日志/重定向；`/portal/knock-cancel` 使用 `claim_secret` 常量时间校验并防枚举，仅允许 `PENDING → CANCELLED`。
- **文档解析安全**：ZIP 解压总量与 XML 大小上限防 ZIP 炸弹；拒绝 `DOCTYPE`/`ENTITY` 防 XXE；强红路径不读取正文；隐藏内容与不安全映射 Fail-Closed 归入隐藏风险并隔离出 Wiki 草稿。
- **审计与凭据卫生**：访问日志结构化脱敏（去 query、清洗 `cltok_`/`clpair_`/`clsec_` 片段、不含 Cookie/Authorization/正文）；Token/配对码/领取凭据仅存 SHA-256 哈希并用 `hmac.compare_digest` 比较；`--include-audit-key` 默认关闭并给出强警告。
- 已知安全边界（DLP 概率性、非 DRM、本地受信假设、公共隧道信任、HMAC 锚点本地边界、企业 RED 占位、A2A 最小子集等）已在 [`README.md`](README.md) 与 [`SECURITY.md`](SECURITY.md) 中如实披露。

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
- **自动化测试**：25 个测试文件、372 项 `unittest` 用例（当前环境 1 项按条件跳过），覆盖核心审批/授权/DLP/审计、Web 审批台与门户、远程网关、客户端与 MCP 代理、双向建联、安全回归与 CLI 端到端；全部零第三方依赖。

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
- `decide_batch` 校验资源归属与分区绑定，防转移归属后的旧申请/旧授权继续生效；`publish_wiki` 仅资源机主可调用并强制 DLP 检查。
- 审计哈希链 + 数据库外 HMAC 锚点可检测尾部截断、整表清空与锚点篡改；测试包含独立安全回归用例（`tests/test_security_regressions.py`、`tests/test_security_invariants.py`、`tests/test_remote_gateway.py`、`tests/test_join_requests.py` 等）。
- 已知安全边界（DLP 概率性、非 DRM、本地受信假设、隧道信任、HMAC 锚点本地边界、企业 RED 占位、A2A 最小子集等）已在 [`README.md`](README.md) 与 [`SECURITY.md`](SECURITY.md) 中如实披露。
