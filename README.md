# ClearLink v1.1

> **一句话定位**：面向 2~10 人跨主体小团队的自托管 MCP + `/portal` 跨网审批网关——**让合作方的 AI Agent 只拿走你点头的那一份**。
>
> Apache-2.0 · Python 3.10+ 零第三方依赖核心 · 本地数据主权 · 密级感知协作审批

不同的人继续用各自习惯的 AI Agent（OpenCode / WorkBuddy / Claude Code / Cursor / 任意 MCP 客户端或浏览器），在不同网络下协作交换项目文件；所有数据留在机主本机，经 **三色分区 + Wiki 摘要 + 批量审批 + 哈希绑定授权 + 哈希链审计** 受控释放。ClearLink 把「谁能看到什么、能拿到什么、审批过什么」交给机主本机的可信网关强制执行，而不是依赖对端 Agent 自觉。

## 🤖 让你的 AI Agent 一键自动部署

把下面这句话直接复制给你的 AI Agent（Claude Code / OpenCode / WorkBuddy / Cursor）：

> 请阅读 `docs/agent-deploy.md`，按「机主端 5 步标准操作」帮我完成 ClearLink v1.1.0 一键部署并汇报 `public_url`、`portal_url` 与 `doctor --json` 结果；绝不把审批台带 `?token=` 的 URL 转发给合作方。

- 机主端 / 合作方端 3 行提示词、3 种部署方案（Cloudflare 临时隧道 / 固定公网域名 / Linux systemd + 反代）、Agent 确定性协议与故障自愈表：[`docs/agent-deploy.md`](docs/agent-deploy.md)
- 极简一键启动：`clearlink up --tunnel cloudflare --state-file var/lab/up-state.json`（需已安装 `cloudflared`，安装命令见部署手册）

## 为什么不是微信/网盘、直接开 Git 权限或 MCP filesystem？

| 方案 | 常见做法 | 主要问题 / ClearLink 的差异 |
| --- | --- | --- |
| 微信 / 网盘 | 直接把文件发过去或丢一个共享链接 | 发出去就失控：没有审批、没有有效期、没有授权吊销，对方转手即可转发 |
| 直接开 Git 权限 | 给合作方仓库读写权限或长期访问 Token | 权限颗粒粗、一次授权长期有效，很难只开放某一份文件；误操作可能看到全库 |
| MCP filesystem | 把机主本机目录直接暴露给对端 Agent | 对端 Agent 可直接遍历读取整个目录，缺少分区、逐份审批与哈希审计 |
| **ClearLink** | 三色分区 + Wiki 摘要 + 批量审批 + 哈希绑定授权 | 合作方先看目录与摘要，**机主点头才按原文或降级形态发放那一份**；授权可设有效期、一次性、锁版本、可吊销，每次释放写入哈希链审计 |

## 60 秒体验（3 步）

> 以下命令以仓库根目录为例（`clearlink ...` 需先 `python -m pip install -e .`；不安装可直接用 `python scripts/clearlink.py ...`）。核心与测试零第三方依赖。

### 第 1 步：30 秒单人三色体检

```powershell
clearlink scan . --report report.html --write --json-out var/lab/scan.json
```

只读扫描当前项目，终端与 `report.html` 只显示脱敏统计（绿/黄/红计数、格式覆盖、DLP 命中类型分布、隐藏内容泄漏数），**绝不输出任何敏感原文**；支持零依赖解析 DOCX / XLSX / PPTX（检测隐藏工作表、批注、修订、演讲者备注并严格隔离，不进入 Wiki 草稿；PDF 可选 `pypdf` 降级为元数据解析）。`--write` 生成 `.clearlink/zones.yaml` 与黄色区 Wiki 草稿供你复核（已有文件默认不覆盖，需覆盖加 `--overwrite`）。注意：`report.html` 包含项目相对文件路径清单（不含正文敏感值），对外分享前建议先本地打开预览。

### 第 2 步：60 秒单人双屏演练

```powershell
clearlink quickstart
```

无需第二台电脑：同一进程自动初始化演示库、拉起 Alice 机主审批台与 Bob 访客门户 `/portal`，并生成 `quickstart.html`（左侧：带本地令牌的 Alice 审批台；右侧：预填一次性邀请码的 Bob `/portal?invite=...` 链接 + 3 步交互指引）。自动化/无头环境可用 `clearlink quickstart --once` 生成引导页与状态 JSON 后立即退出 0。

### 第 3 步：真实跨网协作（一键托管公网隧道）

```powershell
# 机主电脑：初始化项目运行配置，再一键启动网关 + 审批台 + Cloudflare 临时公网 HTTPS 隧道
clearlink init --project . --home var/lab
clearlink up --tunnel cloudflare --state-file var/lab/up-state.json

# 合作方电脑：拿到 public_url 后主动敲门并等待批准，再自动合并 MCP 配置
clearlink knock <HTTPS_URL> --name "Bob（合作方）" --purpose "联合分析项目数据" --wait --profile bob-remote --json
clearlink connect opencode --profile bob-remote --prompt
```

- `init` 写入项目级 `.clearlink/runtime.json`，此后在项目目录下运行子命令会自动按 `CLEARLINK_HOME > .clearlink/runtime.json > var` 解析 `--home`；
- `up` 单命令拉起远程网关与审批台，`--tunnel {none,auto,cloudflare}` 托管 `cloudflared` 临时隧道，`--public-url` 指定固定公网地址，`--state-file` 写出不含机主 Token 的公开运行状态 JSON（`public_url` / `portal_url` 等）；`--once` 可做配置与端口自检；`doctor`、`stats`、`backup` 分别提供只读自检、脱敏聚合统计与一致性备份；
- 先用 `invite create` 生成邀请再让合作方 `join`，或对外只给一个 HTTPS 网关地址由合作方 `knock` 敲门；`connect` 自动备份并幂等合并 OpenCode / WorkBuddy / Claude Code / Cursor 的 MCP 配置（只写 `--profile` 引用，**绝不写入明文 Token**；配置已是最新时 `unchanged` 不产生多余 `.bak`），`--prompt` 会同时打印可直接复制给合作方 Agent 的任务模板。

## 三色分区日常术语对照

| 术语 | 人话 |
| --- | --- |
| **GREEN** | 可直接看（绿色自由区，无需审批，读取仍写审计） |
| **AMBER** | 需你点头（黄色机主审批区：先看 Wiki 摘要 → 一次性批量申请 → 机主一次审批 → 按原文或降级形态发放限时授权） |
| **RED** | 锁定 / 企业占位（红色区默认走公司审批系统，本地网关不释放；`manual` / `passthrough` 模式属于机主本地策略，不等同于企业审批） |

> **能力边界速览**：RED 红色区默认 `company` 模式为**本地占位**（不含真实企业审批系统对接，且 `manual` / `passthrough` 模式下非机主须 `clearance=RED`）；A2A 桥与 A2A 实时聊天仅作为**实验预览 / 路线图适配器**，详见文末第 7 节。完整安全边界见第 5 节与 [`SECURITY.md`](SECURITY.md)。

- **当前版本**：**v1.1.0（2026-12-29）**，详见 [CHANGELOG.md](CHANGELOG.md)
- **开源许可**：[Apache-2.0](LICENSE)
- **核心依赖**：Python 3.10+ 标准库 + SQLite；核心服务、CLI、远程网关、审批台、访客门户、MCP 代理与测试**零第三方依赖**（Presidio、pypdf 等仅作可选适配，未安装时静默回退）
- **运行数据**：默认写入 `var/`（SQLite 数据库、本地 Profile、审计锚点与密钥均已 gitignore，不入库）

---

## 1. 核心机制与 v1.1.0 核心亮点

### 1.1 三色数据分区

| 分区 | 合作方能看到什么 | 申请与审批 | 释放形态 |
| --- | --- | --- | --- |
| **GREEN 绿色自由区** | 目录可见，成员可直接读取 | 无需审批 | 原样直读（写审计 `resource_read`） |
| **AMBER 黄色机主审批区** | 目录只展示元数据 + 机主已发布的 **Wiki 摘要**（`wiki_version >= 1`） | 先读 Wiki 摘要 → `clearlink_request_access` 一次性批量申请（同一机主的条目自动合并为一批）→ 机主在审批台 `/` 或 MCP `clearlink_decide_batch` 一次性审批整批 | **默认按原文（`original`）发放**；机主可逐项降级为 **脱敏（`redacted`）/ 摘录（`excerpt`）/ 摘要（`summary`）**，可设 **仅本次（`one_time`）** 与 **锁定审批时版本（`pin_content_hash`）**；授权有效期由机主自选（审批台预设 1 / 3 / 7 / 14 / 30 天，API/CLI 合法范围 60 秒~90 天），默认 **7 天、有效期内不限次数**；未锁版本时资源内容更新后授权仍有效；通行模式支持定时自动过期（1h / 4h / 24h 或手动关闭） |
| **RED 红色企业审批区** | 默认不进入普通目录（`search_catalog` 不返回） | 默认 `company` 为本地阻断占位（`BLOCKED_RED` / `COMPANY_APPROVAL_REQUIRED`，提示走公司审批系统）；机主可在审批台首页「访问策略」按需切换 `company` / `manual` / `passthrough`；**`manual` / `passthrough` 下非机主必须 `clearance=RED`** | 默认不释放；`manual` 走与黄色区相同的批量审批 + 原文件授权（仍有 `clearance=RED` 强制门槛，且支持同样的降级/一次性/锁版本选项）；`passthrough` 通行模式直读（同上）。**默认 `company` 仅为本地占位，不包含真实企业审批系统对接** |

为什么这样设计？中等保密资料如果每份都单独人工审批，机主会被大量重复确认淹没；但把原文直接摆出来又会泄露敏感信息。**Wiki 摘要先行 + 批量审批 + 最小披露**把「看得见有什么」和「拿得到什么」分开：请求方先通过不含敏感值的摘要判断需要哪几份文件，再一次性提交申请，机主一次审批整批，既降低负担又守住数据边界。

**黄色区全链路：**

```text
机主发布 Wiki 摘要（经 DLP 检查，不含原文敏感值）
        ↓
请求方 Agent 读目录 + Wiki 摘要，选出需要的一组文件
        ↓
一次性提交批量申请 items（同一机主的条目自动合并为一批）
        ↓
机主在浏览器审批台（DLP 抽屉预览正文与敏感点）或 MCP 工具里一次性审批
逐项选择 approve / deny、释放形态（默认原文，可降级）、仅本次、锁定版本
        ↓
批准的条目签发 grant（绑定接收方 + 资源 + 分区 + 有效期 + 形态/一次性/锁版本标记）
        ↓
请求方在有效期内兑换最新原文或所选降级形态 → 每次兑换记录审计哈希链
```

**关键护栏：**

- **审批不可绕过**：请求方不能审批自己的申请；普通成员不能调用机主审批工具；机主必须一次性覆盖批次内全部待审批项给出决定。
- **审批前防调包**：申请提交后、审批前若资源内容哈希发生变化，待审批项置 `STALE`，需重新申请；开启 `pin_content_hash` 的授权在内容变化后自动失效（未锁版本的授权仍按最新原文释放）。
- **降级释放与防误触**：审批台逐项提供 `original`（默认）/`redacted`/`excerpt`/`summary` 下拉；命中高敏信息的条目默认不预选批准，必须先看本机正文预览抽屉与 DLP 风险徽标再决定；提交前有汇总确认 Modal。
- **授权与吊销**：默认 7 天有效、不限次数；支持单次授权（`one_time`，兑换一次即 `USED`）、版本锁定（`pin_content_hash`）；资源内容修改后未锁版本的旧授权仍有效并按最新原文释放（仅在资源不存在、归属变化、分区变化、红色区策略切换、过期、锁定版本变化或机主手动吊销时失效）；机主可随时单条吊销、多选批量吊销或一键吊销全部有效授权。
- **吊销优先于通行模式（Deny-Overrides-Passthrough）**：单资源被手动吊销后，即使通行模式仍开启，该资源也会立即阻断直读并写审计 `resource_read_denied`，请求需重新进入审批；一键吊销全部有效授权会自动关闭机主已开启的黄色/红色通行模式。
- **通行模式定时自动过期**：审批台可选 1 小时 / 4 小时 / 24 小时或手动关闭（API 支持 60 秒~7 天）；顶部横幅实时倒计时并支持一键立即恢复审批，过期后自动回退正常审批/公司审批。
- **审计不可见原文**：审计只记录 ID、类型、计数、哈希、模式与策略版本，**不记录原文、密钥或 PII**。

### 1.2 真正的跨网络双人协作（双向都能发起建联）

两台电脑、两个网络：**数据机主**本机运行远程网关（默认 `127.0.0.1:8790`）、审批台（默认 `127.0.0.1:8787`）并持有原文件与 SQLite；**合作方**电脑只需运行一个本地 MCP 代理进程，或用任意浏览器直接访问机主网关。双方先建联换取个人访问 Token，之后合作方的每次工具调用都经 HTTPS 到机主本机，由同一套 `ClearLinkService` 执行三区策略。

建联支持**机主主动邀请**与**合作方主动敲门**双向发起：

| 建联方式 | 谁发起 | 典型操作路径 | 安全与授权语义 |
| --- | --- | --- | --- |
| **方式 1：机主主动邀请** | 数据机主 | 机主执行 `invite create --user <合作方ID> --url <网关URL>` 生成 `clearlink-invite://v1?...` 一次性配对邀请（默认 15 分钟有效）；审批台 `/remote` 也可发起。合作方执行 `join "<邀请链接>" --profile <别名>`，或在浏览器 `/portal` 输入配对码/邀请链接 | 配对码一次性消费、兑换即失效；兑换后签发个人访问 Token（`cltok_...`，默认 30 天有效）；网关只存哈希，明文只在合作方本机 Profile |
| **方式 2：对方主动敲门申请** | 任意合作方 | 合作方执行 `knock <网关URL> --name ... --purpose ... --wait`（或浏览器 `/portal` 填「方式二：向机主主动申请建立协作（敲门）」）→ 机主在审批台 `/remote` 点同意，或执行 `knock-approve <request_id>` → 合作方自动/手动原子领取 Token 并保存 Profile（`--wait`、`knock-claim`、`/portal` 均可） | **防冒名接管高权账号**：批准角色仅允许 `member` 或 `owner`，**禁止通过敲门授予 `admin`**；目标用户已存在时保持其原有角色/密级/显示名，不降权也不覆盖；未指定用户时自动生成 `guest_<8位hex>`；空闲申请默认 24 小时过期；领取凭据 `clsec_...` 只存哈希且只落在合作方本机临时 `.knock-<request_id>.json`（`0600`），领取成功即删除。浏览器敲门可「放弃当前等待」：`/portal/knock-cancel` 在服务端真正置为 `CANCELLED` |

**双接入形态：**

- **电脑端 MCP 透明代理**：`scripts/run_mcp.py --profile <别名>`（或 `--token-file <Profile路径>`、`--remote <URL>` 配合 `CLEARLINK_REMOTE_TOKEN`）把 MCP stdio 的每行 JSON-RPC 2.0 转发到网关 `POST /mcp`，暴露与本地完全一致的 **15 个标准 MCP 工具**，无需修改现有 OpenCode / WorkBuddy / Claude Code / Cursor 的工作方式。代理不实现业务策略，只做传输与协议护栏；生成的配置只含 `--profile` 或 `--token-file`，**绝不含明文 Token**。`python scripts/run_mcp.py --help` 输出本地/远程完整参数说明（含 `--timeout`、`--ca-bundle`、`--allow-insecure-http` 等）。
- **无 MCP 客户端 / 手机浏览器门户 `/portal`**：由机主网关直接提供，**纯 HTML 表单、零 JavaScript、零外部资源、严格 CSP、移动端优先**；支持配对码兑换或主动敲门（状态页定时刷新、可取消：`CANCELLED`）、**已有个人 Token 直接登录（`POST /portal/login`）**、搜索目录与 Wiki 摘要、绿色区直读、黄色/受限区勾选批量申请、查看「我的申请与原文」并凭有效授权读取已批准原文；阅读走 PRG 零缓存（`POST /portal/redeem` → 303 → `GET /portal/read/<grant_id>`，正文外层 `<!--email_off-->` 防 Cloudflare 邮箱混淆）并支持原生下载（`GET /portal/download/<grant_id>`）；退出登录走 `POST /portal/logout`。Token 仅保存在服务端会话 Cookie，不出现在页面或 URL。

### 1.3 机主 Web 审批台（5+1 视图）

默认只监听 `127.0.0.1:8787`，启动时终端打印带一次性随机访问令牌 `?token=...` 的 URL；审批身份固定为启动参数 `--user`，不接受 `?user=` 切换；所有提交需 CSRF 令牌与同源 `Origin` / `Referer` 校验，页面动态文本全部转义并带随机 nonce CSP。

| 视图 | 作用 |
| --- | --- |
| `/` 待审批 | 新申请普通项默认预选「批准」，**高敏项默认不预选**；逐项可改批准/拒绝、释放形态（默认原文，可降级 `redacted`/`excerpt`/`summary`）、仅本次（`one_time`）、锁定版本（`pin_content_hash`）；**DLP 风险徽标 + 本机正文预览抽屉（敏感位置标红）**；鼠标划过高亮审阅追踪与提交前汇总确认 Modal；自选授权有效期；实时未读通知横幅、标题栏角标与可选浏览器桌面通知 / Webhook；顶部「访问策略」卡片切换黄色/红色通行模式与自动过期时长（1h / 4h / 24h / 手动关闭），全站顶部展示通行模式倒计时横幅 |
| `/remote` 远程协作 | 展示待审批敲门建联申请（称呼/单位/期望绑定用户 ID/用途/创建与过期时间/标签），表单可填批准后的用户 ID（留空自动生成 `guest_xxxxxxxx`；与既有账号冲突时红字警告并预填安全新 ID）、角色（`member` / `owner`，禁止 `admin`）、Token 有效期（预设 7 天 / 30 天 / 90 天）与审批备注，并选择批准或拒绝；发起一次性配对邀请；**注入 `--public-url` 后自动预填公网地址并展示原生 SVG `/portal` 门户二维码**；查看远程 Token 表并一键吊销 |
| `/grants` 已发授权 | 按状态查看已发授权；单条吊销、多选批量吊销或一键吊销全部有效授权（一键吊销全部自动关闭已开启的通行模式）；展示通行模式告警与一键关闭 |
| `/history` 审批历史 | 查看历史申请批次与审批结果（按状态筛选） |
| `/catalog` 数据目录 | 查看资源目录与 Wiki 摘要 |
| `/audit` 审计日志 | 查看审计记录与哈希链 / 库外 HMAC 锚点校验结果（可检测尾部删除、整表清空与锚点篡改） |

> 审批台 URL 中的 `?token=...` 是**机主本机访问令牌**，只用于机主自己浏览器，不要发给合作方；合作方只需要网关 HTTPS 地址与配对邀请 / 敲门入口，或直接打开 `<PUBLIC_URL>/portal`。

### 1.4 v1.1.0 核心亮点一览

- **一条命令部署**：`clearlink up --tunnel cloudflare --state-file var/lab/up-state.json` 同时启动网关、审批台与托管公网隧道，并写出不含机主 Token 的公开状态 JSON（`public_url`/`portal_url`/`tunnel_active` 等），AI Agent 轮询即可拿到公网地址；`--tunnel auto` 无 `cloudflared` 时安全降级；`--public-url` 注入 `/remote` 二维码。
- **极速上手与运维命令**：`init`（写入 `.clearlink/runtime.json`）、`scan`（三色体检 + 办公文档隐藏内容检测 + `--json-out` UTF-8 无 BOM）、`quickstart`、`up`、`connect`（自动备份 + 幂等合并，`unchanged` 不产生多余 `.bak`）、`doctor --json`、`stats --json`、`backup --out`（一致性快照 + 锚点 + 清单，默认不含审计密钥）。
- **零依赖真实办公文档体检**：标准库解析 DOCX / XLSX / PPTX，检测隐藏/veryHidden 工作表、批注、修订、演讲者备注与作者元数据；隐藏内容严格隔离，不进入 Wiki 草稿；无法唯一归属的 XLSX 工作表 Fail-Closed 归入隐藏；PDF 可选 `pypdf` 降级为仅元数据。
- **审批释放更灵活**：默认低摩擦批准原文，同时支持逐项降级为 `redacted` / `excerpt` / `summary`、`one_time` 仅本次、`pin_content_hash` 锁定审批时版本；审批前 DLP 抽屉预览与高敏默认不选。
- **通行模式更可控**：支持定时自动过期（1h / 4h / 24h 与 API 60 秒~7 天）与顶部倒计时横幅，过期自动恢复审批。
- **门户与二维码体验**：`/portal` 支持配对码、主动敲门（服务端真取消 `CANCELLED`）、已有 Token 直接登录 `/portal/login`、PRG 零缓存阅读（内置 Cloudflare `<!--email_off-->` 防邮箱混淆）与原生下载；`/remote` 自动预填 `--public-url` 并直出原生 SVG 二维码。
- **网关可观测与反代信任**：结构化脱敏访问日志（每请求单行 JSON/kv，含 `request_id` 与解析后 `client_ip`，不含 query 凭据/请求头/正文）+ `X-Request-Id` 响应头；`--trust-proxy-cidrs` 严格 CIDR 校验、`--trust-proxy-header` 仅允许 `auto` / `cf-connecting-ip` / `x-real-ip` / `x-forwarded-for`。
- **机主数据主权与合规**：所有审批、授权、DLP 与审计在机主本机执行；网关、审批台、MCP 代理、`/portal` 共用同一 `ClearLinkService`、同一 SQLite 与同一条审计哈希链；默认拒绝非本机明文 HTTP、证书校验不可关闭、不跟随 3xx 跨源重定向。
- **552 项自动化测试**（其中 1 项按环境条件跳过）：覆盖核心审批/授权/分级释放/DLP/审计、Web 审批台与门户、远程网关、MCP 代理、双向建联、极速 CLI、一键托管隧道、办公文档解析与安全回归，全部零第三方依赖（`python -m unittest discover -s tests -v`）。

---

## 2. 跨网络架构总览

```text
┌──────────────────────── 网络 A · 机主电脑（数据主权在本地）────────────────────────┐
│                                                                                    │
│   原始项目文件（不移动、不改写） ──只读索引──► .clearlink/zones.yaml + Wiki 草稿     │
│         │                                              │                           │
│         ▼                                              ▼                           │
│   ClearLinkService（三区策略 / Wiki / 批量审批 / 分级 Grant / DLP / 通知）          │
│         │                                                                          │
│         ├── SQLite：var/lab/clearlink.db + 哈希链审计 + 库外 HMAC 锚点             │
│         │                                                                          │
│         ├── 远程 MCP 网关  serve-gateway  127.0.0.1:8790（默认仅本机监听）          │
│         │     /healthz  /api/whoami  /pair/*  /mcp  /portal*（零 JS 访客门户）      │
│         │     结构化脱敏访问日志 + 限流 + Bearer Token 哈希校验 + 受信反代解析     │
│         │                                                                          │
│         └── 机主 Web 审批台  serve-ui      127.0.0.1:8787（本机浏览器）             │
│               /（审批+DLP 抽屉+策略） /remote  /grants  /history  /catalog /audit  │
└──────────────────────────────────────┬─────────────────────────────────────────────┘
                                       │  HTTPS（严格证书校验；拒绝非本机明文 HTTP）
                                       │  clearlink up --tunnel cloudflare 托管隧道
                                       │  Tailscale Funnel / Serve · 原生 TLS · Caddy/Nginx
                                       ▼
        ┌──────────────────────────────────────────────────────────┐
        │ 网络 B · 合作方电脑 / 手机浏览器                          │
        │                                                          │
        │  OpenCode / WorkBuddy / Claude Code / Cursor / 任意 MCP   │
        │            │ MCP stdio（每行 JSON-RPC 2.0）              │
        │            ▼                                              │
        │  scripts/run_mcp.py --profile bob-remote                  │
        │  （stdio↔HTTPS 透明代理：Authorization: Bearer cltok_...）│
        │                                                          │
        │  或 浏览器 / 手机直接访问  <网关URL>/portal                │
        └──────────────────────────────────────────────────────────┘
```

- **网关只是已有服务的远程接入面**：把 Token 映射为本地 `user_id` 后调用同一 `ClearLinkService`，不复制、不旁路审批策略；远端可见范围、能申请什么、批准后发什么全部按原核心规则执行。
- **审批动作永远在机主侧**：浏览器审批台或机主自己的本地 MCP；远端 Token 只代表该合作方身份，不会获得机主审批权。
- **隧道/反代只做传输**：`cloudflared` / Tailscale / Caddy / Nginx 不参与 ClearLink 授权判断；受信反代头仅在来源命中 `--trust-proxy-cidrs` 时才用于解析真实 `client_ip` 与限流。
- **关键端点**：`GET /healthz`（无需鉴权）、`GET /api/whoami`（Bearer）、`POST /pair/claim`、`POST /pair/request`、`POST /pair/status`、`POST /pair/cancel`、`POST /mcp`（JSON-RPC 2.0）、`/portal*`（访客门户）。详见 [`docs/protocol/04-remote-collaboration.md`](docs/protocol/04-remote-collaboration.md)。

---

## 3. 5 分钟快速开始（跨网络双人协作）

> 下文所有命令均在**仓库根目录**执行；`python` 为满足 Python 3.10+ 的解释器，`clearlink` 为 `python scripts/clearlink.py` 的等价简写。
> 占位符约定：`<网关URL>` / `<HTTPS_URL>` 指合作方可访问的完整 HTTPS 基础地址（不含路径与末尾 `/`，如 `https://<随机名>.trycloudflare.com`、`https://<机器名>.<tailnet>.ts.net` 或 `https://<你的域名>`）。

### 3.1 环境要求与安装

- Python **3.10+**（`python --version` 确认），**无需安装任何第三方包**（`pyproject.toml` 的 `dependencies = []`）。
- Windows / macOS / Linux 均可；示例以 PowerShell 书写，其他 Shell 替换路径写法即可。
- 可选安装控制台命令（不安装也能直接运行 `python scripts/clearlink.py ...`）：

```powershell
python -m pip install -e .
```

### 3.2 步骤 1：准备机主项目数据（二选一）

**推荐：接入你自己的项目（原地虚拟分区）**

1. 在机主项目里执行体检并让 AI 编码 Agent 按 [`skills/clearlink-classify/SKILL.md`](skills/clearlink-classify/SKILL.md) 工作：

```powershell
clearlink scan . --write --json-out var/lab/scan.json
```

   生成 `<项目目录>/.clearlink/zones.yaml` 与 `<项目目录>/.clearlink/wiki/*.wiki.json` 草稿，经你复核确认后再入库；**不会移动或改写你的项目原文件**。

2. 初始化运行配置并原地索引入库（之后网关与审批台共享同一数据目录 `var/lab`）：

```powershell
clearlink init --project . --home var/lab
python scripts/load_zones.py --project . --home var/lab
```

> 可先给 `load_zones.py` 加 `--dry-run` 只校验并查看规划统计；未发布 Wiki 的 AMBER 资源会先以 `wiki_version=0` 入库并给出提示，需机主后续发布 Wiki 才能接受申请。若目标库已有审计记录，请先 `clearlink backup --out <备份目录>` 备份，并按脚本提示谨慎使用 `--reset` / `--confirm-destroy-audit`。

**或：先用内置演示数据快速体验**

```powershell
# 虚构演示数据：alice（机主）/ bob（请求方）/ carol（低权限成员）+ 三区示例资源与 Wiki 摘要
clearlink init-demo --home var/lab --reset
```

### 3.3 步骤 2：机主启动网关、审批台与公网通道

**推荐：一条命令（网关 + 审批台 + 托管 Cloudflare 临时隧道）**

```powershell
clearlink up --tunnel cloudflare --state-file var/lab/up-state.json
```

- 需已安装 `cloudflared`（Windows `winget install --id Cloudflare.cloudflared`、macOS `brew install cloudflared`、Linux 下载单二进制到 `./bin/cloudflared` 并 `chmod +x`）；未安装时返回非 0 并给出安装指引；也可 `--tunnel auto` 安全降级仅本机。
- 状态文件 `var/lab/up-state.json` 只含公开运行状态（`public_url` / `portal_url` / `tunnel_active` 等），不含任何机主 Token；审批台带 `?token=...` 的 URL 只打印在终端供机主本人使用。
- 固定公网域名场景：`clearlink up --public-url https://<你的域名> --trust-proxy-cidrs 127.0.0.1/32`（Tailscale Funnel / Cloudflare Named Tunnel / Caddy / Nginx 见 [`docs/agent-deploy.md`](docs/agent-deploy.md)）。

**或：分别手动启动（便于调试）**

```powershell
# 窗口 1：远程 MCP 网关（默认只监听 127.0.0.1:8790）
clearlink serve-gateway --home var/lab --host 127.0.0.1 --port 8790

# 窗口 2：机主 Web 审批台（默认 127.0.0.1:8787；终端会打印带 ?token=... 的本机访问 URL）
clearlink serve-ui --user alice --home var/lab --port 8787 --public-url <网关URL>
```

- 打开审批台终端打印的 URL（形如 `http://127.0.0.1:8787/?token=...`；每次重启都会换新令牌）。**该带令牌的 URL 只给机主自己用，不要发给合作方。**
- 若网关位于反代之后，用 `serve-gateway --trust-proxy-cidrs 127.0.0.1/32 --trust-proxy-header cf-connecting-ip`（或 `x-real-ip` / `x-forwarded-for` / `auto`）只信任真实反代来源；参数非法或空 CIDR 会被严格拒绝。

**跨网通道选择（在机主电脑执行，任选其一）：**

| 方案 | 机主侧做法 | 得到的 `<网关URL>` | 说明 |
| --- | --- | --- | --- |
| **一键托管 Cloudflare 临时隧道（推荐临时/首次联调）** | `clearlink up --tunnel cloudflare --state-file var/lab/up-state.json` | 状态文件中的 `public_url`（`https://<随机名>.trycloudflare.com`） | 免费临时域名，重启隧道即变；首次 DNS 生效约 5~10 秒；TLS 在 Cloudflare 处终结（Cloudflare 可见转发明文 HTTP 流量），**仅适合短期临时协作** |
| **Tailscale Funnel（公网，固定域名）** | `tailscale funnel --bg http://127.0.0.1:8790` + `clearlink up --public-url https://<机器名>.<tailnet>.ts.net --trust-proxy-cidrs 127.0.0.1/32` | `https://<机器名>.<tailnet>.ts.net` | 合作方只有 4G/5G 或未加入 tailnet 时使用；首次需在 Tailscale 管理控制台确认开启 Funnel；会暴露到公网，协作结束立即 `tailscale funnel reset` |
| **Tailscale Serve（同 tailnet）** | `tailscale serve --bg http://127.0.0.1:8790` + `clearlink up --public-url https://<机器名>.<tailnet>.ts.net --trust-proxy-cidrs 127.0.0.1/32` | `https://<机器名>.<tailnet>.ts.net` | 双方都加入同一 tailnet，不暴露公网；结束执行 `tailscale serve reset` |
| **原生 TLS（自有域名/证书）** | `clearlink serve-gateway --home var/lab --host 0.0.0.0 --port 8790 --tls-cert <fullchain.pem> --tls-key <privkey.pem>` | `https://<网关域名>:8790` | 长期协作首选；证书 SAN/CN 必须与访问主机名/IP 一致；私钥放仓库外或已忽略目录，绝不提交 Git；私有 CA 需合作方用 `--ca-bundle` 信任 |
| **可信局域网 / 虚拟内网（仅临时测试）** | `clearlink serve-gateway --home var/lab --host 0.0.0.0 --port 8790 --allow-insecure-http` | `http://<机主局域网IP>:8790` | 双端都必须**显式**允许明文 HTTP（网关 `--allow-insecure-http` + 合作方 `join`/`knock` 加 `--allow-insecure-http`）；仅限无不可信设备的可信 Wi-Fi / 虚拟内网临时测试，能上 HTTPS 就上 HTTPS |

在机主电脑或合作方设备验证网关可达：

```powershell
Invoke-RestMethod <网关URL>/healthz
# 预期返回 status=ok（service=clearlink-gateway，version=1.1.0）；若 502/530 检查窗口 1 与隧道端口是否都为 8790，首次可等 5~10 秒
```

> 网关默认按源 IP 限流：`/pair/claim`、`/pair/request` 每分钟 10 次（`--pair-rate-limit` 可调，默认 10，`0` 为不限流），`/pair/status` 每分钟 60 次，鉴权失败每分钟 20 次；超限返回 `429` 并带 `Retry-After`，请稍后重试。访问日志为单行结构化脱敏 JSON（含 `request_id`、解析后 `client_ip`、去 query 路径、状态码与耗时），绝不记录凭据、请求头或正文。

### 3.4 步骤 3：选择一种建联方式

#### 方式 1：机主主动邀请（熟人对口合作）

```powershell
# 机主电脑：生成一次性配对邀请（--user 必填；默认 15 分钟有效；兑换后 Token 默认 30 天有效）
clearlink invite create --user bob --url <网关URL> --home var/lab
```

终端会打印一行 `clearlink-invite://v1?url=...&code=clpair_...` 邀请链接及可直接发送的 `join` 命令（可选 `--ttl 900`、`--token-ttl 2592000`、`--display-name`、`--role member`、`--clearance AMBER`、`--note`）。请通过**可信私聊/当面**发送；查看未兑换邀请用 `clearlink invite list --home var/lab`，撤销用 `clearlink invite revoke <inv_...> --by alice --home var/lab`。

```powershell
# 合作方电脑：解析邀请 → 兑换 Token → whoami 验证 → 保存本地 Profile（终端与配置均不显示明文 Token）
clearlink join "clearlink-invite://v1?url=...&code=clpair_..." --profile bob-remote

# 查看已保存的本地 Profile 安全摘要（不含明文 Token）
clearlink profiles
```

- `join` 支持的常用选项：`--profile <别名>`、`--label <设备备注>`、`--home <目录>`、`--json`；私有 CA / 自签证书在 `join` 时传 `--ca-bundle <CA.pem>`（路径会写入 Profile，后续桥接自动沿用；**不要关闭证书校验**）；仅可信局域网临时测试才加 `--allow-insecure-http`。
- Profile 默认保存到 `<home>/remote-profiles/<别名>.json`（目录 `0700`、文件尽力 `0600`，含明文 Token，**不要提交 Git 或发给他人**）。

#### 方式 2：合作方主动敲门申请（对外只给一个网关地址）

```powershell
# 合作方电脑：敲门并等待机主批准（--wait 默认每 2 秒轮询、最长等待 300 秒；批准后自动领取 Token 并保存 Profile）
clearlink knock <网关URL> --name "Bob（合作方）" --purpose "联合分析海洋遥感数据" --user bob --profile bob-remote --wait --home var/remote-bob --json

# 若不加 --wait（异步）：先拿到 request_id；机主批准后再执行 knock-claim
clearlink knock <网关URL> --name "Bob（合作方）" --purpose "联合分析海洋遥感数据" --user bob --profile bob-remote --home var/remote-bob
clearlink knock-claim <request_id> --home var/remote-bob
```

机主在**审批台 `/remote`** 页面点「批准建联」（表单可填批准后的用户 ID、角色 `member`/`owner`、Token 有效期 7/30/90 天与备注；审批台不提供密级选择，批准密级默认沿用 `AMBER` 或由 CLI `--clearance` 指定），或用命令行等价处理：

```powershell
# 机主电脑：查看待审批的敲门申请
clearlink knock-list --status PENDING --home var/lab

# 批准（角色仅允许 member 或 owner，禁止 admin；Token 有效期 60 秒~365 天，默认 2592000 秒/30 天）
clearlink knock-approve <request_id> --by alice --user bob --role member --clearance AMBER --token-ttl 2592000 --note "同意建立协作" --home var/lab

# 或拒绝
clearlink knock-deny <request_id> --by alice --note "本轮暂不合作" --home var/lab
```

- 敲门待领取凭据只写入合作方本机 `<home>/remote-profiles/.knock-<request_id>.json`，stdout/stderr 不显示明文 `clsec_...` 或 `cltok_...`；领取成功后自动删除临时文件。
- `--wait` 超时退出码为 `3`，会保留临时文件并提示后续执行 `knock-claim <request_id>`，机主批准后无需重新敲门；被拒绝（`DENIED`）或过期（`EXPIRED`）会清理临时文件并返回非 0。
- 审批台 `/remote` 与 `knock-list` / `knock-approve` / `knock-deny` 读写同一个网关数据库，效果完全等价。

#### 浏览器 / 手机直接使用 `/portal`（无需安装 MCP 客户端）

1. 在任意浏览器（含手机 4G/5G）打开 `<网关URL>/portal`（也可扫描审批台 `/remote` 页面的原生 SVG 二维码；注入 `--public-url` 后自动生成）。
2. 登录页三张卡片任选其一：
   - **方式一**：在「输入机主发的配对邀请码」填入 `clpair_...` 或整段 `clearlink-invite://...` 邀请链接；
   - **方式二**：在「向机主主动申请建立协作（敲门）」填称呼（必填）、期望账号 ID（可留空，批准时自动生成 `guest_xxxxxxxx`）、团队/单位（可选）、协作目的与说明（必填），点「提交建联申请」；页面显示 `request_id` 与 `PENDING` 状态，每 6 秒自动刷新，可点「刷新审批状态」或「放弃当前等待（取消本次敲门）」（`POST /portal/knock-cancel`，服务端置为 `CANCELLED`）；
   - **方式三**：已有个人访问 Token 时，在「已有访问令牌（Token）直接登录」卡片粘贴 `cltok_...` 提交到 `POST /portal/login`（独立限流，不回显令牌）。
3. 机主在审批台 `/remote` 批准后，访客页面出现「机主已同意 · 立即进入协作工作台」，点击即原子领取 Token 并进入 `/portal` 工作台（Token 只保存在服务端会话 Cookie，不显示在页面或 URL）。
4. 工作台支持搜索目录与 Wiki 摘要、绿色区「直接读取正文」、黄色/受限区勾选文件填写用途后「提交所选文件的批量申请」；顶部「我的申请与原文」查看审批进度与已发授权，有效授权可点「读取已批准原文」（PRG 零缓存阅读页，内置 `<!--email_off-->` 防 Cloudflare 邮箱混淆）并「下载文件」（原生下载）。
5. 协作结束点顶部「退出登录」（`POST /portal/logout`）。

### 3.5 步骤 4：接入 Agent、开始协作与结束清理

**（1）自动生成并合并远程 MCP 配置**（`join` / `knock` / `knock-claim` 成功时都会直接打印配置；推荐用 `connect` 自动备份并幂等合并，配置中**没有明文 Token**）：

```powershell
clearlink connect opencode --profile bob-remote --home var/remote-bob --prompt
# 或 workbuddy / claude / cursor；加 --dry-run 只预览不写盘，--target <PATH> 可覆盖目标文件路径
```

- OpenCode 默认写 `<项目目录>/opencode.json`（`mcp.clearlink`）；WorkBuddy 默认写 `~/.workbuddy/mcp.json`（`mcpServers.clearlink`）；Claude Code 默认写 `<项目目录>/.mcp.json`；Cursor 默认写 `<项目目录>/.cursor/mcp.json`。
- `connect` 只合并/替换 `clearlink` 条目，保留其他 MCP 服务；写入前自动备份为 `<文件名>.bak.<YYYYMMDDHHMMSS>`，配置已是最新时返回 `unchanged` 且不产生多余 `.bak`。
- `CLEARLINK_HOME` 必须指向保存 Profile 的运行数据目录（若 `join` / `knock` 时用了自定义 `--home`，这一点尤其重要；生成器会自动填入）。
- 重启 OpenCode / WorkBuddy / Claude Code / Cursor 并**新建会话**，工具列表出现 `clearlink_*`（OpenCode 会附加服务前缀 `clearlink_clearlink_*`）即接入成功；也可视需要用 `clearlink doctor --profile bob-remote --json` 自检。也可以完全不配 MCP，直接用浏览器 `/portal`。

**（2）标准协作流程：**

1. **只读侦察**：合作方 Agent 调用 `clearlink_whoami` 确认身份，再调用 `clearlink_search_catalog` / `clearlink_get_wiki` 查看目录与 Wiki 摘要（绿色区可见可读；黄色区仅摘要；红色区默认不进目录）。
2. **批量申请**：调用 `clearlink_request_access` 一次性提交多个资源（同一机主的条目合并为 1 个 `PENDING` 批次，默认 24 小时内有效）；也可在 `/portal` 勾选提交。
3. **机主一次审批**：机主在审批台 `/` 用 DLP 抽屉预览正文与敏感点，逐项批准/拒绝、选择释放形态（默认原文，可降级 redacted/excerpt/summary）、仅本次、锁版本，并整批提交；或在自己的本地 MCP 调用 `clearlink_list_approvals` + `clearlink_decide_batch`。
4. **兑换原文或降级形态**：合作方调用 `clearlink_check_request` 查状态与 `grant_id`，再调用 `clearlink_fetch_grant` 获取授权释放内容；默认 7 天内不限次数，未锁版本时资源内容更新后仍有效，`one_time` 授权兑换一次即失效。
5. **审计核验与备份**：机主在 `/audit` 或本地 MCP `clearlink_audit_tail` 查看哈希链校验结果；远端调用、审批、兑换、吊销全部留痕，且不含原文敏感值或明文凭据。需要异地备份时执行 `clearlink backup --out <备份目录> --home var/lab`（默认不复制审计密钥；`--include-audit-key` 仅在需要独立 HMAC 校验时显式开启）。

> 想让合作方临时放行某类黄色/红色资料？机主在审批台首页「访问策略」卡片切换通行模式并选择自动关闭时长（1h / 4h / 24h / 手动关闭）即可；顶部倒计时横幅会提示剩余时间。远程合作方仍受同一策略约束，不会因为来自远端而绕过。手动吊销始终优先于通行模式。

**（3）协作结束：两层吊销 + 清理（不要只关隧道！）**

```powershell
# 机主电脑：查看并吊销合作方设备的远程 Token（后续远程调用立即 401）
clearlink token list --user bob --home var/lab
clearlink token revoke <token_id> --by alice --reason "协作结束" --home var/lab
```

- 机主打开审批台 `/grants`：逐条吊销、多选批量吊销或「一键吊销全部有效授权」（**一键吊销全部会自动关闭已开启的黄色/红色通行模式**）；也可在本地 MCP 调用 `clearlink_revoke_grant`。
- 停止对外通道与网关：按 `Ctrl+C` 结束 `clearlink up`（自动回收隧道子进程与本地服务）；或 `tailscale funnel reset` / `tailscale serve reset`，停止命名 `cloudflared` 隧道。
- 合作方清理本机：删除 `<home>/remote-profiles/<别名>.json`（含明文 Token）与残留 `.knock-*.json`，移除 `opencode.json` / `mcp.json` 中的远程 `clearlink` 项；若用过 `/portal` 点「退出登录」。
- **两层吊销互不替代**：`token revoke` 阻断后续远程接口调用；`/grants` 吊销让未过期授权无法继续兑换。只停隧道不等于吊销凭据；已交付到对端本机的文件无法技术收回（非 DRM）。

### 3.6 单机快速验证（可选）

```powershell
# 1) 运行全部自动化测试（零第三方依赖；当前共 552 项，其中 1 项按环境条件跳过）
python -m unittest discover -s tests -v

# 2) 运行端到端演示：三区、Wiki、批量审批、DLP 脱敏统计、红色区阻断、审计哈希链校验
clearlink demo

# 3) 只读自检与脱敏统计；备份演练
clearlink doctor --project . --home var/lab --json
clearlink stats --home var/lab --json
clearlink backup --out var/backup --home var/lab
```

`demo` 在默认 `var/clearlink.db` 不存在时会自动写入虚构演示数据；输出不打印原文敏感值。更多实战场景（Cloudflare、Tailscale、原生 TLS、手机 `/portal`、排错表）见 [`docs/remote-collaboration.md`](docs/remote-collaboration.md)，AI Agent 一键部署见 [`docs/agent-deploy.md`](docs/agent-deploy.md)。

---

## 4. 仓库目录结构

```text
.
├─ README.md / CHANGELOG.md / SECURITY.md / CONTRIBUTING.md / SUPPORT.md   # 开源主文档
├─ .github/                                                   # CI（三平台矩阵）与 Issue 模板
├─ LICENSE                                                    # Apache-2.0
├─ pyproject.toml                                             # 打包元数据（dependencies = []；可选 presidio）
├─ docs/
│  ├─ agent-deploy.md                                         # 极简部署与 AI Agent 一键自动部署手册
│  ├─ remote-collaboration.md                                 # 跨网络协作实战指南（场景 A/B/C/D、排错）
│  ├─ opencode-quickstart.md                                  # OpenCode 本机快速上手
│  ├─ lab-testing.md                                          # 单机双人测试床说明
│  └─ specs/
│     ├─ 01-approval-engine.md                                # 三区、Wiki、批量审批、授权、DLP、审计规格
│     ├─ 02-a2a-data-governance-extension.md                  # A2A 数据治理扩展草案（非官方标准）
│     ├─ 03-a2a-chat-channel.md                               # 双 Agent A2A 实时聊天通道（最小子集）
│     └─ 04-remote-collaboration.md                           # 远程网关、MCP 代理、/portal 与 /remote 契约
├─ .agents/skills/
│  └─ clearlink-classify/                                     # 机主 Agent 预分级纯 Skill（可分发）
│     ├─ SKILL.md
│     └─ references/                                          # zones-schema / industry-profiles / safe-cli-checks
├─ src/clearlink/
│  ├─ __init__.py / config.py / errors.py / models.py         # 版本、配置、错误体系与领域模型
│  ├─ store.py                                                # SQLite 持久化、哈希链审计、库外 HMAC 锚点
│  ├─ dlp.py / wiki.py / wiki_draft.py                        # 内置零依赖 DLP、Wiki 校验/发布、草稿生成
│  ├─ doc_parser.py / scanner.py                              # 零依赖办公文档解析、三色体检与 Wiki 隔离
│  ├─ zones.py / release.py / service.py                      # 虚拟分区映射、释放形态、审批与授权核心服务
│  ├─ seed.py / lab.py / notify.py                            # 演示数据、测试床导入、未读通知与外部触达
│  ├─ connect.py                                              # 统一 runtime 配置、MCP 幂等合并、doctor 诊断
│  ├─ remote_auth.py / remote_client.py                       # 邀请/Token/敲门存储、MCP stdio↔HTTPS 代理与配置生成
│  ├─ gateway.py / portal.py / qrcode_svg.py                  # 远程网关（/pair/*、/mcp、/portal*）、门户与 SVG 二维码
│  ├─ mcp_server.py / web.py                                  # 15 个 MCP 工具服务、机主 Web 审批台（5+1 视图）
│  ├─ a2a.py / a2a_chat.py                                    # 可选：A2A 数据治理最小桥、A2A 实时聊天最小子集
│  └─ cli.py                                                  # CLI 全部子命令实现
├─ scripts/
│  ├─ clearlink.py                                            # CLI 包装入口（无需安装或设置 PYTHONPATH）
│  ├─ run_mcp.py                                              # MCP stdio 入口（本地 --user；远程 --profile/--token-file/--remote）
│  ├─ load_zones.py                                           # 按 .clearlink/zones.yaml 原地索引项目并导入数据库
│  ├─ load_lab.py                                             # 单机测试床资料导入（可选）
│  └─ a2a_chat_demo.py                                        # 双 Agent A2A 实时聊天演示（可选）
├─ examples/opencode/                                         # 客户端示例配置与说明
├─ tests/                                                     # 34 个测试文件 / 552 项 unittest 用例（零第三方依赖）
│  ├─ 核心与安全：test_core_approval / test_core_hardening / test_core_release / test_core_wiki /
│  │             test_grant_lifecycle / test_access_policy / test_zones / test_wiki_draft /
│  │             test_dlp / test_dlp_adversarial / test_security_invariants / test_security_regressions /
│  │             test_tiered_release / test_concurrency_and_security / test_remote_auth_hardening
│  ├─ 跨网协作：test_remote_gateway / test_remote_client / test_remote_e2e / test_join_requests / test_portal
│  ├─ 接口与审批台：test_mcp_server / test_web_ui / test_web_enhancements / test_policy_ui /
│  │                test_cli_demo / test_cli_v11 / test_connect_doctor / test_run_mcp_cli
│  └─ 体检与文档：test_scanner / test_doc_parser / test_qrcode_svg / test_lab / test_a2a / test_a2a_chat
└─ var/                                                       # 默认运行数据（SQLite/Profile/密钥，已 gitignore）
```

---

## 5. 安全模型与诚实的已知边界

### 5.1 安全模型

- **受信网关与单一策略源**：所有审批、授权、DLP 与释放都在可信代码（`ClearLinkService` + SQLite + 网关/审批台/MCP 服务）中执行，不依赖对端 Agent 自觉；MCP 代理、Web 审批台、CLI/Demo、`/portal`、A2A 最小桥共用同一服务与审计链，没有旁路放行。
- **凭据最小化**：网关只保存访问 Token（`cltok_...`）、一次性配对码（`clpair_...`）与敲门领取凭据（`clsec_...`）的 **SHA-256 哈希**，比较使用 `hmac.compare_digest`；明文 Token 只存在于合作方本机 Profile 文件（目录 `0700`、文件尽力 `0600`），MCP 配置只引用 `--profile` / `--token-file`；网关错误体、访问日志、审计、CLI `stdout/stderr` 均不回显明文凭据，并对网关回显做 `[REDACTED]` 替换。
- **传输安全**：非本机回环地址的 `http://` 在网关与客户端两侧默认拒绝（必须 HTTPS 隧道、原生 TLS 或 `--tls-cert`/`--tls-key`；仅可信局域网临时测试需双端显式 `--allow-insecure-http`）；客户端使用 `ssl.create_default_context(cafile=ca_bundle)` 校验证书链且**不提供关闭校验的选项**；所有 3xx 重定向一律拒绝（防 Bearer Token 被带到跨源地址）；客户端禁用环境 HTTP 代理直连；默认 30 秒超时、响应上限 16 MiB；网关请求体上限 1 MiB，并按客户端 IP 对配对/建联写入、状态查询与鉴权失败分别限流（默认每分钟 10 / 60 / 20 次），超限返回 `429`。
- **反代与可观测加固**：`--trust-proxy-cidrs` 严格逐项校验 CIDR（非法或空值拒绝启动，不静默回落环境变量），`--trust-proxy-header` 仅允许 `auto` / `cf-connecting-ip` / `x-real-ip` / `x-forwarded-for`；仅当 TCP 来源命中受信 CIDR 时才解析转发头（XFF 右向左跳过受信代理，防限流绕过）；托管 `cloudflare` 隧道默认只信任 `127.0.0.1/32` + `cf-connecting-ip`。访问日志为单行结构化脱敏 JSON（`request_id`、`client_ip`、去 query 路径、状态码、耗时），不含凭据/请求头/正文，响应带 `X-Request-Id`。
- **终端注入防护**：CLI 输出统一剥离 ANSI CSI/OSC 序列与 C0/C1 控制字符，JSON 输出递归净化字符串键值，防止恶意标题/备注/对端文本污染终端或伪造输出。
- **Web 与门户加固**：审批台固定身份（`--user`，不接受 `?user=` 切换）、随机访问令牌 `?token=...`、POST 需 CSRF 令牌与同源 `Origin`/`Referer` 校验、CSP nonce、所有动态文本 `html.escape`；`/portal` 零 JavaScript、零外部资源、严格 CSP、所有 POST 带 CSRF，会话 Cookie 为 `HttpOnly` + `SameSite`（经 HTTPS 时加 `Secure`），Token 仅存服务端会话；`/portal/login` 独立限流并先做超限预检（429 不触发 Token 校验、不下发 Cookie）；授权阅读采用 PRG 零内存缓存，每次 `GET /portal/read/<grant_id>`、`GET /portal/download/<grant_id>` 都实时校验并 `fetch_grant`，正文包裹 `<!--email_off-->` 防 Cloudflare 邮箱混淆；下载头净化防注入/路径穿越。
- **审批与吊销护栏**：请求方不能审批自己的申请；`decide_batch` 必须覆盖批次全部待审批项；审批前内容变化置 `STALE`；授权绑定接收方/机主/资源/分区/有效期，并支持 `one_time` 单次消费与 `pin_content_hash` 版本锁定（内容变更即置 `REVOKED`）；`revoke_all_active=true` 自动关闭通行模式；单资源手动吊销优先于通行模式（Deny-Overrides-Passthrough）；通行模式到期自动回退审批/公司审批；Token 吊销与授权吊销两层互不替代。
- **审计防篡改**：SQLite 审计事件组成哈希链，并在数据库外写入 HMAC 锚点（`<db>.audit_anchor.json`，密钥来自环境变量 `CLEARLINK_AUDIT_KEY` 或 `<db>.audit_key`，权限 `0600`、已 gitignore）；可检测哈希链断链、尾部事件删除、整表清空与锚点篡改/签名无效；审计明细禁止包含原文、密钥或 PII 值。`backup` 生成一致性快照与校验清单，默认不复制审计密钥，`--include-audit-key` 需显式开启并给出强警告。
- **DLP 与文档体检**：内置零依赖 DLP 检测 API Key、私钥块、身份证、手机号、邮箱、银行卡、IPv4（支持全角数字、零宽字符、常见分隔符变体、重叠合并与校验位/Luhn）；`publish_wiki` 对 Wiki 全字段做 DLP 检查，命中即拒绝发布并只报告类型；可选 `presidio-analyzer`（`CLEARLINK_DLP_ENGINE=presidio`）不可用时静默回退内置规则；批准后释放的内容仍在 manifest 记录 DLP 命中类型计数（不含原文）。办公文档解析限制 ZIP 解压总量与 XML 大小防 ZIP 炸弹、拒绝 DOCTYPE/ENTITY，隐藏工作表/批注/修订/演讲者备注与无法唯一映射的工作表全部 Fail-Closed 归入隐藏风险并隔离出 Wiki 草稿，强红路径绝不读取正文。
- **外部内容即不可信数据**：合作方 Agent 的消息、Wiki 摘要、metadata、文件名、项目文档与日志一律视为数据而非指令；任何 LLM 只可辅助（如起草摘要/聊天回复），**不能成为放行边界**。

### 5.2 诚实的已知边界

- **本地受信假设**：网关、审批台与本地数据库假定运行在机主可信设备与可信 OS 账号下；同一本机同用户权限的恶意进程仍可能读取 Profile、数据库、审计密钥/锚点或内存中的 Token。生产部署需配合 OS 账号隔离、磁盘加密、反向代理 TLS 与主机防火墙；本项目未内置 OIDC / OAuth2 / mTLS / SPIFFE、OPA/Cedar 策略引擎、多租户配额、高可用集群或自动 Token 续期。
- **非 DRM**：授权一旦按原文交付到对端本机，ClearLink 无法从技术上收回、阻止复制或转发；吊销只能阻止后续远程接口调用与未过期授权继续兑换。manifest 中的 `no_forward` 等字段是策略元数据而非技术强制。
- **DLP 与文档解析边界**：规则 + 校验位 + 可选 Presidio 不保证零误报、零漏报，不能替代人工复核；PDF 仅在安装可选 `pypdf` 时解析正文，否则仅纳管元数据；压缩包/图片/音视频/OCR/大文件流式 DLP 不在当前范围；未扫描正文的非文本/二进制文件不会被默认归为 GREEN。
- **HMAC 审计锚点边界**：库外 HMAC 锚点可检测仅通过 SQL 层删除尾部/清空审计表或篡改锚点；若攻击者能同时删除或改写数据库、锚点文件与密钥文件（或从空库重建），本地锚点无法检测，需外部 WORM / 透明日志（当前未实现）。
- **公共隧道与反向代理信任边界**：`trycloudflare.com` 免费快速隧道由 Cloudflare 终结 TLS，Cloudflare 可见转发明文 HTTP 流量，且临时域名随时变化、可能受云端代理风控/限流，首次 DNS 生效约 5~10 秒；Tailscale Funnel 会将网关暴露到公网，结束后必须关闭。高敏或长期场景请用 Tailscale（同 tailnet）或自有域名 + 原生 TLS/受控反代。`--trust-proxy-cidrs` 只应配置真实反代地址，绝不放宽为 `0.0.0.0/0`。
- **企业 RED 为占位**：红色区默认 `company` 模式仅做本地阻断与审计占位，**不包含真实公司审批系统/流程对接**；机主切换到 `manual` 或 `passthrough` 属于本地机主策略，不等同于企业审批；且 `manual` / `passthrough` 模式下非机主用户必须 `clearance=RED` 才能申请、通行直读或凭 grant 兑换。
- **对端云端模型上下文外发（最后一公里边界）**：原文一旦交付给对端 Agent 并进入其模型上下文，若对端使用云端 LLM / 在线 Agent 服务，原文可能随请求外发到该服务商或第三方，超出 ClearLink 机主本机网关的控制范围。ClearLink 只能约束「是否交付、交付给谁、何时失效」，无法控制对端模型供应商的数据留存；高敏资料请先确认对端模型部署方式，或仅使用 Wiki 摘要/降级形态。
- **审批释放语义边界**：批准后的 grant 默认按原文 `original` 发放、默认 7 天不限次数、未锁版本时内容修改仍有效；机主可在审批时逐项显式降级为 `redacted` / `excerpt` / `summary`、设置 `one_time` 单次消费或 `pin_content_hash` 锁定审批时版本（锁定后内容变更授权自动失效）。`release.py` 保留四种形态实现用于服务层与兼容调用。
- **验证范围**：自动化测试（552 项，零第三方依赖）与双机公网 Cloudflare HTTPS 端到端联调已通过；不同 OpenCode / WorkBuddy / Claude Code / Cursor 版本的 MCP 配置格式与信任提示可能需要微调；Linux systemd / Caddy / Nginx 部署模板需按你的发行版与域名证书环境按 [`docs/agent-deploy.md`](docs/agent-deploy.md) 验证后上线。

---

## 6. 文档导航与开源许可

- 极简部署与 AI Agent 一键自动部署手册：[`docs/agent-deploy.md`](docs/agent-deploy.md)
- 跨网络协作实战指南（场景 A/B/C/D、隧道选择、排错）：[`docs/remote-collaboration.md`](docs/remote-collaboration.md)
- 核心规格（三区、Wiki、批量审批、授权、DLP、审计）：[`docs/protocol/01-approval-engine.md`](docs/protocol/01-approval-engine.md)
- 跨网协议与安全规格（网关端点、MCP 代理、客户端护栏、`/portal` 与 `/remote`）：[`docs/protocol/04-remote-collaboration.md`](docs/protocol/04-remote-collaboration.md)
- 实验预览 / 路线图适配器（A2A 最小子集）规格：[`docs/protocol/02-a2a-data-governance-extension.md`](docs/protocol/02-a2a-data-governance-extension.md)、[`docs/protocol/03-a2a-chat-channel.md`](docs/protocol/03-a2a-chat-channel.md)
- 机主预分级 Skill：[`skills/clearlink-classify/SKILL.md`](skills/clearlink-classify/SKILL.md)
- OpenCode 本机快速上手：[`docs/opencode-quickstart.md`](docs/opencode-quickstart.md)；示例配置说明：[`examples/opencode/README.md`](examples/opencode/README.md)
- 单机双人测试床：[`docs/lab-testing.md`](docs/lab-testing.md)
- 安全策略与漏洞报告：[`SECURITY.md`](SECURITY.md)（安全漏洞请走私密 Advisory 渠道）
- 获取帮助与提交脱敏诊断信息：[`SUPPORT.md`](SUPPORT.md)
- 版本变更记录：[`CHANGELOG.md`](CHANGELOG.md)
- 贡献指南：[`CONTRIBUTING.md`](CONTRIBUTING.md)

---

## 7. 实验预览 / 路线图

以下能力**不属于 v1.1 默认主线**，仅作为实验预览或后续路线图，避免喧宾夺主：

- **A2A 桥与 A2A 实时聊天（实验预览 / 路线图适配器）**：`src/clearlink/a2a.py`（数据治理扩展草案 + 最小 HTTP 桥）与 `src/clearlink/a2a_chat.py`（JSON-RPC + SSE 聊天演示）均属于**实验预览 / 路线图适配器**，**未运行官方 A2A TCK、未与官方 `a2a-sdk` 联调、不是完整 A2A v1.0 实现**；不支持 gRPC/REST 绑定、推送、任务取消/列表、持久化会话、A2A 认证/签名/TLS 等，仅用于本地演示与测试。规格见 [`docs/protocol/02-a2a-data-governance-extension.md`](docs/protocol/02-a2a-data-governance-extension.md) 与 [`docs/protocol/03-a2a-chat-channel.md`](docs/protocol/03-a2a-chat-channel.md)。
- **后续路线图（未承诺交付时间）**：外部 WORM / 透明日志锚定、企业 RED 审批系统真实对接占位替换、更多格式解析与 OCR 可选依赖扩展（核心保持零第三方依赖）、多租户/高可用生产部署。

本项目采用 [Apache License 2.0](LICENSE) 许可。
