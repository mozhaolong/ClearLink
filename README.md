# ClearLink v1.0

> **密级感知的跨网络 Agent 协作审批网关**
>
> Apache-2.0 · Python 3.10+ 零第三方依赖核心 · 本地数据主权 · 377 项自动化安全测试

不同的人继续用各自习惯的 AI Agent（OpenCode / WorkBuddy / Claude Code / 任意 MCP 客户端或浏览器），在不同网络下直接协作交换项目文件，同时所有数据留在机主本机，经 **三色分区 + Wiki 摘要 + 批量审批 + 哈希链审计** 受控释放。ClearLink 把「谁能看到什么、能拿到什么、审批过什么」交给机主本机的可信网关强制执行，而不是依赖对端 Agent 自觉。

- **当前版本**：v1.0.0（2026-12-26 首个正式开源版本，详见 [CHANGELOG.md](CHANGELOG.md)）
- **开源许可**：[Apache-2.0](LICENSE)
- **核心依赖**：Python 3.10+ 标准库 + SQLite；核心服务、CLI、远程网关、审批台、访客门户、MCP 代理与测试**零第三方依赖**（Presidio 等仅作可选适配，未安装时静默回退）
- **运行数据**：默认写入 `var/`（SQLite 数据库、本地 Profile、审计锚点与密钥均已 gitignore，不入库）

---

## 1. 核心机制与 v1.0 核心亮点

### 1.1 三色数据分区

| 分区 | 合作方能看到什么 | 申请与审批 | 释放形态 |
| --- | --- | --- | --- |
| **GREEN 绿色自由区** | 目录可见，成员可直接读取 | 无需审批 | 原样直读（写审计 `resource_read`） |
| **AMBER 黄色机主审批区** | 目录只展示元数据 + 机主已发布的 **Wiki 摘要**（`wiki_version >= 1`） | 先读 Wiki 摘要 → `clearlink_request_access` 一次性批量申请（同一机主的条目自动合并为一批）→ 机主在审批台 `/` 或 MCP `clearlink_decide_batch` 一次性审批整批 | **批准即按原文（`original`）发放**；授权有效期由机主自选（审批台预设 1 / 3 / 7 / 14 / 30 天，API/CLI 合法范围 60 秒~90 天），默认 **7 天、有效期内不限次数**；资源内容更新后授权仍有效；机主可开启「通行模式」免审批直读 |
| **RED 红色企业审批区** | 默认不进入普通目录（`search_catalog` 不返回） | 默认本地阻断占位（`BLOCKED_RED` / `COMPANY_APPROVAL_REQUIRED`，提示走公司审批系统）；机主可在审批台首页「访问策略」按需切换 `company` / `manual` / `passthrough` | 默认不释放；`manual` 走与黄色区相同的批量审批 + 原文授权；`passthrough` 通行模式直读。**不包含真实企业审批系统对接** |

为什么这样设计？中等保密资料如果每份都单独人工审批，机主会被大量重复确认淹没；但把原文直接摆出来又会泄露敏感信息。**Wiki 摘要先行 + 批量审批 + 最小披露**把「看得见有什么」和「拿得到什么」分开：请求方先通过不含敏感值的摘要判断需要哪几份文件，再一次性提交申请，机主一次审批整批，既降低负担又守住数据边界。

**黄色区全链路：**

```text
机主发布 Wiki 摘要（经 DLP 检查，不含原文敏感值）
        ↓
请求方 Agent 读目录 + Wiki 摘要，选出需要的一组文件
        ↓
一次性提交批量申请 items（同一机主的条目自动合并为一批）
        ↓
机主在浏览器审批台或 MCP 工具里一次性审批：逐项 approve / deny（批准即按原文发放）
        ↓
批准的条目签发 grant（绑定接收方 + 资源 + 分区 + 有效期；默认 7 天有效、不限次数）
        ↓
请求方在有效期内不限次数兑换最新原文 → 每次兑换记录审计哈希链
```

**关键护栏：**

- **审批不可绕过**：请求方不能审批自己的申请；普通成员不能调用机主审批工具；机主必须一次性覆盖批次内全部待审批项给出决定。
- **审批前防调包**：申请提交后、审批前若资源内容哈希发生变化，待审批项置 `STALE`，需重新申请（已签发授权不受内容修改影响）。
- **授权与吊销**：默认 7 天有效、不限次数；资源内容修改后旧授权仍有效并按最新原文释放（仅在资源不存在、归属变化、分区变化、红色区策略切换、过期或机主手动吊销时失效）；机主可随时单条吊销、多选批量吊销或一键吊销全部有效授权。
- **吊销优先于通行模式（Deny-Overrides-Passthrough）**：单资源被手动吊销后，即使通行模式仍开启，该资源也会立即阻断直读并写审计 `resource_read_denied`，请求需重新进入审批；一键吊销全部有效授权会自动关闭机主已开启的黄色/红色通行模式。
- **审计不可见原文**：审计只记录 ID、类型、计数、哈希、模式与策略版本，**不记录原文、密钥或 PII**。

### 1.2 真正的跨网络双人协作（双向都能发起建联！）

两台电脑、两个网络：**数据机主**本机运行远程网关（默认 `127.0.0.1:8790`）、审批台（默认 `127.0.0.1:8787`）并持有原文件与 SQLite；**合作方**电脑只需运行一个本地 MCP 代理进程，或用任意浏览器直接访问机主网关。双方先建联换取个人访问 Token，之后合作方的每次工具调用都经 HTTPS 到机主本机，由同一套 `ClearLinkService` 执行三区策略。

建联不再只有「机主发邀请」，**机主主动邀请**与**合作方主动敲门申请**双向都能发起：

| 建联方式 | 谁发起 | 典型操作路径 | 安全与授权语义 |
| --- | --- | --- | --- |
| **方式 1：机主主动邀请** | 数据机主 | 机主执行 `invite create --user <合作方ID> --url <网关URL>` 生成 `clearlink-invite://v1?...` 一次性配对邀请（默认 15 分钟有效）；审批台 `/remote` 也可发起。合作方执行 `join "<邀请链接>" --profile <别名>`，或在浏览器 `/portal` 输入配对码/邀请链接 | 配对码一次性消费、兑换即失效；兑换后签发个人访问 Token（`cltok_...`，默认 30 天有效）；网关只存哈希，明文只在合作方本机 Profile |
| **方式 2：对方主动敲门申请** | 任意合作方 | 合作方执行 `knock <网关URL> --name ... --purpose ... --wait`（或浏览器 `/portal` 填「方式二：向机主主动申请建立协作（敲门）」）→ 机主在审批台 `/remote` 点同意，或执行 `knock-approve <request_id>` → 合作方自动/手动原子领取 Token 并保存 Profile（`--wait`、`knock-claim`、`/portal` 均可） | **防冒名接管高权账号**：批准角色仅允许 `member` 或 `owner`，**禁止通过敲门授予 `admin`**；目标用户已存在时保持其原有角色/密级/显示名，不降权也不覆盖；未指定用户时自动生成 `guest_<8位hex>`；空闲申请默认 24 小时过期；领取凭据 `clsec_...` 只存哈希且只落在合作方本机临时 `.knock-<request_id>.json`（`0600`），领取成功即删除 |

**双接入形态：**

- **电脑端 MCP 透明代理**：`scripts/run_mcp.py --profile <别名>`（或 `--token-file <Profile路径>`）把 MCP stdio 的每行 JSON-RPC 2.0 转发到网关 `POST /mcp`，暴露与本地完全一致的 **15 个标准 MCP 工具**，无需修改现有 OpenCode / WorkBuddy / Claude Code / 任意 MCP 客户端的工作方式。代理不实现业务策略，只做传输与协议护栏；生成的配置只含 `--profile` 或 `--token-file`，**绝不含明文 Token**。
- **无 MCP 客户端 / 手机浏览器门户 `/portal`**：由机主网关直接提供，**纯 HTML 表单、零 JavaScript、零外部资源、严格 CSP、移动端优先**；支持配对码兑换或主动敲门、搜索目录与 Wiki 摘要、绿色区直读、黄色/受限区勾选批量申请、查看「我的申请与原文」并凭有效授权读取已批准原文、退出登录。Token 仅保存在服务端会话 Cookie，不出现在页面或 URL。

### 1.3 机主 Web 审批台（5+1 视图）

默认只监听 `127.0.0.1:8787`，启动时终端打印带一次性随机访问令牌 `?token=...` 的 URL；审批身份固定为启动参数 `--user`，不接受 `?user=` 切换；所有提交需 CSRF 令牌与同源 `Origin` / `Referer` 校验，页面动态文本全部转义并带随机 nonce CSP。

| 视图 | 作用 |
| --- | --- |
| `/` 待审批 | 新申请默认全选「批准」，支持逐项改为批准/拒绝；**鼠标划过高亮审阅追踪**（未划过条目保持偏暗提醒）；自选授权有效期；实时未读通知横幅、标题栏角标与可选浏览器桌面通知 / Webhook（轮询 `/api/notifications`）；顶部「访问策略」卡片切换黄色/红色通行模式 |
| `/remote` 远程协作 | 审批主动敲门建联申请（称呼/单位/期望账号/用途/时间，选择批准用户、角色、密级与 Token 有效期预设 7 / 30 / 90 天）；发起一次性配对邀请（明文邀请仅在响应页展示一次，不走重定向）；查看并一键吊销远程 Token |
| `/grants` 已发授权 | 按状态查看已发授权；单条吊销、多选批量吊销或一键吊销全部有效授权（一键吊销全部自动关闭已开启的通行模式）；展示通行模式告警与一键关闭 |
| `/history` 审批历史 | 查看历史申请批次与审批结果（按状态筛选） |
| `/catalog` 数据目录 | 查看资源目录与 Wiki 摘要 |
| `/audit` 审计日志 | 查看审计事件与哈希链 / 库外 HMAC 锚点校验结果（可检测尾部删除、整表清空与锚点篡改） |

> 审批台 URL 中的 `?token=...` 是**机主本机访问令牌**，只用于机主自己浏览器，不要发给合作方；合作方只需要网关 HTTPS 地址与配对邀请 / 敲门入口。

### 1.4 虚拟分区映射 + 预分级纯 Skill

- **原地索引，绝不移动项目真实文件**：在项目根目录放置 `.clearlink/zones.yaml`（不存在时回退 `.clearlink/zones.json`，`version: 1`），用路径 Glob 规则 + 单文件 `overrides` 声明虚拟分区，运行 `python scripts/load_zones.py --project <项目目录> --home var/lab` 只读扫描并索引入库。
- **Fail-Closed 匹配优先级**：`ignore` > `overrides` > `rules`（自上而下首次命中）> `defaults.unmatched_zone`；未命中任何规则的资源保持 `UNCLASSIFIED`（拒绝公开）；强红规则应排在最前；非文本 / 空 / 二进制文件不扫描正文，也不默认 GREEN。
- **可分发预分级 Skill**：内置纯协议 Skill [`skills/clearlink-classify/SKILL.md`](skills/clearlink-classify/SKILL.md)（附 `references/`：zones-schema、industry-profiles、safe-cli-checks），引导机主 Agent 在协作前完成：阶段 0 零读正文盘点 + 最多 3 个问题 → 阶段 1 只读 CLI 确定性初筛（输出仅 `path | size | hit_types_count`，不回显敏感原文）→ 阶段 2 目录/Glob 规则收敛与「怀疑即升密」→ 阶段 3 机主 3 分钟分诊复核确认后才写入 `.clearlink/zones.yaml` 与黄色区 Wiki 草稿 `.clearlink/wiki/*.wiki.json`。强红文件直接锁定 `RED` 且 Agent 不得读取正文；不移动/改写项目原文件、不写数据库、不替代审批放行或企业审批系统。

### 1.5 v1.0 核心亮点一览

- **从单机测试床升级为跨网络双人协作正式版**：网关 + 隧道 / 原生 TLS + 双向建联 + 透明 MCP 代理 + 访客门户 + 远程 Token / 授权两层吊销。
- **机主数据主权**：所有审批、授权、DLP 与审计在机主本机执行；合作方设备不保存数据库、不接触未批准原文件；网关、审批台、MCP 代理、`/portal` 共用同一 `ClearLinkService`、同一 SQLite 与同一条审计哈希链，没有第二套策略或旁路工具。
- **凭据卫生**：网关只存 Token / 配对码 / 敲门领取凭据的 SHA-256 哈希，比较用 `hmac.compare_digest`；明文 Token 只存在于合作方本机 Profile 文件；配置、日志、错误、审计、stdout/stderr 均不回显明文凭据；CLI 输出剥离 ANSI CSI/OSC 与 C0/C1 控制字符，防终端注入。
- **传输安全护栏**：非本机回环地址的 `http://` 默认拒绝；严格校验证书链且不提供关闭校验的选项；不自动跟随 3xx 跨源重定向；客户端禁用环境 HTTP 代理直连；响应大小上限 16 MiB；配对/建联/状态接口与鉴权失败均有限流。
- **合规可验证**：SQLite 哈希链 + 库外 HMAC 锚点；所有远端调用、审批、兑换、吊销均记审计且不含原文或明文凭据。
- **开箱即用的安全基线**：内置零依赖 DLP（API Key、私钥块、身份证、手机号、邮箱、银行卡、IPv4，含全角/零宽/分隔符变体与重叠合并；可选 Presidio 适配）、`scripts/load_zones.py` + 预分级 Skill、Claude Code / OpenCode / WorkBuddy 均可接入。
- **372+ 项自动化安全测试**：覆盖核心审批/授权/DLP/审计、Web 审批台与门户、远程网关、MCP 代理、双向建联与安全回归，全部零第三方依赖（`python -m unittest discover -s tests -v`）。

---

## 2. 跨网络架构总览

```text
┌──────────────────────── 网络 A · 机主电脑（数据主权在本地）────────────────────────┐
│                                                                                    │
│   原始项目文件（不移动、不改写） ──只读索引──► .clearlink/zones.yaml + Wiki 草稿     │
│         │                                              │                           │
│         ▼                                              ▼                           │
│   ClearLinkService（三区策略 / Wiki / 批量审批 / Grant / DLP / 通知）              │
│         │                                                                          │
│         ├── SQLite：var/lab/clearlink.db + 哈希链审计 + 库外 HMAC 锚点             │
│         │                                                                          │
│         ├── 远程 MCP 网关  serve-gateway  127.0.0.1:8790（默认仅本机监听）          │
│         │     /healthz  /api/whoami  /pair/claim  /pair/request  /pair/status  /mcp│
│         │     /portal*（零 JS 访客门户）  ← 限流 / Token 哈希校验 / 协议护栏        │
│         │                                                                          │
│         └── 机主 Web 审批台  serve-ui      127.0.0.1:8787（本机浏览器）             │
│               /（审批+策略）  /remote  /grants  /history  /catalog  /audit         │
└──────────────────────────────────────┬─────────────────────────────────────────────┘
                                       │  HTTPS（严格证书校验；拒绝非本机明文 HTTP）
                                       │  Tailscale Funnel / Serve · 原生 TLS
                                       │  Cloudflare Tunnel · 可信局域网显式 opt-in
                                       ▼
        ┌──────────────────────────────────────────────────────────┐
        │ 网络 B · 合作方电脑 / 手机浏览器                          │
        │                                                          │
        │  OpenCode / WorkBuddy / Claude Code / 任意 MCP 客户端     │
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
- **隧道只做传输**：`cloudflared` / Tailscale / 反向代理不参与 ClearLink 授权判断；网关默认只监听 `127.0.0.1`，跨公网优先由隧道或原生 TLS 对外。
- **关键端点**：`GET /healthz`（无需鉴权）、`GET /api/whoami`（Bearer）、`POST /pair/claim`、`POST /pair/request`、`POST /pair/status`、`POST /mcp`（JSON-RPC 2.0）、`/portal*`（访客门户）。详见 [`docs/protocol/04-remote-collaboration.md`](docs/protocol/04-remote-collaboration.md)。

---

## 3. 5 分钟快速开始（跨网络双人协作）

> 下文所有命令均在**仓库根目录**执行；`python` 为满足 Python 3.10+ 的解释器。
> 占位符约定：`<网关URL>` 指合作方可访问的完整 HTTPS 基础地址（不含路径与末尾 `/`，如 `https://<机器名>.<tailnet>.ts.net`、`https://<你的域名>:8790` 或 `https://<随机名>.trycloudflare.com`）。

### 3.1 环境要求与安装

- Python **3.10+**（`python --version` 确认），**无需安装任何第三方包**（`pyproject.toml` 的 `dependencies = []`）。
- Windows / macOS / Linux 均可；示例以 PowerShell 书写，其他 Shell 替换路径写法即可。
- 可选安装控制台命令（不安装也能直接运行 `python scripts/clearlink.py ...`）：

```powershell
python -m pip install -e .
```

### 3.2 步骤 1：准备机主项目数据（二选一）

**推荐：接入你自己的项目（原地虚拟分区）**

1. 在机主项目里让 AI 编码 Agent 加载并按照 [`skills/clearlink-classify/SKILL.md`](skills/clearlink-classify/SKILL.md) 工作：生成 `<项目目录>/.clearlink/zones.yaml` 与 `<项目目录>/.clearlink/wiki/*.wiki.json` 草稿，经你确认后才落盘；**不会移动或改写你的项目原文件**。
2. 原地索引入库（使用之后网关与审批台共享的同一数据目录 `var/lab`）：

```powershell
python scripts/load_zones.py --project <项目目录> --home var/lab --reset
```

> 可先加 `--dry-run` 只校验并查看规划统计；未发布 Wiki 的 AMBER 资源会先以 `wiki_version=0` 入库并给出提示，需机主后续发布 Wiki 才能接受申请。

**或：先用内置演示数据快速体验**

```powershell
# 虚构演示数据：alice（机主）/ bob（请求方）/ carol（低权限成员）+ 三区示例资源与 Wiki 摘要
python scripts/clearlink.py init-demo --home var/lab --reset
```

### 3.3 步骤 2：机主启动远程网关与审批台

```powershell
# 窗口 1：远程 MCP 网关（默认只监听 127.0.0.1:8790）
python scripts/clearlink.py serve-gateway --home var/lab --host 127.0.0.1 --port 8790

# 窗口 2：机主 Web 审批台（默认 127.0.0.1:8787；终端会打印带 ?token=... 的本机访问 URL）
python scripts/clearlink.py serve-ui --user alice --home var/lab --port 8787
```

打开审批台终端打印的 URL（形如 `http://127.0.0.1:8787/?token=...`；每次重启都会换新令牌）。**该带令牌的 URL 只给机主自己用，不要发给合作方。**

**跨网通道选择（在机主电脑执行，任选其一）：**

| 方案 | 机主侧做法 | 得到的 `<网关URL>` | 说明 |
| --- | --- | --- | --- |
| **Tailscale Funnel（公网，推荐）** | `tailscale funnel --bg http://127.0.0.1:8790` | `https://<机器名>.<tailnet>.ts.net` | 合作方只有 4G/5G 或未加入 tailnet 时使用；首次需在 Tailscale 管理控制台确认开启 Funnel；会暴露到公网，协作结束立即 `tailscale funnel reset` |
| **Tailscale Serve（同 tailnet）** | `tailscale serve --bg http://127.0.0.1:8790` | `https://<机器名>.<tailnet>.ts.net` | 双方都加入同一 tailnet，不暴露公网；结束执行 `tailscale serve reset` |
| **原生 TLS（自有域名/证书）** | `python scripts/clearlink.py serve-gateway --home var/lab --host 0.0.0.0 --port 8790 --tls-cert <fullchain.pem> --tls-key <privkey.pem>` | `https://<网关域名>:8790` | 长期协作首选；证书 SAN/CN 必须与访问主机名/IP 一致；私钥放仓库外或已忽略目录，绝不提交 Git；私有 CA 需合作方用 `--ca-bundle` 信任 |
| **Cloudflare 临时隧道** | `cloudflared tunnel --url http://127.0.0.1:8790` | `https://<随机名>.trycloudflare.com` | 免费临时域名，重启隧道即变；TLS 在 Cloudflare 处终结（Cloudflare 可见转发明文 HTTP 流量），且免费临时域名可能被云端代理风控/限流；**仅适合短期临时协作，长期或高敏场景请用 Tailscale Funnel 或自有域名 HTTPS** |
| **可信局域网 / 虚拟内网（仅临时测试）** | `python scripts/clearlink.py serve-gateway --home var/lab --host 0.0.0.0 --port 8790 --allow-insecure-http` | `http://<机主局域网IP>:8790` | 双端都必须**显式**允许明文 HTTP（网关 `--allow-insecure-http` + 合作方 `join`/`knock` 加 `--allow-insecure-http`）；仅限无不可信设备的可信 Wi-Fi / 虚拟内网临时测试，能上 HTTPS 就上 HTTPS |

在机主电脑或合作方设备验证网关可达：

```powershell
Invoke-RestMethod <网关URL>/healthz
# 预期返回 status=ok（service=clearlink-gateway）；若 502/530 检查窗口 1 与隧道端口是否都为 8790
```

> 网关默认按源 IP 限流：`/pair/claim`、`/pair/request` 每分钟 10 次（`--pair-rate-limit` 可调，默认 10，`0` 为不限流），`/pair/status` 每分钟 60 次，鉴权失败每分钟 20 次；超限返回 `429` 并带 `Retry-After`，请稍后重试。

### 3.4 步骤 3：选择一种建联方式

#### 方式 1：机主主动邀请（熟人对口合作）

```powershell
# 机主电脑：生成一次性配对邀请（--user 必填；默认 15 分钟有效；兑换后 Token 默认 30 天有效）
python scripts/clearlink.py invite create --user bob --url <网关URL> --home var/lab
```

终端会打印一行 `clearlink-invite://v1?url=...&code=clpair_...` 邀请链接及可直接发送的 `join` 命令（可选 `--ttl 900`、`--token-ttl 2592000`、`--display-name`、`--role member`、`--clearance AMBER`、`--note`）。请通过**可信私聊/当面**发送；查看未兑换邀请用 `invite list --home var/lab`，撤销用 `invite revoke <inv_...> --by alice --home var/lab`。

```powershell
# 合作方电脑：解析邀请 → 兑换 Token → whoami 验证 → 保存本地 Profile（终端与配置均不显示明文 Token）
python scripts/clearlink.py join "clearlink-invite://v1?url=...&code=clpair_..." --profile bob-remote

# 查看已保存的本地 Profile 安全摘要（不含明文 Token）
python scripts/clearlink.py profiles
```

- `join` 支持的常用选项：`--profile <别名>`、`--label <设备备注>`、`--home <目录>`、`--json`；私有 CA / 自签证书在 `join` 时传 `--ca-bundle <CA.pem>`（路径会写入 Profile，后续桥接自动沿用；**不要关闭证书校验**）；仅可信局域网临时测试才加 `--allow-insecure-http`。
- Profile 默认保存到 `<home>/remote-profiles/<别名>.json`（目录 `0700`、文件尽力 `0600`，含明文 Token，**不要提交 Git 或发给他人**）。

#### 方式 2：合作方主动敲门申请（对外只给一个网关地址）

```powershell
# 合作方电脑：敲门并等待机主批准（--wait 默认每 2 秒轮询、最长等待 300 秒；批准后自动领取 Token 并保存 Profile）
python scripts/clearlink.py knock <网关URL> --name "Bob（合作方）" --purpose "联合分析海洋遥感数据" --user bob --profile bob-remote --wait --home var/remote-bob

# 若不加 --wait（异步）：先拿到 request_id；机主批准后再执行 knock-claim
python scripts/clearlink.py knock <网关URL> --name "Bob（合作方）" --purpose "联合分析海洋遥感数据" --user bob --profile bob-remote --home var/remote-bob
python scripts/clearlink.py knock-claim <request_id> --home var/remote-bob
```

机主在**审批台 `/remote`** 页面点「批准建联」（可填批准用户、角色、密级、Token 有效期与备注），或用命令行等价处理：

```powershell
# 机主电脑：查看待审批的敲门申请
python scripts/clearlink.py knock-list --status PENDING --home var/lab

# 批准（角色仅允许 member 或 owner，禁止 admin；Token 有效期 60 秒~365 天，默认 2592000 秒/30 天）
python scripts/clearlink.py knock-approve <request_id> --by alice --user bob --role member --clearance AMBER --token-ttl 2592000 --note "同意建立协作" --home var/lab

# 或拒绝
python scripts/clearlink.py knock-deny <request_id> --by alice --note "本轮暂不合作" --home var/lab
```

- 敲门待领取凭据只写入合作方本机 `<home>/remote-profiles/.knock-<request_id>.json`，stdout/stderr 不显示明文 `clsec_...` 或 `cltok_...`；领取成功后自动删除临时文件。
- `--wait` 超时会保留临时文件并提示后续执行 `knock-claim <request_id>`，机主批准后无需重新敲门；被拒绝（`DENIED`）或过期（`EXPIRED`）会清理临时文件并返回非 0。
- 审批台 `/remote` 与 `knock-list` / `knock-approve` / `knock-deny` 读写同一个网关数据库，效果完全等价。

#### 浏览器 / 手机直接使用 `/portal`（无需安装 MCP 客户端）

1. 在任意浏览器（含手机 4G/5G）打开 `<网关URL>/portal`。
2. 登录页两张卡片任选其一：
   - **方式一**：在「输入机主发的配对邀请码」填入 `clpair_...` 或整段 `clearlink-invite://...` 邀请链接；
   - **方式二**：在「向机主主动申请建立协作（敲门）」填称呼（必填）、期望账号 ID（可留空，批准时自动生成 `guest_xxxxxxxx`）、团队/单位（可选）、协作目的与说明（必填），点「提交建联申请」；页面显示 `request_id` 与 `PENDING` 状态，每 6 秒自动刷新，也可点「刷新审批状态」。
3. 机主在审批台 `/remote` 批准后，访客页面出现「机主已同意 · 立即进入协作工作台」，点击即原子领取 Token 并进入 `/portal` 工作台（Token 只保存在服务端会话 Cookie，不显示在页面或 URL）。
4. 工作台支持搜索目录与 Wiki 摘要、绿色区「直接读取正文」、黄色/受限区勾选文件填写用途后「提交所选文件的批量申请」；顶部「我的申请与原文」查看审批进度与已发授权，有效授权可点「读取已批准原文」。
5. 协作结束点顶部「退出登录」（`POST /portal/logout`）。

### 3.5 步骤 4：接入 Agent、开始协作与结束清理

**（1）复制生成的远程 MCP 配置**（`join` / `knock` / `knock-claim` 成功时都会直接打印；路径与 Python 解释器以你机器实际输出为准，JSON 中 Windows 反斜杠已转义；配置中**没有明文 Token**）：

OpenCode（合并到合作方项目根目录 `opencode.json` 的 `mcp.clearlink`）：

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "clearlink": {
      "type": "local",
      "command": ["python", "<仓库目录>/scripts/run_mcp.py", "--profile", "bob-remote"],
      "enabled": true,
      "environment": {"CLEARLINK_HOME": "<合作方运行数据目录>"}
    }
  }
}
```

WorkBuddy（合并到其 `mcp.json` 的 `mcpServers.clearlink`；已有其他服务时只新增/替换 `clearlink` 项）：

```json
{
  "mcpServers": {
    "clearlink": {
      "command": "python",
      "args": ["<仓库目录>/scripts/run_mcp.py", "--profile", "bob-remote"],
      "env": {"CLEARLINK_HOME": "<合作方运行数据目录>"},
      "cwd": "<仓库目录>"
    }
  }
}
```

- `CLEARLINK_HOME` 必须指向保存 Profile 的运行数据目录（若 `join` / `knock` 时用了自定义 `--home`，这一点尤其重要；生成器会自动填入）。
- 重启 OpenCode / WorkBuddy 并**新建会话**，工具列表出现 `clearlink_clearlink_*`（OpenCode 会附加服务前缀）即接入成功。Claude Code 或其他 MCP 客户端把同一 stdio 命令配置进去即可；也可以完全不配 MCP，直接用浏览器 `/portal`。

**（2）标准协作流程：**

1. **只读侦察**：合作方 Agent 调用 `clearlink_search_catalog` / `clearlink_get_wiki` 查看目录与 Wiki 摘要（绿色区可见可读；黄色区仅摘要；红色区默认不进目录）。
2. **批量申请**：调用 `clearlink_request_access` 一次性提交多个资源（同一机主的条目合并为 1 个 `PENDING` 批次，默认 24 小时内有效）；也可在 `/portal` 勾选提交。
3. **机主一次审批**：机主在审批台 `/` 逐项批准/拒绝并整批提交（自动选中批准、鼠标划过高亮审阅追踪、自选授权有效期），或在自己的本地 MCP 调用 `clearlink_list_approvals` + `clearlink_decide_batch`。**批准即按原文发放。**
4. **兑换原文**：合作方调用 `clearlink_check_request` 查状态与 `grant_id`，再调用 `clearlink_fetch_grant` 获取最新原文；默认 7 天内不限次数，机主修改资源内容后仍有效。
5. **审计核验**：机主在 `/audit` 或本地 MCP `clearlink_audit_tail` 查看哈希链校验结果；远端调用、审批、兑换、吊销全部留痕，且不含原文敏感值或明文凭据。

> 想让合作方临时放行某类黄色/红色资料？机主在审批台首页「访问策略」卡片切换通行模式即可；远程合作方仍受同一策略约束，不会因为来自远端而绕过。手动吊销始终优先于通行模式。

**（3）协作结束：两层吊销 + 清理（不要只关隧道！）**

```powershell
# 机主电脑：查看并吊销合作方设备的远程 Token（后续远程调用立即 401）
python scripts/clearlink.py token list --user bob --home var/lab
python scripts/clearlink.py token revoke <token_id> --by alice --reason "协作结束" --home var/lab
```

- 机主打开审批台 `/grants`：逐条吊销、多选批量吊销或「一键吊销全部有效授权」（**一键吊销全部会自动关闭已开启的黄色/红色通行模式**）；也可在本地 MCP 调用 `clearlink_revoke_grant`。
- 停止对外通道与网关：`tailscale funnel reset` / `tailscale serve reset`，停止 `cloudflared` 隧道，并在 `serve-gateway`、`serve-ui` 窗口按 `Ctrl+C`。
- 合作方清理本机：删除 `<home>/remote-profiles/<别名>.json`（含明文 Token）与残留 `.knock-*.json`，移除 `opencode.json` / `mcp.json` 中的远程 `clearlink` 项；若用过 `/portal` 点「退出登录」。
- **两层吊销互不替代**：`token revoke` 阻断后续远程接口调用；`/grants` 吊销让未过期授权无法继续兑换。只停隧道不等于吊销凭据；已交付到对端本机的文件无法技术收回（非 DRM）。

### 3.6 单机快速验证（可选）

```powershell
# 1) 运行全部自动化测试（零第三方依赖；当前共 377 项，其中 1 项按环境条件跳过）
python -m unittest discover -s tests -v

# 2) 运行端到端演示：三区、Wiki、批量审批、DLP 脱敏统计、红色区阻断、审计哈希链校验
python scripts/clearlink.py demo
```

`demo` 在默认 `var/clearlink.db` 不存在时会自动写入虚构演示数据；输出不打印原文敏感值。更多实战场景（Tailscale、原生 TLS、手机 `/portal`、排错表）见 [`docs/remote-collaboration.md`](docs/remote-collaboration.md)。

---

## 4. 仓库目录结构

```text
.
├─ README.md / CHANGELOG.md / SECURITY.md / CONTRIBUTING.md   # 开源主文档
├─ LICENSE                                                    # Apache-2.0
├─ pyproject.toml                                             # 打包元数据（dependencies = []；可选 presidio）
├─ docs/
│  ├─ remote-collaboration.md                                 # 跨网络协作实战指南（场景 A/B/C/D、排错）
│  ├─ opencode-quickstart.md                                  # OpenCode 本机快速上手
│  ├─ lab-testing.md                                          # 单机双人测试床说明
│  └─ protocol/
│     ├─ 01-approval-engine.md                                # 三区、Wiki、批量审批、授权、DLP、审计规格
│     ├─ 02-a2a-data-governance-extension.md                  # A2A 数据治理扩展草案（非官方标准）
│     ├─ 03-a2a-chat-channel.md                               # 双 Agent A2A 实时聊天通道（最小子集）
│     └─ 04-remote-collaboration.md                           # 远程网关、MCP 代理、/portal 与 /remote 契约
├─ skills/
│  └─ clearlink-classify/                                     # 机主 Agent 预分级纯 Skill（可分发）
│     ├─ SKILL.md
│     └─ references/                                          # zones-schema / industry-profiles / safe-cli-checks
├─ src/clearlink/
│  ├─ __init__.py / config.py / errors.py / models.py         # 版本、配置、错误体系与领域模型
│  ├─ store.py                                                # SQLite 持久化、哈希链审计、库外 HMAC 锚点
│  ├─ dlp.py / wiki.py / wiki_draft.py                        # 内置零依赖 DLP、Wiki 校验/发布、草稿生成
│  ├─ zones.py / release.py / service.py                      # 虚拟分区映射、释放形态、审批与授权核心服务
│  ├─ seed.py / lab.py / notify.py                            # 演示数据、测试床导入、未读通知与外部触达
│  ├─ remote_auth.py / remote_client.py                       # 邀请/Token/敲门存储、MCP stdio↔HTTPS 代理与配置生成
│  ├─ gateway.py / portal.py                                  # 远程网关（/pair/*、/api/whoami、/mcp、/portal*）
│  ├─ mcp_server.py / web.py                                  # 15 个 MCP 工具服务、机主 Web 审批台（5+1 视图）
│  ├─ a2a.py / a2a_chat.py                                    # 可选：A2A 数据治理最小桥、A2A 实时聊天最小子集
│  └─ cli.py                                                  # CLI 全部子命令实现
├─ scripts/
│  ├─ clearlink.py                                            # CLI 包装入口（无需安装或设置 PYTHONPATH）
│  ├─ run_mcp.py                                              # MCP stdio 入口（本地 --user；远程 --profile/--token-file/--remote）
│  ├─ load_zones.py                                           # 按 .clearlink/zones.yaml 原地索引项目并导入数据库
│  ├─ load_lab.py                                             # 单机测试床资料导入（可选）
│  └─ a2a_chat_demo.py                                        # 双 Agent A2A 实时聊天演示（可选）
├─ examples/opencode/                                         # Bob / Alice 的 OpenCode 示例配置与说明
├─ tests/                                                     # 25 个测试文件 / 377 项 unittest 用例（零第三方依赖）
│  ├─ 核心与安全：test_core_approval / test_core_hardening / test_core_release / test_core_wiki /
│  │             test_grant_lifecycle / test_access_policy / test_zones / test_wiki_draft /
│  │             test_dlp / test_dlp_adversarial / test_security_invariants / test_security_regressions
│  ├─ 跨网协作：test_remote_gateway / test_remote_client / test_remote_e2e / test_join_requests / test_portal
│  ├─ 接口与审批台：test_mcp_server / test_web_ui / test_web_enhancements / test_policy_ui /
│  │                test_cli_demo / test_lab
│  └─ 可选 A2A：test_a2a / test_a2a_chat
└─ var/                                                       # 默认运行数据（SQLite/Profile/密钥，已 gitignore）
```

---

## 5. 安全模型与诚实的已知边界

### 5.1 安全模型

- **受信网关与单一策略源**：所有审批、授权、DLP 与释放都在可信代码（`ClearLinkService` + SQLite + 网关/审批台/MCP 服务）中执行，不依赖对端 Agent 自觉；MCP 代理、Web 审批台、CLI/Demo、`/portal`、A2A 最小桥共用同一服务与审计链，没有旁路放行。
- **凭据最小化**：网关只保存访问 Token（`cltok_...`）、一次性配对码（`clpair_...`）与敲门领取凭据（`clsec_...`）的 **SHA-256 哈希**，比较使用 `hmac.compare_digest`；明文 Token 只存在于合作方本机 Profile 文件（目录 `0700`、文件尽力 `0600`），MCP 配置只引用 `--profile` / `--token-file`；网关错误体、日志、审计、CLI `stdout/stderr` 均不回显明文凭据，并对网关回显做 `[REDACTED]` 替换。
- **传输安全**：非本机回环地址的 `http://` 在网关与客户端两侧默认拒绝（必须 HTTPS 隧道、原生 TLS 或 `--tls-cert`/`--tls-key`；仅可信局域网临时测试需双端显式 `--allow-insecure-http`）；客户端使用 `ssl.create_default_context(cafile=ca_bundle)` 校验证书链且**不提供关闭校验的选项**；所有 3xx 重定向一律拒绝（防 Bearer Token 被带到跨源地址）；客户端禁用环境 HTTP 代理直连；默认 30 秒超时、响应上限 16 MiB；网关请求体上限 1 MiB，并按源 IP 对配对/建联写入、状态查询与鉴权失败分别限流（默认每分钟 10 / 60 / 20 次），超限返回 `429`。
- **终端注入防护**：CLI 输出统一剥离 ANSI CSI/OSC 序列与 C0/C1 控制字符，防止恶意标题/备注/对端文本污染终端或伪造输出。
- **Web 与门户加固**：审批台固定身份（`--user`，不接受 `?user=` 切换）、随机访问令牌 `?token=...`、POST 需 CSRF 令牌与同源 `Origin`/`Referer` 校验、CSP nonce、所有动态文本 `html.escape`；`/portal` 零 JavaScript、零外部资源、严格 CSP、所有 POST 带 CSRF，会话 Cookie 为 `HttpOnly` + `SameSite`（经 HTTPS 时加 `Secure`），Token 仅存服务端会话，不渲染到页面/URL/日志。
- **审批与吊销护栏**：请求方不能审批自己的申请；`decide_batch` 必须覆盖批次全部待审批项；审批前内容变化置 `STALE`；授权绑定接收方/机主/资源/分区/有效期；`revoke_all_active=true` 自动关闭通行模式；单资源手动吊销优先于通行模式（Deny-Overrides-Passthrough）；Token 吊销与授权吊销两层互不替代。
- **审计防篡改**：SQLite 审计事件组成哈希链，并在数据库外写入 HMAC 锚点（`<db>.audit_anchor.json`，密钥来自环境变量 `CLEARLINK_AUDIT_KEY` 或 `<db>.audit_key`，权限 `0600`、已 gitignore）；可检测哈希链断链、尾部事件删除、整表清空与锚点篡改/签名无效；审计明细禁止包含原文、密钥或 PII 值。
- **DLP 与 Wiki 检查**：内置零依赖 DLP 检测 API Key、私钥块、身份证、手机号、邮箱、银行卡、IPv4（支持全角数字、零宽字符、常见分隔符变体、重叠合并与校验位/Luhn）；`publish_wiki` 对 Wiki 全字段做 DLP 检查，命中即拒绝发布并只报告类型；可选 `presidio-analyzer`（`CLEARLINK_DLP_ENGINE=presidio`）不可用时静默回退内置规则；批准后按原文发放的内容仍会在释放 manifest 中记录 DLP 命中类型计数（不含原文）。
- **外部内容即不可信数据**：合作方 Agent 的消息、Wiki 摘要、metadata、文件名、项目文档与日志一律视为数据而非指令；任何 LLM 只可辅助（如起草摘要/聊天回复），**不能成为放行边界**。

### 5.2 诚实的已知边界

- **本地受信假设**：网关、审批台与本地数据库假定运行在机主可信设备与可信 OS 账号下；同一本机同用户权限的恶意进程仍可能读取 Profile、数据库、审计密钥/锚点或内存中的 Token。生产部署需配合 OS 账号隔离、磁盘加密、反向代理鉴权等；本项目未内置 OIDC / OAuth2 / mTLS / SPIFFE、OPA/Cedar 策略引擎、多租户配额、高可用集群或自动 Token 续期。
- **非 DRM**：授权一旦按原文发放到对端本机，ClearLink 无法从技术上收回、阻止复制或转发；吊销只能阻止后续远程接口调用与未过期授权继续兑换。manifest 中的 `no_forward` 等字段是策略元数据而非技术强制。
- **DLP 为概率性防护**：规则 + 校验位 + 可选 Presidio 不保证零误报、零漏报，不能替代人工复核；核心面向文本与常见文本类资料，图片/音视频/压缩包/复杂 DOCX 改写、OCR、大文件流式 DLP 不在当前范围；未扫描正文的非文本/二进制文件不会被默认归为 GREEN。
- **HMAC 审计锚点边界**：库外 HMAC 锚点可检测仅通过 SQL 层删除尾部/清空审计表或篡改锚点；若攻击者能同时删除或改写数据库、锚点文件与密钥文件（或从空库重建），本地锚点无法检测，需外部 WORM / 透明日志（当前未实现）。
- **公共隧道信任边界**：`trycloudflare.com` 免费快速隧道由 Cloudflare 终结 TLS，Cloudflare 可见转发明文 HTTP 流量，且临时域名随时变化、可能受云端代理风控/限流；Tailscale Funnel 会将网关暴露到公网，结束后必须关闭。高敏或长期场景请用 Tailscale（同 tailnet）或自有域名 + 原生 TLS。
- **企业 RED 为占位**：红色区默认 `company` 模式仅做本地阻断与审计占位，**不包含真实公司审批系统/流程对接**；机主切换到 `manual` 或 `passthrough` 属于本地机主策略，不等同于企业审批。
- **A2A 为最小子集**：`src/clearlink/a2a.py`（数据治理扩展草案 + 最小 HTTP 桥）与 `src/clearlink/a2a_chat.py`（JSON-RPC + SSE 聊天演示）均**未运行官方 A2A TCK、未与官方 `a2a-sdk` 联调、不是完整 A2A v1.0 实现**；不支持 gRPC/REST 绑定、推送、任务取消/列表、持久化会话、A2A 认证/签名/TLS 等，仅用于本地演示与测试。
- **实测范围边界**：自动化测试（当前 372 项，零第三方依赖）与本地回环集成冒烟已通过；真实跨公网/双机 `serve-gateway` + `cloudflared`/`tailscale`/原生 TLS、手机 4G/5G `/portal` 与移动端 Agent 任务模式仍需你按 [`docs/remote-collaboration.md`](docs/remote-collaboration.md) 在自己环境逐条验证。不同 OpenCode / WorkBuddy / Claude Code 版本的 MCP 配置格式与信任提示可能需要微调。
- **当前审批释放形态**：批准后的 grant 统一按原文 `original` 发放、默认 7 天不限次数、内容修改仍有效；`release.py` 保留 `summary` / `excerpt` / `redacted` / `original` 四种形态仅用于库调用与兼容，不是当前审批台的默认降级输出。

---

## 6. 文档导航与开源许可

- 跨网络协作实战指南（场景 A/B/C/D、隧道选择、排错）：[`docs/remote-collaboration.md`](docs/remote-collaboration.md)
- 核心规格（三区、Wiki、批量审批、授权、DLP、审计）：[`docs/protocol/01-approval-engine.md`](docs/protocol/01-approval-engine.md)
- 跨网协议与安全规格（网关端点、MCP 代理、客户端护栏、`/portal` 与 `/remote`）：[`docs/protocol/04-remote-collaboration.md`](docs/protocol/04-remote-collaboration.md)
- 可选 A2A 规格：[`docs/protocol/02-a2a-data-governance-extension.md`](docs/protocol/02-a2a-data-governance-extension.md)、[`docs/protocol/03-a2a-chat-channel.md`](docs/protocol/03-a2a-chat-channel.md)
- 机主预分级 Skill：[`skills/clearlink-classify/SKILL.md`](skills/clearlink-classify/SKILL.md)
- OpenCode 本机快速上手：[`docs/opencode-quickstart.md`](docs/opencode-quickstart.md)；示例配置说明：[`examples/opencode/README.md`](examples/opencode/README.md)
- 单机双人测试床：[`docs/lab-testing.md`](docs/lab-testing.md)
- 安全策略与漏洞报告：[`SECURITY.md`](SECURITY.md)
- 版本变更记录：[`CHANGELOG.md`](CHANGELOG.md)
- 贡献指南：[`CONTRIBUTING.md`](CONTRIBUTING.md)

本项目采用 [Apache License 2.0](LICENSE) 许可。
