# Spec — 跨网络协作：远程网关、MCP stdio↔HTTPS 代理桥与配对授权（v1）

## 元信息
- 状态：active（契约 v1；已实现，含远程网关、MCP 代理桥、访客 `/portal` 与机主 `/remote`）
- 关联 Phase：Phase 4 / Phase 4.5（跨网络协作）；Phase 4.9 安全与一致性复核
- 最近更新：2026-12-29
- 关联核心规格：[`docs/protocol/01-approval-engine.md`](01-approval-engine.md)
- 关联实现：
  - 客户端 / 本地 Profile / stdio 代理 / 配置与隧道助手：`src/clearlink/remote_client.py`
  - 网关服务端 / 访客门户 / CLI 子命令 / Token 与邀请存储：`src/clearlink/gateway.py`、`portal.py`、`remote_auth.py`、`cli.py`、`mcp_server.py`
- 关联测试：`tests/test_remote_client.py`、`tests/test_remote_gateway.py`、`tests/test_remote_e2e.py`、`tests/test_join_requests.py`、`tests/test_portal.py`（本地 mock 网关与回环集成覆盖契约）
- 面向真人的操作指南：[`docs/remote-collaboration.md`](../remote-collaboration.md)
- 依赖约束：仅 Python 3.10+ 标准库（核心、客户端与测试零第三方依赖）

## 目的

单机演示（`main`）里 Bob 的 OpenCode 与 Alice 的审批台通过同一个本地 SQLite 数据库协作。跨网络协作要解决的是：**两个人位于不同城市/不同网络，彼此只能访问对方的 HTTPS 网关，如何让远端 Agent 像本地 MCP 服务一样安全地申请、审批与兑换授权**。

本规格定义四件事：

1. **远程网关**：把已有的 MCP 工具面通过 HTTPS 暴露出去，但用一次性配对邀请 + Bearer Token 哈希存储 + 限流 + 强制 HTTPS 替代本地“同库即同权限”的前提。
2. **远程 MCP stdio↔HTTPS 透明代理**：远端用户的 OpenCode / WorkBuddy 仍然只启动本地 stdio MCP 进程，由该进程把每行 JSON-RPC 2.0 转发到网关 `POST /mcp`，不改变现有 MCP 工具清单与审批语义。
3. **本地安全 Profile 与配置生成**：Token 只保存在用户本机 `remote-profiles/<alias>.json`（尽力 `0600`），生成的 `opencode.json` / WorkBuddy `mcp.json` 只引用 `--profile <alias>` 或 `--token-file <path>`，**绝不内嵌明文 Token**。
4. **传输安全护栏与隧道辅助**：默认拒绝非本机明文 HTTP、拒绝自动跟随 3xx 重定向、错误消息与 Profile 摘要脱敏，并提供 `cloudflared` / `tailscale` / 局域网地址的跨网命令提示。

## R1 — 架构与组件

```text
┌──────────────────────────── Bob 的电脑（请求方 / 远端成员）────────────────────────────┐
│                                                                                        │
│  OpenCode / WorkBuddy                                                                  │
│     │  MCP stdio：按行 JSON-RPC 2.0（与本地 mcp_server.run_stdio 协议完全一致）          │
│     ▼                                                                                  │
│  scripts/run_mcp.py --profile bob-remote   （或 --token-file <profile.json>）            │
│     │  远端桥接入口：加载本地 Profile → RemoteClearLinkClient                          │
│     ▼                                                                                  │
│  run_remote_mcp_stdio(client, stdin, stdout)                                           │
│     │  透明转发；不实现业务策略；不回显明文 Token                                       │
└─────┼──────────────────────────────────────────────────────────────────────────────────┘
      │  HTTPS（证书校验，默认 30s 超时，不跟随重定向）
      │  Authorization: Bearer cltok_<random>
      ▼
╔════════════════════════ 网络边界：cloudflared / Tailscale / 局域网 TLS / 原生 TLS ════════════════════════╗
╚═══════════════════════════════════════════════════════════════════════════════════╝
      │  HTTPS（隧道终结后转发到机主本机 127.0.0.1:8790；或直接 --tls-cert/--tls-key）
      ▼
┌──────────────────────────── Alice 的电脑（机主 / 数据侧）──────────────────────────────┐
│  clearlink serve-gateway  （默认 127.0.0.1:8790，仅本机监听，由隧道或 TLS 对外）        │
│     GET  /healthz        POST /pair/claim                                              │
│     POST /pair/request   POST /pair/status                                             │
│     GET  /api/whoami     POST /mcp                                                     │
│     GET/POST /portal*    （无 MCP/手机浏览器/Gemini 任务模式纯 HTML 表单访客门户）      │
│     │  校验 Bearer Token（只存哈希）→ 映射到本地 user_id → 调用既有 ClearLinkService   │
│     ▼                                                                                  │
│  ClearLinkService（同一套三区策略 / Wiki / 批量审批 / Grant / DLP / 审计哈希链）        │
│     │                                                                                  │
│     ├── SQLite + 哈希链审计：var/<home>/clearlink.db                                   │
│     └── Web 审批台（127.0.0.1:8787）：Alice 在浏览器里批量审批 / 访问策略 / /grants     │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

关键点：

- **网关只是已有 `ClearLinkService` 的远程接入面**，不复制、不旁路审批策略；远端可见范围、能申请什么、批准后发什么，全部由原核心服务按映射后的本地 `user_id` 执行。
- **审批动作仍在机主侧**（浏览器审批台或机主自己的本地 MCP）；远端 Token 只代表该远端用户自己的身份，不会自动获得机主审批权。
- **网关默认只监听 `127.0.0.1`**，跨公网优先由 `cloudflared` / `tailscale` 等隧道提供 HTTPS；局域网或自有证书场景可显式绑定 `0.0.0.0` 并启用原生 TLS 或显式 `--allow-insecure-http`。

## R2 — 威胁模型与信任边界

### R2.1 资产
- 资源原文与 DLP 敏感值（尤其是 AMBER/RED 文件正文）；
- 远程访问令牌 `cltok_...`、一次性配对码 `clpair_...`；
- Grant 及其释放结果（批准后按原文发放，默认 7 天不限次数）；
- 审计哈希链与数据库；
- 本地 Profile 文件、配置文件和 TLS 私钥。

### R2.2 威胁与缓解

| 威胁 | 场景 | 规格要求 / 实现缓解 | 残余风险与边界 |
| --- | --- | --- | --- |
| 网络窃听 / 中间人 | 公网传输 Bearer Token 或 JSON-RPC 内容 | 默认强制 HTTPS（非本机 `http://` 直接拒绝）；`ssl.create_default_context(cafile=ca_bundle)` 校验证书链与主机名；禁止关闭校验的选项 | 用户显式 `--allow-insecure-http` 时明文可见，仅限可信局域网/虚拟内网临时测试 |
| 凭据泄露到跨源重定向 | 恶意/被劫持网关返回 3xx，urllib 默认跟随并把请求头带到新域 | 自定义 `_NoRedirectHandler.redirect_request` 返回 `None`，**所有 3xx 一律拒绝**并转成清晰的 `RemoteRedirectError` | 客户端不猜测安全的重定向目标；需要正确地址请直接修改 Profile / 邀请 URL |
| 环境 HTTP 代理泄露 `Authorization` | 主机设置 HTTP 代理，`http://` 请求把 Bearer 头交给代理 | 客户端 `ProxyHandler({})` 禁用代理，直连网关 | 需要出站代理的企业网络应使用 HTTPS 隧道/反向代理，而不是明文 HTTP 代理 |
| 错误消息/日志回显 Token | 网关错误体恶意回显 Token、异常字符串夹带 Token | 错误消息只提取经过截断与清洗的网关提示，并用当前 Token 做 `replace("[REDACTED]")`；`repr(client)` 只显示前缀；代理日志同样脱敏；`list_profiles` 不返回 `token` 字段 | Token 会短暂存在于进程内存（必需）；本机同用户恶意进程可读进程内存 |
| 明文 Token 落盘/进配置 | 复制配置给 Agent 时泄露 Token | 配置生成仅输出 `--profile <alias>` 或 `--token-file <abs path>`；Profile 文件名白名单、目录 `0700`、文件原子写入并尽力 `0600`；`list_profiles` 仅返回 `token_prefix/url/user_id/saved_at` | Profile 文件本身必须包含 Token 才能本地鉴权；需依赖操作系统文件权限与磁盘加密，不提交仓库 |
| 路径穿越 / 符号链接覆盖 | 别名 `../`、`..\\`、绝对路径、Windows 保留设备名 | `normalize_profile_name` 仅允许 `[A-Za-z0-9._-]{1,64}`，拒绝 `.`/`..`/点开头结尾/`..` 子串/Windows 保留名；显式路径也拒绝 `..` 片段；`save_profile` 用 `mkstemp` + `os.replace` 并二次核对目标父目录 | 用户显式给出的绝对路径（`--token-file`）按本地文件读取，属于本机用户主动信任 |
| 配对码被暴力枚举 / 重放 | 公网暴露 `/pair/claim` | 邀请码高熵随机、一次性原子消费、短 TTL（CLI `invite create --ttl` 默认 900 秒/15 分钟，可配置）；`/pair/claim` 严格限流（默认每 IP 10 次/分钟 + 鉴权失败退避）；配对码仅存哈希 | 配对码通过什么渠道发给对方由人决定，需走可信私聊；不要在公开群粘贴邀请 URI |
| Token 被窃取后滥用 | 设备丢失/离职/合作结束 | 网关只存 Token 哈希；`clearlink token revoke` 立即置 `revoked_at`，后续请求 401；支持过期时间；机主可随时在 Web `/grants` 吊销未到期 Grant | 已发出的原文一旦在对方本机落地无法“收回”；只能停止后续访问 |
| 越权审批 / 自我批准 | 远端用户试图审批 Alice 的资源 | 网关把 Token 映射到本地 `user_id` 后调用原 `ClearLinkService`；原有 `owner_id`/角色校验、禁止自批、RED 策略全部复用 | 远端用户如果本身就是该资源的机主（反向协作），按原规则仍可审批自己的资源 |
| SSRF / 任意 URL 抓取 | 对端消息诱导客户端访问任意地址 | 客户端只拼接固定端点路径 `/healthz`、`/api/whoami`、`/pair/claim`、`/mcp`；`validate_gateway_url` 拒绝查询串/片段/反斜杠/`..` 路径；不自动访问响应中给出的任何 URL | 隧道/代理软件的 URL 由人工复制配置 |
| 响应体过大 / 慢速连接 DoS | 恶意或故障网关返回超大响应/挂起 | 响应上限 16 MiB；默认超时 30s（连接/读取）；stdio 代理捕获异常并返回错误码，不退出循环 | 网关侧仍应配置反向代理/隧道超时与请求体上限 |
| 配置/日志误提交密钥 | 用户把含 Token 的文件提交或贴到聊天 | 文档与测试强制“配置不含 Token”；Profile 与 `var/`、`.env` 均在 gitignore；错误不回显 Token | 需用户遵守仓库卫生规则；CI/提交前检查 `git status` |
| 第三方隧道信任 | `trycloudflare.com` 由 Cloudflare 终结公网 TLS | 文档明确其仅用于临时协作，不承诺 SLA；TLS 在隧道处终结，Cloudflare 可见明文 HTTP 转发流量；机主侧网关仍会执行全部 ClearLink 策略与 DLP | 高敏（RED）资料不应通过公共快速隧道长期流转；生产建议自有域名 + 可控证书/内网穿透 |

### R2.3 信任边界
1. **远端 Agent / LLM 不可信**：其消息、工具参数、Wiki 文本一律视为数据；策略只由本地确定性服务与机主审批决定。
2. **网络不可信**：除本机回环或显式可信局域网临时测试外，一律要求 HTTPS。
3. **网关服务端受信**（但仅保存 Token 哈希与最小元数据）；本地 Profile 文件属于本机用户秘密。
4. **隧道的公网入口由第三方/自有基础设施持有**；隧道只做传输层转发，不参与 ClearLink 授权判断。

## R3 — 配对邀请与 Token 哈希存储规范

### R3.1 邀请 URI

```text
clearlink-invite://v1?url=<percent-encoded-base-url>&code=<clpair_...>
```

- scheme `clearlink-invite`，固定版本 `v1`；
- `url`：percent-encoded 的网关基础 URL（去掉末尾 `/` 后规范化），必须通过 `validate_gateway_url`（非本机 `http://` 默认拒绝）；
- `code`：`clpair_` 前缀、总长 ≤ 208、字符集 `[A-Za-z0-9_-]`，至少 1 位随机后缀（实际实现应使用 ≥ 160 bit 随机量，如 `secrets.token_urlsafe(24)`）；
- 邀请只允许 `url` 与 `code` 两个查询参数，不接受未知参数、重复参数、片段、路径与嵌入用户名密码；
- 邀请码**一次性使用**：CLI `invite create --ttl` 默认 `900` 秒（15 分钟），可用 `--ttl` 自定义；兑换成功后立即原子标记 `claimed_at`，再次兑换被拒绝（网关按业务错误返回 4xx，不回显配对码）。兑换后的个人访问 Token 默认 `--token-ttl 2592000` 秒（30 天，可用 `--token-ttl` 自定义），支持过期与 `token revoke` 立即吊销。
- CLI 生成邀请示例（参数与 `src/clearlink/cli.py` 一致，`invite create` 的 `--user` 为必填）：

```powershell
python scripts\clearlink.py invite create --user bob --url https://<网关URL> --home var\lab
```

  - `--user <合作方ID>`：必填，合作方（如 `bob`）的 ClearLink 用户 ID；新用户由网关按信息自动注册；
  - `--by` 默认 `alice`（创建者/机主）；`--url` 是 `--public-url` 的等价别名；`--display-name`、`--role`（默认 `member`）、`--org`（默认 `remote-collab`）、`--clearance`（默认 `AMBER`）、`--note`、`--json` 可选；`--home` / `--db` 指向网关数据目录与数据库。
  - 未兑换邀请可查看/撤销：`python scripts\clearlink.py invite list --home var\lab`、`python scripts\clearlink.py invite revoke <inv_...> --by alice --home var\lab`。

`parse_invite(invite_str, *, allow_insecure_http=False) -> (base_url, code)` 按以上规则严格解析并规范化；任何非法格式抛 `ValidationError`，错误消息不回显配对码。

### R3.2 兑换流程（`POST /pair/claim`）
1. 客户端校验并解析邀请 URI → 得到 `base_url` 与 `code`；
2. 请求 `POST /pair/claim`，请求体 `{"code": "clpair_...", "label": "bob-laptop"}`（无需 Authorization）；
3. 网关在事务内校验：存在、未使用、未过期、未撤销、限流未触发 → 标记已用 → 生成新 Token（建议 `cltok_` + `secrets.token_urlsafe(32)`，≥ 256 bit 熵）→ 返回一次性明文 Token 与元数据；
4. 客户端把 `url/token/token_id/token_prefix/user/saved_at` 等写入本地 Profile（`0600`），**之后不再把 Token 打印到终端或写入 MCP 配置**；
5. 客户端用新 Token 验证 `GET /api/whoami`。

### R3.3 Token 服务端存储规范
网关数据库**绝不保存明文 Token 或明文配对码**：

| 字段 | 说明 |
| --- | --- |
| `token_id` | 公开标识，如 `tok_<随机>`，可安全展示与审计 |
| `token_hash` | `SHA-256(token.encode("utf-8")).hexdigest()`（或等价高熵键控 HMAC-SHA-256）；比较时必须使用 `hmac.compare_digest` |
| `token_prefix` | 仅用于界面展示，如 Token 前 12 字符（不足以暴力还原完整 Token） |
| `user_id` | Token 映射到的本地 ClearLink 用户身份 |
| `label` | 设备标签（≤120 字符，去除控制字符） |
| `created_at` / `expires_at` / `revoked_at` / `last_used_at` | 生命周期与吊销字段；过期或已吊销立即 401 |
| 邀请侧 `code_hash` / `used_at` / `expires_at` | 邀请码同样只存哈希，一次性消费 |

补充要求：
- **禁止绑定既有高权账号**：`create_invite` 与 `decide_join_request` 均禁止将访客绑定到既有 `owner` / `admin` 账号（以及审批人或更高权限/密级账号）；目标账号已存在且为普通成员时保持其原有角色/密级/显示名，不降权也不覆盖（需使用新的协作账号 ID）。
- **Token 吊销权限**：`revoke_token` 仅允许该 Token 的创建者、Token 绑定用户本人或 `admin` 执行；其他角色（含普通 `owner`）一律 `PermissionDeniedError`。
- **禁止**在审计详情、日志、错误响应、`/api/whoami` 响应中返回明文 Token；`/api/whoami` 只返回 `token_id`。
- 签发新 Token 时不得复用旧 Token；吊销后不可恢复，只能重新 `pair/claim`。
- 网关实现应把 `pair_claimed`、`pair_claim_failed`、`token_issued`、`token_revoked`、`remote_mcp_call`（仅工具名/状态，不含参数原文）等事件写入审计链；具体事件名以 R1 实现为准，但不得包含明文 Token/配对码。
- 本地 Profile 文件 JSON 至少包含：`url`、`token`、`token_prefix`、`token_id`、`user`（或 `user_id`）、`saved_at`；可选 `allow_insecure_http`、`ca_bundle`。
- `normalize_profile_name`：仅 `[A-Za-z0-9._-]`、长度 1~64，拒绝空、首尾空白、`.`/`..`/点开头或结尾/`..` 子串、Windows 保留设备名（`CON`、`NUL`、`COM1` 等）。
- `list_profiles` 返回项固定为：`name`、`path`、`url`、`user_id`、`token_prefix`、`saved_at`；**不得返回 `token`**。

### R3.4 访客主动敲门建联数据表（`join_requests`）与状态机

#### 表结构（`RemoteAuthStore._ensure_schema` 幂等创建）

| 列 | 类型/约束 | 说明 |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | 申请编号，格式 `join_<16位hex>`（`models.new_id("join")`），可公开展示与审计 |
| `requester_name` | `TEXT NOT NULL` | 访客称呼（去空白，1~80 字符） |
| `requested_user_id` | `TEXT NOT NULL DEFAULT ''` | 访客期望账号 ID（可选；非空时经 `normalize_user_id` 规范化） |
| `org` | `TEXT NOT NULL DEFAULT 'remote-collab'` | 团队/单位（≤80 字符） |
| `purpose` | `TEXT NOT NULL` | 协作目的与说明（3~300 字符） |
| `label` | `TEXT NOT NULL DEFAULT ''` | 设备/申请备注（≤80 字符） |
| `claim_secret_hash` | `TEXT NOT NULL UNIQUE` | `SHA-256(clsec_...).hexdigest()`，**绝不保存明文 `claim_secret`** |
| `status` | `TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING','APPROVED','DENIED','CLAIMED','EXPIRED'))` | 申请状态机 |
| `created_at` / `expires_at` | `TEXT NOT NULL` | UTC ISO 时间；申请默认 `ttl_seconds=86400`（24 小时），允许 60 秒~7 天 |
| `decided_by` / `decided_at` / `decision_note` | 可空 / 可空 / `TEXT NOT NULL DEFAULT ''` | 机主或管理员审批者、时间与备注（≤300 字符） |
| `approved_user_id` / `approved_role` / `approved_clearance` | 可空 | 批准后绑定的用户 ID、角色（仅 `member` 或 `owner`）与密级（`GREEN`/`AMBER`/`RED`） |
| `token_ttl_seconds` | `INTEGER`（可空） | 批准时选定的 Token 有效期（60 秒~365 天，默认 2592000 秒/30 天） |
| `claimed_at` / `claimed_token_id` | 可空 | 领取时间与一次性签发的 Token ID |

- 索引：`idx_join_requests_status ON join_requests(status, created_at)`。
- 创建申请时在同一事务内为所有本地 `owner`/`admin` 写入未读通知（`kind='join_requested'`，标题「新的远程建联申请」，摘要经 DLP 脱敏、绝不含 `claim_secret`），事务提交后再非阻塞分发通知（外部通知失败静默降级，不影响申请创建）；审批决定时顺手把对应 `join_requested` 通知标为已读。
- 审计事件：`join_request_created`（只含 request_id/requester_name/org/脱敏 purpose）、`join_request_decided`（decision/approved_user_id/role/clearance/token_ttl/note）、`join_request_claimed`、`api_token_issued`；数据库、审计链与通知中均不得出现明文 `claim_secret` 或 `token`。

#### 状态机与权限护栏

```text
PENDING ──approve(owner/admin)──▶ APPROVED ──claim(claim_secret 且未过期)──▶ CLAIMED
   │                                  │
   ├──deny(owner/admin)──▶ DENIED     └──超过 expires_at──▶ EXPIRED
   └──超过 expires_at──▶ EXPIRED
```

- `create_join_request(requester_name, purpose, *, requested_user_id="", org="remote-collab", label="", ttl_seconds=86400, now=None)` 返回 `{request_id, claim_secret, requester_name, requested_user_id, org, purpose, status:"PENDING", created_at, expires_at}`；明文 `claim_secret`（`clsec_` 前缀高熵随机）**仅在此次返回值出现一次**。
- `list_join_requests(*, status=None, now=None)` / `get_join_request(request_id)` 返回安全视图（移除 `claim_secret_hash`，附 `request_id`）；列表前先惰性将到期的 `PENDING` 置为 `EXPIRED`。
- `decide_join_request(actor_id, request_id, decision, *, user_id=None, role="member", clearance="AMBER", token_ttl_seconds=2592000, note="", now=None)`：
  - 仅 `owner`/`admin` 可审批；普通成员 `PermissionDeniedError`，不存在操作者 `AuthenticationError`，不存在申请 `NotFoundError`，非 `PENDING` 状态 `InvalidStateError`；
  - 批准仅允许 `role ∈ {"member","owner"}`（**禁止通过敲门直接授予 `admin`**），`clearance` 经 `normalize_zone`，`token_ttl_seconds` 必须在 60 秒~365 天；
  - **禁止绑定既有 `owner` / `admin` 账号**：目标用户已存在且为 `admin`、审批人本人或现有权限/密级高于批准参数时直接拒绝；
  - 批准绑定用户优先级：显式 `user_id` 覆盖 > 申请 `requested_user_id` > 领取时自动生成 `guest_<8位hex>`；若目标用户为既有普通成员，**保持其原有角色/密级/显示名，不降权也不覆盖**；不存在时在领取阶段按批准参数创建。
- `check_and_claim_join_request(request_id, claim_secret, *, claim=True, label="", now=None)`：
  - 不存在申请或凭证不匹配统一抛 `AuthenticationError("建联申请凭证无效")`（防枚举/防冒领，消息不回显凭据）；
  - `PENDING`/`APPROVED` 惰性检查 `expires_at`，过期置 `EXPIRED`；
  - 仅 `APPROVED` 且 `claim=True` 时在事务内原子条件更新为 `CLAIMED` 并签发 Token（`cltok_` + `secrets.token_urlsafe(32)`、Token 只存哈希、`token_prefix` 前 12 字符）；同一申请二次领取不再签发 Token，只返回 `CLAIMED` 状态视图；
  - 返回状态视图字段：`request_id`、`status`、`requester_name`、`org`、`purpose`、`created_at`、`expires_at`、`decided_at`、`decision_note`、`approved_user_id`；领取成功额外返回 `token`、`token_id`、`token_prefix`、`expires_at`、`user`、`gateway`。

## R4 — 网关 HTTP/HTTPS 端点契约

所有端点返回 UTF-8 JSON；请求体上限建议 1 MiB；鉴权头 `Authorization: Bearer <token>`；建议对 `/pair/claim`、`/api/whoami`、`/mcp` 添加 `Cache-Control: no-store`。

### R4.1 `GET /healthz`（无需鉴权）
- `200 OK`

```json
{"status": "ok", "service": "clearlink-gateway", "version": "1.0.0"}
```

### R4.2 `GET /api/whoami`（Bearer）
- `200 OK`

```json
{
  "id": "bob",
  "display_name": "Bob",
  "role": "member",
  "org": "合作课题组",
  "clearance": "AMBER",
  "token_id": "tok_ab12cd34"
}
```

- `401`：缺少/无效/过期/已吊销 Token（统一安全提示，不回显 Token）。

### R4.3 `POST /pair/claim`（无需鉴权，限流）
- 请求：

```json
{"code": "clpair_...", "label": "bob-laptop"}
```

- `200 OK`：

```json
{
  "token": "cltok_<random>",
  "token_id": "tok_<random>",
  "token_prefix": "cltok_abc123",
  "expires_at": "2027-01-02T00:00:00+00:00",
  "user": {"id": "bob", "display_name": "Bob", "role": "member", "org": "合作课题组", "clearance": "AMBER"},
  "gateway": {"mcp_path": "/mcp", "whoami_path": "/api/whoami", "version": "1.0.0"}
}
```

- 非法/过期/已使用配对码：`400` 或 `404`/`410` + 安全 JSON 错误；不得返回任何 Token。
- 超过限流：`429 Too Many Requests`（建议带 `Retry-After`）。

### R4.4 `POST /pair/request`（无需鉴权，主动敲门建联，限流）
- 请求体：

```json
{
  "requester_name": "Dana（合作方）",
  "purpose": "联合分析海洋遥感数据",
  "requested_user_id": "dana",
  "org": "ocean-lab",
  "label": "联合课题笔记本"
}
```

- 字段约束：`requester_name` 必填≤80 字符；`purpose` 必填 3~300 字符；`org` 可选≤80 字符（默认 `remote-collab`）；`requested_user_id` 可选≤64 字符（非空时经 `normalize_user_id` 规范化）；`label` 可选≤80 字符；全部拒绝控制字符。
- 实现映射：调用 `RemoteAuthStore.create_join_request(...)`；申请有效期默认 86400 秒（24 小时，可按服务端策略/配置限制在 60 秒~7 天）。
- `200 OK`（仅此响应返回一次明文 `claim_secret`，网关绝不打印到日志/审计）：

```json
{
  "request_id": "join_0123456789abcdef",
  "claim_secret": "clsec_<random>",
  "requester_name": "Dana（合作方）",
  "requested_user_id": "dana",
  "org": "ocean-lab",
  "purpose": "联合分析海洋遥感数据",
  "status": "PENDING",
  "created_at": "2026-12-26T00:00:00+00:00",
  "expires_at": "2026-12-27T00:00:00+00:00"
}
```

- 参数非法：`400 VALIDATION_ERROR`；超过限流：`429 RATE_LIMITED`（按源 IP 滑动窗口限流，避免公网表单刷爆通知/数据库）。
- 创建成功后自动给本地 `owner`/`admin` 写 `join_requested` 未读通知；响应与错误消息不得回显 `claim_secret` 或敏感原文。

### R4.5 `POST /pair/status`（无需鉴权，凭 `claim_secret` 查询/领取）
- 请求体：

```json
{
  "request_id": "join_0123456789abcdef",
  "claim_secret": "clsec_<random>",
  "claim": true,
  "label": "Dana 工作站"
}
```

- 语义：调用 `RemoteAuthStore.check_and_claim_join_request(request_id, claim_secret, claim=claim, label=label)`。
- 凭证错误/申请不存在：统一 `401 UNAUTHENTICATED`，消息统一「建联申请凭证无效」（防枚举、防冒领；客户端与服务端错误体均不回显 `claim_secret`）。
- `claim=false` 或状态为 `PENDING`/`APPROVED`（未成功领取）时返回安全状态视图（`request_id/status/requester_name/org/purpose/created_at/expires_at/decided_at/decision_note/approved_user_id`，**无 `token`**）。
- `APPROVED` 且 `claim=true`：原子置 `CLAIMED`、自动建用户/保持已有用户、签发个人访问 Token，返回：

```json
{
  "status": "CLAIMED",
  "request_id": "join_0123456789abcdef",
  "token": "cltok_<random>",
  "token_id": "tok_<random>",
  "token_prefix": "cltok_abc123",
  "expires_at": "2027-01-25T00:00:00+00:00",
  "user": {"id": "dana", "display_name": "Dana（合作方）", "role": "member", "org": "ocean-lab", "clearance": "AMBER"},
  "gateway": {"mcp_path": "/mcp", "whoami_path": "/api/whoami", "version": "1.0.0"}
}
```

- 二次领取不再签发 Token，仅返回 `CLAIMED` 状态视图；`DENIED`/`EXPIRED` 返回对应状态视图且无 `token`；超过限流 `429 RATE_LIMITED`。
- 限流：`/pair/request` 与 `/pair/status` 均按源 IP 滑动窗口限流（建议与 `/pair/claim` 同量级，默认 10 次/分钟；连续失败可更严格）。

### R4.6 `POST /mcp`（Bearer，JSON-RPC 2.0）
- 请求体为本规格 R5 描述的 JSON-RPC 2.0 对象；
- `200 OK`：JSON-RPC 2.0 响应对象（结果或错误）；
- `202 Accepted`：通知类消息（如无 `id` 的 `notifications/initialized`）已接收，**不构成 JSON-RPC 响应**（响应体可为空，也可为实现自定义的小 JSON 如 `{"accepted": true}`；客户端一律忽略 202 响应体并按 `None` 处理）；
- `401`：鉴权失败；`403`：Token 有效但该身份无权调用/业务拒绝；`429`：限流；`5xx`：网关内部错误；
- 工具清单与语义必须与本地 `mcp_server.TOOL_DEFINITIONS` 保持一致（15 个工具），不新增旁路审批工具；工具错误沿用 `isError=true` + 安全 JSON 文本。

### R4.7 限流、配额与传输要求
- `/pair/claim` 与 `/pair/request`：每源 IP 默认 10 次/分钟（失败尝试计入更严格桶），连续失败指数退避；触发返回 `429` 并带 `Retry-After`。
- `/pair/status`：每源 IP 默认 60 次/分钟；鉴权失败默认每源 IP 20 次/分钟。
- `/api/whoami`：**按 Token 限流 60 次/分钟**（契约）。
- `/mcp`：**按 Token 限流 120 次/分钟**（契约）；请求体 ≤ 1 MiB；单次工具调用受核心服务上限约束。
- 网关默认监听 `127.0.0.1`（供本机隧道转发）。绑定非回环地址时：
  - 纯 HTTP 必须由机主显式传 `--allow-insecure-http`（仅限可信局域网临时测试）；
  - 推荐使用 `--tls-cert <fullchain.pem> --tls-key <privkey.pem>` 启用原生 HTTPS；
  - 或保持回环监听并由 `cloudflared` / `tailscale serve` 终结 HTTPS。
- 客户端与网关都必须拒绝非本机 `http://`，除非显式 opt-in；服务端启动参数与客户端 `validate_gateway_url` 规则一致。

## R5 — 远程 MCP stdio↔HTTPS 代理行为

`run_remote_mcp_stdio(client, stdin=None, stdout=None, *, stderr=None) -> int`：

```text
stdin 每行一个 JSON-RPC 2.0 对象（UTF-8）
  → json.loads → 基础结构校验
  → client.mcp_call(message)   # POST /mcp + Bearer
  → 若为带 id 的请求且返回 JSON 对象：向 stdout 写一行紧凑 JSON（ensure_ascii=False）
  → EOF 时返回 0
```

| stdin 情况 | 代理行为 | stdout |
| --- | --- | --- |
| 空行 / 纯空白 | 跳过 | 无 |
| 非法 JSON | 不转发 | `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}` |
| 非 JSON 对象（如数组/字符串/数字） | 不转发 | `-32600 Invalid Request`（`id: null`） |
| 缺少/非字符串/空 `method` 且有 `id` | 不转发 | `-32600 Invalid Request`（回显该 `id`） |
| 缺少 `method` 且无 `id` | 忽略（通知语义） | 无 |
| 任意无 `id` 通知（含 `notifications/initialized`） | 照常转发 `POST /mcp` | **绝不写响应**（即使网关返回 202/204 及实现自定义小 JSON 如 `{"accepted": true}`，或错误地返回 200 JSON-RPC 对象） |
| 带 `id` 的正常请求（initialize / tools/list / tools/call / ping …） | 转发 | 网关返回的 JSON-RPC 对象原样写一行 |
| 带 `id` 请求但网关返回 202/204（无体） | 转发 | `-32002` 安全错误（网关未返回 JSON-RPC 响应） |
| 远端 HTTP 401 / 403（鉴权失败或权限被拒） | 转发失败 | `-32001`，错误消息安全且不含 Token；通知失败仅写 stderr 安全日志 |
| 网络不可达 / 超时 / HTTP 429 / 5xx / 3xx 重定向 / 非 JSON / 响应过大 | 转发失败 | `-32002`，错误消息安全且不含 Token；代理循环继续处理下一行 |
| stdin EOF | 结束循环 | 返回退出码 `0` |

补充规则：
- 与 `mcp_server.run_stdio` 一致：stdout 只输出协议 JSON 行，日志一律写 stderr，不得污染 stdout。
- 代理不重新实现工具逻辑、不做本地缓存与策略判断，只做传输与协议结构护栏。
- Token 永不出现在 stdout/stderr；异常文本经 `replace(token, "[REDACTED]")` 与单行化、截断（≤300 字符）。
- 默认流在 Windows 下尽量统一为 UTF-8；调用方自定义 `StringIO` 时不改写流属性。

## R6 — 客户端传输安全护栏（`RemoteClearLinkClient`）

### R6.1 `validate_gateway_url(url, *, allow_insecure_http=False) -> str`
- 只允许 `https://` 或 `http://`；规范化 scheme 小写、去除末尾 `/`、保留路径前缀、丢弃空查询/片段（显式出现 `?`/`#` 直接拒绝）；
- 拒绝不合法 URL：空、任何空白/控制字符、反斜杠、缺少主机名、非法端口、端口不在 1~65535、主机名包含非法字符（尖括号、引号、花括号、竖线、脱字符、反引号、百分号等）、路径含 `..` 段；
- 拒绝嵌入用户名/密码：`user:pass@host`、`user@host`、`@host`；
- **安全默认**：`host` 不在 `{"127.0.0.1", "localhost", "::1"}` 且 scheme 为 `http` 时，若 `allow_insecure_http=False`：
  抛 `ValidationError("远程网关默认要求使用 HTTPS；若在可信局域网内临时测试请显式传 --allow-insecure-http")`。

### R6.2 客户端运行参数与行为
- `RemoteClearLinkClient(base_url, token=None, *, allow_insecure_http=False, timeout=30.0, ca_bundle=None, token_id=None)`；
- HTTPS 使用 `ssl.create_default_context(cafile=ca_bundle)`（默认系统/公共 CA 校验；`ca_bundle` 不存在或不可读报 `ValidationError`，绝不降级为不校验证书）；
- 请求通过 `ProxyHandler({})` 直连并叠加 `_NoRedirectHandler`；3xx 直接抛 `RemoteRedirectError`；
- 默认超时 30s（必须 >0 有限数）；响应上限 16 MiB；
- 端点封装：
  - `healthz() -> dict`（无鉴权）
  - `whoami() -> dict`（Bearer；无 Token 本地直接 `AuthenticationError`）
  - `claim_invite(code, label="") -> dict`（本地校验 `clpair_...` 格式与标签长度/控制字符，再 `POST /pair/claim`）
  - `mcp_call(message: dict) -> Optional[dict]`（Bearer；HTTP 202/204 返回 `None`；200 返回 JSON 对象）
- 状态码映射：401 → `RemoteAuthError`（`AuthenticationError` 子类）；403 → `RemotePermissionError`（`PermissionDeniedError` 子类）；429 → `RemoteRateLimitError`；5xx/超时/连接失败/TLS 失败 → `RemoteUnavailableError`；3xx → `RemoteRedirectError`；非 2xx/2xx 异常体 → `RemoteProtocolError`/`RemoteRequestError`；全部继承 `ClearLinkError`，CLI 可统一安全展示；
- `token` 与 `token_prefix` 属性只读；`repr(client)`/`str(client)` 只展示 `base_url`、前缀占位与 timeout，永不包含明文 Token。

## R7 — 配置生成与跨网隧道助手

### R7.1 MCP 配置生成（绝不含明文 Token）
- `build_opencode_remote_config(profile_name_or_path, *, script_path=None, home=None, python_executable=None, server_name="clearlink") -> dict`
  - 输出 `{"$schema": "https://opencode.ai/config.json", "mcp": {"clearlink": {"type": "local", "command": [...], "enabled": true, "environment": {"CLEARLINK_HOME": "<home>"}}}}`
  - 别名输入 → `[python, "<repo>/scripts/run_mcp.py", "--profile", "<alias>"]`
  - 文件路径输入 → `[python, "<repo>/scripts/run_mcp.py", "--token-file", "<abs path>"]`
  - `python_executable` 缺省为当前 `sys.executable`，可显式传 `"python"`；
- `build_workbuddy_remote_config(profile_name_or_path, ...) -> dict`
  - 输出 `{"mcpServers": {"clearlink": {"command": "...", "args": [...], "env": {"CLEARLINK_HOME": "<home>"}, "cwd": "<project root>"}}}`（与现有 WorkBuddy `mcp.json` 结构一致）
  - 同样只包含 `--profile <alias>` 或 `--token-file <abs path>`；
- 两个函数都会先加载 Profile 校验存在性，但**只读取用于路径/存在性校验，不把 `token` 写入任何输出字段**；缺失 Profile 抛 `NotFoundError`；非法服务名抛 `ValidationError`。

### R7.2 隧道与局域网探测
`detect_network_hints(port=8790) -> dict`：
- 零第三方依赖、不发外网包；所有探测失败静默降级（端口参数非 1~65535 整数则 `ValidationError`）；
- 局域网 IPv4 探测：`socket.getaddrinfo(hostname)`/`gethostbyname_ex` + UDP `connect` 查询本机路由源地址（不发送数据包）；仅保留 IPv4 私有地址（排除回环、未指定、链路本地、组播、非私有地址）；
- 工具检测：`shutil.which("cloudflared")`、`shutil.which("tailscale")`；
- 返回结构：

```json
{
  "port": 8790,
  "local_url": "http://127.0.0.1:8790",
  "lan_ipv4": ["192.168.1.23"],
  "lan_urls": ["http://192.168.1.23:8790"],
  "cloudflared": {
    "available": true,
    "path": "C:\\Tools\\cloudflared.exe",
    "command": "cloudflared tunnel --url http://127.0.0.1:8790"
  },
  "tailscale": {
    "available": false,
    "path": null,
    "command": "tailscale serve --bg http://127.0.0.1:8790"
  },
  "hints": ["本机回环地址：…", "同局域网直连地址：…", "…"]
}
```

- `hints` 包含局域网直连注意（需要绑定 `0.0.0.0`，纯 HTTP 仅限可信局域网并显式 `--allow-insecure-http`，推荐 TLS / `tailscale serve`）与 `cloudflared` / `tailscale` 是否安装的提示。

## R8 — 与现有核心/审批/MCP 的兼容约束

- 网关复用既有 `ClearLinkService` 与数据库，远程 MCP 暴露的工具集合与本地一致（15 个工具，含 `clearlink_revoke_grant`、`clearlink_list_notifications`），不新增绕过审批/策略的远程专用工具；
- 审批仍由机主在本机 Web 审批台或本机 MCP 完成；远端 Token 身份映射后的本地用户只能操作原核心允许的动作；
- 批准后统一按原文 `original` 发放、默认 7 天不限次数、内容修改仍有效、通行模式与吊销联动、审计哈希链等规则完全沿用 `docs/protocol/01-approval-engine.md`；
- 远程访问撤销有两层且互不替代：
  1. `clearlink token revoke` → 立即阻断该设备的后续所有远程 API 调用（401）；
  2. Web `/grants` 吊销已签发授权 → 使尚未过期的 grant 立即失效/不可兑换（并遵循原吊销与通行模式联动规则）。
- 网关端与桥接端都不能在配置、日志或错误中输出明文 Token 或配对码。

## R9 — 接口契约、安全边界与限流契约

### R9.1 稳定契约（与实现解耦，不写入历史测试数量）
- **传输与协议契约**：非本机回环地址的明文 `http://` 在网关与客户端两侧默认拒绝；客户端强制校验证书链与主机名且不提供关闭校验选项；拒绝所有 3xx 重定向、禁用环境 HTTP 代理直连、默认 30 秒超时与 16 MiB 响应上限；网关请求体上限 1 MiB。
- **凭据与哈希契约**：网关只保存 `cltok_` Token、`clpair_` 配对码与 `clsec_` 领取凭据的 SHA-256 哈希并使用 `hmac.compare_digest` 比较；明文 Token 仅存于合作方本机 Profile 文件（目录 `0700`、文件尽力 `0600`）；生成的 MCP 配置只引用 `--profile` 或 `--token-file`，绝不含明文 Token 或配对码。
- **建联与账号边界契约**：
  - `create_invite` 与 `decide_join_request` 均禁止绑定既有 `owner` / `admin` 账号（亦禁止绑定审批人本人或高于批准权限的账号）；敲门批准角色仅允许 `member` 或 `owner`。
  - `revoke_token` 仅允许该 Token 的创建者、Token 绑定用户本人或 `admin` 执行。
  - 网关不保存明文凭据；审计、错误、日志、`/api/whoami` 与 `/portal` 页面/URL 均不回显任何明文凭据。
- **限流契约**：
  - `/pair/claim` 与 `/pair/request`：按源 IP 10 次/分钟（`--pair-rate-limit` 可调，`0` 为不限流）；
  - `/pair/status`：按源 IP 60 次/分钟；
  - 鉴权失败：按源 IP 20 次/分钟；
  - `/api/whoami`：**按 Token 60 次/分钟**；
  - `/mcp`：**按 Token 120 次/分钟**；
  - 超限统一返回 `429` 并带 `Retry-After`。
- **MCP 代理契约**：`scripts/run_mcp.py --profile/--token-file` 逐行透传 JSON-RPC 2.0；`notifications/initialized` 等通知不写 stdout；401/403 → `-32001`；网络/限流/5xx/3xx/非 JSON/响应过大 → `-32002`；stdout/stderr 永不含明文 Token。
- **HTTP 端点契约**：`GET /healthz`、`GET /api/whoami`、`POST /pair/claim`、`POST /pair/request`、`POST /pair/status`、`POST /mcp`（15 个标准 MCP 工具）、`/portal*` 与机主 `/remote` 路由均按 R4/R10 执行；具体 CLI 参数以 `src/clearlink/cli.py` 为准。

### R9.2 明确边界与待环境验证
- 自动化测试与本地回环集成覆盖端点契约、凭据脱敏、限流与吊销；**真实双机/公网/隧道（`cloudflared` / Tailscale Funnel / Tailscale Serve）/原生 TLS 端到端验收仍需按 `docs/remote-collaboration.md` 场景 A/B/C 在真实环境执行并记录证据**。
- 门户 `/portal` 与机主 `/remote` 已按 R10 实现；`/portal` 不提供审批与策略修改，所有业务动作复用同一 `ClearLinkService`。
- 不提供：OAuth2/OIDC/mTLS 身份联邦、网关集群/高可用、多租户配额计费、自动续期/刷新 Token、组织级目录同步、对公网快速隧道 SLA 保障。
- 与单机演示共用同一核心服务与规格；远程访问不改变 `docs/protocol/01-approval-engine.md` 定义的三区、审批、授权与审计语义。

## R10 — 访客门户 `/portal*` 与机主 `/remote` 路由及安全护栏

### R10.1 访客门户 `/portal*`（纯 HTML 表单、零 JavaScript、移动端优先）

门户由远程网关挂载，供**没有 MCP 客户端 / 手机浏览器 / 移动端 Agent（如 Gemini 任务模式）**直接通过浏览器完成「敲门/配对 → 资质提交 → 浏览目录与 Wiki → 批量申请 → 凭授权读取原文」：

| 路由 | 方法 | 说明 |
| --- | --- | --- |
| `/portal` | `GET` | 未登录：登录入口页（方式一「输入配对邀请码或邀请链接」表单 + 方式二「主动敲门」表单）；已登录：工作台（`?q=` 搜索、绿色区直读卡、黄色/受限区 Wiki 摘要 + 勾选批量申请表单） |
| `/portal/claim` | `POST` | 表单 `code`（`clpair_...` 或整段 `clearlink-invite://...`）、`label`（可选设备名）、`csrf_token`；兑换一次性配对码 → 建立门户会话 Cookie → 303 跳转 `/portal`；错误不泄漏配对码 |
| `/portal/knock` | `POST` | 表单 `requester_name`、`purpose` 必填，`requested_user_id`、`org` 可选，`csrf_token`；调用 `create_join_request` 创建 `join_requests` 记录；会话中仅保存待查/待领取关联（`request_id` 与领取凭据存服务端会话，**绝不出现在 HTML/URL/日志**）→ 跳转 `/portal/knock-status?request_id=...` |
| `/portal/knock-status` | `GET` | 凭会话关联查询 `check_and_claim_join_request(..., claim=False)` 状态：`PENDING` 每 6 秒自动刷新；`APPROVED` 展示「机主已同意 · 立即进入协作工作台」按钮（`POST /portal/knock-claim`）；`DENIED`/`EXPIRED`/`CLAIMED` 展示不可领取原因与返回入口 |
| `/portal/knock-claim` | `POST` | 表单 `request_id`、`csrf_token`；校验归属当前会话后调用 `check_and_claim_join_request(..., claim=True, label=...)`；成功签发 Token → 建立正式门户会话 Cookie → 303 进入 `/portal`；Token 仅存服务端会话，绝不渲染到页面/URL |
| `/portal` 工作台内表单 | `POST` | `POST /portal/request-access`：`purpose`（必填≤200）、`question`（可选≤1000）、勾选 `resource_id` 多项 → 复用 `ClearLinkService.request_access` 合并机主批量申请；`POST /portal/redeem`：`grant_id` + `csrf_token` → 复用 `fetch_grant` 凭已批准 grant 读取原文并记审计 |
| `/portal/resource` | `GET` | `?id=<resource_id>`：展示 Wiki 摘要/绿色区直读/通行模式直读/授权读取原文页面（所有内容 `html.escape` 转义） |
| `/portal/requests` | `GET` | 「我的申请与原文」：展示申请批次状态、机主审批备注、`grant_id`/状态/有效期；有效 grant 提供「读取已批准原文」按钮（POST `/portal/redeem`） |
| `/portal/logout` | `POST` | 清除门户会话 Cookie（`csrf_token` 校验）→ 返回登录入口 |

安全护栏（`src/clearlink/portal.py` 视图层 + 网关路由层共同满足）：
- 响应头 `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'`，零脚本、零外部 CDN/字体/资源；全部动态文本经 `esc()` 转义，Wiki 仅渲染白名单字段（`abstract/topics/entities/highlights/suggested_questions`），绝不输出资源原文或未知字段；
- 门户会话 Cookie 必须 `HttpOnly`、`SameSite=Lax`（或 `Strict`）、经 HTTPS 访问时 `Secure`；会话 ID 高熵随机、服务端保存待领取凭据与 Token，页面/URL/日志/错误不回显 `clpair_`、`clsec_` 或 `cltok_` 明文；
- 所有 `POST /portal/*` 强制校验 CSRF Token 与同源表单；未登录/会话失效访问受保护页面 303/401 回 `/portal`；`/portal/knock*` 与 `/portal/claim` 按源 IP 限流并复用统一错误消息防枚举；
- 所有业务动作复用既有 `ClearLinkService` 与权限/密级/通行模式/审计哈希链，不新增旁路审批；`/portal` 不提供审批或策略修改能力。

### R10.2 机主审批台 `/remote`（与 CLI `knock-*` 等价）

| 路由 | 方法 | 说明 |
| --- | --- | --- |
| `/remote` | `GET` | 仅 `owner`/`admin`；展示待审批敲门建联卡片（称呼/org/期望用户/用途/时间）、已处理建联记录折叠区、一次性邀请表单、远程 Token 管理表（仅前缀/用户/label/状态/时间）；普通成员 403 |
| `/remote/join/decide` | `POST` | 表单 `request_id`、`decision=approve|deny`、`user`（隐藏当前机主身份）、`user_id`、`role`（仅 `member`/`owner`）、`token_ttl_seconds`（604800/2592000/7776000）、`note`；调用 `decide_join_request`；303 回 `/remote?token=...#join-decided`；非法/越权拒绝且不改状态 |
| `/remote/invite` | `POST` | 表单 `target_user_id`（必填）、`display_name`、`role`（仅 member/owner）、`public_url`；调用 `create_invite`；**不走重定向**，直接 200 响应页展示一次明文配对码/邀请链接/join 命令，离开后不再展示，数据库/审计只存哈希 |
| `/remote/token/revoke` | `POST` | 表单 `token_id`、`reason`；调用 `revoke_token` 立即吊销远程 Token；303 回 `/remote?token=...#token-revoked` |
| `/` 首页与 `/api/notifications` | `GET` | 机主首页显示「远程建联待审批」提示与导航角标；`/api/notifications` 保留原字段并新增 `pending_join_count`；不输出任何凭证明文 |

机主页面护栏：固定身份（`user` 隐藏字段必须与服务器固定身份一致）、访问令牌 `?token=` 校验、POST 的 CSRF Token 与 `Origin` 同源校验；任何拒绝不得改变申请/邀请/Token 状态；动态文本全部转义防存储型 XSS；Token 吊销动作写入 `api_token_revoked` 审计。

## R11 — CLI 主动敲门建联命令族（`knock*`）

零第三方依赖，错误消息与 stdout/stderr 均不得输出明文 `claim_secret`（`clsec_...`）或完整 `token`（`cltok_...`）。所有 `knock*` 子命令参数与 `src/clearlink/cli.py` 严格一致：

| 命令 | 角色 | 关键参数与行为 |
| --- | --- | --- |
| `knock <url> --name <称呼> --purpose <协作目的>` | 请求方 | 可选 `--user` / `--org`（默认 `remote-collab`）/ `--label` / `--profile`（默认领取后 `remote-<user_id>`）/ `--wait` / `--poll-interval`（默认 `2.0` 秒）/ `--timeout`（默认 `300` 秒）/ `--allow-insecure-http` / `--ca-bundle` / `--home` / `--json`。调用 `RemoteClearLinkClient.request_join` → 把 `{url, request_id, claim_secret, profile, allow_insecure_http, ca_bundle, label, created_at}` 原子写入 `<home>/remote-profiles/.knock-<request_id>.json`（目录 `0700`、文件尽力 `0600`，绝不打印 `claim_secret`）。无 `--wait` 输出 `request_id`、`PENDING` 与 `knock-claim <request_id>` 后续命令；带 `--wait` 每隔 `--poll-interval` 调用 `check_or_claim_join(..., claim=True)`：`CLAIMED` 且有 Token → `whoami()` 验证 → `save_profile` 落盘 → 删除临时文件 → 输出安全摘要与 OpenCode/WorkBuddy 远程 MCP 配置（不含明文 Token）；`DENIED`/`EXPIRED` → 清理临时文件、友好提示、返回非 0；超时 → 保留 `.knock-*.json` 并提示稍后 `knock-claim <request_id>`、返回非 0 |
| `knock-claim <request_id>` | 请求方 | `request_id` 必须匹配 `[A-Za-z0-9_-]{1,200}`（防路径穿越）；可选 `--profile` / `--allow-insecure-http` / `--ca-bundle` / `--home` / `--json`。读取 `.knock-<request_id>.json` 后调用 `check_or_claim_join(..., claim=True)`：`PENDING`/`APPROVED` → 友好提示等待机主审批（保留临时文件）；`CLAIMED` 且有 Token → 落盘正式 Profile、删除临时文件、输出安全摘要与 OpenCode/WorkBuddy 配置；`DENIED`/`EXPIRED` → 清理临时文件并返回非 0；绝不输出明文 `claim_secret` 或完整 Token |
| `knock-list [--status PENDING|ALL|APPROVED|DENIED|CLAIMED|EXPIRED]` | 机主 | 默认 `ALL`；`--home` / `--db` / `--json`；调用 `list_join_requests`，仅输出安全视图（绝不含 `claim_secret_hash` / `claim_secret`） |
| `knock-approve <request_id> [--by alice] [--user <id>] [--role member|owner] [--clearance AMBER] [--token-ttl 2592000] [--note ...]` | 机主 | `--home` / `--db` / `--json`；调用 `decide_join_request(..., "approve")`；角色仅允许 `member`/`owner`（禁止 `admin`），Token 有效期 60 秒~365 天；与 Web `/remote` 批准等价并写审计 |
| `knock-deny <request_id> [--by alice] [--note ...]` | 机主 | `--home` / `--db` / `--json`；调用 `decide_join_request(..., "deny")`；与 Web `/remote` 拒绝等价 |

## 非目标
- 把远程网关做成完整公网 SaaS 或替代企业审批系统；
- 在客户端或 MCP 配置中保存明文 Token 之外的第二套“无鉴权远程入口”；
- 自动跟随任意重定向或自动抓取对端给出的 URL；
- 在无显式 opt-in 时允许非本机明文 HTTP。

## 变更记录
| 日期 | 标记 | 摘要 |
| --- | --- | --- |
| 2026-12-26 | ADDED | 初始 v1 规格：跨网架构与威胁模型、邀请 URI/配对与 Token 哈希存储、四端点 HTTP 契约与限流、MCP stdio↔HTTPS 代理错误码表、客户端传输护栏、配置与隧道助手、R2 验证证据与待集成边界 |
| 2026-12-26 | ADDED | P4：补全 `join_requests` 数据表与状态机、`POST /pair/request` / `POST /pair/status` 端点、访客 `/portal*` 与机主 `/remote` 路由及安全护栏、CLI `knock`/`knock-claim`/`knock-list`/`knock-approve`/`knock-deny` 主动敲门命令族规格 |
| 2026-12-29 | CHANGED | 修正过时“实现中”状态为已实现；R9 清理写死的历史测试数量，收敛为接口契约、安全边界与限流契约（`/api/whoami` 60/min、`/mcp` 120/min 按 Token 限流；`create_invite`/`decide_join_request` 禁止绑定既有 `owner`/`admin`；`revoke_token` 仅创建者/本人/admin） | 消除规格-源码漂移（Phase 4.9 T49-4） |
