# Spec — 三区分类、Wiki 摘要与批量审批引擎（v1）

## 元信息
- 状态：active
- 关联 Phase：1 / 2
- 最近更新：2026-12-25

> **2026-12-25 规则更新（现行，优先级高于下文旧表述）**
> 1. **审批通过即原文**：AMBER（及红色区机主人工审批模式）条目经 `decide_batch` 批准后，统一按 `original` 原文发放（`approved_mode` 仍校验枚举合法性但不再用于降级/升级）；`release.build_release` 保留 summary/excerpt/redacted/original 四种形态供库调用。
> 2. **授权期限（机主自选）与次数**：grant 默认 `grant_ttl_seconds = 604800`（7 天），机主可在审批时按批次或单项自定义有效期（预设 1/3/7/14/30 天，合法范围 60 秒~90 天），`uses_left = -1` 表示不限次数；`GRANT_USED` 仅兼容旧数据；每次兑换递增 `redeem_count` 并记录 `last_redeemed_at`。
> 3. **内容修改不失效 & 分区绑定 & 手动吊销**：`fetch_grant` 不因资源 `content_hash` 变化而撤销 grant，返回最新资源内容；仅资源不存在、归属变化、原始分区变化（grant 绑定签发时 `zone`）、红色区策略切换、过期或**机主手动吊销（单条/多选批量/一键全部有效授权）**时失效。
> 4. **机主访问策略（通行模式）**：每个机主可选 `amber_mode ∈ {approval, passthrough}`、`red_mode ∈ {company, manual, passthrough}`；`passthrough` 下合作方可直接 `read_resource` 读取原文（写审计 `resource_read_passthrough`），`request_access` 返回 `PASSTHROUGH` 非审批项；RED `manual` 走与 AMBER 相同的批量申请/审批/原文 grant 流程；RED `company` 保持本地阻断。策略保存在 `access_policies` 表，切换写审计 `access_policy_updated`。
> 5. **申请通知触达 & 虚拟分区映射**：`request_access` 创建待审批请求后自动写入 `notifications` 表并触发非阻塞通知触达（Web 审批台实时轮询 `/api/notifications` + 顶部未读横幅 + 可选桌面通知/Webhook）；支持不移动原文件的虚拟分区映射 `.clearlink/zones.yaml`（`src/clearlink/zones.py` + `scripts/load_zones.py`，Fail-Closed 强制未命中为 `UNCLASSIFIED`）与机主预分级纯 Skill `skills/clearlink-classify/`。
> 6. **吊销优先于通行模式（Deny-Overrides-Passthrough）与一键吊销自动关闭通行模式**：单资源上由机主手动吊销的 grant 优先于 `passthrough` 通行模式——即使通行模式仍开启，`read_resource` 也拒绝该资源直读并写审计 `resource_read_denied`（`reason=revoked_blocks_passthrough`），`search_catalog` / `get_wiki` 同步返回 `access=approval_required` 与 `revoked_blocks_passthrough=true`，`request_access` 重新进入机主审批队列；仅当机主在吊销之后再次显式保存/开启通行模式（`policy.updated_at` 严格晚于最新手动吊销时间）或存在更新的有效 ACTIVE grant 时才恢复放行。`revoke_all_active=true` 默认在同一事务内自动关闭机主已开启的黄色区通行模式（回落 `approval`）与红色区通行模式（回落 `company`）并写入 `access_policy_updated`（`trigger=revoke_grants_auto_disable_passthrough`）；单条/多选吊销保留通行模式时返回 `active_passthrough_zones` 与 `warning` 提示。

## 目的
定义 ClearLink MVP 的领域模型、安全不变量、服务 API 与 MCP 工具契约，核心是黄色区（AMBER）的「Wiki 摘要先行 + 批量申请 + 机主一次性审批 + 哈希绑定授权」机制。实现必须零第三方依赖（Python 标准库），可选适配 Presidio/OPA 等。

## 核心概念

### R1 — 三级数据分区
- **GREEN（绿色自由区）**：任何已注册成员均可直接通过 `read_resource` 读取；无需审批。
- **AMBER（黄色机主审批区）**：
  - 仅 Wiki 摘要对成员可见；
  - 读取正文/摘要/脱敏件必须经机主本人审批；
  - 机主需先发布 Wiki 摘要（`wiki_version >= 1`）才能接受申请；
  - 审批通过后按原文发放 grant：默认一周内有效、不限次数、绑定接收方（内容修改不失效）。
- **RED（红色企业审批区）**：
  - 不进入普通目录（`search_catalog` 不返回）；
  - `request_access` 逐项返回 `BLOCKED_RED`，提示需走公司审批系统；
  - `read_resource` 直接拒绝，任何本地角色都不能放行（包括机主本人，占位语义）。
- 约束：zone 值不区分大小写，规范化为 `GREEN|AMBER|RED`；未知值报验证错误。
- 验证：`tests/test_core_zones.py`、`tests/test_core_approval.py`。

### R2 — 用户与权限
- 用户字段：`id`、`display_name`、`role`（`owner` / `member` / `admin`）、`org`、`clearance`（`GREEN|AMBER|RED`，默认 `AMBER`）。
- 只有资源 `owner_id == 当前用户` 且 `role in {owner, admin}` 才能：
  - `list_approvals`、`decide_batch`（审批自己作为 owner 的请求）、`publish_wiki`（自己资源）、`audit_tail`。
- 请求方不能审批自己的申请，即使是 owner 也不行（除非他同时是目标资源的机主且是该请求的 owner；禁止批准自己发起的请求：`requester_id != owner_id` 必须成立；若资源 owner 给自己申请 AMBER，直接 `OWNER_FREE` 不进入审批）。
- 用户 clearance 低于 AMBER 时，AMBER 申请项标记 `BLOCKED_CLEARANCE`；GREEN 仍需 clearance ≥ GREEN（所有）。
- 验证：`tests/test_core_approval.py`。

### R3 — 资源、标签与内容哈希
- 资源字段：`id`、`title`、`zone`、`owner_id`、`content`（文本）、`media_type`、`category`、`content_hash`（sha256 hex，服务端计算）、`wiki`（JSON，见 R4）、`wiki_version`（int，初始 0）、`allowed_purposes`（JSON list 或 null）、`created_at`、`updated_at`。
- `content_hash = sha256(content.encode("utf-8")).hexdigest()`；任何内容变更必须更新 hash 与 `updated_at`。
- 资源 owner 必须存在且为合法用户；zone 必须合法。
- 验证：`tests/test_core_zones.py`。

### R4 — Wiki 摘要（AMBER 核心）
- Wiki JSON 结构（全部字段限制长度，防滥用）：
  ```json
  {
    "abstract": "60~800 字概述，不得包含敏感值",
    "topics": ["主题1", "主题2"],
    "entities": ["涉及部门/系统/项目（不含自然人敏感信息）"],
    "highlights": ["可公开的要点"],
    "suggested_questions": ["这个文件能回答什么问题"],
    "generated_by": "owner-agent 或 manual",
    "wiki_version": 1,
    "updated_at": "ISO8601",
    "updated_by": "alice"
  }
  ```
  必填：`abstract`（10~800 字符，去空白后）；`topics`（0~12 项，每项 ≤60 字符）；`entities`（0~20 项，≤80）；`highlights`（0~10 项，≤300）；`suggested_questions`（0~8 项，≤200）。总文本 ≤4000 字符。
- `publish_wiki(resource_id, payload)`：
  - 仅资源 owner 可调用；
  - 资源必须为 AMBER（GREEN 可选不接受；RED 拒绝）；
  - 运行 DLP 检测 Wiki 全部文本，若命中任何敏感类型（如 api_key/private_key/id_card/bank_card/phone/email 等）→ 拒绝发布并报错（错误信息只列类型，不返回值）；
  - 成功后 `wiki_version += 1`，写入 `updated_at`/`updated_by`，审计 `wiki_published`（只记 version/topics 数量，不记全文）。
- 读取：`get_wiki(resource_id)` 返回 Wiki + `zone/title/owner_id/wiki_version`；GREEN 返回元数据（无 Wiki 也可）；RED 返回最小元数据 + `company_approval_required`，不含正文。
- **不泄露测试**：Wiki 文本中不得出现种子资源的敏感值（API key、身份证、手机号、邮箱、银行卡）；发布含这些值的 Wiki 必须报错。
- 验证：`tests/test_core_wiki.py`。

### R5 — 批量申请 `request_access`
- 入参：
  ```json
  {
    "purpose": "联合风险评估（3~200 字符，必填）",
    "question": "希望了解什么（≤1000 字符，可选）",
    "items": [
      {"resource_id": "amber-q3-budget", "requested_mode": "redacted", "reason": "需要预算科目用于评估"}
    ]
  }
  ```
- 校验：purpose 非空（去空白后 3~200）；items 非空、≤20 项；不重复 resource_id；requested_mode ∈ {`summary`,`excerpt`,`redacted`,`original`}；reason ≤300；未知资源 → 验证/NotFound 错误（逐项错误还是整体？**整体拒绝未知资源**，不创建任何请求）。
- 逐项处理：
  - GREEN → 返回项 `status: "FREE"`、`message: "绿色区，可直接调用 clearlink_read_resource"`，不创建审批项；
  - AMBER:
    - 若 requester 是资源 owner → 项状态 `OWNER_FREE`（提示直接读取），不创建审批项；
    - 若 requester.clearance 排名 < AMBER → `BLOCKED_CLEARANCE`，不创建；
    - 若 `allowed_purposes` 非空且 purpose 不在其中 → `DENIED_PURPOSE`，不创建；
    - 若资源 `wiki_version < 1` 或 Wiki 缺失 → `BLOCKED_WIKI_MISSING`，提示机主先发布 Wiki；
    - 否则进入待审批，按 `owner_id` 分组，每组创建一个 `approval_request`（同组多个资源进入同一个批次 = **一次审批**）。
  - RED → 项状态 `BLOCKED_RED`、`company_approval_required: true`，不创建。
- 返回：
  ```json
  {
    "requests": [
      {"request_id": "req_x", "owner_id": "alice", "status": "PENDING",
       "items": [{"item_id": "itm_x", "resource_id": "...", "resource_title": "...", "requested_mode": "redacted", "status": "PENDING"}]}
    ],
    "non_approval_items": [{"resource_id": "...", "status": "FREE|OWNER_FREE|BLOCKED_*|DENIED_PURPOSE", "message": "..."}]
  }
  ```
- 请求有效期默认 24 小时（`request_ttl_seconds=86400`，可由 service 构造参数覆盖，便于测试）。
- 审计：`access_requested`（request_id/owner/purpose/item 数量/资源 id+mode 列表；不含原文）。
- 验证：`tests/test_core_approval.py`。

### R6 — 查询与机主审批
- `check_request(request_id)`：requester 或 owner 可查；过期则先惰性置为 `EXPIRED`（未决 items 置 `EXPIRED`）；返回请求状态 + 每项状态/approved_mode/grant_id（不返回原文）。
- `list_approvals(status="PENDING")`：仅 owner；返回 `owner_id == 当前用户` 的请求（默认仅 `PENDING`；也可 `ALL`），每项包含 Wiki 快照/资源标题/hash/requested_mode/reason/requester/request purpose/question/expires_at。惰性处理过期请求。
- `decide_batch(request_id, decisions, note="")`：
  - 仅该请求的 `owner_id` 且 role owner/admin；requester 不能审批；
  - 请求必须为 `PENDING`（或仍有待决项）；已过期则置 EXPIRED 并报错；
  - decisions 必须覆盖**全部 PENDING items**，禁止未知/重复 item；`decision ∈ {approve, deny}`；
  - approve 时 `approved_mode` 仅做枚举合法性校验；批准后统一按 `original` 原文发放（2026-12-25 规则更新）；
  - 若审批时资源当前 hash ≠ 申请时快照 hash → 该项置 `STALE`（视作拒绝，提示重新申请），不发放 grant；
  - deny 项置 `DENIED`；approve 成功项置 `APPROVED` 并创建 grant（默认 `grant_ttl_seconds=604800`（7 天）、`uses_left=-1`（不限次数）、绑定 recipient/owner/resource/mode，保留 content_hash 供审计）；
  - 请求最终状态：全部 PENDING items 均 APPROVED → `APPROVED`；有批准有拒绝/失效 → `PARTIAL`；全拒绝/失效 → `DENIED`；`decided_at` 写入；
  - 审计：`batch_decided`（每项 item_id/decision/approved_mode/status）、`grant_issued`（grant_id/resource_id/mode/recipient/expires_at；不含原文）。
- 验证：`tests/test_core_approval.py`。

### R7 — 授权与受控释放
- **归属/分区绑定（安全加固）**：`decide_batch` 批准前校验 `res.owner_id == req.owner_id == 当前审批人`，转移归属后旧申请置 `STALE`（`resource_owner_changed`）不发放 grant；`fetch_grant` 校验 `res.owner_id == grant.owner_id`，不匹配置 `REVOKED` 并抛 `STALE_RESOURCE`（审计 `grant_revoked_owner_changed`）；`release.build_release` 对 `zone == RED` 直接抛 `CompanyApprovalRequiredError`。
- `grant` 字段：`id`、`request_id`、`item_id`、`resource_id`、`recipient_id`、`owner_id`、`mode`、`content_hash`、`issued_at`、`expires_at`、`uses_left`、`status`（`ACTIVE|USED|EXPIRED|REVOKED`）、`policy_version`、`approval_note`。
- `fetch_grant(grant_id)`：
  - 仅 `grant.recipient_id` 可兑换；其他人（含 owner）不得兑换（owner 可直接读自己资源）；
  - 状态必须 ACTIVE；过期 → 置 EXPIRED 并报错；`uses_left == 0`（旧数据）→ 置 USED 并报错；`uses_left == -1` 表示不限次数；
  - 资源不存在、归属变化、分区变化或红色区策略切换 → 置 REVOKED 并报错；资源内容变化不撤销 grant，按最新内容释放；
  - 每次兑换：不限次数授权保持 `uses_left=-1` 且 ACTIVE（旧一次性数据递减）；审计 `grant_redeemed`（含 uses_left_after/unlimited 等；不含原文/敏感值）；
  - 返回：`{grant_id, resource_id, zone, mode, content, manifest, uses_left, unlimited}`；当前审批流程 `mode` 恒为 `original`。
- `read_resource(resource_id)`：
  - GREEN：直接返回 `{resource_id, zone:"GREEN", content, manifest}`，审计 `resource_read`；
  - AMBER：若当前用户是资源 owner → 返回原文（owner 自有数据，审计 `resource_read_owner`）；否则报 `APPROVAL_REQUIRED`（提示先读 Wiki 并 `request_access`）；
  - RED：默认 `company` 模式报 `COMPANY_APPROVAL_REQUIRED`；若机主设置 `manual` 则报 `APPROVAL_REQUIRED`（走批量审批+原文 grant）；`passthrough` 模式直接返回原文并审计 `resource_read_passthrough`。
- **四种释放形态**（`release.build_release`）：
  - `summary`：基于 Wiki 的受控摘要（abstract + highlights；若 Wiki 缺失则用截断 + DLP 后的首 200 字）；`release.manifest.summary_source = "wiki_v<N>"` 或 `"extractive"`；
  - `excerpt`：取原文前 600 字符（可配置），经 DLP 脱敏；
  - `redacted`：全文经 DLP 脱敏，返回脱敏全文；
  - `original`：原文（仅当机主显式批准该形态时可能获得）。
  - 所有非 original 形态都必须经过 DLP 清洗；manifest 记录 `{grant_id, resource_id, mode, content_hash(原始), release_hash(输出内容 sha256), dlp_findings:{type:count}, generated_at, no_forward:true}`。
- 验证：`tests/test_core_release.py`、`tests/test_core_approval.py`。

### R8 — DLP 内置检测（零依赖）
- `dlp.detect(text) -> list[Finding]`：Finding 至少包含 `type/start/end`（不要求原文值；不得在审计/错误中泄露值）。内置类型：
  - `api_key`：`sk-...`、`oc_sk_...`、`AKIA[0-9A-Z]{16}`、`ghp_...`、`Bearer ...`、`api_key=...` 等；
  - `private_key`：`-----BEGIN ... PRIVATE KEY-----` 块标记；
  - `id_card`：中国大陆 18 位身份证（地区码/出生日期/校验位校验；至少支持 `11010519491231002X` 样例）；
  - `phone`：中国大陆手机号 `1[3-9]\d{9}`（可带 +86/分隔）；
  - `email`：标准邮箱；
  - `bank_card`：16~19 位数字且通过 Luhn（可带空格/连字符）；
  - `ipv4`（可选）；
- `dlp.redact(text) -> (redacted_text, findings)`：替换为 `[REDACTED:<TYPE>]`；重复出现可编号 `[REDACTED:<TYPE>_1]`（固定实现即可）；保证输出不再命中同类型（回归测试）。
- 可选适配：`CLEARLINK_DLP_ENGINE=presidio` 且 `presidio_analyzer` 可用时，额外调用 Presidio 合并 findings；不可用时静默降级到内置规则。
- 中文/全角/零宽归一化：至少对检测文本做全角数字/常见零宽字符归一化；不改变返回正文的原始字符（脱敏时按原位置替换）。
- 验证：`tests/test_dlp.py`（由 DLP 工作流负责扩展）。

### R9 — 审计哈希链
- 表 `audit_events(seq INTEGER PRIMARY KEY AUTOINCREMENT, id, ts, actor_id, action, target_type, target_id, detail_json, prev_hash, event_hash)`；
- `event_hash = sha256((prev_hash + "|" + canonical_json({ts, actor_id, action, target_type, target_id, detail})) .encode("utf-8")).hexdigest()`；首条 `prev_hash = "GENESIS"`；
- `store.verify_audit_chain()` 返回 `{"valid": bool, "count": int, "broken_at": seq|None}`；检测 `prev_hash` 断链、`event_hash` 不匹配、detail 被改。
- **DB 外 HMAC 锚点（安全加固）**：每次事务提交后，在 `<db_path>.audit_anchor.json` 写入 `{count, head_hash, hmac}`，HMAC 密钥来自环境变量 `CLEARLINK_AUDIT_KEY` 或 `<db_path>.audit_key`（0600，不进 Git/DB）；`verify_audit_chain()` 额外校验锚点签名、count 与 head_hash，能检测尾部删除、整表清空、锚点篡改/缺失（缺陷 4 回归：`reason` 为 `anchor_mismatch` / `anchor_signature_invalid` / `anchor_missing`）。残余边界：能同时删除 DB 与旁路密钥/锚点、或从空库重建的攻击者需靠外部 WORM/透明日志，本地 demo 不覆盖。
- 审计 detail 禁止包含：原文正文、API key、PII 值、Wiki 全文。只允许 id、标题、类型、计数、哈希、策略版本、模式。
- 关键动作至少覆盖：`user_seeded`、`resource_seeded`、`wiki_published`、`catalog_searched`（可选）、`wiki_viewed`、`access_requested`、`batch_decided`、`grant_issued`、`grant_redeemed`、`resource_read`、`resource_read_denied`、`company_approval_required`。
- 验证：`tests/test_core_audit.py`。

### R10 — 服务/MCP 工具映射（Phase 2 实现）
MCP 工具名与参数（返回统一为 JSON 文本内容；错误 `isError=true`）：
- `clearlink_whoami()`
- `clearlink_search_catalog({query?: string, zone?: "GREEN"|"AMBER"})`
- `clearlink_get_wiki({resource_id: string})`
- `clearlink_read_resource({resource_id: string})`
- `clearlink_request_access({purpose: string, question?: string, items: [{resource_id, requested_mode, reason?}]})`
- `clearlink_check_request({request_id: string})`
- `clearlink_list_approvals({status?: "PENDING"|"ALL"})` — owner
- `clearlink_decide_batch({request_id: string, note?: string, decisions: [{item_id, decision: "approve"|"deny", approved_mode?: string, note?: string}]})` — owner
- `clearlink_fetch_grant({grant_id: string})` — recipient
- `clearlink_publish_wiki({resource_id: string, abstract: string, topics?: string[], entities?: string[], highlights?: string[], suggested_questions?: string[], generated_by?: string})` — owner
- `clearlink_draft_wiki({resource_id: string})` — owner；生成确定性、经 DLP 清洗的 Wiki 草稿（不发布）
- `clearlink_audit_tail({limit?: integer})` — owner
- `clearlink_list_grants({status?: string, scope?: "issued"|"received"})` — 当前用户相关授权（自动惰性刷新过期状态）
- `clearlink_revoke_grant({grant_id?: string, grant_ids?: string[], revoke_all_active?: boolean, reason?: string})` — owner；单条/多选批量/一键吊销本人全部有效授权
- `clearlink_list_notifications({unread_only?: boolean, limit?: integer, mark_read?: boolean})` — 查看或标已读审批通知

### R11 — 本地 Web 审批台安全与交互（安全加固）
- 审批身份固定为服务端启动参数 `--user/default_user`；任何 `?user=` 或表单 `user` 与启动身份不一致的请求一律 403（`PERMISSION_DENIED`），不接受客户端切换身份。
- 所有页面、`/api/notifications` 与 POST（`/decide`、`/policy`、`/grants/revoke`、`/notifications/read`）需要随机 `access_token`（启动时打印在 URL `?token=...`；GET 验证后下发 `HttpOnly; SameSite=Strict` Cookie）；`/healthz` 公开。
- 所有 POST 表单需与服务端一致的随机 `csrf_token`（`hmac.compare_digest`）与同源 `Origin`/`Referer` 校验（允许无跨站 Referer 的 `Origin: null`），否则 403。
- 审批台提供 5 视图：`/` 待审批（默认全选 `approve` + 鼠标划过高亮审阅追踪 + 授权有效期选择 + 实时新申请通知横幅与桌面通知）、`/grants` 已发授权（单条/多选批量/一键全部吊销）、`/history` 审批历史、`/catalog` 数据目录、`/audit` 审计日志。
- 页面所有动态文本 `html.escape`；默认仅监听 `127.0.0.1`；CSP 为每响应随机 nonce（`default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-<nonce>'; connect-src 'self'; form-action 'self'; base-uri 'none'`）。仅本地 demo，无生产登录会话；本地同用户进程仍可读附件文件，部署时需账号隔离/反向代理鉴权。

### 非目标
- 真实企业审批系统对接、OIDC/SPIFFE/OPA 服务部署（仅接口/文档预留）。
- 图片/音视频/压缩包/DOCX 复杂改写（Phase 2 可选 `ingest.py` 做 docx 文本抽取；未知格式拒绝）。
- 多租户计费、UI 美化、LLM 自动放行。

## 变更记录
| 日期 | 标记 | 摘要 |
| --- | --- | --- |
| 2026-12-23 | ADDED | 初始版本：三区、Wiki、批量审批、grant、DLP、审计、MCP 契约 |
| 2026-12-23 | CHANGED | 独立审查修复：DLP 重叠合并+分隔符变体、DB 外 HMAC 审计锚点、owner 绑定、publish_wiki 角色校验、Web 固定身份+访问令牌+CSRF；新增 R11 |
| 2026-12-25 | CHANGED | 审批有效期自选、单条/批量/一键吊销、grant 原始分区绑定、申请通知触达、Web `/grants`&`/history`&鼠标划过高亮、虚拟分区映射 `.clearlink/zones.yaml` 与 `clearlink-classify` 纯 Skill |
