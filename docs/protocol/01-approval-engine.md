# Spec — 三区分类、Wiki 摘要与批量审批引擎（v1.1）

## 元信息
- 版本：v1.1
- 状态：active（已实现，与 v1.0.x 源码行为对齐）
- 关联 Phase：Phase 1 / Phase 2 / Phase 4（现行审批规则与安全加固收口）
- 最近更新：2026-12-29
- 关联代码：`src/clearlink/models.py`、`store.py`、`release.py`、`service.py`、`dlp.py`、`wiki.py`、`mcp_server.py`、`web.py`、`notify.py`、`zones.py`
- 关联测试：`tests/test_core_*.py`、`tests/test_grant_lifecycle.py`、`tests/test_access_policy.py`、`tests/test_policy_ui.py`、`tests/test_security_*.py`、`tests/test_dlp*.py`、`tests/test_zones.py`、`tests/test_mcp_server.py`、`tests/test_web_*.py`

## 现行规则总览（单一真相源）

> 本节与 R1 / R5 / R6 / R7 完全一致，任何旧版表述以本节为准。

1. **当前审批通过即原文**：在 v1.0 / v1.0.x 中，AMBER（以及 RED 机主人工审批 `manual` 模式）条目经 `decide_batch` 批准后，统一按 `original` 原文发放。请求与决策里的 `approved_mode` 仍做枚举合法性校验，但不再用于降级或升级。`release.py` 的 `build_release` 保留 `summary` / `excerpt` / `redacted` / `original` 四种形态，仅用于库调用与 v1.1 / v1.2 分级释放规划的回归测试，不是当前审批流程的默认输出。
2. **授权期限、次数与内容更新**：grant 默认 `grant_ttl_seconds = 604800`（7 天）；机主可在审批时通过 `grant_ttl_seconds` 为整批或单项自定义有效期（预设 1 / 3 / 7 / 14 / 30 天，API 合法范围 60 秒~90 天）；新签发 grant 的 `uses_left = -1` 表示不限次数。`fetch_grant` 不因资源内容 `content_hash` 变化而撤销 grant，按最新内容释放；仅资源不存在、归属变化、原始分区变化（grant 绑定签发时的 `zone`）、RED 策略切换、过期或机主手动吊销时失效。
3. **RED 密级强校验与默认占位**：每个机主可配置 `amber_mode ∈ {approval, passthrough}`、`red_mode ∈ {company, manual, passthrough}`。默认 `red_mode = company` 为**本地阻断占位**，不含任何真实企业审批系统对接；在 `manual` / `passthrough` 模式下，**非机主用户必须具备 `clearance == RED`** 才能申请、通行直读或凭 grant 兑换 RED 资源（机主本人读取自有 RED 资源除外）。
4. **吊销优先于通行模式（Deny-Overrides-Passthrough）**：单资源上由机主手动吊销的 grant 优先于 `passthrough`。即使通行模式仍开启，`read_resource` 也拒绝该资源直读并写审计 `resource_read_denied`（`reason=revoked_blocks_passthrough`）；`search_catalog` / `get_wiki` 同步返回 `access=approval_required` 与 `revoked_blocks_passthrough=true`；`request_access` 重新进入审批队列。仅当机主在吊销之后再次显式保存/开启通行模式（`policy.updated_at` 严格晚于最新手动吊销时间）或存在更新的有效 ACTIVE grant 时才恢复放行。`revoke_all_active=true` 默认在同一事务内自动关闭已开启的 AMBER 通行模式（回落 `approval`）与 RED 通行模式（回落 `company`），并写入 `access_policy_updated`（`trigger=revoke_grants_auto_disable_passthrough`）；单条/多选吊销默认保留通行模式，返回 `active_passthrough_zones` 与 `warning` 提示，MCP 工具可传 `disable_passthrough=true` 同步关闭。
5. **申请通知与虚拟分区**：`request_access` 创建待审批请求后写入 `notifications` 表并触发非阻塞通知触达（Web 审批台轮询 `/api/notifications`、顶部未读横幅、可选桌面通知 / Webhook）；支持不移动原文件的虚拟分区映射 `.clearlink/zones.yaml`（`src/clearlink/zones.py` + `scripts/load_zones.py`，Fail-Closed 强制未命中为 `UNCLASSIFIED`）与机主预分级纯 Skill `skills/clearlink-classify/`。
6. **审批不可绕过**：审批与策略修改只在机主侧（Web 审批台或机主本地 MCP）执行；远程 Token、`/portal` 访客与请求方不能审批自己的申请。

## 目的
定义 ClearLink 的核心领域模型、安全不变量、服务 API 与 MCP 工具契约，核心是黄色区（AMBER）的「Wiki 摘要先行 + 批量申请 + 机主一次性审批 + 哈希绑定授权」机制。实现必须零第三方依赖（Python 标准库），可选适配 Presidio/OPA 等。

## 核心概念

### R1 — 三级数据分区
- **GREEN（绿色自由区）**：任何已注册成员均可直接通过 `read_resource` 读取；无需审批。
- **AMBER（黄色机主审批区）**：
  - 仅 Wiki 摘要对成员可见；
  - 读取正文/摘要/脱敏件必须经机主本人审批；
  - 机主需先发布 Wiki 摘要（`wiki_version >= 1`）才能接受申请；
  - 审批通过后按原文 `original` 发放 grant：默认一周内有效、不限次数、绑定接收方与原始分区（内容修改不失效）。
  - 机主可开启 `passthrough` 通行模式，使合作方在 clearance ≥ AMBER 时直接 `read_resource`（写审计 `resource_read_passthrough`，仍受吊销优先与 Deny-Overrides-Passthrough 约束）。
- **RED（红色企业审批区）**：
  - 默认 `red_mode = company`：不进入普通目录（`search_catalog` 不返回）；`request_access` 逐项返回 `BLOCKED_RED` 并提示需走公司审批系统；`read_resource` 返回 `COMPANY_APPROVAL_REQUIRED`。**该模式为本地占位，不包含真实企业审批系统对接**。
  - 机主可切换 `red_mode = manual`（机主人工审批：走与 AMBER 相同的批量申请/审批/原文 grant 流程；人工模式下不强制 Wiki，RED 资源仅在策略允许时进入目录）或 `passthrough`（通行模式直读原文）。默认 `company` 模式下不释放；`manual` / `passthrough` 模式下**非机主必须 `clearance == RED`**，否则拒绝（`BLOCKED_CLEARANCE` / `InsufficientClearanceError`）。
  - 本地任何非授权角色都不能绕过密级与机主策略放行；`release.build_release` 对 RED 仅在 `allow_red=True` 且由已审批 grant 调用时允许释放。
- 约束：zone 值不区分大小写，规范化为 `GREEN|AMBER|RED`；未知值报验证错误。
- 验证：`tests/test_core_zones.py`、`tests/test_core_approval.py`、`tests/test_core_hardening.py`、`tests/test_access_policy.py`。

### R2 — 用户与权限
- 用户字段：`id`、`display_name`、`role`（`owner` / `member` / `admin`）、`org`、`clearance`（`GREEN|AMBER|RED`，默认 `AMBER`）。
- 只有资源 `owner_id == 当前用户` 且 `role in {owner, admin}` 才能：
  - `list_approvals`、`decide_batch`（审批自己作为 owner 的请求）、`publish_wiki`（自己资源）、`audit_tail`、`revoke_grant`（本人签发授权）。
- 请求方不能审批自己的申请，即使是 owner 也不行（禁止批准自己发起的请求：`requester_id != owner_id` 必须成立；若资源 owner 给自己申请 AMBER，直接 `OWNER_FREE` 不进入审批）。
- clearance 门槛：GREEN 需 clearance ≥ GREEN；AMBER 需 clearance ≥ AMBER（通行模式同样要求 clearance ≥ AMBER）；RED 在 `manual` / `passthrough` 模式下要求非机主 `clearance == RED`（高于或低于均不放行）；不足时 AMBER 项标记 `BLOCKED_CLEARANCE`。
- admin 可查看与审计全局，但不跨机主直接释放资源，也不得审批不属于自己的审批批次。
- 验证：`tests/test_core_approval.py`、`tests/test_core_hardening.py`。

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
  - 资源必须为 AMBER（GREEN 不接受；RED 拒绝）；
  - 运行 DLP 检测 Wiki 全部文本，若命中任何敏感类型（如 api_key/private_key/id_card/bank_card/phone/email/ipv4 等）→ 拒绝发布并报错（错误信息只列类型，不返回值）；
  - 成功后 `wiki_version += 1`，审计 `wiki_published`（只记 version/topics 数量，不记全文）。
- 读取：`get_wiki(resource_id)` 返回 Wiki + `zone/title/owner_id/wiki_version`；GREEN 返回元数据（无 Wiki 也可）；RED 在 `company` 模式返回最小元数据 + `company_approval_required`，不含正文。
- **不泄露测试**：Wiki 文本中不得出现种子资源的敏感值（API key、身份证、手机号、邮箱、银行卡）；发布含这些值的 Wiki 必须报错。
- 验证：`tests/test_core_wiki.py`、`tests/test_wiki_draft.py`。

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
- 校验：purpose 非空（去空白后 3~200）；items 非空、≤20 项；不重复 resource_id；requested_mode ∈ {`summary`,`excerpt`,`redacted`,`original`}；reason ≤300；未知资源整体拒绝，不创建任何请求。
- 逐项处理：
  - GREEN → 返回项 `status: "FREE"`、`message: "绿色区，可直接调用 clearlink_read_resource"`，不创建审批项；
  - AMBER:
    - 若 requester 是资源 owner → 项状态 `OWNER_FREE`（提示直接读取），不创建审批项；
    - 若 requester.clearance 排名 < AMBER → `BLOCKED_CLEARANCE`，不创建；
    - 若机主开启 `amber_mode = passthrough` 且未被吊销阻断 → 返回 `PASSTHROUGH` 非审批项（提示可直接读取）；
    - 若 `allowed_purposes` 非空且 purpose 不在其中 → `DENIED_PURPOSE`，不创建；
    - 若资源 `wiki_version < 1` 或 Wiki 缺失 → `BLOCKED_WIKI_MISSING`，提示机主先发布 Wiki；
    - 否则进入待审批，按 `owner_id` 分组，每组创建一个 `approval_request`（同组多个资源进入同一个批次 = **一次审批**）。
  - RED：
    - `red_mode = company` → 项状态 `BLOCKED_RED`、`company_approval_required: true`，不创建；
    - `red_mode = manual`：非机主必须 `clearance == RED`，否则 `BLOCKED_CLEARANCE`；满足则按 `owner_id` 进入批量审批（不强制 Wiki）；
    - `red_mode = passthrough`：非机主必须 `clearance == RED`，否则返回 `PASSTHROUGH` 前先被密级校验阻断；满足且未被吊销阻断时返回 `PASSTHROUGH` 非审批项。
- 返回：
  ```json
  {
    "requests": [
      {"request_id": "req_x", "owner_id": "alice", "status": "PENDING",
       "items": [{"item_id": "itm_x", "resource_id": "...", "resource_title": "...", "requested_mode": "redacted", "status": "PENDING"}]}
    ],
    "non_approval_items": [{"resource_id": "...", "status": "FREE|OWNER_FREE|PASSTHROUGH|BLOCKED_*|DENIED_PURPOSE", "message": "..."}]
  }
  ```
- 请求有效期默认 24 小时（`request_ttl_seconds=86400`，可由 service 构造参数覆盖，便于测试）。
- 审计：`access_requested`（request_id/owner/purpose/item 数量/资源 id+mode 列表；不含原文）；创建成功后同事务写入 `notifications` 并触发非阻塞通知。
- 验证：`tests/test_core_approval.py`、`tests/test_core_hardening.py`、`tests/test_grant_lifecycle.py`。

### R6 — 查询与机主审批
- `check_request(request_id)`：requester、owner 或 admin 可查；过期则先惰性置为 `EXPIRED`（未决 items 置 `EXPIRED`）；返回请求状态 + 每项状态/approved_mode/grant_id（不返回原文）。
- `list_approvals(status="PENDING")`：仅 owner；返回 `owner_id == 当前用户` 的请求（默认仅 `PENDING`；也可 `ALL`），每项包含 Wiki 快照/资源标题/hash/requested_mode/reason/requester/request purpose/question/expires_at。惰性处理过期请求。
- `decide_batch(request_id, decisions, note="", grant_ttl_seconds=None)`：
  - 仅该请求的 `owner_id` 且 role owner/admin；requester 不能审批；
  - 请求必须为 `PENDING`（或仍有待决项）；已过期则置 EXPIRED 并报错；
  - decisions 必须覆盖**全部 PENDING items**，禁止未知/重复 item；`decision ∈ {approve, deny}`；
  - approve 时 `approved_mode` 仅做枚举合法性校验；批准后统一按 `original` 原文发放；
  - 有效期：单项 `decisions[].grant_ttl_seconds` 优先于批次级 `grant_ttl_seconds`，均缺省时用服务配置默认 604800 秒（7 天）；合法范围 60 秒~90 天（7776000 秒）；非法值报 `VALIDATION_ERROR`；
  - 若审批时资源当前 hash ≠ 申请时快照 hash → 该项置 `STALE`（视作拒绝，提示重新申请），不发放 grant；
  - deny 项置 `DENIED`；approve 成功项置 `APPROVED` 并创建 grant（`uses_left=-1` 不限次数、绑定 recipient/owner/resource/zone/mode、保留申请时 content_hash 供审计）；
  - 请求最终状态：全部 PENDING items 均 APPROVED → `APPROVED`；有批准有拒绝/失效 → `PARTIAL`；全拒绝/失效 → `DENIED`；`decided_at` 写入；
  - 审计：`batch_decided`（每项 item_id/decision/approved_mode/status）、`grant_issued`（grant_id/resource_id/mode/recipient/expires_at；不含原文）。
- 验证：`tests/test_core_approval.py`、`tests/test_grant_lifecycle.py`。

### R7 — 授权与受控释放
- **归属/分区绑定（安全加固）**：`decide_batch` 批准前校验 `res.owner_id == req.owner_id == 当前审批人`，转移归属后旧申请置 `STALE`（`resource_owner_changed`）不发放 grant；`fetch_grant` 校验 `res.owner_id == grant.owner_id`、`res.zone == grant.zone`（缺省旧数据按当前分区兼容迁移），不匹配置 `REVOKED` 并抛 `STALE_RESOURCE`（审计 `grant_revoked_owner_changed` / `grant_revoked_zone_changed`）；`release.build_release` 对 `zone == RED` 且未传 `allow_red=True` 时抛 `CompanyApprovalRequiredError`。
- `grant` 字段：
  - 基础：`id`、`request_id`、`item_id`、`resource_id`、`recipient_id`、`owner_id`、`zone`（签发时原始分区，`GREEN|AMBER|RED`）、`mode`、`content_hash`、`issued_at`、`expires_at`、`uses_left`、`status`（`ACTIVE|USED|EXPIRED|REVOKED`）、`policy_version`、`approval_note`；
  - 吊销与兑换追踪：`revoked_at`、`revoked_by`（手动吊销为用户 ID，系统自动吊销为 `system`）、`revoke_reason`、`redeem_count`、`last_redeemed_at`。
  - 旧库通过无损迁移补齐新增列（`zone` / `revoked_at` / `revoked_by` / `revoke_reason` / `redeem_count` / `last_redeemed_at`）。
- `fetch_grant(grant_id)`：
  - 仅 `grant.recipient_id` 可兑换；其他人（含 owner）不得兑换（owner 可直接读自己资源）；
  - RED 资源在 `manual` / `passthrough` 模式下要求非机主 `clearance == RED`，否则拒绝（`InsufficientClearanceError`）；
  - 状态必须 ACTIVE；过期 → 置 EXPIRED 并报错；`uses_left == 0`（旧数据）→ 置 USED 并报错；`uses_left == -1` 表示不限次数；
  - 资源不存在、归属变化、分区变化或 RED 策略切换 → 置 REVOKED 并报错；资源内容变化不撤销 grant，按最新内容释放；
  - 每次兑换：不限次数授权保持 `uses_left=-1` 且 ACTIVE（旧一次性数据递减），递增 `redeem_count` 并写 `last_redeemed_at`；审计 `grant_redeemed`（含 uses_left_after/unlimited/redeem_count 等；不含原文/敏感值）；
  - 返回：`{grant_id, resource_id, zone, mode, content, manifest, uses_left, unlimited, redeem_count, last_redeemed_at}`；当前审批流程 `mode` 恒为 `original`。
- `read_resource(resource_id)`：
  - GREEN：直接返回 `{resource_id, zone:"GREEN", content, manifest}`，审计 `resource_read`；
  - AMBER：若当前用户是资源 owner → 返回原文（owner 自有数据，审计 `resource_read_owner`）；否则若 clearance < AMBER 拒绝；`passthrough` 且未被吊销阻断 → 返回原文并审计 `resource_read_passthrough`；否则报 `APPROVAL_REQUIRED`；
  - RED：`company` 模式报 `COMPANY_APPROVAL_REQUIRED`；`manual` 模式要求非机主 `clearance == RED` 后报 `APPROVAL_REQUIRED`（走批量审批+原文 grant）；`passthrough` 模式要求非机主 `clearance == RED` 且未被吊销阻断后直接返回原文并审计 `resource_read_passthrough`。
- **四种释放形态**（`release.build_release`，库调用与 v1.1/v1.2 分级释放回归；当前审批流程固定 `original`）：
  - `summary`：基于 Wiki 的受控摘要（abstract + highlights；若 Wiki 缺失则用截断 + DLP 后的首 200 字），`transform.source = "wiki_v<N>"` 或 `"extractive_fallback"`；
  - `excerpt`：取原文前 600 字符（可配置），经 DLP 脱敏；`transform.source = "extract"`；
  - `redacted`：全文经 DLP 脱敏，返回脱敏全文；`transform.source = "full_redacted"`；
  - `original`：原文（`transform.source = "original"`，`redacted=false`）；当前审批 grant 统一使用该形态。
  - 所有非 original 形态都必须经过 DLP 清洗；manifest 记录 `{grant_id, request_id, resource_id, zone, mode, source_content_hash, release_hash(输出内容 sha256), dlp_findings:{type:count}, transform:{source, redacted, excerpt_max_chars, wiki_version}, generated_at, no_forward:true, policy_version}`。其中 `source_content_hash` 为原始资源内容哈希，`release_hash` 为实际输出内容哈希。
- 验证：`tests/test_core_release.py`、`tests/test_core_approval.py`、`tests/test_grant_lifecycle.py`、`tests/test_core_hardening.py`。

### R8 — DLP 内置检测（零依赖）
- `dlp.detect(text) -> list[Finding]`：Finding 至少包含 `type/start/end`（不要求原文值；不得在审计/错误中泄露值）。内置类型：
  - `api_key`：`sk-...`、`oc_sk_...`、`AKIA[0-9A-Z]{16}`、`ghp_...`、`Bearer ...`、`api_key=...` 等；
  - `private_key`：`-----BEGIN ... PRIVATE KEY-----` 块标记；
  - `id_card`：中国大陆 18 位身份证（地区码/出生日期/校验位校验；至少支持 `11010519491231002X` 样例）；
  - `phone`：中国大陆手机号 `1[3-9]\d{9}`（可带 +86/分隔）；
  - `email`：标准邮箱；
  - `bank_card`：16~19 位数字且通过 Luhn（可带空格/连字符）；
  - `ipv4`：IPv4 地址（内置规则，排除明显非地址片段）。
- `dlp.redact(text) -> (redacted_text, findings)`：替换为 `[REDACTED:<TYPE>]`；保证输出不再命中同类型（回归测试）。
- 可选适配：`CLEARLINK_DLP_ENGINE=presidio` 且 `presidio_analyzer` 可用时，额外调用 Presidio 合并 findings；不可用时静默降级到内置规则。
- 中文/全角/零宽归一化：至少对检测文本做全角数字/常见零宽字符归一化；不改变返回正文的原始字符（脱敏时按原位置替换）。
- 验证：`tests/test_dlp.py`、`tests/test_dlp_adversarial.py`。

### R9 — 审计哈希链
- 表 `audit_events(seq INTEGER PRIMARY KEY AUTOINCREMENT, id, ts, actor_id, action, target_type, target_id, detail_json, prev_hash, event_hash)`；
- `event_hash = sha256((prev_hash + "|" + canonical_json({ts, actor_id, action, target_type, target_id, detail})) .encode("utf-8")).hexdigest()`；首条 `prev_hash = "GENESIS"`；
- `store.verify_audit_chain()` 返回 `{"valid": bool, "count": int, "broken_at": seq|None}`；检测 `prev_hash` 断链、`event_hash` 不匹配、detail 被改。
- **DB 外 HMAC 锚点（安全加固）**：每次事务提交后，在 `<db_path>.audit_anchor.json` 写入 `{count, head_hash, hmac}`，HMAC 密钥来自环境变量 `CLEARLINK_AUDIT_KEY` 或 `<db_path>.audit_key`（0600，不进 Git/DB）；`verify_audit_chain()` 额外校验锚点签名、count 与 head_hash，能检测尾部删除、整表清空、锚点篡改/缺失（`reason` 为 `anchor_mismatch` / `anchor_signature_invalid` / `anchor_missing`）。残余边界：能同时删除 DB 与旁路密钥/锚点、或从空库重建的攻击者需靠外部 WORM/透明日志，本地 demo 不覆盖。
- 审计 detail 禁止包含：原文正文、API key、PII 值、Wiki 全文。只允许 id、标题、类型、计数、哈希、策略版本、模式。
- 关键动作至少覆盖：`user_seeded`、`resource_seeded`、`wiki_published`、`catalog_searched`（可选）、`wiki_viewed`、`access_requested`、`batch_decided`、`grant_issued`、`grant_redeemed`、`grant_revoked`、`resource_read`、`resource_read_passthrough`、`resource_read_denied`、`company_approval_required`、`access_policy_updated`。
- 验证：`tests/test_core_audit.py`、`tests/test_security_regressions.py`。

### R10 — 服务/MCP 工具映射（Phase 2 实现）
MCP 工具名与参数（返回统一为 JSON 文本内容；错误 `isError=true`）：
- `clearlink_whoami()`
- `clearlink_search_catalog({query?: string, zone?: "GREEN"|"AMBER"})`
- `clearlink_get_wiki({resource_id: string})`
- `clearlink_read_resource({resource_id: string})`
- `clearlink_request_access({purpose: string, question?: string, items: [{resource_id, requested_mode, reason?}]})`
- `clearlink_check_request({request_id: string})`
- `clearlink_list_approvals({status?: "PENDING"|"ALL"})` — owner
- `clearlink_decide_batch({request_id: string, note?: string, grant_ttl_seconds?: integer, decisions: [{item_id, decision: "approve"|"deny", approved_mode?: string, grant_ttl_seconds?: integer, note?: string}]})` — owner；`grant_ttl_seconds` 合法范围 60~7776000 秒（60 秒~90 天），单项优先于批次；`approved_mode` 仅兼容校验，批准统一按 `original` 发放
- `clearlink_fetch_grant({grant_id: string})` — recipient
- `clearlink_publish_wiki({resource_id: string, abstract: string, topics?: string[], entities?: string[], highlights?: string[], suggested_questions?: string[], generated_by?: string})` — owner
- `clearlink_draft_wiki({resource_id: string})` — owner；生成确定性、经 DLP 清洗的 Wiki 草稿（不发布）
- `clearlink_audit_tail({limit?: integer})` — owner
- `clearlink_list_grants({status?: string, scope?: "issued"|"received"})` — 当前用户相关授权（自动惰性刷新过期状态）
- `clearlink_revoke_grant({grant_id?: string, grant_ids?: string[], revoke_all_active?: boolean, disable_passthrough?: boolean, reason?: string})` — owner；单条/多选批量/一键吊销本人全部有效授权；`revoke_all_active=true` 默认自动关闭通行模式，单条/多选默认保留通行模式但被吊销资源立即阻断直读，传 `disable_passthrough=true` 可同步关闭
- `clearlink_list_notifications({unread_only?: boolean, limit?: integer, mark_read?: boolean})` — 查看或标已读审批通知

### R11 — 本地 Web 审批台安全与交互（安全加固）
- 审批身份固定为服务端启动参数 `--user/default_user`；任何 `?user=` 或表单 `user` 与启动身份不一致的请求一律 403（`PERMISSION_DENIED`），不接受客户端切换身份。
- 所有页面、`/api/notifications` 与 POST（`/decide`、`/policy`、`/grants/revoke`、`/notifications/read`、`/remote/*`）需要随机 `access_token`（启动时打印在 URL `?token=...`；GET 验证后下发 `HttpOnly; SameSite=Strict` Cookie）；`/healthz` 公开。
- 所有 POST 表单需与服务端一致的随机 `csrf_token`（`hmac.compare_digest`）与同源 `Origin`/`Referer` 校验（允许无跨站 Referer 的 `Origin: null`），否则 403。
- 审批台提供 5+1 视图：`/` 待审批（默认全选 `approve` + 鼠标划过高亮审阅追踪 + 授权有效期选择 + 实时新申请通知横幅与桌面通知 + 访问策略卡片）、`/grants` 已发授权（单条/多选批量/一键全部吊销）、`/history` 审批历史、`/catalog` 数据目录、`/audit` 审计日志、`/remote` 远程协作（敲门审批 / 一次性邀请 / 远程 Token 吊销）。
- 页面所有动态文本 `html.escape`；默认仅监听 `127.0.0.1`；CSP 为每响应随机 nonce（`default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-<nonce>'; connect-src 'self'; form-action 'self'; base-uri 'none'`）。仅本地 demo，无生产登录会话；本地同用户进程仍可读附件文件，部署时需账号隔离/反向代理鉴权。

## 状态机与实体关系

### 审批请求生命周期（`approval_requests` / `approval_items`）

```mermaid
stateDiagram-v2
    [*] --> PENDING: request_access 创建批次
    PENDING --> EXPIRED: 超过 expires_at（惰性置过期）
    PENDING --> APPROVED: decide_batch 全部待决项 approve
    PENDING --> PARTIAL: 部分 approve，部分 deny/STALE
    PENDING --> DENIED: 全部 deny/STALE
    PENDING --> PENDING: 逐项决策仍需覆盖全部待决项
    APPROVED --> [*]
    PARTIAL --> [*]
    DENIED --> [*]
    EXPIRED --> [*]
```

### Grant 生命周期（`grants`）

```mermaid
stateDiagram-v2
    [*] --> ACTIVE: decide_batch 批准签发（uses_left=-1，默认 7 天）
    ACTIVE --> ACTIVE: fetch_grant 兑换（redeem_count+1，last_redeemed_at 更新）
    ACTIVE --> EXPIRED: 超过 expires_at
    ACTIVE --> REVOKED: 手动吊销（revoked_by=用户）/ 归属或分区变化 / RED 策略切换
    ACTIVE --> USED: 仅兼容旧一次性数据 uses_left 归零
    EXPIRED --> [*]
    REVOKED --> [*]
    USED --> [*]
```

### 核心实体关系（ER）

```mermaid
erDiagram
    USERS ||--o{ RESOURCES : owns
    USERS ||--o{ APPROVAL_REQUESTS : "requests/owns"
    USERS ||--o{ GRANTS : "recipient/owner"
    USERS ||--o{ ACCESS_POLICIES : configures
    USERS ||--o{ NOTIFICATIONS : receives
    USERS ||--o{ AUDIT_EVENTS : acts
    RESOURCES ||--o{ APPROVAL_ITEMS : "requested in"
    APPROVAL_REQUESTS ||--|{ APPROVAL_ITEMS : contains
    APPROVAL_ITEMS ||--o| GRANTS : issues
    RESOURCES ||--o{ GRANTS : "bound by zone/hash"
    APPROVAL_REQUESTS ||--o{ NOTIFICATIONS : triggers

    USERS {
        text id PK
        text display_name
        text role
        text org
        text clearance
    }
    RESOURCES {
        text id PK
        text owner_id FK
        text zone
        text title
        text content_hash
        int wiki_version
    }
    APPROVAL_REQUESTS {
        text id PK
        text requester_id FK
        text owner_id FK
        text status
        text purpose
        text expires_at
        text decided_at
    }
    APPROVAL_ITEMS {
        text id PK
        text request_id FK
        text resource_id FK
        text requested_mode
        text status
        text approved_mode
        text grant_id
    }
    GRANTS {
        text id PK
        text request_id FK
        text item_id FK
        text resource_id FK
        text recipient_id FK
        text owner_id FK
        text zone
        text mode
        text content_hash
        text expires_at
        int uses_left
        text status
        text revoked_at
        text revoked_by
        text revoke_reason
        int redeem_count
        text last_redeemed_at
    }
    ACCESS_POLICIES {
        text owner_id PK
        text amber_mode
        text red_mode
        text updated_at
    }
    NOTIFICATIONS {
        text id PK
        text recipient_id FK
        text kind
        int is_read
    }
    AUDIT_EVENTS {
        int seq PK
        text actor_id FK
        text action
        text target_type
        text target_id
        text prev_hash
        text event_hash
    }
```

## 角色 × 入口 × 权限矩阵

| 角色 / 入口 | MCP 本地工具 | Web 审批台（`serve-ui`） | `/portal` 访客门户 | 远程网关 `/mcp`（Bearer Token） | CLI |
| --- | --- | --- | --- | --- | --- |
| 普通成员 `member`（请求方） | 目录/Wiki/申请/查询/兑换自己收到的 grant/通知；不能审批、吊销、发布 Wiki、查看审计 | 仅可按请求方身份查看提交状态（非 `owner/admin` 的审批操作 403） | 登录后搜索目录、读 Wiki、批量申请、凭 grant 读原文；无审批/策略权限 | 同本地请求方，按 Token 映射的 `user_id` 执行；`/api/whoami` 60 次/分钟、`/mcp` 120 次/分钟按 Token 限流 | `whoami`、`join`、`knock*`、`profiles` 等请求方命令；`invite create`/`token revoke` 等机主命令拒绝 |
| 资源机主 `owner`（仅对自有资源） | `list_approvals` / `decide_batch`（含 `grant_ttl_seconds`）/ `publish_wiki` / `draft_wiki` / `list_grants` / `revoke_grant`（含 `disable_passthrough`）/ `audit_tail`；可读自有资源 | 固定启动身份；审批 `/`、策略 `/policy`、已发授权 `/grants`、历史 `/history`、审计 `/audit`、远程协作 `/remote` | 同 `member`；不能审批或修改策略 | 同本地机主（Token 绑定该身份且已认证）；审批动作仍建议在机主侧完成 | `serve-ui`、`serve-gateway`、`invite *`、`token *`、`knock-list/approve/deny`、`init-demo`、`demo` 等 |
| 管理员 `admin` | 与 `owner` 相同可审计全局；但不能审批不属于自己的批次、不跨机主直接释放资源 | 可查看 `/remote` 与管理远程 Token；审批仍限 `owner_id == 当前用户` | 同 `member` | 按 Token 映射身份执行，不因 `admin` 绕过 `owner_id` 校验 | 可执行 `invite`/`token` 管理；不跨机主放行 |
| 远端 Token 用户（任意角色映射） | 经 `scripts/run_mcp.py --profile/--token-file` 透明代理到 `POST /mcp`，暴露同一 15 个工具 | 不直接访问本机审批台（仅机主本机） | 可使用门户会话完成申请/兑换；会话 Cookie `HttpOnly` + `SameSite` | `pair/claim` / `pair/request` / `pair/status` 建联；`/mcp` 需 Bearer；`/pair/*` 按源 IP 限流；`create_invite` 与 `decide_join_request` 禁止绑定既有 `owner`/`admin` 账号；`revoke_token` 仅创建者/本人/admin | `request_join`/`knock` 通过服务端接口操作；本地 Profile 含明文 Token（不入库/不提交） |
| `/portal` 访客（无 MCP 客户端） | 不适用 | 不适用 | 配对码或敲门登录；仅可搜索、读 Wiki、读 GREEN/通行模式/授权原文、提交申请、查看自己的申请、退出；零 JavaScript、严格 CSP | 不直接调用 API；由网关服务端复用 `ClearLinkService` | 不适用 |

## 非目标
- 真实企业审批系统对接（`RED company` 为本地占位）、OIDC/SPIFFE/OPA 服务部署（仅接口/文档预留）。
- 图片/音视频/压缩包/DOCX 复杂改写；未知格式拒绝。
- 多租户计费、UI 美化、LLM 自动放行。

## 变更记录
| 版本 | 日期 | 变更内容 | 原因 |
| --- | --- | --- | --- |
| v1.0 | 2026-12-23 | 初始版本：三区、Wiki、批量审批、grant、DLP、审计、MCP 契约 | 建立 Phase 1/2 基线规格 |
| v1.0 | 2026-12-23 | 独立审查修复：DLP 重叠合并+分隔符变体、DB 外 HMAC 审计锚点、owner 绑定、publish_wiki 角色校验、Web 固定身份+访问令牌+CSRF；新增 R11 | 修复安全审查发现的缺陷 |
| v1.1 | 2026-12-25 | 审批常规流程统一按原文 `original` 发放；grant 默认 7 天不限次数、内容修改不失效；新增 `grants.zone` 原始分区绑定、手动吊销、授权有效期自选、申请通知触达、通行模式、Deny-Overrides-Passthrough、Web `/grants`&`/history`&划过高亮、虚拟分区映射与预分级 Skill | 对齐 v1.0.x 源码行为与 12-25/26 产品升级 |
| v1.1 | 2026-12-29 | 统一顶部规则与 R1/R7 表述；补齐 grants 新字段、manifest `source_content_hash`/`transform.source`/`extractive_fallback` 与 MCP 参数 `grant_ttl_seconds`/`disable_passthrough`；明确 RED `manual`/`passthrough` 非机主须 `clearance == RED` 且 `company` 为本地占位；补充 Mermaid 状态机/ER 图与角色 × 入口 × 权限矩阵 | 消除规格内互斥语义与文档-源码漂移（Phase 4.9 T49-4） |
