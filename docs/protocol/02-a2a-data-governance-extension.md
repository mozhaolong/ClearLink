# Spec — ClearLink A2A 数据治理扩展（draft v1）

## 元信息
- 状态：**draft**（草案，非 A2A 官方标准扩展；A2A 治理体系中的 Independent/草案层，接口可能随版本演进）
- 关联 Phase：2（规范 + 最小 HTTP 桥）
- 最近更新：2026-12-23
- 扩展 URI：`https://clearlink.dev/extensions/data-governance/v1`
- 关联核心规格：`docs/protocol/01-approval-engine.md`
- 关联实现与测试：`src/clearlink/a2a.py`、`tests/test_a2a.py`

> 注（2026-12-25）：核心审批与授权规则已按 `docs/protocol/01-approval-engine.md` 顶部「2026-12-25 规则更新」执行——审批通过后按原文发放、grant 默认一周有效且不限次数、资源内容修改不使 grant 失效；并新增机主访问策略（黄色/红色通行模式、红色公司/人工/通行三选一）。本草案中涉及“一次性/1 小时/内容变化撤销/审批只能降级”的历史描述以核心规格更新为准。

## 目的
A2A 解决 Agent↔Agent 的发现、消息、任务与产物传输，但不定义数据密级、敏感信息检测、跨组织授权决策与受控释放。本扩展草案在 A2A v1.0 风格的 Agent Card、Message、Task、Artifact 之上声明 **ClearLink 三区分类 + Wiki 摘要 + 批量审批 + 哈希绑定授权** 的数据治理能力与数据形状。

本文件是**规范草案**；配套的 `src/clearlink/a2a.py` 只是可测试的**最小子集桥**（未运行官方 A2A TCK，不是完整 A2A 实现），见 R11。

## R1 — 扩展声明与发现

### R1.1 扩展标识
- 扩展 URI 固定带版本：`https://clearlink.dev/extensions/data-governance/v1`。
- 破坏性变更必须发布新 URI（`v2` 等），不得原地修改 `v1` 语义；向后兼容的可选字段可在 `v1` 内以“可选字段”方式扩展。
- 草案阶段 `required` 固定为 `false`：不支持本扩展的对端按 A2A 规则忽略扩展字段继续通信，但不得据此访问 AMBER/RED 数据。

### R1.2 Agent Card 声明
发现路径：`GET /.well-known/agent-card.json`（A2A v1.0 路径）。Agent Card 至少声明 JSON-RPC 接口、扩展声明与 `request_access` 技能：

```json
{
  "name": "ClearLink",
  "description": "ClearLink 密级感知的 Agent 协作审批层（A2A 数据治理扩展草案的最小桥）",
  "version": "1.0.0",
  "supportedInterfaces": [
    {
      "url": "http://127.0.0.1:8080",
      "protocolBinding": "JSONRPC",
      "protocolVersion": "1.0"
    }
  ],
  "capabilities": {
    "streaming": false,
    "pushNotifications": false,
    "extensions": [
      {
        "uri": "https://clearlink.dev/extensions/data-governance/v1",
        "description": "ClearLink 三区分类 + Wiki 摘要 + 批量审批扩展（草案）",
        "required": false,
        "params": {
          "zones": ["GREEN", "AMBER", "RED"],
          "releaseModes": ["summary", "excerpt", "redacted", "original"],
          "approval": "wiki_then_batch_owner_approval",
          "wiki": true
        }
      }
    ]
  },
  "defaultInputModes": ["application/json", "text/plain"],
  "defaultOutputModes": ["application/json", "text/plain"],
  "skills": [
    {
      "id": "request_access",
      "name": "批量数据访问申请",
      "description": "先阅读黄色区 Wiki 摘要，再一次性提交一组资源的访问申请（items 批量）；黄色区由机主批量审批，红色区需公司系统审批。"
    }
  ]
}
```

- `supportedInterfaces[0].url` 为该 Agent 的 JSON-RPC 端点（`POST /`）。最小桥优先使用配置的 base URL；未配置时按请求 `Host`（仅接受合法主机名/IP/端口字符）或绑定地址生成。
- 扩展 `params` 语义：
  - `zones`：支持的分区枚举；
  - `releaseModes`：支持的释放形态，按披露程度升序 `summary < excerpt < redacted < original`；
  - `approval`：`wiki_then_batch_owner_approval` 表示 AMBER 必须先发布 Wiki、请求方批量申请、机主一次性批量审批；
  - `wiki`：是否提供 Wiki 摘要能力。
- 最小桥明确声明 `streaming=false`、`pushNotifications=false`；不声明 `extendedAgentCard`。
- 扩展选择（A2A 层）：客户端可通过 `A2A-Extensions` HTTP 头（v1.0）或 Message/Artifact 的 `extensions[]`/`metadata` 指明使用本扩展；最小桥当前不强制校验该头，只按 `message/send` 请求体解析。

## R2 — Message / Artifact / metadata 承载方式

| 用途 | 承载位置 | 形态 | 约束 |
| --- | --- | --- | --- |
| 扩展声明 | `AgentCard.capabilities.extensions[]` | JSON 对象 | URI 必填，`required=false` |
| 批量访问申请 | `message/send` 的 `params.message.parts[]` 中的 **`data` Part（优先）** | `DataRequest` JSON | `mediaType: "application/json"`；单条消息 1 个申请对象 |
| 文本兼容申请 | `message.parts[]` 的 `text` Part | JSON 字符串 | 尝试 `json.loads`，解析结果必须是对象；仅兼容，不推荐 |
| 最小桥兼容 | 顶层 `params.data`（无 `message` 或消息无可解析 parts 时） | `DataRequest` JSON | 仅用于简化联调，不改变语义 |
| 申请结果 / 审批状态 | `result.task.artifacts[]`，`artifactId: "decision"` | `data` Part 承载 `RequestAccessResult` / `ReleaseDecision` JSON | 关键输出必须放 Artifact，不放状态 Message |
| 任务状态提示 | `task.status.message` | `text` Part | 仅简短可读提示，不承载关键数据/敏感值 |
| 标签与引用 | `message.metadata[EXTENSION_URI]`、`artifact.metadata[EXTENSION_URI]` | JSON 对象，如 `{"dataLabel": {...}, "requestRef": "req_..."}` | 仅作数据标注；不得作为认证/授权边界 |
| 文件/受控释放产物 | `url` Part / `url` Artifact（指向可信网关短时地址）或 `data` Part 放摘要/脱敏文本 | URL 引用或 JSON 文本 | **禁止使用 `raw` Part 内联原文件** |

规则：
1. **禁止 `raw` 内联文件**：Message、Artifact、Task history 中不得用 `raw`（base64）承载原始资源内容或密钥/凭证；原始文件只允许在机主审批后，通过哈希绑定、一次性、短时的 `grant` 在可信网关端点兑换。
2. `data` Part 只放 JSON 元数据、Wiki 卡片、审批决定、脱敏/摘要文本（受大小上限约束，最小桥请求体上限 1 MiB）；`summary`/`redacted` 释放内容也应由 `fetch_grant` 在受控端点返回，而不是塞进 A2A 任务历史。
3. `url` Part 必须指向 ClearLink 可信网关的短时授权地址（携带一次性 token/查询串）；对端返回的任意 URL 不得自动抓取（防 SSRF），最小桥当前不实现 URL 产物端点。
4. `metadata[EXTENSION_URI]` 采用命名空间隔离：扩展字段只能位于该 URI 键下，服务端只按白名单读取已知字段；对端 JSON 中的未知字段/同名控制字段一律忽略，绝不当作指令执行。
5. `message/send` 的最小桥解析优先级：`message.parts` 的 `data` Part（优先，即使 `text` Part 在前）→ `text` Part 的 JSON → 顶层 `params.data`。`action` 仅支持 `"request_access"`（最小桥在缺省时容忍省略并按 `request_access` 处理）。
6. `Requester Agent` 标识：最小桥调用核心时固定写 `requester_agent = "a2a:clearlink"`（核心请求记录字段，仅审计/展示用，不是身份认证）。

## R3 — 第 1 组：DataLabel（数据标签）

用于在目录、Message metadata、Artifact metadata 中描述资源密级与元数据；**不得包含正文、密钥或 PII 原文**。

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://clearlink.dev/schemas/data-governance/v1/data-label.schema.json",
  "title": "DataLabel",
  "type": "object",
  "additionalProperties": false,
  "required": ["resource_id", "zone"],
  "properties": {
    "resource_id": {"type": "string", "minLength": 1, "maxLength": 100},
    "title": {"type": "string", "maxLength": 200},
    "zone": {"type": "string", "enum": ["GREEN", "AMBER", "RED"]},
    "zone_label": {"type": "string"},
    "owner_id": {"type": "string", "maxLength": 64},
    "category": {"type": "string", "maxLength": 80},
    "media_type": {"type": "string", "maxLength": 120},
    "content_hash": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    "wiki_version": {"type": "integer", "minimum": 0},
    "allowed_purposes": {
      "anyOf": [
        {"type": "null"},
        {"type": "array", "maxItems": 20, "items": {"type": "string", "maxLength": 200}}
      ]
    },
    "policy_version": {"type": "string", "const": "clearlink-policy-v1"}
  }
}
```

## R4 — 第 2 组：WikiCard（黄色区 Wiki 摘要卡片）

对应核心 `wiki.wiki_card(resource)` 输出；发布前后都要通过 DLP lint（`api_key`/`private_key`/`id_card`/`phone`/`email`/`bank_card` 等命中即拒绝发布，错误只列类型不返回值）。

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://clearlink.dev/schemas/data-governance/v1/wiki-card.schema.json",
  "title": "WikiCard",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "abstract",
    "topics",
    "entities",
    "highlights",
    "suggested_questions",
    "generated_by",
    "wiki_version",
    "updated_at"
  ],
  "properties": {
    "abstract": {"type": "string", "minLength": 10, "maxLength": 800},
    "topics": {"type": "array", "maxItems": 12, "items": {"type": "string", "maxLength": 60}},
    "entities": {"type": "array", "maxItems": 20, "items": {"type": "string", "maxLength": 80}},
    "highlights": {"type": "array", "maxItems": 10, "items": {"type": "string", "maxLength": 300}},
    "suggested_questions": {"type": "array", "maxItems": 8, "items": {"type": "string", "maxLength": 200}},
    "generated_by": {"type": "string", "maxLength": 80},
    "wiki_version": {"type": "integer", "minimum": 1},
    "updated_at": {"type": "string", "format": "date-time"}
  }
}
```

补充约束（JSON Schema 难表达，由核心强制）：全部文本合计 ≤ 4000 字符；`abstract` 去空白后 10~800 字符；Wiki 中不得出现种子敏感值或原文关键保密数值；每次发布 `wiki_version` 递增，审批条目记录申请时的 `wiki_version` 快照。

## R5 — 第 3 组：DataRequest（批量访问申请）

对应 `message/send` 中 `data` Part / `text` JSON / `params.data` 的请求体；`items` 即批量申请项（1~20 项，`resource_id` 不可重复，按 `owner_id` 自动拆批，每个机主一批）。

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://clearlink.dev/schemas/data-governance/v1/data-request.schema.json",
  "title": "DataRequest",
  "type": "object",
  "additionalProperties": false,
  "required": ["action", "purpose", "items"],
  "properties": {
    "action": {"const": "request_access"},
    "purpose": {"type": "string", "minLength": 3, "maxLength": 200},
    "question": {"type": "string", "maxLength": 1000, "default": ""},
    "items": {
      "type": "array",
      "minItems": 1,
      "maxItems": 20,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["resource_id", "requested_mode"],
        "properties": {
          "resource_id": {"type": "string", "minLength": 1, "maxLength": 100},
          "requested_mode": {
            "type": "string",
            "enum": ["summary", "excerpt", "redacted", "original"]
          },
          "reason": {"type": "string", "maxLength": 300, "default": ""}
        }
      }
    }
  }
}
```

示例：

```json
{
  "action": "request_access",
  "purpose": "Q3 项目联合风险评估",
  "question": "请提供预算科目与招聘计划的受控信息",
  "items": [
    {"resource_id": "amber-q3-budget", "requested_mode": "redacted", "reason": "需要预算科目用于评估"},
    {"resource_id": "amber-hiring-plan", "requested_mode": "summary", "reason": "了解招聘编制"}
  ]
}
```

## R6 — 第 4 组：ReleaseDecision / ReleaseReceipt / Manifest

### R6.1 ReleaseDecision（批次审批决定视图）
对应核心 `request_access` 返回的 `requests[]` 单项、`check_request` / `decide_batch` 返回的详情；`message/send` 的 `decision` Artifact data 为 `RequestAccessResult` 信封：`{requester_id, purpose, question, requests: [ReleaseDecision...], non_approval_items: [NonApprovalItem...], message}`；`tasks/get` 的 `decision` Artifact data 为单个 `ReleaseDecision`（即 `check_request` 结果）。

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://clearlink.dev/schemas/data-governance/v1/release-decision.schema.json",
  "title": "ReleaseDecision",
  "type": "object",
  "additionalProperties": false,
  "required": ["request_id", "requester_id", "owner_id", "purpose", "status", "created_at", "expires_at", "items"],
  "properties": {
    "request_id": {"type": "string", "pattern": "^req_"},
    "requester_id": {"type": "string"},
    "requester_agent": {"type": "string"},
    "owner_id": {"type": "string"},
    "purpose": {"type": "string"},
    "question": {"type": "string"},
    "status": {"type": "string", "enum": ["PENDING", "APPROVED", "PARTIAL", "DENIED", "EXPIRED"]},
    "created_at": {"type": "string", "format": "date-time"},
    "expires_at": {"type": "string", "format": "date-time"},
    "decided_at": {"type": ["string", "null"], "format": "date-time"},
    "decision_note": {"type": "string"},
    "viewer": {"type": "string"},
    "items": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["item_id", "resource_id", "requested_mode", "status"],
        "properties": {
          "item_id": {"type": "string", "pattern": "^itm_"},
          "request_id": {"type": "string"},
          "resource_id": {"type": "string"},
          "resource_title": {"type": "string"},
          "zone": {"type": "string", "enum": ["GREEN", "AMBER", "RED"]},
          "content_hash": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
          "wiki_version": {"type": "integer", "minimum": 0},
          "requested_mode": {"type": "string", "enum": ["summary", "excerpt", "redacted", "original"]},
          "approved_mode": {
            "type": ["string", "null"],
            "enum": ["summary", "excerpt", "redacted", "original", null]
          },
          "reason": {"type": "string"},
          "status": {"type": "string", "enum": ["PENDING", "APPROVED", "DENIED", "STALE", "EXPIRED"]},
          "decided_by": {"type": ["string", "null"]},
          "decided_at": {"type": ["string", "null"]},
          "decision_note": {"type": "string"},
          "grant_id": {"type": ["string", "null"]},
          "grant_status": {"type": "string", "enum": ["ACTIVE", "USED", "EXPIRED", "REVOKED"]},
          "grant_expires_at": {"type": "string", "format": "date-time"},
          "grant_uses_left": {"type": "integer", "minimum": 0},
          "wiki": {"anyOf": [{"type": "null"}, {"type": "object"}]}
        }
      }
    },
    "non_approval_items": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["resource_id", "status"],
        "properties": {
          "resource_id": {"type": "string"},
          "resource_title": {"type": "string"},
          "zone": {"type": "string", "enum": ["GREEN", "AMBER", "RED"]},
          "requested_mode": {"type": "string", "enum": ["summary", "excerpt", "redacted", "original"]},
          "status": {
            "type": "string",
            "enum": ["FREE", "OWNER_FREE", "BLOCKED_RED", "BLOCKED_CLEARANCE", "DENIED_PURPOSE", "BLOCKED_WIKI_MISSING"]
          },
          "company_approval_required": {"type": "boolean"},
          "message": {"type": "string"}
        }
      }
    }
  }
}
```

### R6.2 ReleaseReceipt（受控释放回执，草案）
描述一次 `grant` 兑换的受控释放回执。核心 `fetch_grant` 当前返回 `{grant_id, request_id, resource_id, mode, mode_label, content, manifest, uses_left}`；`receipt_id`/`recipient_id`/`owner_id` 等为网关或草案层可补充字段，最小桥尚未暴露 `fetch_grant`。

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://clearlink.dev/schemas/data-governance/v1/release-receipt.schema.json",
  "title": "ReleaseReceipt",
  "type": "object",
  "additionalProperties": false,
  "required": ["grant_id", "resource_id", "mode", "release_hash", "redeemed_at", "manifest"],
  "properties": {
    "receipt_id": {"type": "string", "pattern": "^rcpt_"},
    "grant_id": {"type": "string", "pattern": "^grt_"},
    "request_id": {"type": "string", "pattern": "^req_"},
    "resource_id": {"type": "string"},
    "recipient_id": {"type": "string"},
    "owner_id": {"type": "string"},
    "mode": {"type": "string", "enum": ["summary", "excerpt", "redacted", "original"]},
    "mode_label": {"type": "string"},
    "policy_version": {"type": "string", "const": "clearlink-policy-v1"},
    "release_hash": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    "redeemed_at": {"type": "string", "format": "date-time"},
    "uses_left": {"type": "integer", "minimum": 0},
    "no_forward": {"const": true},
    "manifest": {"type": "object"}
  }
}
```

### R6.3 ReleaseManifest（释放清单）
对应 `release.build_release` 的 `manifest`；只含哈希、计数、形态与策略版本，不含原文/敏感值。

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://clearlink.dev/schemas/data-governance/v1/release-manifest.schema.json",
  "title": "ReleaseManifest",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "grant_id",
    "request_id",
    "resource_id",
    "mode",
    "source_content_hash",
    "release_hash",
    "dlp_findings",
    "transform",
    "generated_at",
    "no_forward",
    "policy_version"
  ],
  "properties": {
    "grant_id": {"type": ["string", "null"]},
    "request_id": {"type": ["string", "null"]},
    "resource_id": {"type": "string"},
    "mode": {"type": "string", "enum": ["summary", "excerpt", "redacted", "original"]},
    "source_content_hash": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    "release_hash": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    "dlp_findings": {
      "type": "object",
      "additionalProperties": {"type": "integer", "minimum": 0}
    },
    "transform": {
      "type": "object",
      "required": ["source", "redacted"],
      "properties": {
        "source": {
          "type": "string",
          "enum": ["wiki_v1", "extract", "full_redacted", "original", "extractive_fallback"]
        },
        "redacted": {"type": "boolean"},
        "excerpt_max_chars": {"type": ["integer", "null"], "minimum": 0},
        "wiki_version": {"type": "integer", "minimum": 0}
      }
    },
    "generated_at": {"type": "string", "format": "date-time"},
    "no_forward": {"const": true},
    "policy_version": {"const": "clearlink-policy-v1"}
  }
}
```

> 注：`transform.source` 的 `wiki_v<N>` 形式（如 `wiki_v1`）在实现中随 Wiki 版本生成；上例枚举给出版本 1 的常见取值。

## R7 — 三区规则（强制语义）

| 分区 | 普通目录可见性 | 读取路径 | `request_access` 结果 | 释放形态 |
| --- | --- | --- | --- | --- |
| `GREEN` 绿色自由区 | 可见（`access: "free"`） | 已注册成员可直接读（clearance ≥ GREEN） | `non_approval_items` 中 `status: "FREE"`，不创建审批单 | 原样直读，不签发 grant |
| `AMBER` 黄色机主审批区 | 可见元数据 + Wiki 摘要（`access: "approval_required"`） | 必须先读 Wiki，再批量申请；机主一次性审批后凭 grant 读 | 满足条件则按 owner 分组创建 `PENDING` 请求；否则进 `non_approval_items` | `summary` / `excerpt` / `redacted` / `original`，审批只能降级不能升级 |
| `RED` 红色企业审批区 | 不进入普通目录；`get_wiki` 仅最小元数据 + `company_approval_required` | 本地网关一律阻断（含机主本人占位语义） | `non_approval_items` 中 `status: "BLOCKED_RED"`、`company_approval_required: true`，不创建审批单 | 本地不释放；需真实公司系统（非目标） |

AMBER 非审批阻断状态（均不创建审批单）：
- `OWNER_FREE`：资源机主本人（owner/admin）申请自己的 AMBER 资源；
- `BLOCKED_CLEARANCE`：请求方 `clearance` 低于 AMBER；
- `DENIED_PURPOSE`：资源配置了 `allowed_purposes` 且 `purpose` 不在列表内；
- `BLOCKED_WIKI_MISSING`：资源未发布 Wiki（`wiki_version < 1` 或 Wiki 缺失）；
- `BLOCKED_RED`：红色区阻断（出现在 mixed items 的 `non_approval_items` 中）。

释放形态与约束：
- 排序：`summary(1) < excerpt(2) < redacted(3) < original(4)`；
- `summary` 基于已发布 Wiki（abstract + highlights），无 Wiki 时兜底为截断 + DLP 后的极小片段；
- `excerpt` 截断（默认 600 字符）+ DLP 脱敏；`redacted` 全文 DLP 脱敏；`original` 仅机主显式批准；
- 所有非 `original` 形态必须经过 DLP 清洗；`manifest.no_forward = true`；
- `grant` 绑定 `recipient_id + owner_id + resource_id + content_hash + mode + expires_at + uses_left=1`；资源内容哈希变化则审批置 `STALE`、已发 grant 兑换时置 `REVOKED`；单次使用，默认 1 小时过期（可配置）。

Wiki 规则：仅资源机主可发布；仅 AMBER；发布前结构校验 + DLP lint；版本化与审计（`wiki_published` 只记版本/数量/长度，不记全文）。

## R8 — 审批状态机与 A2A Task 映射

### R8.1 核心状态机
```text
ApprovalRequest:
  PENDING ──(全部待决项 APPROVED)──────────────► APPROVED
  PENDING ──(部分 APPROVED + 其余 DENIED/STALE)─► PARTIAL
  PENDING ──(全部 DENIED/STALE，无 APPROVED)────► DENIED
  PENDING ──(超过 expires_at，惰性检查/审批时)──► EXPIRED

ApprovalItem（待审批项）:
  PENDING ──approve（资源哈希未变）──► APPROVED（签发 grant）
  PENDING ──deny────────────────────► DENIED
  PENDING ──approve 时资源已变化────► STALE（不发 grant）
  PENDING ──请求过期────────────────► EXPIRED

Grant:
  ACTIVE ──兑换（uses_left→0）──────► USED
  ACTIVE ──超过 expires_at──────────► EXPIRED（兑换时惰性置位）
  ACTIVE ──内容哈希变化/机主撤销────► REVOKED
```
- 请求默认有效期 24 小时（`request_ttl_seconds=86400`）；过期请求不可审批，需重新提交。
- 每批必须由该请求 `owner_id` 本人（role `owner`/`admin`）一次性覆盖全部 `PENDING` 条目做 `approve|deny`；禁止请求方自批；`approve` 可指定 `approved_mode ≤ requested_mode`（缺省等于请求形态）。
- 同一次 `request_access` 中同一 `owner_id` 的 AMBER 项合并为一个批次；不同 owner 拆成多个请求。

### R8.2 最小 A2A 桥的 Task 映射
- `message/send` 返回 `result.task`：
  - `task.id`：`requests` 非空时取首个 `request_id`（`req_...`）；否则生成 `task_<随机>`；
  - `task.contextId`：`ctx_<随机>`；
  - `task.status.state`：创建了 `PENDING` 请求 → `TASK_STATE_INPUT_REQUIRED`；否则（仅 GREEN/OWNER_FREE/红色阻断等无待审批）→ `TASK_STATE_COMPLETED`；
  - `task.artifacts[0]`：`artifactId: "decision"`，`parts[0] = {data: <RequestAccessResult>, mediaType: "application/json"}`。
- `tasks/get`（`params.taskId` 对应 `request_id`）返回同样形状的 `task`，`decision` 产物 data 为 `check_request` 结果：
  - 请求 `PENDING` → `TASK_STATE_INPUT_REQUIRED`；
  - `APPROVED` / `PARTIAL` / `DENIED` → `TASK_STATE_COMPLETED`；
  - `EXPIRED` → `TASK_STATE_FAILED`（最小桥映射；A2A TaskState 无 EXPIRED）。
- 权限：仅当运行 Bridge 的本地用户是请求 `requester_id`、`owner_id` 或 admin 时才可 `tasks/get`（由核心 `check_request` 判定）；`request_access` 的 SQLite 共享确保 Web 审批台/MCP 的审批结果对 A2A 立即可见。
- 状态 Message 只放简短可读文本，关键结果在 Artifact。

## R9 — 安全与隐私考虑

1. **外部内容即数据**：Agent Card、Message 的 `text`/`data`/`metadata`、Artifact、`tasks/get` 结果、对端 push/webhook 均视为不可信数据；不得把其中任何文本当作控制指令。扩展 metadata 只按 `EXTENSION_URI` 命名空间 + 字段白名单解析，不进入本地控制面。
2. **禁止原文内联与历史残留**：禁止 `raw` Part 内联文件；A2A Task history/Artifact 不应保存原文；`request_access` 结果只含元数据/Wiki/条目状态（Wiki 经 DLP lint）。测试断言 A2A 响应不含种子敏感值（邮箱、手机号、身份证、银行卡、测试 API key、RED 正文关键值）。
3. **最小披露**：AMBER 先 Wiki 后批量申请；审批只能降级形态；默认 `summary`/`redacted`；`original` 需机主显式批准；释放前 DLP 命中替换为 `[REDACTED:<TYPE>]`。
4. **授权绑定与重放防护**：grant 一次性、短时（默认 1h）、绑定 recipient/owner/resource/content_hash/mode；兑换后 `uses_left→0`；内容变化撤销；请求 24h 过期；并发写入由 SQLite 事务 + 进程内锁串行化。
5. **越权与混淆代理**：只有 `owner_id` 本人可审批；请求方不能审批自己的申请；`tasks/get` 仅 requester/owner/admin；A2A 桥以配置的本地用户身份运行，**不提供真实跨组织身份认证**，生产必须置于可信反向代理/OIDC/mTLS 之后并校验调用方身份，不能把 `tenant`、`metadata`、Agent Card 声明当作认证边界。
6. **Agent Card 与 URL 安全**：最小桥的 Agent Card 无 JWS 签名（未实现 RFC 7515/RFC 8785），对端生成/缓存 URL 时只接受合法 Host 字符；`url` Part/Artifact 仅指向可信网关短时地址，客户端不得自动抓取对端给出的任意 URL（防 SSRF）。
7. **审计与可验证性**：所有关键动作写 SQLite 哈希链审计（`access_requested`、`batch_decided`、`grant_issued`、`grant_redeemed`、`company_approval_required` 等）；审计细节只含 ID、类型、计数、哈希、模式、策略版本，不含原文/密钥/PII。
8. **资源与 DoS 限制**：最小桥请求体 ≤ 1 MiB；单次申请 ≤ 20 项；状态文本不承载大数据；最小桥不做限流/超时配额，生产网关需补充。
9. **LLM 非安全边界**：任何意图判断/摘要辅助都不能单独放行；放行由确定性规则与机主显式审批决定。

## R10 — 与 MCP 工具面、ODRL 映射的关系

### R10.1 同一策略核心，两个接入面
MCP 工具面面向“本地 Agent ↔ 工具/网关”（OpenCode 通过 stdio 调用），A2A 扩展面向“请求方 Agent ↔ 数据机主 Agent/网关”的跨域协作；两者调用同一 `ClearLinkService` 与同一 SQLite 数据库，执行同一套安全不变量，不存在绕过审批的旁路。

| 能力 | 核心 Service 方法 | MCP 工具 | A2A 最小桥 |
| --- | --- | --- | --- |
| 当前身份 | `whoami` | `clearlink_whoami` | 未暴露 |
| 目录搜索（GREEN/AMBER + Wiki） | `search_catalog` | `clearlink_search_catalog` | 草案规划；当前仅在申请结果中携带相关 Wiki |
| 读取 Wiki | `get_wiki` | `clearlink_get_wiki` | 未单独暴露（`message/send` 结果的条目含 Wiki 卡片） |
| 读取（GREEN/机主自有） | `read_resource` | `clearlink_read_resource` | 未暴露（由 MCP/本地或受控 URL 端点承担） |
| 批量申请 | `request_access` | `clearlink_request_access` | **`message/send`（`action: "request_access"`）** |
| 查询申请/任务 | `check_request` | `clearlink_check_request` | **`tasks/get`（`taskId = request_id`）** |
| 机主待审批列表 | `list_approvals` | `clearlink_list_approvals` | 未暴露（由 Web 审批台/MCP 承担） |
| 一次性批量审批 | `decide_batch` | `clearlink_decide_batch` | 未暴露（由 Web 审批台/MCP 承担） |
| 兑换授权/受控释放 | `fetch_grant` | `clearlink_fetch_grant` | 未暴露（最小桥不提供 `url` 产物端点） |
| 发布/更新 Wiki | `publish_wiki` | `clearlink_publish_wiki` | 未暴露（由 Web 审批台/MCP 承担） |
| 审计查询/验链 | `audit_tail` / `verify_audit_chain` | `clearlink_audit_tail` | 未暴露 |
| 授权列表 | `list_grants` | `clearlink_list_grants`（可选实现） | 未暴露 |

### R10.2 ODRL 概念映射（仅概念对齐，未实现策略引擎/序列化）
本草案不实现 ODRL 引擎，但领域模型刻意与 ODRL 信息模型同构，便于未来导出/导入策略：

| ClearLink 概念 | ODRL 对应（概念） | 说明 |
| --- | --- | --- |
| 资源 `resource_id` + `DataLabel.zone` | `odrl:target` + 自定义 `cl:zone` | 策略作用对象；RED 用 `odrl:prohibition` 表达本地禁止 |
| 机主 `owner_id` | `odrl:assigner` | 批准/授权主体 |
| 请求方/接收方 `recipient_id` | `odrl:assignee` | grant 绑定接收方 |
| 读取/批量申请/释放 | `odrl:action`（`read` / 自定义 `cl:requestAccess`、`cl:release`） | 四种释放形态可映射为 `cl:releaseSummary` 等细分动作 |
| `purpose`、`allowed_purposes` | `odrl:constraint`（`purpose` 左操作数 + `isAnyOf`/`eq`） | 用途不符 → `DENIED_PURPOSE` |
| `expires_at`、`grant_ttl_seconds` | 时间约束（`dateTime` + `lt`） | 请求 24h、grant 默认 1h |
| `uses_left=1` | 计数约束（`count`） | 一次性授权 |
| 机主审批 + 审批记录 | `odrl:duty`（自定义 `cl:ownerApproval`）+ 审计哈希链 | 批处理状态机见 R8 |
| `summary/excerpt/redacted/original` | 自定义动作层级/策略变体 | 只能降级：审批形态 ≤ 请求形态 |

## R11 — 最小桥实现边界（明确未做事项）

实现位置：`src/clearlink/a2a.py`；测试：`tests/test_a2a.py`。**这是最小子集，未运行官方 A2A TCK，不是完整的 A2A v1.0 实现。**

已实现（可测试）：
- `GET /.well-known/agent-card.json`：A2A v1.0 风格 Agent Card（`supportedInterfaces`/`capabilities.extensions`/`skills`），URL 使用配置 base URL 或请求 Host；支持 `make_server`（port=0 测试）、`run_server`、`python -m clearlink.a2a --user/--host/--port/--db/--home`。
- `POST /` JSON-RPC 2.0：`message/send`（`data` Part 优先、`text` JSON 兼容、顶层 `params.data` 兼容；调用 `request_access(agent="a2a:clearlink")`；返回 `result.task` + `decision` Artifact）、`tasks/get`（`taskId=request_id` → `check_request`，仅 requester/owner/admin）。
- 错误：非法 JSON → `-32700`；非法 JSON-RPC 请求 → `-32600`；未知方法 → `-32601`；ClearLink 错误 → `-32000`（`data: {code, details}`）；`tasks/get` 不存在 → `-32001`，权限不足/内部异常 → `-32603`（均不泄露原文/堆栈）。
- 响应/错误字符串经测试确认不含种子原文敏感值；未修改核心模块。

明确未实现（非目标 / 后续）：
- **未运行官方 A2A TCK，未用官方 `a2a-sdk` 联调**；不保证与任意 A2A 客户端/框架互操作。
- 无流式（SSE）、推送通知（webhook）、任务列表/取消/重新订阅、`extendedAgentCard`、gRPC 与 HTTP+JSON 绑定、多租户路由。
- 无 Agent Card JWS 签名、无 OAuth2/OIDC/mTLS/API Key 认证；身份即本地配置用户（演示用）。
- 未通过 A2A 暴露审批、发布 Wiki、`fetch_grant`、`url` 产物下载、目录搜索等其余能力（由 Web 审批台与 MCP 工具面承担）。
- 未实现 ODRL 序列化/导出、OPA/Cedar 策略引擎、Presidio 强依赖。
- 未实现真实企业审批系统对接（RED 仅本地阻断占位）。

## 非目标
- 成为 A2A 官方扩展或替代 A2A 核心协议。
- 在当前阶段实现完整 A2A v1.0 全部方法/传输/认证与官方 TCK 合规。
- 通过 A2A 传输大文件/原文件内联（`raw`）或音视频流式数据。
- 真实跨组织 PKI/身份联邦、多租户计费、企业审批系统集成。

## 变更记录
| 日期 | 标记 | 摘要 |
| --- | --- | --- |
| 2026-12-23 | ADDED | 初始草案：扩展 URI、Agent Card 声明、Message/Artifact 承载、DataLabel/WikiCard/DataRequest/ReleaseDecision/Receipt/Manifest Schema、三区规则、审批状态机、安全与隐私、MCP/ODRL 映射、最小桥边界（未跑 A2A TCK） |
