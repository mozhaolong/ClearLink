"""ClearLink MCP stdio 服务（零第三方依赖）。

协议要点：
- 传输：按行分隔的 JSON-RPC 2.0（stdin 每行一个 JSON，stdout 每行仅输出协议 JSON）。
- 日志：一律写 stderr，避免污染 stdout 协议流。
- 方法：initialize、notifications/initialized、ping、tools/list、tools/call。
- 工具：按 docs/specs/01-approval-engine.md R10 暴露协作与审批工具（含授权吊销与通知列表）。
- 安全：工具层只透传参数给 ClearLinkService；业务错误返回结构化错误 JSON（isError=true），
  未预期异常只返回安全提示，不泄露内部细节、原文敏感值或密钥。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Callable, Dict, IO, List, Optional, Tuple, Union

from . import __version__
from .config import get_db_path
from .errors import ClearLinkError, ValidationError
from .service import ClearLinkService
from .store import Store

SERVER_NAME = "clearlink"
SERVER_VERSION = __version__
DEFAULT_PROTOCOL_VERSION = "2025-06-18"

_MODE_ENUM = ["summary", "excerpt", "redacted", "original"]

ServiceFactory = Callable[[], ClearLinkService]
ServiceSource = Union[ClearLinkService, ServiceFactory, Any]


class _InvalidParams(Exception):
    """JSON-RPC 参数结构错误（映射为 -32602）。"""


# ---------------------------------------------------------------- 工具定义（R10）

TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "clearlink_whoami",
        "description": "查看当前 MCP 会话绑定的 ClearLink 用户身份、角色、所属组织与 clearance。",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "clearlink_search_catalog",
        "description": "搜索绿色区与黄色区资源目录（红色区不进入普通目录）；黄色区只展示 Wiki 摘要卡片。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "maxLength": 200,
                    "description": "可选关键字（空格分词，匹配标题、分类与黄色区 Wiki 文本）",
                },
                "zone": {
                    "type": "string",
                    "enum": ["GREEN", "AMBER"],
                    "description": "可选分区过滤；红色区不进入目录",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "可选分页大小（正整数；不传默认返回全部）",
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 0,
                    "description": "可选分页偏移（非负整数，默认 0）",
                },
            },
        },
    },
    {
        "name": "clearlink_get_wiki",
        "description": "读取指定资源的 Wiki 摘要卡片（黄色区先看摘要再申请；红色区仅返回阻断元数据）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "resource_id": {"type": "string", "minLength": 1, "description": "资源 ID"},
            },
            "required": ["resource_id"],
        },
    },
    {
        "name": "clearlink_read_resource",
        "description": "读取资源：绿色区可直接读取；黄色区需审批（机主可读自有资源）；红色区一律阻断。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "resource_id": {"type": "string", "minLength": 1, "description": "资源 ID"},
            },
            "required": ["resource_id"],
        },
    },
    {
        "name": "clearlink_request_access",
        "description": "批量申请资源访问（黄色区与红色区机主人工审批模式）：同一机主的资源合并为一个审批批次并通知机主，由机主一次性审批；批准后按原文发放授权。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "purpose": {
                    "type": "string",
                    "minLength": 3,
                    "maxLength": 200,
                    "description": "申请用途（3~200 字符，必填）",
                },
                "question": {
                    "type": "string",
                    "maxLength": 1000,
                    "description": "希望了解的问题（可选，≤1000 字符）",
                },
                "items": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 20,
                    "description": "申请的资源列表（最多 20 项，资源不可重复）",
                    "items": {
                        "type": "object",
                        "properties": {
                            "resource_id": {"type": "string", "minLength": 1, "description": "资源 ID"},
                            "requested_mode": {
                                "type": "string",
                                "enum": _MODE_ENUM,
                                "description": "请求的释放形态：摘要/摘录/脱敏/原文",
                            },
                            "reason": {
                                "type": "string",
                                "maxLength": 300,
                                "description": "申请该项的理由（可选，≤300 字符）",
                            },
                        },
                        "required": ["resource_id", "requested_mode"],
                    },
                },
            },
            "required": ["purpose", "items"],
        },
    },
    {
        "name": "clearlink_check_request",
        "description": "查询审批请求状态、各条目审批结果与绑定授权（仅请求方、机主或管理员可查）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "request_id": {"type": "string", "minLength": 1, "description": "审批请求 ID"},
            },
            "required": ["request_id"],
        },
    },
    {
        "name": "clearlink_list_approvals",
        "description": "机主（owner/admin）查看自己资源的待审批或全部请求；包含 Wiki 快照与内容哈希校验。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "enum": ["PENDING", "ALL"],
                    "default": "PENDING",
                    "description": "PENDING（默认）或 ALL",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "可选分页大小（正整数；不传默认返回全部）",
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 0,
                    "description": "可选分页偏移（非负整数，默认 0）",
                },
            },
        },
    },
    {
        "name": "clearlink_decide_batch",
        "description": "机主对审批请求一次性批量决策：必须覆盖全部待审批条目；不传 approved_mode 默认按原文（original）发放授权，显式传入 summary/excerpt/redacted/original 则按所选形态签发并降级释放；支持仅本次授权（one_time）与锁定审批时版本（pin_content_hash），可指定授权有效期（默认 7 天，60 秒 ~ 90 天），并可随时吊销。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "request_id": {"type": "string", "minLength": 1, "description": "审批请求 ID"},
                "note": {
                    "type": "string",
                    "maxLength": 500,
                    "description": "整批审批备注（可选，≤500 字符）",
                },
                "grant_ttl_seconds": {
                    "type": "integer",
                    "minimum": 60,
                    "maximum": 7776000,
                    "description": "本批批准授权的有效期（秒，可选，60 ~ 90 天；默认 7 天或机主配置）",
                },
                "decisions": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 20,
                    "description": "对请求内全部待审批条目的决定",
                    "items": {
                        "type": "object",
                        "properties": {
                            "item_id": {"type": "string", "minLength": 1, "description": "审批条目 ID"},
                            "decision": {
                                "type": "string",
                                "enum": ["approve", "deny"],
                                "description": "approve 批准或 deny 拒绝",
                            },
                            "approved_mode": {
                                "type": "string",
                                "enum": _MODE_ENUM,
                                "description": "释放形态（可选）：不传默认原文 original；显式传入 summary/excerpt/redacted/original 则按所选形态签发并降级释放（redacted 经 DLP 脱敏，summary/excerpt 不含敏感原文）",
                            },
                            "one_time": {
                                "type": "boolean",
                                "default": False,
                                "description": "可选：true 表示仅本次授权（uses_left=1，兑换一次后置 USED）；默认 false 为不限次数",
                            },
                            "pin_content_hash": {
                                "type": "boolean",
                                "default": False,
                                "description": "可选：true 表示锁定审批时内容版本，资源内容更新后授权自动撤销并拒绝放行",
                            },
                            "grant_ttl_seconds": {
                                "type": "integer",
                                "minimum": 60,
                                "maximum": 7776000,
                                "description": "单项批准授权有效期（秒，可选，60 ~ 90 天；优先于批次级设置）",
                            },
                            "note": {
                                "type": "string",
                                "maxLength": 300,
                                "description": "单项备注（可选，≤300 字符）",
                            },
                        },
                        "required": ["item_id", "decision"],
                    },
                },
            },
            "required": ["request_id", "decisions"],
        },
    },
    {
        "name": "clearlink_fetch_grant",
        "description": "被授权人兑换授权：按授权形态返回内容（默认原文；一次性授权兑换后置 USED；锁定版本授权在资源内容变更后拒绝放行）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "grant_id": {"type": "string", "minLength": 1, "description": "授权 ID"},
            },
            "required": ["grant_id"],
        },
    },
    {
        "name": "clearlink_publish_wiki",
        "description": "资源机主为黄色区资源发布/更新 Wiki 摘要（发布前经 DLP 检查，禁止包含敏感值）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "resource_id": {
                    "type": "string",
                    "minLength": 1,
                    "description": "黄色区资源 ID（仅资源机主可发布）",
                },
                "abstract": {
                    "type": "string",
                    "minLength": 10,
                    "maxLength": 800,
                    "description": "概述（10~800 字符，不得包含敏感值）",
                },
                "topics": {
                    "type": "array",
                    "maxItems": 12,
                    "items": {"type": "string", "maxLength": 60},
                    "description": "主题列表（可选，最多 12 项，每项 ≤60 字符）",
                },
                "entities": {
                    "type": "array",
                    "maxItems": 20,
                    "items": {"type": "string", "maxLength": 80},
                    "description": "涉及部门/系统/项目（可选，最多 20 项，每项 ≤80 字符，不含自然人敏感信息）",
                },
                "highlights": {
                    "type": "array",
                    "maxItems": 10,
                    "items": {"type": "string", "maxLength": 300},
                    "description": "可公开的要点（可选，最多 10 项，每项 ≤300 字符）",
                },
                "suggested_questions": {
                    "type": "array",
                    "maxItems": 8,
                    "items": {"type": "string", "maxLength": 200},
                    "description": "该文件能回答的问题（可选，最多 8 项，每项 ≤200 字符）",
                },
                "generated_by": {
                    "type": "string",
                    "maxLength": 80,
                    "description": "Wiki 生成者标识（可选，如 owner-agent 或 manual）",
                },
            },
            "required": ["resource_id", "abstract"],
        },
    },
    {
        "name": "clearlink_draft_wiki",
        "description": "资源机主为自己的黄色区资源生成确定性、经 DLP 清洗的 Wiki 摘要草稿（不会自动发布；审阅后调用 clearlink_publish_wiki）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "resource_id": {
                    "type": "string",
                    "minLength": 1,
                    "description": "黄色区资源 ID（仅资源机主可生成）",
                },
            },
            "required": ["resource_id"],
        },
    },
    {
        "name": "clearlink_audit_tail",
        "description": "机主（owner/admin）查看最近审计事件与哈希链校验结果（仅元数据，不含原文敏感值）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "default": 20,
                    "description": "返回最近多少条审计事件（1~200，默认 20）",
                },
            },
        },
    },
    {
        "name": "clearlink_list_grants",
        "description": "列出当前用户相关的授权（被授权给自己的、自己作为机主发放的；管理员可看全部），可按状态与范围过滤；包含友好展示字段、兑换次数与吊销原因。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "description": "可选状态过滤，如 ACTIVE / USED / EXPIRED / REVOKED",
                },
                "scope": {
                    "type": "string",
                    "enum": ["issued", "received"],
                    "description": "可选范围过滤：issued 仅自己签发的 / received 仅授予给自己的",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "可选分页大小（正整数；不传默认返回全部）",
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 0,
                    "description": "可选分页偏移（非负整数，默认 0）",
                },
            },
        },
    },
    {
        "name": "clearlink_revoke_grant",
        "description": "机主（owner/admin）吊销授权：支持单条 grant_id、批量 grant_ids，或 revoke_all_active=true 一键吊销本人名下全部有效授权，可附带原因。吊销与通行模式联动：一键吊销全部时默认自动关闭通行模式（黄色区恢复 approval、红色区恢复 company）；单条/多选吊销默认保留通行模式，但被吊销资源会立即阻断通行直读，传 disable_passthrough=true 可同步关闭通行模式。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "grant_id": {
                    "type": "string",
                    "minLength": 1,
                    "description": "单条授权 ID（可选，与 grant_ids/revoke_all_active 互斥）",
                },
                "grant_ids": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 500,
                    "items": {"type": "string", "minLength": 1},
                    "description": "批量吊销的授权 ID 列表（可选，仅限自己签发的授权）",
                },
                "revoke_all_active": {
                    "type": "boolean",
                    "default": False,
                    "description": "一键吊销当前机主名下全部有效授权（可选；默认同时关闭通行模式）",
                },
                "disable_passthrough": {
                    "type": "boolean",
                    "description": "可选：吊销时是否同步关闭机主已开启的通行模式（黄色区恢复 approval、红色区恢复 company）。一键吊销全部（revoke_all_active=true）时默认 true；单条/多选吊销默认 false（被吊销资源仍会立即阻断通行直读）。",
                },
                "reason": {
                    "type": "string",
                    "maxLength": 300,
                    "description": "吊销原因（可选，≤300 字符）",
                },
            },
        },
    },
    {
        "name": "clearlink_list_notifications",
        "description": "查看当前用户的通知（申请提交后触达机主，仅含元数据摘要）；支持仅看未读，以及拉取时顺便标为已读。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "unread_only": {
                    "type": "boolean",
                    "default": False,
                    "description": "仅返回未读通知（可选）",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "default": 30,
                    "description": "最多返回的通知条数（1~200，默认 30）",
                },
                "mark_read": {
                    "type": "boolean",
                    "default": False,
                    "description": "拉取时顺便将返回的通知标为已读（可选）",
                },
            },
        },
    },
]


# ---------------------------------------------------------------- 参数辅助


def _required_str(args: Dict[str, Any], key: str) -> str:
    if key not in args or args[key] is None:
        raise ValidationError(f"缺少必填参数: {key}")
    value = args[key]
    if not isinstance(value, str):
        raise ValidationError(f"参数 {key} 必须是字符串")
    if not value.strip():
        raise ValidationError(f"参数 {key} 不能为空")
    return value


def _optional_str(args: Dict[str, Any], key: str, default: Optional[str] = None) -> Optional[str]:
    if key not in args or args[key] is None:
        return default
    value = args[key]
    if not isinstance(value, str):
        raise ValidationError(f"参数 {key} 必须是字符串")
    return value


def _optional_bool(args: Dict[str, Any], key: str, default: bool = False) -> bool:
    if key not in args or args[key] is None:
        return default
    value = args[key]
    if not isinstance(value, bool):
        raise ValidationError(f"参数 {key} 必须是布尔值")
    return value


# ---------------------------------------------------------------- 工具实现


def _tool_whoami(service: ClearLinkService, args: Dict[str, Any]) -> Dict[str, Any]:
    return service.whoami()


def _tool_search_catalog(service: ClearLinkService, args: Dict[str, Any]) -> Dict[str, Any]:
    query = _optional_str(args, "query", "") or ""
    zone = _optional_str(args, "zone", None)
    limit = args.get("limit")
    offset = args.get("offset", 0)
    if offset is None:
        offset = 0
    return service.search_catalog(query=query, zone=zone, limit=limit, offset=offset)


def _tool_get_wiki(service: ClearLinkService, args: Dict[str, Any]) -> Dict[str, Any]:
    return service.get_wiki(_required_str(args, "resource_id"))


def _tool_read_resource(service: ClearLinkService, args: Dict[str, Any]) -> Dict[str, Any]:
    return service.read_resource(_required_str(args, "resource_id"))


def _tool_request_access(service: ClearLinkService, args: Dict[str, Any]) -> Dict[str, Any]:
    purpose = _required_str(args, "purpose")
    question = _optional_str(args, "question", "") or ""
    # items 内 reason 为可选字段，交由 service.request_access 统一校验与规范化
    items = args.get("items")
    return service.request_access(purpose=purpose, items=items, question=question)


def _tool_check_request(service: ClearLinkService, args: Dict[str, Any]) -> Dict[str, Any]:
    return service.check_request(_required_str(args, "request_id"))


def _tool_list_approvals(service: ClearLinkService, args: Dict[str, Any]) -> Dict[str, Any]:
    status = _optional_str(args, "status", "PENDING") or "PENDING"
    limit = args.get("limit")
    offset = args.get("offset", 0)
    if offset is None:
        offset = 0
    return service.list_approvals(status=status, limit=limit, offset=offset)


def _tool_decide_batch(service: ClearLinkService, args: Dict[str, Any]) -> Dict[str, Any]:
    request_id = _required_str(args, "request_id")
    note = _optional_str(args, "note", "") or ""
    decisions = args.get("decisions")
    grant_ttl_seconds = args.get("grant_ttl_seconds")
    return service.decide_batch(
        request_id,
        decisions,
        note=note,
        grant_ttl_seconds=grant_ttl_seconds,
    )


def _tool_fetch_grant(service: ClearLinkService, args: Dict[str, Any]) -> Dict[str, Any]:
    return service.fetch_grant(_required_str(args, "grant_id"))


def _tool_publish_wiki(service: ClearLinkService, args: Dict[str, Any]) -> Dict[str, Any]:
    resource_id = _required_str(args, "resource_id")
    abstract = _required_str(args, "abstract")
    payload: Dict[str, Any] = {"abstract": abstract}
    for key in ("topics", "entities", "highlights", "suggested_questions", "generated_by"):
        if key in args and args[key] is not None:
            payload[key] = args[key]
    return service.publish_wiki(resource_id, payload)


def _tool_draft_wiki(service: ClearLinkService, args: Dict[str, Any]) -> Dict[str, Any]:
    return service.draft_wiki(_required_str(args, "resource_id"))


def _tool_audit_tail(service: ClearLinkService, args: Dict[str, Any]) -> Dict[str, Any]:
    limit = args.get("limit", 20)
    if limit is None:
        limit = 20
    return service.audit_tail(limit=limit)


def _tool_list_grants(service: ClearLinkService, args: Dict[str, Any]) -> Dict[str, Any]:
    status = _optional_str(args, "status", None)
    scope = _optional_str(args, "scope", None)
    limit = args.get("limit")
    offset = args.get("offset", 0)
    if offset is None:
        offset = 0
    return service.list_grants(status=status, scope=scope, limit=limit, offset=offset)


def _tool_revoke_grant(service: ClearLinkService, args: Dict[str, Any]) -> Dict[str, Any]:
    grant_id = _optional_str(args, "grant_id", None)
    if grant_id is not None and not grant_id.strip():
        raise ValidationError("参数 grant_id 不能为空")
    grant_ids = args.get("grant_ids")
    revoke_all_active = _optional_bool(args, "revoke_all_active", False)
    reason = _optional_str(args, "reason", "") or ""
    disable_passthrough_raw = args.get("disable_passthrough")
    if disable_passthrough_raw is not None:
        disable_passthrough: Optional[bool] = _optional_bool(
            args, "disable_passthrough", False
        )
    else:
        disable_passthrough = None
    if grant_id is not None:
        if grant_ids is not None or revoke_all_active:
            raise ValidationError("grant_id 与 grant_ids/revoke_all_active 只能二选一")
        return service.revoke_grant(
            grant_id,
            reason=reason,
            disable_passthrough=bool(disable_passthrough) if disable_passthrough is not None else False,
        )
    return service.revoke_grants(
        grant_ids=grant_ids,
        revoke_all_active=revoke_all_active,
        disable_passthrough=disable_passthrough,
        reason=reason,
    )


def _tool_list_notifications(
    service: ClearLinkService, args: Dict[str, Any]
) -> Dict[str, Any]:
    unread_only = _optional_bool(args, "unread_only", False)
    mark_read = _optional_bool(args, "mark_read", False)
    limit = args.get("limit", 30)
    if limit is None:
        limit = 30
    result = service.list_notifications(unread_only=unread_only, limit=limit)
    if mark_read:
        ids = [item["id"] for item in result.get("notifications", [])]
        marked = service.mark_notifications_read(ids)
        result["marked_count"] = int(marked.get("marked_count") or 0)
        result["unread_count"] = int(marked.get("unread_count") or 0)
        read_at = marked.get("read_at")
        for item in result.get("notifications", []):
            item["is_read"] = 1
            if read_at:
                item["read_at"] = read_at
    else:
        result["marked_count"] = 0
    return result


_TOOL_HANDLERS: Dict[str, Callable[[ClearLinkService, Dict[str, Any]], Dict[str, Any]]] = {
    "clearlink_whoami": _tool_whoami,
    "clearlink_search_catalog": _tool_search_catalog,
    "clearlink_get_wiki": _tool_get_wiki,
    "clearlink_read_resource": _tool_read_resource,
    "clearlink_request_access": _tool_request_access,
    "clearlink_check_request": _tool_check_request,
    "clearlink_list_approvals": _tool_list_approvals,
    "clearlink_decide_batch": _tool_decide_batch,
    "clearlink_fetch_grant": _tool_fetch_grant,
    "clearlink_publish_wiki": _tool_publish_wiki,
    "clearlink_draft_wiki": _tool_draft_wiki,
    "clearlink_audit_tail": _tool_audit_tail,
    "clearlink_list_grants": _tool_list_grants,
    "clearlink_revoke_grant": _tool_revoke_grant,
    "clearlink_list_notifications": _tool_list_notifications,
}


# ---------------------------------------------------------------- JSON-RPC 处理


def _tool_result(payload: Dict[str, Any], *, is_error: bool) -> Dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "isError": is_error,
    }


_ERROR_GUIDANCE: Dict[str, tuple] = {
    "INTERNAL_ERROR": (True, "服务内部错误，可稍后重试；若持续失败请查看服务端日志"),
    "VALIDATION_ERROR": (False, "请检查参数名、类型与取值范围后修正再调用"),
    "UNAUTHENTICATED": (False, "请确认当前 MCP 会话绑定的用户已注册并重新启动服务"),
    "PERMISSION_DENIED": (False, "当前用户无权执行该操作，请切换为对应机主或请求方身份"),
    "NOT_FOUND": (False, "目标不存在，请先列出目录/请求/授权确认正确的 ID"),
    "APPROVAL_REQUIRED": (False, "请先通过 clearlink_request_access 提交批量申请，获批后再读取"),
    "COMPANY_APPROVAL_REQUIRED": (False, "红色区需走公司审批系统，本地网关不释放"),
    "INSUFFICIENT_CLEARANCE": (False, "当前用户 clearance 不足，请联系管理员或机主"),
    "INVALID_STATE": (False, "当前状态不允许该操作，请先查询请求或授权最新状态"),
    "GRANT_INVALID": (False, "请检查授权状态/有效期；必要时重新提交访问申请"),
    "STALE_RESOURCE": (False, "资源或授权快照已变化，请重新提交访问申请"),
}


def _error_guidance(code: str) -> tuple:
    if code in _ERROR_GUIDANCE:
        return _ERROR_GUIDANCE[code]
    return (False, "请根据错误信息修正调用方式，必要时联系机主")


def _with_error_guidance(payload: Dict[str, Any]) -> Dict[str, Any]:
    """为工具错误响应统一补充 retryable 与面向 LLM 的 hint，保留原有 error/code/message。"""
    error = payload.get("error")
    if not isinstance(error, dict):
        error = {
            "code": "INTERNAL_ERROR",
            "message": "工具执行失败：服务内部错误",
            "details": {},
        }
        payload = {"error": error}
    code = str(error.get("code") or "INTERNAL_ERROR")
    retryable, hint = _error_guidance(code)
    error["retryable"] = retryable
    error["hint"] = hint
    payload["retryable"] = retryable
    payload["hint"] = hint
    return payload


def _internal_error_result() -> Dict[str, Any]:
    return _tool_result(
        _with_error_guidance(
            {
                "error": {
                    "code": "INTERNAL_ERROR",
                    "message": "工具执行失败：服务内部错误",
                    "details": {},
                }
            }
        ),
        is_error=True,
    )


def _error_response(
    req_id: Any, code: int, message: str, *, retryable: Optional[bool] = None, hint: Optional[str] = None
) -> Dict[str, Any]:
    if retryable is None:
        retryable = code == -32603
    if hint is None:
        hint = "请修正 JSON-RPC 请求格式或参数后重试" if code != -32603 else "服务内部错误，可稍后重试"
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": code,
            "message": message,
            "retryable": bool(retryable),
            "hint": hint,
        },
    }


def _acquire_service(service_source: ServiceSource) -> Tuple[Any, bool]:
    """返回 (service, 是否需要关闭底层 Store)。"""
    if isinstance(service_source, ClearLinkService):
        return service_source, False
    if callable(service_source):
        return service_source(), True
    return service_source, False


def _handle_initialize(params: Dict[str, Any]) -> Dict[str, Any]:
    version = params.get("protocolVersion")
    if version is None:
        version = DEFAULT_PROTOCOL_VERSION
    if not isinstance(version, str):
        raise _InvalidParams("protocolVersion 必须是字符串")
    version_text = version.strip() or DEFAULT_PROTOCOL_VERSION
    return {
        "protocolVersion": version_text,
        "capabilities": {"tools": {"listChanged": False}},
        "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
    }


def _handle_tools_call(params: Dict[str, Any], service_source: ServiceSource) -> Dict[str, Any]:
    name = params.get("name")
    if not isinstance(name, str) or not name.strip():
        raise _InvalidParams("tools/call 需要非空字符串参数 name")
    name = name.strip()
    arguments = params.get("arguments")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise _InvalidParams("tools/call 的 arguments 必须是 JSON 对象")
    handler = _TOOL_HANDLERS.get(name)
    if handler is None:
        raise _InvalidParams(f"未知工具: {name}")

    service: Any = None
    should_close = False
    try:
        service, should_close = _acquire_service(service_source)
        result = handler(service, arguments)
        if not isinstance(result, dict):
            raise TypeError("工具返回值必须是 dict")
        return _tool_result(result, is_error=False)
    except ClearLinkError as exc:
        # to_dict 仅包含 code/message/details，核心错误不携带原文敏感值或密钥
        return _tool_result(_with_error_guidance(exc.to_dict()), is_error=True)
    except Exception as exc:  # noqa: BLE001 - 统一转为安全错误，防止服务崩溃
        try:
            print(
                f"[{SERVER_NAME}-mcp] 工具 {name} 内部错误: {type(exc).__name__}",
                file=sys.stderr,
            )
        except Exception:
            pass
        return _internal_error_result()
    finally:
        if should_close and service is not None:
            store = getattr(service, "store", None)
            if store is not None:
                try:
                    store.close()
                except Exception:
                    pass


def _handle_message(message: Any, service_source: ServiceSource) -> Optional[Dict[str, Any]]:
    if not isinstance(message, dict):
        return _error_response(None, -32600, "Invalid Request")
    has_id = "id" in message
    req_id = message.get("id")
    method = message.get("method")
    if not isinstance(method, str) or not method:
        if not has_id:
            return None
        return _error_response(req_id, -32600, "Invalid Request")

    # notifications/initialized 按协议为通知，不产生任何响应
    if method == "notifications/initialized":
        return None

    params = message.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        if not has_id:
            return None
        return _error_response(req_id, -32602, "Invalid params: params 必须是对象")

    try:
        if method == "initialize":
            result = _handle_initialize(params)
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOL_DEFINITIONS}
        elif method == "tools/call":
            result = _handle_tools_call(params, service_source)
        else:
            if not has_id:
                return None
            return _error_response(req_id, -32601, f"Method not found: {method}")
    except _InvalidParams as exc:
        if not has_id:
            return None
        return _error_response(req_id, -32602, f"Invalid params: {exc}")

    if not has_id:
        return None
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _write_json_line(stream: IO[str], payload: Dict[str, Any]) -> None:
    line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    stream.write(line + "\n")
    try:
        stream.flush()
    except (AttributeError, ValueError, OSError):
        pass


def run_stdio(
    service: ServiceSource,
    stdin: Optional[IO[str]] = None,
    stdout: Optional[IO[str]] = None,
) -> int:
    """运行 MCP stdio 循环，直到 stdin EOF；EOF 时返回退出码 0。

    `service` 可以是已构造的 ClearLinkService（直接复用），也可以是返回 ClearLinkService
    的无参工厂（每次工具调用按需创建并自动关闭底层 Store）。
    """
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    while True:
        line = in_stream.readline()
        if not line:
            return 0
        text = line.strip()
        if not text:
            continue
        try:
            message = json.loads(text)
        except (TypeError, ValueError):
            _write_json_line(out_stream, _error_response(None, -32700, "Parse error"))
            continue
        response = _handle_message(message, service)
        if response is not None:
            _write_json_line(out_stream, response)


# ---------------------------------------------------------------- 入口


def _configure_stdio_utf8() -> None:
    """MCP stdio 使用 UTF-8；Windows 管道下显式统一编码与换行，避免本地码页干扰。"""
    try:
        reconfigure_in = getattr(sys.stdin, "reconfigure", None)
        if reconfigure_in is not None:
            reconfigure_in(encoding="utf-8", errors="replace")
    except Exception:
        pass
    try:
        reconfigure_out = getattr(sys.stdout, "reconfigure", None)
        if reconfigure_out is not None:
            reconfigure_out(encoding="utf-8", errors="replace", newline="\n")
    except Exception:
        pass


def _make_service_factory(
    user_id: str,
    home: Optional[str],
    db_path: Optional[str],
) -> ServiceFactory:
    def _factory() -> ClearLinkService:
        store = Store(get_db_path(home=home, db_path=db_path))
        try:
            return ClearLinkService(store, user_id)
        except Exception:
            store.close()
            raise

    return _factory


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="clearlink-mcp",
        description="ClearLink MCP stdio 服务（按行分隔的 JSON-RPC 2.0）",
    )
    parser.add_argument(
        "--user",
        default=os.environ.get("CLEARLINK_USER") or "bob",
        help="当前 MCP 会话绑定的 ClearLink 用户（默认读取 CLEARLINK_USER，否则 bob）",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="SQLite 数据库文件路径（默认使用 CLEARLINK_HOME/clearlink.db）",
    )
    parser.add_argument(
        "--home",
        default=None,
        help="运行数据目录（默认 var/ 或 CLEARLINK_HOME）",
    )
    args = parser.parse_args(argv)
    user_id = (args.user or "").strip() or "bob"
    _configure_stdio_utf8()
    factory = _make_service_factory(user_id, args.home, args.db)
    return run_stdio(factory)


__all__ = [
    "DEFAULT_PROTOCOL_VERSION",
    "SERVER_NAME",
    "SERVER_VERSION",
    "TOOL_DEFINITIONS",
    "main",
    "run_stdio",
]
