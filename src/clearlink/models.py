"""ClearLink 领域枚举、通用规范化与哈希/时间工具。"""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from .errors import AuthenticationError, ValidationError

# ---------------------------------------------------------------- 枚举与排序

ZONE_GREEN = "GREEN"
ZONE_AMBER = "AMBER"
ZONE_RED = "RED"
ZONES = (ZONE_GREEN, ZONE_AMBER, ZONE_RED)
ZONE_RANK = {ZONE_GREEN: 1, ZONE_AMBER: 2, ZONE_RED: 3}
ZONE_LABELS = {
    ZONE_GREEN: "绿色区（自由区，可直接读取）",
    ZONE_AMBER: "黄色区（需机主审批；先读 Wiki 摘要再批量申请）",
    ZONE_RED: "红色区（需公司系统审批，本地阻断）",
}
_ZONE_ALIASES = {
    "green": ZONE_GREEN,
    "public": ZONE_GREEN,
    "free": ZONE_GREEN,
    "绿色": ZONE_GREEN,
    "绿区": ZONE_GREEN,
    "amber": ZONE_AMBER,
    "yellow": ZONE_AMBER,
    "confidential": ZONE_AMBER,
    "medium": ZONE_AMBER,
    "黄色": ZONE_AMBER,
    "黄区": ZONE_AMBER,
    "red": ZONE_RED,
    "secret": ZONE_RED,
    "restricted": ZONE_RED,
    "红色": ZONE_RED,
    "红区": ZONE_RED,
}

MODE_SUMMARY = "summary"
MODE_EXCERPT = "excerpt"
MODE_REDACTED = "redacted"
MODE_ORIGINAL = "original"
RELEASE_MODES = (MODE_SUMMARY, MODE_EXCERPT, MODE_REDACTED, MODE_ORIGINAL)
MODE_RANK = {
    MODE_SUMMARY: 1,
    MODE_EXCERPT: 2,
    MODE_REDACTED: 3,
    MODE_ORIGINAL: 4,
}
MODE_LABELS = {
    MODE_SUMMARY: "受控摘要（基于 Wiki）",
    MODE_EXCERPT: "摘录（截断 + 脱敏）",
    MODE_REDACTED: "脱敏全文",
    MODE_ORIGINAL: "原文（仅机主显式批准）",
}
_MODE_ALIASES = {
    "summary": MODE_SUMMARY,
    "摘要": MODE_SUMMARY,
    "excerpt": MODE_EXCERPT,
    "摘录": MODE_EXCERPT,
    "redacted": MODE_REDACTED,
    "脱敏": MODE_REDACTED,
    "脱敏全文": MODE_REDACTED,
    "original": MODE_ORIGINAL,
    "原文": MODE_ORIGINAL,
}

ROLE_OWNER = "owner"
ROLE_MEMBER = "member"
ROLE_ADMIN = "admin"
ROLES = (ROLE_OWNER, ROLE_MEMBER, ROLE_ADMIN)

REQUEST_PENDING = "PENDING"
REQUEST_APPROVED = "APPROVED"
REQUEST_PARTIAL = "PARTIAL"
REQUEST_DENIED = "DENIED"
REQUEST_EXPIRED = "EXPIRED"
REQUEST_STATUSES = (
    REQUEST_PENDING,
    REQUEST_APPROVED,
    REQUEST_PARTIAL,
    REQUEST_DENIED,
    REQUEST_EXPIRED,
)

ITEM_PENDING = "PENDING"
ITEM_APPROVED = "APPROVED"
ITEM_DENIED = "DENIED"
ITEM_STALE = "STALE"
ITEM_EXPIRED = "EXPIRED"
ITEM_BLOCKED_RED = "BLOCKED_RED"
ITEM_BLOCKED_CLEARANCE = "BLOCKED_CLEARANCE"
ITEM_DENIED_PURPOSE = "DENIED_PURPOSE"
ITEM_BLOCKED_WIKI_MISSING = "BLOCKED_WIKI_MISSING"
ITEM_FREE = "FREE"
ITEM_OWNER_FREE = "OWNER_FREE"
ITEM_PASSTHROUGH = "PASSTHROUGH"

GRANT_ACTIVE = "ACTIVE"
GRANT_USED = "USED"
GRANT_EXPIRED = "EXPIRED"
GRANT_REVOKED = "REVOKED"
# uses_left == -1 表示不限次数（授权在一周有效期内可反复读取）
GRANT_UNLIMITED_USES = -1

# 机主自定义授权有效期（时分秒）：默认 7 天，可配置范围 60 秒 ~ 90 天
GRANT_TTL_OPTIONS = [
    (86400, "1 天"),
    (259200, "3 天"),
    (604800, "7 天（默认）"),
    (1209600, "14 天"),
    (2592000, "30 天"),
]
DEFAULT_GRANT_TTL_SECONDS = 604800
MIN_GRANT_TTL_SECONDS = 60
MAX_GRANT_TTL_SECONDS = 90 * 24 * 3600

DECISION_APPROVE = "approve"
DECISION_DENY = "deny"
DECISIONS = (DECISION_APPROVE, DECISION_DENY)

# ---------------------------------------------------------------- 访问策略（审批台「通行模式」）
AMBER_MODE_APPROVAL = "approval"
AMBER_MODE_PASSTHROUGH = "passthrough"
AMBER_MODES = (AMBER_MODE_APPROVAL, AMBER_MODE_PASSTHROUGH)
AMBER_MODE_LABELS = {
    AMBER_MODE_APPROVAL: "正常审批模式（默认）",
    AMBER_MODE_PASSTHROUGH: "通行模式（免审批，直接可读原文）",
}

RED_MODE_COMPANY = "company"
RED_MODE_MANUAL = "manual"
RED_MODE_PASSTHROUGH = "passthrough"
RED_MODES = (RED_MODE_COMPANY, RED_MODE_MANUAL, RED_MODE_PASSTHROUGH)
RED_MODE_LABELS = {
    RED_MODE_COMPANY: "公司系统审批（默认，本地阻断）",
    RED_MODE_MANUAL: "机主人工审批（类似黄色区批量审批）",
    RED_MODE_PASSTHROUGH: "通行模式（免审批，直接可读原文）",
}

# 通行模式自动过期时长范围（60 秒 ~ 7 天）
MIN_PASSTHROUGH_EXPIRES_SECONDS = 60
MAX_PASSTHROUGH_EXPIRES_SECONDS = 86400 * 7

POLICY_VERSION = "clearlink-policy-v1"

# ---------------------------------------------------------------- 时间与 ID


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: Optional[datetime] = None) -> str:
    value = dt or utcnow()
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    value = value.astimezone(timezone.utc).replace(microsecond=0)
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(ts: str) -> datetime:
    if not isinstance(ts, str) or not ts:
        raise ValidationError("无效的时间戳")
    text = ts.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValidationError(f"无效的时间戳: {ts!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def new_id(prefix: str) -> str:
    """生成带前缀的随机 ID（不含敏感信息）。"""
    return f"{prefix}_{secrets.token_hex(8)}"


# ---------------------------------------------------------------- 哈希与 JSON


def sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


# ---------------------------------------------------------------- 规范化


def normalize_zone(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("zone 不能为空，应为 GREEN / AMBER / RED")
    key = value.strip().lower()
    if key in _ZONE_ALIASES:
        return _ZONE_ALIASES[key]
    upper = value.strip().upper()
    if upper in ZONES:
        return upper
    raise ValidationError(f"未知的 zone: {value!r}（应为 GREEN / AMBER / RED）")


def normalize_mode(value: Any, field: str = "mode") -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} 不能为空，应为 summary / excerpt / redacted / original")
    key = value.strip().lower()
    if key in _MODE_ALIASES:
        return _MODE_ALIASES[key]
    raise ValidationError(f"未知的 {field}: {value!r}")


def normalize_role(value: Any) -> str:
    if not isinstance(value, str) or value.strip().lower() not in ROLES:
        raise ValidationError(f"未知角色: {value!r}（应为 owner / member / admin）")
    return value.strip().lower()


def normalize_amber_mode(value: Any, field: str = "amber_mode") -> str:
    if not isinstance(value, str) or value.strip().lower() not in AMBER_MODES:
        raise ValidationError(f"未知的 {field}: {value!r}（应为 approval / passthrough）")
    return value.strip().lower()


def normalize_red_mode(value: Any, field: str = "red_mode") -> str:
    if not isinstance(value, str) or value.strip().lower() not in RED_MODES:
        raise ValidationError(f"未知的 {field}: {value!r}（应为 company / manual / passthrough）")
    return value.strip().lower()


def normalize_grant_ttl_seconds(value: Any, field: str = "grant_ttl_seconds") -> int:
    """校验机主自定义授权有效期（秒）：支持整数或数字字符串，范围 60 秒 ~ 90 天。"""
    if isinstance(value, bool):
        raise ValidationError(f"{field} 必须是整数（秒）")
    if isinstance(value, int):
        ttl = value
    elif isinstance(value, str) and value.strip():
        try:
            ttl = int(value.strip(), 10)
        except ValueError as exc:
            raise ValidationError(f"{field} 必须是整数（秒）") from exc
    else:
        raise ValidationError(f"{field} 必须是整数（秒）")
    if ttl < MIN_GRANT_TTL_SECONDS or ttl > MAX_GRANT_TTL_SECONDS:
        raise ValidationError(
            f"{field} 必须在 {MIN_GRANT_TTL_SECONDS}~{MAX_GRANT_TTL_SECONDS} 秒之间（60 秒 ~ 90 天）"
        )
    return ttl


def normalize_passthrough_expires_seconds(
    value: Any, field: str = "expires_in_seconds"
) -> int:
    """校验通行模式自动过期时长（秒）：支持整数或数字字符串，范围 60 秒 ~ 7 天。"""
    if isinstance(value, bool):
        raise ValidationError(f"{field} 必须是正整数（秒）")
    if isinstance(value, int):
        seconds = value
    elif isinstance(value, str) and value.strip():
        try:
            seconds = int(value.strip(), 10)
        except ValueError as exc:
            raise ValidationError(f"{field} 必须是正整数（秒）") from exc
    else:
        raise ValidationError(f"{field} 必须是正整数（秒）")
    if seconds < MIN_PASSTHROUGH_EXPIRES_SECONDS or seconds > MAX_PASSTHROUGH_EXPIRES_SECONDS:
        raise ValidationError(
            f"{field} 必须在 {MIN_PASSTHROUGH_EXPIRES_SECONDS}~"
            f"{MAX_PASSTHROUGH_EXPIRES_SECONDS} 秒之间（60 秒 ~ 7 天）"
        )
    return seconds


def clean_str(
    value: Any,
    field: str,
    *,
    required: bool = False,
    min_len: int = 0,
    max_len: int = 1000,
    default: str = "",
) -> str:
    if value is None:
        value = default
    if not isinstance(value, str):
        raise ValidationError(f"{field} 必须是字符串")
    text = value.strip()
    if not text:
        if required:
            raise ValidationError(f"{field} 不能为空")
        return ""
    if len(text) < min_len:
        raise ValidationError(f"{field} 至少需要 {min_len} 个字符")
    if len(text) > max_len:
        raise ValidationError(f"{field} 不能超过 {max_len} 个字符")
    return text


def clean_str_list(
    value: Any,
    field: str,
    *,
    max_items: int = 20,
    max_len: int = 200,
    required: bool = False,
) -> List[str]:
    if value is None:
        value = []
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{field} 必须是字符串数组")
    if required and not value:
        raise ValidationError(f"{field} 不能为空")
    if len(value) > max_items:
        raise ValidationError(f"{field} 最多 {max_items} 项")
    out: List[str] = []
    for idx, item in enumerate(value):
        if not isinstance(item, str):
            raise ValidationError(f"{field}[{idx}] 必须是字符串")
        text = item.strip()
        if not text:
            continue
        if len(text) > max_len:
            raise ValidationError(f"{field}[{idx}] 不能超过 {max_len} 个字符")
        out.append(text)
    return out


def normalize_user_id(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AuthenticationError("用户标识不能为空")
    text = value.strip()
    if len(text) > 64 or any(ch.isspace() for ch in text):
        raise ValidationError("用户标识格式非法")
    return text


def chunked(seq: Iterable[Any], size: int) -> List[List[Any]]:
    items = list(seq)
    return [items[i : i + size] for i in range(0, len(items), size)]
