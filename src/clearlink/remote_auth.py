"""ClearLink 远程身份模块：一次性配对邀请 + 个人访问 Token（零第三方依赖）。

设计要点：
- 直接复用传入的 Store（只使用 store.conn / store.transaction() / store.append_audit()），
  不修改 store.py 源码；首次构造时幂等创建 pairing_invites 与 api_tokens 两张表。
- 数据库只存配对码与 Token 的 SHA-256 哈希及安全展示前缀，绝不保存明文。
- 所有鉴权失败统一抛出 AuthenticationError（避免状态枚举）；所有审计明细不含明文
  配对码、明文 Token 或敏感原文。
"""

from __future__ import annotations

import hmac
import secrets
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import __version__, dlp, models, notify
from .errors import (
    AuthenticationError,
    InvalidStateError,
    NotFoundError,
    PermissionDeniedError,
    ValidationError,
)
from .store import Store

INVITE_CODE_PREFIX = "clpair_"
TOKEN_SECRET_PREFIX = "cltok_"
DEFAULT_INVITE_TTL_SECONDS = 900
DEFAULT_TOKEN_TTL_SECONDS = 2592000  # 30 天
MIN_INVITE_TTL_SECONDS = 60
MAX_INVITE_TTL_SECONDS = 24 * 3600  # 1 天
MIN_INVITE_TOKEN_TTL_SECONDS = 60
MAX_INVITE_TOKEN_TTL_SECONDS = 365 * 24 * 3600  # 365 天
PREFIX_MAX_LEN = 12

# 访客主动敲门建联（join_requests）
JOIN_SECRET_PREFIX = "clsec_"
JOIN_PENDING = "PENDING"
JOIN_APPROVED = "APPROVED"
JOIN_DENIED = "DENIED"
JOIN_CLAIMED = "CLAIMED"
JOIN_EXPIRED = "EXPIRED"
JOIN_STATUS_CANCELLED = "CANCELLED"
JOIN_CANCELLED = JOIN_STATUS_CANCELLED
DEFAULT_JOIN_TTL_SECONDS = 86400  # 24 小时
MIN_JOIN_TTL_SECONDS = 60
MAX_JOIN_TTL_SECONDS = 7 * 24 * 3600  # 7 天
MIN_JOIN_TOKEN_TTL_SECONDS = 60
MAX_JOIN_TOKEN_TTL_SECONDS = 365 * 24 * 3600  # 365 天
JOIN_CLAIM_INVALID_MESSAGE = "建联申请凭证无效"

INVITE_STATUS_PENDING = "PENDING"
INVITE_STATUS_CLAIMED = "CLAIMED"
INVITE_STATUS_REVOKED = "REVOKED"
INVITE_STATUS_EXPIRED = "EXPIRED"

TOKEN_STATUS_ACTIVE = "ACTIVE"
TOKEN_STATUS_REVOKED = "REVOKED"
TOKEN_STATUS_EXPIRED = "EXPIRED"

INVITE_URI_SCHEME = "clearlink-invite"
INVITE_URI_VERSION = "v1"

_INVALID_INVITE_MESSAGE = "配对邀请码无效或已过期"

_REMOTE_SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS pairing_invites (
        id TEXT PRIMARY KEY,
        code_hash TEXT NOT NULL UNIQUE,
        code_prefix TEXT NOT NULL,
        target_user_id TEXT NOT NULL,
        target_display_name TEXT NOT NULL DEFAULT '',
        target_role TEXT NOT NULL DEFAULT 'member',
        target_org TEXT NOT NULL DEFAULT 'remote-collab',
        target_clearance TEXT NOT NULL DEFAULT 'AMBER',
        created_by TEXT NOT NULL,
        note TEXT NOT NULL DEFAULT '',
        token_ttl_seconds INTEGER,
        status TEXT NOT NULL DEFAULT 'PENDING',
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        claimed_at TEXT,
        claimed_token_id TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS api_tokens (
        id TEXT PRIMARY KEY,
        token_hash TEXT NOT NULL UNIQUE,
        token_prefix TEXT NOT NULL,
        user_id TEXT NOT NULL,
        label TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL,
        invite_id TEXT,
        status TEXT NOT NULL DEFAULT 'ACTIVE',
        created_at TEXT NOT NULL,
        expires_at TEXT,
        last_used_at TEXT,
        revoked_at TEXT,
        revoked_by TEXT,
        revoke_reason TEXT NOT NULL DEFAULT ''
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_pairing_invites_created_by ON pairing_invites(created_by)",
    "CREATE INDEX IF NOT EXISTS idx_pairing_invites_status ON pairing_invites(status)",
    "CREATE INDEX IF NOT EXISTS idx_api_tokens_user_id ON api_tokens(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_api_tokens_created_by ON api_tokens(created_by)",
    "CREATE INDEX IF NOT EXISTS idx_api_tokens_status ON api_tokens(status)",
    """
    CREATE TABLE IF NOT EXISTS join_requests (
        id TEXT PRIMARY KEY,
        requester_name TEXT NOT NULL,
        requested_user_id TEXT NOT NULL DEFAULT '',
        org TEXT NOT NULL DEFAULT 'remote-collab',
        purpose TEXT NOT NULL,
        label TEXT NOT NULL DEFAULT '',
        claim_secret_hash TEXT NOT NULL UNIQUE,
        status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING','APPROVED','DENIED','CLAIMED','EXPIRED','CANCELLED')),
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        decided_by TEXT,
        decided_at TEXT,
        decision_note TEXT NOT NULL DEFAULT '',
        approved_user_id TEXT,
        approved_role TEXT,
        approved_clearance TEXT,
        token_ttl_seconds INTEGER,
        claimed_at TEXT,
        claimed_token_id TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_join_requests_status ON join_requests(status, created_at)",
)


def _safe_prefix(raw: str, max_len: int = PREFIX_MAX_LEN) -> str:
    """生成安全展示前缀（最多 12 字符），用于界面识别而不暴露完整凭证。"""
    return raw[:max_len]


def _redact_text(value: Any, max_len: int = 200) -> str:
    """对通知/审计摘要做 DLP 脱敏并截断，避免夹带敏感原文。"""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    text = text.strip()
    if not text:
        return ""
    try:
        redacted, _ = dlp.redact(text)
        if isinstance(redacted, str):
            text = redacted
    except Exception:
        # 脱敏失败时保留截断文本（仍不含凭证明文）
        pass
    return text[:max_len]


_ROLE_RANK = {
    models.ROLE_MEMBER: 1,
    models.ROLE_OWNER: 2,
    models.ROLE_ADMIN: 3,
}


def _assert_can_bind_remote_identity(
    existing_user: Optional[Dict[str, Any]],
    *,
    role: str,
    scene: str,
    actor_id: Optional[str] = None,
    target_user_id: Optional[str] = None,
) -> None:
    """统一身份绑定护栏：禁止签发/兑换 admin，禁止冒名绑定既有高权或本人账号。

    scene="invite" 用于配对邀请（创建与兑换二次复查）；
    scene="join" 用于访客敲门建联（审批与领取二次复查）。
    任何拒绝消息均不包含凭证明文。
    """
    if role not in (models.ROLE_MEMBER, models.ROLE_OWNER):
        if scene == "join":
            raise ValidationError(
                "远程敲门建联仅允许授予 member 或 owner 角色，禁止直接授予 admin"
            )
        raise ValidationError(
            "配对邀请仅允许授予 member 或 owner 角色，禁止签发 admin 角色邀请"
        )
    if (
        scene == "invite"
        and actor_id is not None
        and target_user_id is not None
        and target_user_id == actor_id
    ):
        raise ValidationError("不能向自己签发配对邀请，请指定其他合作方账号 ID")
    if existing_user is None:
        return
    existing_id = str(existing_user.get("id") or "")
    existing_role = str(existing_user.get("role") or "")
    if scene == "join":
        if existing_role == models.ROLE_ADMIN or (
            actor_id is not None and existing_id == actor_id
        ):
            raise ValidationError(
                "不能通过远程敲门将访客绑定到管理员或审批人本人账号，"
                "请分配新的协作账号 ID"
            )
        if existing_role == models.ROLE_OWNER or _ROLE_RANK.get(
            existing_role, 99
        ) > _ROLE_RANK.get(role, 0):
            raise ValidationError(
                "目标账号已存在且权限高于当前批准等级，请分配新的协作账号 ID "
                "或显式匹配角色密级"
            )
        return
    # 配对邀请：既有 admin / owner 一律拒绝，避免借 member 邀请冒名接管高权账号
    if existing_role == models.ROLE_ADMIN:
        raise ValidationError(
            "不能通过配对邀请绑定已有管理员账号，请由管理员在受控流程中处理"
        )
    if existing_role == models.ROLE_OWNER:
        raise ValidationError(
            "不能通过配对邀请绑定已有 owner 账号，请分配新的协作账号 ID"
        )
    if _ROLE_RANK.get(existing_role, 99) > _ROLE_RANK.get(role, 0):
        raise ValidationError(
            "目标账号已存在且角色高于邀请允许角色，拒绝签发或兑换配对邀请"
        )


def _reject_control_chars(value: str, field: str) -> str:
    """拒绝 C0/C1 控制字符（含 ESC、CR/LF、TAB、CSI/OSC 等控制码）。"""
    if isinstance(value, str):
        for ch in value:
            code = ord(ch)
            if code < 0x20 or 0x7F <= code <= 0x9F:
                raise ValidationError(f"{field} 不能包含控制字符")
    return value


def _normalize_exact_user_id(value: Any, field: str) -> str:
    """校验用户 ID 已是严格规范化形态：禁止首尾空白、控制字符与内部空白。

    必须在读取数据库脏记录后、调用 get_user/upsert_user 之前执行，
    避免原始值与规范化值不一致导致绕过既有高权账号检查。
    """
    if not isinstance(value, str) or not value:
        raise ValidationError(f"{field} 必须是非空字符串")
    _reject_control_chars(value, field)
    try:
        normalized = models.normalize_user_id(value)
    except (AuthenticationError, ValidationError) as exc:
        raise ValidationError(f"{field} 格式非法") from exc
    if value != normalized:
        raise ValidationError(
            f"{field} 必须是规范化用户 ID（禁止首尾空白或非法字符）"
        )
    return normalized


def _resolve_now(
    clock: Callable[[], datetime], now: Optional[datetime | str]
) -> Tuple[datetime, str]:
    """把 now 参数规范化为带 UTC 时区的 datetime 与 ISO 字符串。"""
    if now is None:
        value = clock()
    elif isinstance(now, datetime):
        value = now
    elif isinstance(now, str):
        value = models.parse_iso(now)
    else:
        raise ValidationError("now 必须是 datetime、ISO 时间字符串或 None")
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    value = value.astimezone(timezone.utc)
    return value, models.iso(value)


def _coerce_ttl(value: Any, field: str, default: int) -> int:
    """校验有效期秒数（非负整数；None 使用默认值）。"""
    if value is None:
        value = default
    if isinstance(value, bool):
        raise ValidationError(f"{field} 必须是非负整数（秒）")
    if isinstance(value, int):
        ttl = value
    elif isinstance(value, str) and value.strip():
        try:
            ttl = int(value.strip(), 10)
        except ValueError as exc:
            raise ValidationError(f"{field} 必须是非负整数（秒）") from exc
    else:
        raise ValidationError(f"{field} 必须是非负整数（秒）")
    if ttl < 0:
        raise ValidationError(f"{field} 不能为负数")
    return ttl


def encode_invite(public_url: str, code: str) -> str:
    """编码一次性邀请链接：clearlink-invite://v1?url=<percent-encoded>&code=<code>。"""
    if not isinstance(public_url, str) or not public_url.strip():
        raise ValidationError("public_url 不能为空")
    if not isinstance(code, str) or not code.strip():
        raise ValidationError("code 不能为空")
    url_encoded = urllib.parse.quote(public_url.strip(), safe="")
    code_encoded = urllib.parse.quote(code.strip(), safe="")
    return (
        f"{INVITE_URI_SCHEME}://{INVITE_URI_VERSION}"
        f"?url={url_encoded}&code={code_encoded}"
    )


def decode_invite(uri: str) -> Tuple[str, str]:
    """解码邀请链接，返回 (public_url, code)；格式非法时抛出 ValidationError。"""
    if not isinstance(uri, str) or not uri.strip():
        raise ValidationError("邀请链接格式无效")
    try:
        parsed = urllib.parse.urlsplit(uri.strip())
    except ValueError as exc:
        raise ValidationError("邀请链接格式无效") from exc
    if parsed.scheme != INVITE_URI_SCHEME or parsed.netloc != INVITE_URI_VERSION:
        raise ValidationError("邀请链接格式无效")
    if parsed.path not in ("", "/"):
        raise ValidationError("邀请链接格式无效")
    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    url_values = params.get("url")
    code_values = params.get("code")
    if not url_values or not code_values:
        raise ValidationError("邀请链接缺少必要参数")
    public_url = url_values[0].strip()
    code = code_values[0].strip()
    if not public_url or not code:
        raise ValidationError("邀请链接缺少必要参数")
    return public_url, code


class RemoteAuthStore:
    """远程配对邀请与访问 Token 的持久化/认证服务。"""

    def __init__(
        self,
        store: Store,
        *,
        clock: Optional[Callable[[], datetime]] = None,
    ) -> None:
        self.store = store
        self.clock: Callable[[], datetime] = clock or models.utcnow
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        """幂等建表（逐条 execute，避免 executescript 隐式提交破坏事务语义）。"""
        with self.store.transaction():
            # 旧库 join_requests 的 CHECK 约束不含 CANCELLED，需无损重建表以支持
            # 服务端真取消；先重命名旧表并删除其索引，再按新结构建表回填数据。
            existing = self.store.conn.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='join_requests'"
            ).fetchone()
            needs_rebuild = (
                existing is not None
                and "'CANCELLED'" not in str(existing[0] or "")
            )
            legacy_name = "join_requests_legacy_cancel"
            if needs_rebuild:
                self.store.conn.execute(
                    f"DROP TABLE IF EXISTS {legacy_name}"
                )
                self.store.conn.execute(
                    f"ALTER TABLE join_requests RENAME TO {legacy_name}"
                )
                self.store.conn.execute(
                    "DROP INDEX IF EXISTS idx_join_requests_status"
                )
            for statement in _REMOTE_SCHEMA_STATEMENTS:
                self.store.conn.execute(statement)
            if needs_rebuild:
                self.store.conn.execute(
                    """INSERT INTO join_requests
                    (id, requester_name, requested_user_id, org, purpose, label,
                     claim_secret_hash, status, created_at, expires_at,
                     decided_by, decided_at, decision_note, approved_user_id,
                     approved_role, approved_clearance, token_ttl_seconds,
                     claimed_at, claimed_token_id)
                    SELECT
                     id, requester_name, requested_user_id, org, purpose, label,
                     claim_secret_hash, status, created_at, expires_at,
                     decided_by, decided_at, decision_note, approved_user_id,
                     approved_role, approved_clearance, token_ttl_seconds,
                     claimed_at, claimed_token_id
                    FROM {legacy_name}""".format(legacy_name=legacy_name)
                )
                self.store.conn.execute(f"DROP TABLE {legacy_name}")

    # ------------------------------------------------------------ 行转换

    @staticmethod
    def _invite_row(row: Any) -> Dict[str, Any]:
        data = dict(row)
        data.pop("code_hash", None)
        data["invite_id"] = data.get("id")
        return data

    @staticmethod
    def _token_row(row: Any) -> Dict[str, Any]:
        data = dict(row)
        data.pop("token_hash", None)
        data["token_id"] = data.get("id")
        return data

    @staticmethod
    def _join_request_row(row: Any) -> Dict[str, Any]:
        """建联申请安全行视图：移除凭证哈希，仅保留状态与元数据。"""
        data = dict(row)
        data.pop("claim_secret_hash", None)
        data["request_id"] = data.get("id")
        return data

    @staticmethod
    def _join_status_view(row: Any) -> Dict[str, Any]:
        """凭证校验通过但不可领取 Token 时的安全状态视图。"""
        return {
            "request_id": row["id"],
            "status": row["status"],
            "requester_name": row["requester_name"],
            "org": row["org"],
            "purpose": row["purpose"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "decided_at": row["decided_at"],
            "decision_note": row["decision_note"],
            "approved_user_id": row["approved_user_id"],
        }

    def _expire_join_requests_tx(self, now_iso: str) -> int:
        """在事务内惰性将已超时的 PENDING / 未领取 APPROVED 建联申请置为 EXPIRED。"""
        cur = self.store.conn.execute(
            "UPDATE join_requests SET status=? WHERE status IN (?, ?) AND expires_at <= ?",
            (JOIN_EXPIRED, JOIN_PENDING, JOIN_APPROVED, now_iso),
        )
        return int(cur.rowcount or 0)

    # ------------------------------------------------------------ 访客主动敲门建联

    def create_join_request(
        self,
        requester_name: str,
        purpose: str,
        *,
        requested_user_id: str = "",
        org: str = "remote-collab",
        label: str = "",
        ttl_seconds: int = DEFAULT_JOIN_TTL_SECONDS,
        now: Optional[datetime | str] = None,
    ) -> Dict[str, Any]:
        """创建访客主动敲门建联申请：返回一次性 claim_secret（库中只存 SHA-256 哈希）。"""
        requester_name = _reject_control_chars(requester_name, "requester_name")
        requested_user_id = _reject_control_chars(requested_user_id, "requested_user_id")
        org = _reject_control_chars(org, "org")
        purpose = _reject_control_chars(purpose, "purpose")
        label = _reject_control_chars(label, "label")
        requester_norm = models.clean_str(
            requester_name, "requester_name", required=True, min_len=1, max_len=80
        )
        purpose_norm = models.clean_str(
            purpose, "purpose", required=True, min_len=3, max_len=300
        )
        org_norm = (
            models.clean_str(org, "org", max_len=80, default="remote-collab")
            or "remote-collab"
        )
        label_norm = models.clean_str(label, "label", max_len=80, default="")

        requested_user_norm = ""
        if requested_user_id is not None:
            if not isinstance(requested_user_id, str):
                raise ValidationError("requested_user_id 必须是字符串")
            raw_requested = requested_user_id.strip()
            if raw_requested:
                requested_user_norm = models.normalize_user_id(raw_requested)

        ttl = _coerce_ttl(ttl_seconds, "ttl_seconds", DEFAULT_JOIN_TTL_SECONDS)
        if ttl < MIN_JOIN_TTL_SECONDS or ttl > MAX_JOIN_TTL_SECONDS:
            raise ValidationError(
                f"ttl_seconds 必须在 {MIN_JOIN_TTL_SECONDS}~{MAX_JOIN_TTL_SECONDS} 秒之间"
                "（60 秒 ~ 7 天）"
            )

        now_dt, now_iso = _resolve_now(self.clock, now)
        expires_iso = models.iso(now_dt + timedelta(seconds=ttl))

        raw_secret = JOIN_SECRET_PREFIX + secrets.token_urlsafe(24)
        secret_hash = models.sha256_text(raw_secret)
        request_id = models.new_id("join")

        safe_purpose = _redact_text(purpose_norm, 240)
        safe_summary = _redact_text(
            f"{requester_norm}（{org_norm}）申请建立协作：{safe_purpose}", 500
        )
        notifications: List[Dict[str, Any]] = []

        with self.store.transaction():
            self.store.conn.execute(
                """INSERT INTO join_requests
                (id, requester_name, requested_user_id, org, purpose, label,
                 claim_secret_hash, status, created_at, expires_at,
                 decided_by, decided_at, decision_note, approved_user_id,
                 approved_role, approved_clearance, token_ttl_seconds,
                 claimed_at, claimed_token_id)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    request_id,
                    requester_norm,
                    requested_user_norm,
                    org_norm,
                    purpose_norm,
                    label_norm,
                    secret_hash,
                    JOIN_PENDING,
                    now_iso,
                    expires_iso,
                    None,
                    None,
                    "",
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                ),
            )
            self.store.append_audit(
                requested_user_norm or "guest",
                "join_request_created",
                "join_request",
                request_id,
                {
                    "request_id": request_id,
                    "requester_name": _redact_text(requester_norm, 80),
                    "org": _redact_text(org_norm, 80),
                    "purpose": safe_purpose,
                },
                ts=now_iso,
            )
            # 事务内向所有本地机主/管理员写入未读通知（摘要已做 DLP 脱敏，绝不含 claim_secret）
            for local_user in self.store.list_users():
                if local_user.get("role") not in (models.ROLE_OWNER, models.ROLE_ADMIN):
                    continue
                notification = self.store.create_notification(
                    {
                        "recipient_id": local_user["id"],
                        "request_id": request_id,
                        "kind": "join_requested",
                        "title": "新的远程建联申请",
                        "summary": safe_summary,
                        "created_at": now_iso,
                    }
                )
                notifications.append(notification)

        # 事务提交后再非阻塞分发通知；任何异常静默兜底，不影响申请创建
        for notification in notifications:
            try:
                notify.dispatch_notification(notification)
            except Exception:  # noqa: BLE001 - 外部通知失败必须静默降级
                pass

        return {
            "request_id": request_id,
            "claim_secret": raw_secret,
            "requester_name": requester_norm,
            "requested_user_id": requested_user_norm,
            "org": org_norm,
            "purpose": purpose_norm,
            "status": JOIN_PENDING,
            "created_at": now_iso,
            "expires_at": expires_iso,
        }

    def list_join_requests(
        self, *, status: Optional[str] = None, now: Optional[datetime | str] = None
    ) -> List[Dict[str, Any]]:
        """列出建联申请（先惰性过期超时的 PENDING/APPROVED）；绝不返回 claim_secret_hash。"""
        _now_dt, now_iso = _resolve_now(self.clock, now)
        with self.store.transaction():
            self._expire_join_requests_tx(now_iso)

        clauses: List[str] = []
        params: List[Any] = []
        if status is not None:
            status_norm = str(status).strip().upper()
            if status_norm:
                clauses.append("status=?")
                params.append(status_norm)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.store.conn.execute(
            f"SELECT * FROM join_requests{where} ORDER BY created_at DESC, id DESC",
            params,
        ).fetchall()
        return [self._join_request_row(row) for row in rows]

    def get_join_request(self, request_id: str) -> Optional[Dict[str, Any]]:
        """按 ID 获取建联申请安全视图（不含 claim_secret_hash）。"""
        rid = str(request_id or "").strip()
        if not rid:
            return None
        row = self.store.conn.execute(
            "SELECT * FROM join_requests WHERE id=?", (rid,)
        ).fetchone()
        return self._join_request_row(row) if row is not None else None

    def cancel_join_request(
        self,
        request_id: str,
        claim_secret: str,
        *,
        now: Optional[datetime | str] = None,
    ) -> Dict[str, Any]:
        """申请人凭 claim_secret 取消仍处于 PENDING 的敲门建联申请。

        - 凭证缺失、记录不存在或哈希不匹配统一抛 AuthenticationError（防枚举）；
        - 已取消可幂等返回；其余已处理状态一律拒绝取消（InvalidStateError）；
        - 仅原子更新 PENDING -> CANCELLED，并写脱敏审计（绝不含明文/前缀）。
        """
        rid = request_id.strip() if isinstance(request_id, str) else ""
        secret_text = claim_secret.strip() if isinstance(claim_secret, str) else ""
        if not rid or not secret_text:
            raise AuthenticationError(JOIN_CLAIM_INVALID_MESSAGE)
        _now_dt, now_iso = _resolve_now(self.clock, now)
        provided_hash = models.sha256_text(secret_text)

        result: Optional[Dict[str, Any]] = None
        failure: Optional[Exception] = None
        with self.store.transaction():
            self._expire_join_requests_tx(now_iso)
            row = self.store.conn.execute(
                "SELECT * FROM join_requests WHERE id=?", (rid,)
            ).fetchone()
            stored_hash = (
                str(row["claim_secret_hash"]) if row is not None else ("0" * 64)
            )
            if row is None or not hmac.compare_digest(provided_hash, stored_hash):
                failure = AuthenticationError(JOIN_CLAIM_INVALID_MESSAGE)
            else:
                status = str(row["status"] or "")
                if status == JOIN_STATUS_CANCELLED:
                    result = self._join_request_row(row)
                    result["already_cancelled"] = True
                elif status != JOIN_PENDING:
                    # 过期状态更新已在事务内完成；在事务外抛错以保留惰性过期结果
                    failure = InvalidStateError(
                        "建联申请已处理或已失效，无法取消"
                    )
                else:
                    cur = self.store.conn.execute(
                        """UPDATE join_requests
                        SET status=?, decided_by=?, decided_at=?, decision_note=?
                        WHERE id=? AND status=?""",
                        (
                            JOIN_STATUS_CANCELLED,
                            "requester",
                            now_iso,
                            "cancelled_by_requester",
                            rid,
                            JOIN_PENDING,
                        ),
                    )
                    if int(cur.rowcount or 0) != 1:
                        failure = InvalidStateError(
                            "建联申请状态已变化，无法取消"
                        )
                    else:
                        audit_actor = (
                            str(row["requested_user_id"] or "").strip()
                            or "guest"
                        )
                        self.store.append_audit(
                            audit_actor,
                            "join_request_cancelled",
                            "join_request",
                            rid,
                            {
                                "request_id": rid,
                                "requester_name": _redact_text(
                                    str(row["requester_name"]), 80
                                ),
                                "org": _redact_text(str(row["org"]), 80),
                                "previous_status": JOIN_PENDING,
                                "decision_note": "cancelled_by_requester",
                            },
                            ts=now_iso,
                        )
                        # 撤回/已处理申请：顺手把机主/管理员未读提醒标为已读
                        self.store.conn.execute(
                            """UPDATE notifications SET is_read=1, read_at=?
                            WHERE request_id=? AND kind='join_requested' AND is_read=0
                              AND recipient_id IN (
                                  SELECT id FROM users WHERE role IN (?, ?)
                              )""",
                            (
                                now_iso,
                                rid,
                                models.ROLE_OWNER,
                                models.ROLE_ADMIN,
                            ),
                        )
                        updated = self.store.conn.execute(
                            "SELECT * FROM join_requests WHERE id=?", (rid,)
                        ).fetchone()
                        result = self._join_request_row(updated)
                        result["already_cancelled"] = False

        if failure is not None:
            raise failure
        assert result is not None
        return result

    def decide_join_request(
        self,
        actor_id: str,
        request_id: str,
        decision: str,
        *,
        user_id: Optional[str] = None,
        role: str = "member",
        clearance: str = "AMBER",
        token_ttl_seconds: int = 2592000,
        note: str = "",
        now: Optional[datetime | str] = None,
    ) -> Dict[str, Any]:
        """机主（owner/admin）审批敲门建联申请：批准（APPROVED）或拒绝（DENIED）。"""
        actor_norm = models.normalize_user_id(actor_id)
        decision_norm = str(decision or "").strip().lower()
        if decision_norm not in (models.DECISION_APPROVE, models.DECISION_DENY):
            raise ValidationError("decision 仅允许 approve / deny")
        rid = str(request_id or "").strip()
        if not rid:
            raise ValidationError("request_id 不能为空")
        note = _reject_control_chars(note, "note")
        user_id = _reject_control_chars(user_id, "user_id")
        note_norm = models.clean_str(note, "note", max_len=300, default="")
        now_dt, now_iso = _resolve_now(self.clock, now)

        with self.store.transaction():
            actor = self.store.get_user(actor_norm)
            if actor is None:
                raise AuthenticationError("操作者不存在")
            if actor.get("role") not in (models.ROLE_OWNER, models.ROLE_ADMIN):
                raise PermissionDeniedError("只有机主（owner/admin）可以审批远程建联申请")

            self._expire_join_requests_tx(now_iso)
            row = self.store.conn.execute(
                "SELECT * FROM join_requests WHERE id=?", (rid,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"建联申请不存在: {rid}")
            if str(row["status"] or "") != JOIN_PENDING:
                raise InvalidStateError("建联申请已处理或已过期")

            if decision_norm == models.DECISION_APPROVE:
                override_id = ""
                if user_id is not None:
                    if not isinstance(user_id, str):
                        raise ValidationError("user_id 必须是字符串")
                    user_id = _reject_control_chars(user_id, "user_id")
                    raw_override = user_id.strip()
                    if raw_override:
                        override_id = models.normalize_user_id(raw_override)
                requested_id = ""
                if not override_id:
                    raw_requested_id = row["requested_user_id"]
                    if raw_requested_id is not None and str(raw_requested_id) != "":
                        requested_id = _normalize_exact_user_id(
                            raw_requested_id, "requested_user_id"
                        )
                if override_id:
                    approved_user_id = override_id
                elif requested_id:
                    approved_user_id = requested_id
                else:
                    approved_user_id = "guest_" + secrets.token_hex(4)

                role_norm = models.normalize_role(role)
                if role_norm not in (models.ROLE_MEMBER, models.ROLE_OWNER):
                    raise ValidationError(
                        "远程敲门建联仅允许授予 member 或 owner 角色，禁止直接授予 admin"
                    )
                clearance_norm = models.normalize_zone(clearance)
                token_ttl = _coerce_ttl(
                    token_ttl_seconds, "token_ttl_seconds", DEFAULT_TOKEN_TTL_SECONDS
                )
                if (
                    token_ttl < MIN_JOIN_TOKEN_TTL_SECONDS
                    or token_ttl > MAX_JOIN_TOKEN_TTL_SECONDS
                ):
                    raise ValidationError(
                        f"token_ttl_seconds 必须在 {MIN_JOIN_TOKEN_TTL_SECONDS}~"
                        f"{MAX_JOIN_TOKEN_TTL_SECONDS} 秒之间（60 秒 ~ 365 天）"
                    )

                # 防止冒名接管既有高权/本人账号：管理员、审批人本人、既有 owner 一律拒绝绑定
                existing_user = self.store.get_user(approved_user_id)
                _assert_can_bind_remote_identity(
                    existing_user,
                    role=role_norm,
                    scene="join",
                    actor_id=actor_norm,
                    target_user_id=approved_user_id,
                )
                if existing_user is not None:
                    existing_clearance = str(existing_user.get("clearance") or "")
                    if models.ZONE_RANK.get(existing_clearance, 99) > models.ZONE_RANK.get(
                        clearance_norm, 0
                    ):
                        raise ValidationError(
                            "目标账号已存在且权限高于当前批准等级，请分配新的协作账号 ID "
                            "或显式匹配角色密级"
                        )

                self.store.conn.execute(
                    """UPDATE join_requests
                    SET status=?, decided_by=?, decided_at=?, decision_note=?,
                        approved_user_id=?, approved_role=?, approved_clearance=?,
                        token_ttl_seconds=?
                    WHERE id=? AND status=?""",
                    (
                        JOIN_APPROVED,
                        actor_norm,
                        now_iso,
                        note_norm,
                        approved_user_id,
                        role_norm,
                        clearance_norm,
                        token_ttl,
                        rid,
                        JOIN_PENDING,
                    ),
                )
                self.store.append_audit(
                    actor_norm,
                    "join_request_decided",
                    "join_request",
                    rid,
                    {
                        "request_id": rid,
                        "decision": models.DECISION_APPROVE,
                        "requester_name": _redact_text(str(row["requester_name"]), 80),
                        "org": _redact_text(str(row["org"]), 80),
                        "approved_user_id": approved_user_id,
                        "approved_role": role_norm,
                        "approved_clearance": clearance_norm,
                        "token_ttl_seconds": token_ttl,
                        "note": note_norm,
                    },
                    ts=now_iso,
                )
            else:
                self.store.conn.execute(
                    """UPDATE join_requests
                    SET status=?, decided_by=?, decided_at=?, decision_note=?
                    WHERE id=? AND status=?""",
                    (JOIN_DENIED, actor_norm, now_iso, note_norm, rid, JOIN_PENDING),
                )
                self.store.append_audit(
                    actor_norm,
                    "join_request_decided",
                    "join_request",
                    rid,
                    {
                        "request_id": rid,
                        "decision": models.DECISION_DENY,
                        "requester_name": _redact_text(str(row["requester_name"]), 80),
                        "org": _redact_text(str(row["org"]), 80),
                        "note": note_norm,
                    },
                    ts=now_iso,
                )

            # 顺手将所有机主/管理员关于该申请的未读 join_requested 通知标为已读
            self.store.conn.execute(
                """UPDATE notifications SET is_read=1, read_at=?
                WHERE request_id=? AND kind='join_requested' AND is_read=0
                  AND recipient_id IN (
                      SELECT id FROM users WHERE role IN (?, ?)
                  )""",
                (now_iso, rid, models.ROLE_OWNER, models.ROLE_ADMIN),
            )
            updated = self.store.conn.execute(
                "SELECT * FROM join_requests WHERE id=?", (rid,)
            ).fetchone()

        result = self._join_request_row(updated)
        result["decision"] = decision_norm
        return result

    def check_and_claim_join_request(
        self,
        request_id: str,
        claim_secret: str,
        *,
        claim: bool = True,
        label: str = "",
        now: Optional[datetime | str] = None,
    ) -> Dict[str, Any]:
        """凭 claim_secret 查询建联状态；已批准且 claim=True 时原子领取一次性 Token。"""
        rid = request_id.strip() if isinstance(request_id, str) else ""
        secret_text = claim_secret.strip() if isinstance(claim_secret, str) else ""
        if not rid or not secret_text:
            raise AuthenticationError(JOIN_CLAIM_INVALID_MESSAGE)
        label_norm = models.clean_str(label, "label", max_len=80, default="")
        now_dt, now_iso = _resolve_now(self.clock, now)
        provided_hash = models.sha256_text(secret_text)

        view: Optional[Dict[str, Any]] = None
        claimed_result: Optional[Dict[str, Any]] = None

        with self.store.transaction():
            row = self.store.conn.execute(
                "SELECT * FROM join_requests WHERE id=?", (rid,)
            ).fetchone()
            stored_hash = (
                str(row["claim_secret_hash"]) if row is not None else ("0" * 64)
            )
            if row is None or not hmac.compare_digest(provided_hash, stored_hash):
                # 不存在或凭证不匹配统一报错，防止枚举申请 ID 与冒领
                raise AuthenticationError(JOIN_CLAIM_INVALID_MESSAGE)

            status = str(row["status"] or "")
            # 先惰性检查过期：PENDING / APPROVED 超过有效期均置为 EXPIRED
            if status in (JOIN_PENDING, JOIN_APPROVED):
                try:
                    expires_at = models.parse_iso(str(row["expires_at"]))
                except ValidationError:
                    expires_at = None
                if expires_at is None or expires_at <= now_dt:
                    self.store.conn.execute(
                        "UPDATE join_requests SET status=? WHERE id=? AND status=?",
                        (JOIN_EXPIRED, rid, status),
                    )
                    row = self.store.conn.execute(
                        "SELECT * FROM join_requests WHERE id=?", (rid,)
                    ).fetchone()
                    status = str(row["status"] or "")

            if status != JOIN_APPROVED or not claim:
                view = self._join_status_view(row)
            else:
                raw_approved_id = row["approved_user_id"]
                approved_user_id = ""
                if raw_approved_id is not None and str(raw_approved_id) != "":
                    try:
                        # 与审批阶段一致，严格校验数据库原始值已规范化，防止脏空白绕过既有用户复查
                        approved_user_id = _normalize_exact_user_id(
                            raw_approved_id, "approved_user_id"
                        )
                    except ValidationError as exc:
                        raise PermissionDeniedError(
                            "批准绑定用户 ID 格式非法，拒绝签发 Token"
                        ) from exc
                else:
                    raw_requested_id = row["requested_user_id"]
                    if raw_requested_id is not None and str(raw_requested_id) != "":
                        try:
                            approved_user_id = _normalize_exact_user_id(
                                raw_requested_id, "requested_user_id"
                            )
                        except ValidationError as exc:
                            raise PermissionDeniedError(
                                "申请用户 ID 格式非法，拒绝签发 Token"
                            ) from exc
                    else:
                        approved_user_id = "guest_" + secrets.token_hex(4)
                approved_role = str(row["approved_role"] or models.ROLE_MEMBER)
                approved_clearance = str(
                    row["approved_clearance"] or models.ZONE_AMBER
                )
                decided_by = str(row["decided_by"] or "system")

                # 领取前防御性复查：拒绝将 Token 签发给既有 admin/owner、审批人本人或权限高于批准等级的用户
                if approved_role not in (models.ROLE_MEMBER, models.ROLE_OWNER):
                    raise PermissionDeniedError("批准角色非法，拒绝签发 Token")
                existing = self.store.get_user(approved_user_id)
                if existing is not None:
                    existing_role = str(existing.get("role") or "")
                    existing_clearance = str(existing.get("clearance") or "")
                    existing_role_rank = _ROLE_RANK.get(existing_role, 99)
                    approved_role_rank = _ROLE_RANK.get(approved_role, 0)
                    existing_clearance_rank = models.ZONE_RANK.get(
                        existing_clearance, 99
                    )
                    approved_clearance_rank = models.ZONE_RANK.get(
                        approved_clearance, 0
                    )
                    if (
                        existing_role in (models.ROLE_ADMIN, models.ROLE_OWNER)
                        or str(existing.get("id") or "") == decided_by
                        or existing_role_rank > approved_role_rank
                        or existing_clearance_rank > approved_clearance_rank
                    ):
                        raise PermissionDeniedError(
                            "目标账号为管理员/机主或权限高于本次批准等级，拒绝签发 Token"
                        )

                # 事务内原子条件更新，防止并发二次领取 Token
                token_id = models.new_id("tok")
                cur = self.store.conn.execute(
                    """UPDATE join_requests
                    SET status=?, claimed_at=?, claimed_token_id=?, approved_user_id=?
                    WHERE id=? AND status=?""",
                    (
                        JOIN_CLAIMED,
                        now_iso,
                        token_id,
                        approved_user_id,
                        rid,
                        JOIN_APPROVED,
                    ),
                )
                if int(cur.rowcount or 0) != 1:
                    fresh = self.store.conn.execute(
                        "SELECT * FROM join_requests WHERE id=?", (rid,)
                    ).fetchone()
                    view = self._join_status_view(fresh)
                else:
                    user_created = existing is None
                    if user_created:
                        self.store.upsert_user(
                            approved_user_id,
                            str(row["requester_name"]),
                            role=approved_role,
                            org=str(row["org"] or "remote-collab"),
                            clearance=approved_clearance,
                            created_at=now_iso,
                        )
                    # 已存在的本地用户保持原角色与密级，不降权也不覆盖敏感字段
                    user = self.store.get_user(approved_user_id)
                    if user is None:  # pragma: no cover - 防御性
                        raise InvalidStateError("建联用户创建失败")

                    raw_token = TOKEN_SECRET_PREFIX + secrets.token_urlsafe(32)
                    token_hash = models.sha256_text(raw_token)
                    token_prefix = _safe_prefix(raw_token)
                    ttl_raw = row["token_ttl_seconds"]
                    try:
                        ttl = (
                            DEFAULT_TOKEN_TTL_SECONDS
                            if ttl_raw is None
                            else int(ttl_raw)
                        )
                    except (TypeError, ValueError):
                        ttl = DEFAULT_TOKEN_TTL_SECONDS
                    token_expires_iso = models.iso(now_dt + timedelta(seconds=ttl))
                    token_label = label_norm or str(row["label"] or "")

                    self.store.conn.execute(
                        """INSERT INTO api_tokens
                        (id, token_hash, token_prefix, user_id, label, created_by, invite_id,
                         status, created_at, expires_at, last_used_at, revoked_at, revoked_by,
                         revoke_reason)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (
                            token_id,
                            token_hash,
                            token_prefix,
                            approved_user_id,
                            token_label,
                            decided_by,
                            None,
                            TOKEN_STATUS_ACTIVE,
                            now_iso,
                            token_expires_iso,
                            None,
                            None,
                            None,
                            "",
                        ),
                    )
                    self.store.append_audit(
                        approved_user_id,
                        "join_request_claimed",
                        "join_request",
                        rid,
                        {
                            "request_id": rid,
                            "user_id": approved_user_id,
                            "token_id": token_id,
                            "user_created": user_created,
                            "role": user["role"],
                            "clearance": user["clearance"],
                        },
                        ts=now_iso,
                    )
                    self.store.append_audit(
                        decided_by,
                        "api_token_issued",
                        "api_token",
                        token_id,
                        {
                            "user_id": approved_user_id,
                            "join_request_id": rid,
                            "label": token_label,
                            "expires_at": token_expires_iso,
                        },
                        ts=now_iso,
                    )
                    claimed_result = {
                        "status": JOIN_CLAIMED,
                        "request_id": rid,
                        "token": raw_token,
                        "token_id": token_id,
                        "token_prefix": token_prefix,
                        "expires_at": token_expires_iso,
                        "user": user,
                        "gateway": {
                            "mcp_path": "/mcp",
                            "whoami_path": "/api/whoami",
                            "version": __version__,
                        },
                    }

        if view is not None:
            return view
        assert claimed_result is not None
        return claimed_result

    # ------------------------------------------------------------ 配对邀请

    def create_invite(
        self,
        created_by: str,
        target_user_id: str,
        *,
        display_name: str = "",
        role: str = "member",
        org: str = "remote-collab",
        clearance: str = "AMBER",
        ttl_seconds: int = DEFAULT_INVITE_TTL_SECONDS,
        token_ttl_seconds: int = DEFAULT_TOKEN_TTL_SECONDS,
        note: str = "",
        public_url: Optional[str] = None,
        now: Optional[datetime | str] = None,
    ) -> Dict[str, Any]:
        """创建一次性配对邀请；返回的明文 code 仅在本次返回中出现一次。"""
        target_user_id = _reject_control_chars(target_user_id, "target_user_id")
        display_name = _reject_control_chars(display_name, "display_name")
        org = _reject_control_chars(org, "org")
        note = _reject_control_chars(note, "note")
        created_by_id = models.normalize_user_id(created_by)
        target_id = models.normalize_user_id(target_user_id)
        role_norm = models.normalize_role(role)
        clearance_norm = models.normalize_zone(clearance)
        display_norm = models.clean_str(display_name, "display_name", max_len=80, default="")
        org_norm = models.clean_str(org, "org", max_len=80, default="remote-collab") or "remote-collab"
        note_norm = models.clean_str(note, "note", max_len=300, default="")
        ttl = _coerce_ttl(ttl_seconds, "ttl_seconds", DEFAULT_INVITE_TTL_SECONDS)
        if ttl < MIN_INVITE_TTL_SECONDS or ttl > MAX_INVITE_TTL_SECONDS:
            raise ValidationError(
                f"ttl_seconds 必须在 {MIN_INVITE_TTL_SECONDS}~{MAX_INVITE_TTL_SECONDS} 秒之间"
                "（60 秒 ~ 24 小时）"
            )
        token_ttl = _coerce_ttl(token_ttl_seconds, "token_ttl_seconds", DEFAULT_TOKEN_TTL_SECONDS)
        if (
            token_ttl < MIN_INVITE_TOKEN_TTL_SECONDS
            or token_ttl > MAX_INVITE_TOKEN_TTL_SECONDS
        ):
            raise ValidationError(
                f"token_ttl_seconds 必须在 {MIN_INVITE_TOKEN_TTL_SECONDS}~"
                f"{MAX_INVITE_TOKEN_TTL_SECONDS} 秒之间（60 秒 ~ 365 天）"
            )
        now_dt, now_iso = _resolve_now(self.clock, now)
        expires_iso = models.iso(now_dt + timedelta(seconds=ttl))

        raw_code = INVITE_CODE_PREFIX + secrets.token_urlsafe(24)
        code_hash = models.sha256_text(raw_code)
        code_prefix = _safe_prefix(raw_code)
        invite_id = models.new_id("inv")
        invite_uri: Optional[str] = None
        if public_url is not None:
            invite_uri = encode_invite(public_url, raw_code)

        with self.store.transaction():
            actor = self.store.get_user(created_by_id)
            if actor is None:
                raise AuthenticationError(f"创建者不存在: {created_by_id}")
            if actor["role"] not in (models.ROLE_OWNER, models.ROLE_ADMIN):
                raise PermissionDeniedError("只有机主（owner/admin）可以创建配对邀请")
            # 统一身份绑定护栏：禁止签发 admin 邀请、禁止自我邀请、禁止绑定既有 admin/owner
            _assert_can_bind_remote_identity(
                self.store.get_user(target_id),
                role=role_norm,
                scene="invite",
                actor_id=created_by_id,
                target_user_id=target_id,
            )
            self.store.conn.execute(
                """INSERT INTO pairing_invites
                (id, code_hash, code_prefix, target_user_id, target_display_name, target_role,
                 target_org, target_clearance, created_by, note, token_ttl_seconds, status,
                 created_at, expires_at, claimed_at, claimed_token_id)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    invite_id,
                    code_hash,
                    code_prefix,
                    target_id,
                    display_norm,
                    role_norm,
                    org_norm,
                    clearance_norm,
                    created_by_id,
                    note_norm,
                    token_ttl,
                    INVITE_STATUS_PENDING,
                    now_iso,
                    expires_iso,
                    None,
                    None,
                ),
            )
            self.store.append_audit(
                created_by_id,
                "pairing_invite_created",
                "pairing_invite",
                invite_id,
                {
                    "target_user_id": target_id,
                    "target_role": role_norm,
                    "target_org": org_norm,
                    "target_clearance": clearance_norm,
                    "ttl_seconds": ttl,
                    "token_ttl_seconds": token_ttl,
                    "expires_at": expires_iso,
                    "note": note_norm,
                },
                ts=now_iso,
            )

        result: Dict[str, Any] = {
            "invite_id": invite_id,
            "code": raw_code,
            "code_prefix": code_prefix,
            "target_user_id": target_id,
            "target_display_name": display_norm,
            "target_role": role_norm,
            "target_org": org_norm,
            "target_clearance": clearance_norm,
            "created_by": created_by_id,
            "note": note_norm,
            "status": INVITE_STATUS_PENDING,
            "created_at": now_iso,
            "expires_at": expires_iso,
            "token_ttl_seconds": token_ttl,
        }
        if invite_uri is not None:
            result["invite_uri"] = invite_uri
        return result

    def claim_invite(
        self,
        code: str,
        *,
        label: str = "",
        now: Optional[datetime | str] = None,
    ) -> Dict[str, Any]:
        """兑换一次性配对码：签发个人访问 Token。

        无效/过期状态统一抛 AuthenticationError；目标高权账号等身份绑定越权抛
        PermissionDeniedError 并写入 remote_invite_denied 审计（均不含明文凭证）。
        """
        if not isinstance(code, str) or not code.strip():
            raise AuthenticationError(_INVALID_INVITE_MESSAGE)
        label_norm = models.clean_str(label, "label", max_len=80, default="")
        code_text = code.strip()
        code_hash = models.sha256_text(code_text)
        now_dt, now_iso = _resolve_now(self.clock, now)

        failure: Optional[Exception] = None
        result: Optional[Dict[str, Any]] = None
        with self.store.transaction():
            row = self.store.conn.execute(
                "SELECT * FROM pairing_invites WHERE code_hash=?", (code_hash,)
            ).fetchone()
            if row is None:
                failure = AuthenticationError(_INVALID_INVITE_MESSAGE)
            elif row["status"] != INVITE_STATUS_PENDING:
                failure = AuthenticationError(_INVALID_INVITE_MESSAGE)
            else:
                try:
                    expires_at = models.parse_iso(row["expires_at"])
                except ValidationError:
                    expires_at = None
                if expires_at is None or expires_at <= now_dt:
                    self.store.conn.execute(
                        "UPDATE pairing_invites SET status=? WHERE id=?",
                        (INVITE_STATUS_EXPIRED, row["id"]),
                    )
                    failure = AuthenticationError(_INVALID_INVITE_MESSAGE)
                else:
                    invite = dict(row)
                    raw_target_id = invite["target_user_id"]
                    raw_role = str(
                        invite["target_role"] or models.ROLE_MEMBER
                    ).strip().lower()
                    target_id = ""
                    existing: Optional[Dict[str, Any]] = None
                    bind_error: Optional[ValidationError] = None
                    try:
                        # 先严格校验规范化一致性，禁止用 " bob "/" rootadmin " 等脏值绕过身份检查
                        target_id = _normalize_exact_user_id(
                            raw_target_id, "target_user_id"
                        )
                    except ValidationError as exc:
                        bind_error = exc
                    if bind_error is None:
                        existing = self.store.get_user(target_id)
                        try:
                            # 兑换时二次复查：即使库中被伪造脏邀请记录也必须阻断高权接管
                            _assert_can_bind_remote_identity(
                                existing,
                                role=raw_role,
                                scene="invite",
                                actor_id=str(invite["created_by"] or ""),
                                target_user_id=target_id,
                            )
                        except ValidationError as exc:
                            bind_error = exc
                    if bind_error is not None:
                        self.store.append_audit(
                            str(invite["created_by"] or "system"),
                            "remote_invite_denied",
                            "pairing_invite",
                            invite["id"],
                            {
                                "invite_id": invite["id"],
                                "target_user_id": _redact_text(
                                    str(raw_target_id or ""), 80
                                ),
                                "target_role": _redact_text(raw_role, 20),
                                "reason": _redact_text(bind_error.message, 200),
                            },
                            ts=now_iso,
                        )
                        failure = PermissionDeniedError(
                            "配对邀请目标账号权限校验失败，拒绝兑换"
                        )
                    else:
                        user_created = existing is None
                        if user_created:
                            display_name = (
                                (invite["target_display_name"] or "").strip()
                                or target_id
                            )
                            self.store.upsert_user(
                                target_id,
                                display_name,
                                role=raw_role,
                                org=invite["target_org"] or "remote-collab",
                                clearance=invite["target_clearance"] or models.ZONE_AMBER,
                                created_at=now_iso,
                            )
                        # 已存在的用户保持原样（不降权也不覆盖敏感字段），直接绑定现有身份
                        user = self.store.get_user(target_id)
                        if user is None:
                            failure = AuthenticationError(_INVALID_INVITE_MESSAGE)
                        else:
                            raw_token = TOKEN_SECRET_PREFIX + secrets.token_urlsafe(32)
                            token_hash = models.sha256_text(raw_token)
                            token_prefix = _safe_prefix(raw_token)
                            token_id = models.new_id("tok")
                            ttl_raw = invite.get("token_ttl_seconds")
                            ttl = (
                                DEFAULT_TOKEN_TTL_SECONDS
                                if ttl_raw is None
                                else int(ttl_raw)
                            )
                            token_expires_iso = models.iso(
                                now_dt + timedelta(seconds=ttl)
                            )
                            self.store.conn.execute(
                                """INSERT INTO api_tokens
                                (id, token_hash, token_prefix, user_id, label, created_by, invite_id,
                                 status, created_at, expires_at, last_used_at, revoked_at, revoked_by,
                                 revoke_reason)
                                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                                (
                                    token_id,
                                    token_hash,
                                    token_prefix,
                                    target_id,
                                    label_norm,
                                    invite["created_by"],
                                    invite["id"],
                                    TOKEN_STATUS_ACTIVE,
                                    now_iso,
                                    token_expires_iso,
                                    None,
                                    None,
                                    None,
                                    "",
                                ),
                            )
                            self.store.conn.execute(
                                "UPDATE pairing_invites SET status=?, claimed_at=?, claimed_token_id=? WHERE id=?",
                                (INVITE_STATUS_CLAIMED, now_iso, token_id, invite["id"]),
                            )
                            self.store.append_audit(
                                target_id,
                                "pairing_invite_claimed",
                                "pairing_invite",
                                invite["id"],
                                {
                                    "target_user_id": target_id,
                                    "token_id": token_id,
                                    "user_created": user_created,
                                    "role": user["role"],
                                    "clearance": user["clearance"],
                                },
                                ts=now_iso,
                            )
                            self.store.append_audit(
                                invite["created_by"],
                                "api_token_issued",
                                "api_token",
                                token_id,
                                {
                                    "user_id": target_id,
                                    "invite_id": invite["id"],
                                    "label": label_norm,
                                    "expires_at": token_expires_iso,
                                },
                                ts=now_iso,
                            )
                            result = {
                                "token": raw_token,
                                "token_id": token_id,
                                "token_prefix": token_prefix,
                                "expires_at": token_expires_iso,
                                "user": user,
                                "gateway": {
                                    "mcp_path": "/mcp",
                                    "whoami_path": "/api/whoami",
                                    "version": __version__,
                                },
                            }

        if failure is not None:
            raise failure
        assert result is not None
        return result

    def authenticate_token(
        self, raw_token: str, *, now: Optional[datetime | str] = None
    ) -> Dict[str, Any]:
        """校验个人访问 Token；成功刷新 last_used_at，失败统一抛 AuthenticationError。"""
        if not isinstance(raw_token, str) or not raw_token.strip():
            raise AuthenticationError("Token 无效或已过期")
        token_text = raw_token.strip()
        token_hash = models.sha256_text(token_text)
        now_dt, now_iso = _resolve_now(self.clock, now)

        failure: Optional[Exception] = None
        result: Optional[Dict[str, Any]] = None
        with self.store.transaction():
            row = self.store.conn.execute(
                "SELECT * FROM api_tokens WHERE token_hash=?", (token_hash,)
            ).fetchone()
            if row is None:
                failure = AuthenticationError("Token 无效或已过期")
            elif row["status"] == TOKEN_STATUS_REVOKED:
                failure = AuthenticationError("Token 已被吊销")
            elif row["status"] == TOKEN_STATUS_EXPIRED:
                failure = AuthenticationError("Token 已过期")
            elif row["status"] != TOKEN_STATUS_ACTIVE:
                failure = AuthenticationError("Token 不可用")
            else:
                expired = False
                if row["expires_at"]:
                    try:
                        expires_at = models.parse_iso(row["expires_at"])
                    except ValidationError:
                        expires_at = None
                    if expires_at is None or expires_at <= now_dt:
                        expired = True
                if expired:
                    # 惰性标记过期（先提交状态更新，再在事务外抛错）
                    self.store.conn.execute(
                        "UPDATE api_tokens SET status=? WHERE id=?",
                        (TOKEN_STATUS_EXPIRED, row["id"]),
                    )
                    failure = AuthenticationError("Token 已过期")
                else:
                    user = self.store.get_user(row["user_id"])
                    if user is None:
                        failure = AuthenticationError("Token 绑定的用户不存在")
                    else:
                        self.store.conn.execute(
                            "UPDATE api_tokens SET last_used_at=? WHERE id=?",
                            (now_iso, row["id"]),
                        )
                        result = {
                            "token_id": row["id"],
                            "token_prefix": row["token_prefix"],
                            "label": row["label"],
                            "user_id": row["user_id"],
                            "user": user,
                            "expires_at": row["expires_at"],
                        }

        if failure is not None:
            raise failure
        assert result is not None
        return result

    # ------------------------------------------------------------ 列表与吊销

    def list_invites(
        self, owner_id: Optional[str] = None, status: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if owner_id is not None:
            clauses.append("created_by=?")
            params.append(str(owner_id).strip())
        if status is not None:
            clauses.append("status=?")
            params.append(str(status).strip().upper())
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.store.conn.execute(
            f"SELECT * FROM pairing_invites{where} ORDER BY created_at DESC, id DESC",
            params,
        ).fetchall()
        return [self._invite_row(row) for row in rows]

    def revoke_invite(self, actor_id: str, invite_id: str) -> Dict[str, Any]:
        """撤销尚未兑换的配对邀请（创建者或 owner/admin 可操作）。"""
        actor_norm = models.normalize_user_id(actor_id)
        target_invite_id = str(invite_id or "").strip()
        result: Optional[Dict[str, Any]] = None
        with self.store.transaction():
            actor = self.store.get_user(actor_norm)
            if actor is None:
                raise AuthenticationError("操作者不存在")
            row = self.store.conn.execute(
                "SELECT * FROM pairing_invites WHERE id=?", (target_invite_id,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"配对邀请不存在: {target_invite_id}")
            if row["created_by"] != actor_norm and actor["role"] not in (
                models.ROLE_ADMIN,
                models.ROLE_OWNER,
            ):
                raise PermissionDeniedError("只有邀请创建者或管理员可以撤销配对邀请")
            if row["status"] == INVITE_STATUS_CLAIMED:
                raise InvalidStateError("邀请已被兑换，请吊销对应 Token")
            if row["status"] == INVITE_STATUS_REVOKED:
                result = self._invite_row(row)
                result["already_revoked"] = True
            else:
                now_iso = _resolve_now(self.clock, None)[1]
                self.store.conn.execute(
                    "UPDATE pairing_invites SET status=? WHERE id=?",
                    (INVITE_STATUS_REVOKED, row["id"]),
                )
                self.store.append_audit(
                    actor_norm,
                    "pairing_invite_revoked",
                    "pairing_invite",
                    row["id"],
                    {
                        "target_user_id": row["target_user_id"],
                        "previous_status": row["status"],
                    },
                    ts=now_iso,
                )
                updated = self.store.conn.execute(
                    "SELECT * FROM pairing_invites WHERE id=?", (row["id"],)
                ).fetchone()
                result = self._invite_row(updated)
                result["already_revoked"] = False
        assert result is not None
        return result

    def list_tokens(
        self,
        owner_id: Optional[str] = None,
        user_id: Optional[str] = None,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if owner_id is not None:
            clauses.append("created_by=?")
            params.append(str(owner_id).strip())
        if user_id is not None:
            clauses.append("user_id=?")
            params.append(str(user_id).strip())
        if status is not None:
            clauses.append("status=?")
            params.append(str(status).strip().upper())
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.store.conn.execute(
            f"SELECT * FROM api_tokens{where} ORDER BY created_at DESC, id DESC",
            params,
        ).fetchall()
        return [self._token_row(row) for row in rows]

    def revoke_token(
        self, actor_id: str, token_id: str, reason: str = ""
    ) -> Dict[str, Any]:
        """吊销个人访问 Token：仅创建者、admin 或 Token 绑定用户本人可吊销。"""
        actor_norm = models.normalize_user_id(actor_id)
        reason_norm = models.clean_str(reason, "reason", max_len=300, default="")
        target_token_id = str(token_id or "").strip()
        result: Optional[Dict[str, Any]] = None
        with self.store.transaction():
            actor = self.store.get_user(actor_norm)
            if actor is None:
                raise AuthenticationError("操作者不存在")
            row = self.store.conn.execute(
                "SELECT * FROM api_tokens WHERE id=?", (target_token_id,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"Token 不存在: {target_token_id}")
            # 仅允许 admin、Token 创建者或 Token 归属本人吊销（无关 owner 不得跨用户越权吊销）
            allowed = (
                row["created_by"] == actor_norm
                or actor["role"] == models.ROLE_ADMIN
                or row["user_id"] == actor_norm
            )
            if not allowed:
                raise PermissionDeniedError("无权吊销该 Token")
            if row["status"] == TOKEN_STATUS_REVOKED:
                result = self._token_row(row)
                result["already_revoked"] = True
            else:
                now_iso = _resolve_now(self.clock, None)[1]
                self.store.conn.execute(
                    """UPDATE api_tokens
                    SET status=?, revoked_at=?, revoked_by=?, revoke_reason=?
                    WHERE id=?""",
                    (TOKEN_STATUS_REVOKED, now_iso, actor_norm, reason_norm, row["id"]),
                )
                self.store.append_audit(
                    actor_norm,
                    "api_token_revoked",
                    "api_token",
                    row["id"],
                    {
                        "user_id": row["user_id"],
                        "invite_id": row["invite_id"],
                        "reason": reason_norm,
                    },
                    ts=now_iso,
                )
                updated = self.store.conn.execute(
                    "SELECT * FROM api_tokens WHERE id=?", (row["id"],)
                ).fetchone()
                result = self._token_row(updated)
                result["already_revoked"] = False
        assert result is not None
        return result


__all__ = [
    "DEFAULT_INVITE_TTL_SECONDS",
    "DEFAULT_JOIN_TTL_SECONDS",
    "DEFAULT_TOKEN_TTL_SECONDS",
    "INVITE_CODE_PREFIX",
    "MAX_INVITE_TOKEN_TTL_SECONDS",
    "MAX_INVITE_TTL_SECONDS",
    "MIN_INVITE_TOKEN_TTL_SECONDS",
    "MIN_INVITE_TTL_SECONDS",
    "INVITE_STATUS_CLAIMED",
    "INVITE_STATUS_EXPIRED",
    "INVITE_STATUS_PENDING",
    "INVITE_STATUS_REVOKED",
    "JOIN_APPROVED",
    "JOIN_CANCELLED",
    "JOIN_CLAIMED",
    "JOIN_DENIED",
    "JOIN_EXPIRED",
    "JOIN_PENDING",
    "JOIN_STATUS_CANCELLED",
    "JOIN_CLAIM_INVALID_MESSAGE",
    "JOIN_SECRET_PREFIX",
    "MAX_JOIN_TOKEN_TTL_SECONDS",
    "MAX_JOIN_TTL_SECONDS",
    "MIN_JOIN_TOKEN_TTL_SECONDS",
    "MIN_JOIN_TTL_SECONDS",
    "RemoteAuthStore",
    "TOKEN_SECRET_PREFIX",
    "TOKEN_STATUS_ACTIVE",
    "TOKEN_STATUS_EXPIRED",
    "TOKEN_STATUS_REVOKED",
    "decode_invite",
    "encode_invite",
]
