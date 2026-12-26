"""SQLite 持久化层：用户、资源、批量审批、授权、审计哈希链。

零第三方依赖；所有写入通过 `transaction()` 串行化，支持 Web 与 MCP 共享同一数据库文件。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional

from . import models
from .errors import NotFoundError, ValidationError

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('owner','member','admin')),
    org TEXT NOT NULL DEFAULT 'demo-team',
    clearance TEXT NOT NULL DEFAULT 'AMBER' CHECK(clearance IN ('GREEN','AMBER','RED')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS access_policies (
    owner_id TEXT PRIMARY KEY,
    amber_mode TEXT NOT NULL DEFAULT 'approval' CHECK(amber_mode IN ('approval','passthrough')),
    red_mode TEXT NOT NULL DEFAULT 'company' CHECK(red_mode IN ('company','manual','passthrough')),
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    FOREIGN KEY(owner_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS resources (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    zone TEXT NOT NULL CHECK(zone IN ('GREEN','AMBER','RED')),
    owner_id TEXT NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    media_type TEXT NOT NULL DEFAULT 'text/plain',
    category TEXT NOT NULL DEFAULT 'general',
    content_hash TEXT NOT NULL,
    wiki TEXT,
    wiki_version INTEGER NOT NULL DEFAULT 0,
    allowed_purposes TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(owner_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS approval_requests (
    id TEXT PRIMARY KEY,
    requester_id TEXT NOT NULL,
    requester_agent TEXT NOT NULL DEFAULT '',
    owner_id TEXT NOT NULL,
    purpose TEXT NOT NULL,
    question TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'PENDING',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT,
    decision_note TEXT NOT NULL DEFAULT '',
    FOREIGN KEY(requester_id) REFERENCES users(id),
    FOREIGN KEY(owner_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS approval_items (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    resource_title TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    wiki_version INTEGER NOT NULL DEFAULT 0,
    requested_mode TEXT NOT NULL,
    approved_mode TEXT,
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'PENDING',
    decided_by TEXT,
    decided_at TEXT,
    decision_note TEXT NOT NULL DEFAULT '',
    grant_id TEXT,
    FOREIGN KEY(request_id) REFERENCES approval_requests(id) ON DELETE CASCADE,
    FOREIGN KEY(resource_id) REFERENCES resources(id)
);

CREATE TABLE IF NOT EXISTS grants (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    zone TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    uses_left INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    policy_version TEXT NOT NULL DEFAULT 'clearlink-policy-v1',
    approval_note TEXT NOT NULL DEFAULT '',
    revoked_at TEXT,
    revoked_by TEXT,
    revoke_reason TEXT NOT NULL DEFAULT '',
    redeem_count INTEGER NOT NULL DEFAULT 0,
    last_redeemed_at TEXT
);

CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,
    recipient_id TEXT NOT NULL,
    request_id TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'approval_requested',
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    read_at TEXT,
    FOREIGN KEY(recipient_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    ts TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '{}',
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_resources_zone ON resources(zone);
CREATE INDEX IF NOT EXISTS idx_requests_owner_status ON approval_requests(owner_id, status);
CREATE INDEX IF NOT EXISTS idx_requests_requester ON approval_requests(requester_id);
CREATE INDEX IF NOT EXISTS idx_items_request ON approval_items(request_id);
CREATE INDEX IF NOT EXISTS idx_grants_recipient ON grants(recipient_id);
CREATE INDEX IF NOT EXISTS idx_grants_owner ON grants(owner_id);
CREATE INDEX IF NOT EXISTS idx_notifications_recipient_read ON notifications(recipient_id, is_read, created_at);
"""


class Store:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._tx_depth = 0
        self.conn = sqlite3.connect(self.db_path, timeout=30.0, isolation_level=None, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA busy_timeout = 5000")
        if self.db_path != ":memory:":
            try:
                self.conn.execute("PRAGMA journal_mode = WAL")
            except sqlite3.DatabaseError:
                pass
        self.conn.executescript(_SCHEMA)
        self._migrate_schema()
        self._anchor_enabled = self.db_path != ":memory:"
        if self._anchor_enabled:
            self._audit_key_path = Path(self.db_path + ".audit_key")
            self._audit_anchor_path = Path(self.db_path + ".audit_anchor.json")
        else:
            self._audit_key_path = None
            self._audit_anchor_path = None
        self._audit_key = self._load_or_create_audit_key()

    def _migrate_schema(self) -> None:
        """无损迁移旧 SQLite 数据库：按需为 grants 表补充新增列。"""
        try:
            rows = self.conn.execute("PRAGMA table_info(grants)").fetchall()
        except sqlite3.DatabaseError:
            return
        existing = {str(row["name"]) for row in rows}
        additions = (
            ("zone", "TEXT NOT NULL DEFAULT ''"),
            ("revoked_at", "TEXT"),
            ("revoked_by", "TEXT"),
            ("revoke_reason", "TEXT NOT NULL DEFAULT ''"),
            ("redeem_count", "INTEGER NOT NULL DEFAULT 0"),
            ("last_redeemed_at", "TEXT"),
        )
        for name, decl in additions:
            if name in existing:
                continue
            try:
                self.conn.execute(f"ALTER TABLE grants ADD COLUMN {name} {decl}")
            except sqlite3.OperationalError:
                # 多连接并发启动时可能已被其他连接补列，忽略重复列错误
                pass

    def close(self) -> None:
        with self._lock:
            try:
                self.conn.close()
            except sqlite3.Error:
                pass

    # ------------------------------------------------------------ 审计锚点（DB 外 HMAC）

    def _load_or_create_audit_key(self) -> bytes:
        env_key = os.environ.get("CLEARLINK_AUDIT_KEY", "")
        if env_key:
            return env_key.encode("utf-8")
        if not self._anchor_enabled or self._audit_key_path is None:
            return secrets.token_hex(32).encode("ascii")
        try:
            if self._audit_key_path.is_file():
                raw_bytes = self._audit_key_path.read_bytes()
                # 老的 32 字节原始密钥文件直接使用，避免随机首尾空白被 strip 误缩短
                if len(raw_bytes) == 32:
                    return raw_bytes
                stripped = raw_bytes.strip()
                if len(stripped) >= 32:
                    return stripped[:64]
        except OSError:
            pass
        # 新密钥使用 64 字节纯十六进制 ASCII，永不出现首尾空白问题
        key = secrets.token_hex(32).encode("ascii")
        try:
            self._audit_key_path.write_bytes(key)
            try:
                os.chmod(self._audit_key_path, 0o600)
            except OSError:
                pass
        except OSError:
            # 极端只读场景仍返回内存 key（anchor 校验会失败，但不阻断读）
            return key
        return key

    @staticmethod
    def _anchor_signature(key: bytes, count: int, head_hash: str) -> str:
        payload = f"{int(count)}|{head_hash}".encode("utf-8")
        return hmac.new(key, payload, hashlib.sha256).hexdigest()

    def _read_anchor(self) -> Optional[Dict[str, Any]]:
        if not self._anchor_enabled or self._audit_anchor_path is None:
            return None
        try:
            if not self._audit_anchor_path.is_file():
                return None
            data = json.loads(self._audit_anchor_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None

    def _refresh_anchor(self) -> None:
        """在事务提交后刷新 DB 外的 HMAC 锚点（count + head_hash），用于检测截断/清空。"""
        if not self._anchor_enabled or self._audit_anchor_path is None:
            return
        row = self.conn.execute("SELECT COUNT(*) AS c FROM audit_events").fetchone()
        count = int(row["c"]) if row else 0
        last = self.conn.execute("SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
        head_hash = last["event_hash"] if last else "GENESIS"
        anchor = {
            "version": 1,
            "count": count,
            "head_hash": head_hash,
            "hmac": self._anchor_signature(self._audit_key, count, head_hash),
        }
        tmp = self._audit_anchor_path.with_name(self._audit_anchor_path.name + ".tmp")
        try:
            tmp.write_text(models.canonical_json(anchor), encoding="utf-8")
            os.replace(tmp, self._audit_anchor_path)
            try:
                os.chmod(self._audit_anchor_path, 0o600)
            except OSError:
                pass
        except OSError:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass

    # ------------------------------------------------------------ 事务

    @contextmanager
    def transaction(self) -> Iterator["Store"]:
        with self._lock:
            outer = self._tx_depth == 0
            if outer:
                self.conn.execute("BEGIN IMMEDIATE")
            self._tx_depth += 1
            try:
                yield self
            except Exception:
                self._tx_depth -= 1
                if outer and self._tx_depth == 0:
                    try:
                        self.conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                raise
            else:
                self._tx_depth -= 1
                if outer and self._tx_depth == 0:
                    self.conn.execute("COMMIT")
                    self._refresh_anchor()

    # ------------------------------------------------------------ 用户

    @staticmethod
    def _row_to_user(row: sqlite3.Row | None) -> Optional[Dict[str, Any]]:
        if row is None:
            return None
        return {
            "id": row["id"],
            "display_name": row["display_name"],
            "role": row["role"],
            "org": row["org"],
            "clearance": row["clearance"],
            "created_at": row["created_at"],
        }

    def upsert_user(
        self,
        user_id: str,
        display_name: str,
        *,
        role: str = models.ROLE_MEMBER,
        org: str = "demo-team",
        clearance: str = models.ZONE_AMBER,
        created_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        user_id = models.normalize_user_id(user_id)
        role = models.normalize_role(role)
        clearance = models.normalize_zone(clearance)
        display_name = models.clean_str(display_name, "display_name", required=True, max_len=80)
        org = models.clean_str(org, "org", max_len=80, default="demo-team") or "demo-team"
        ts = created_at or models.iso()
        with self.transaction():
            existing = self.get_user(user_id)
            if existing is None:
                self.conn.execute(
                    "INSERT INTO users(id, display_name, role, org, clearance, created_at) VALUES (?,?,?,?,?,?)",
                    (user_id, display_name, role, org, clearance, ts),
                )
            else:
                self.conn.execute(
                    "UPDATE users SET display_name=?, role=?, org=?, clearance=? WHERE id=?",
                    (display_name, role, org, clearance, user_id),
                )
        return self.get_user(user_id)  # type: ignore[return-value]

    def get_user(self, user_id: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        return self._row_to_user(row)

    def list_users(self) -> List[Dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM users ORDER BY id").fetchall()
        return [self._row_to_user(r) for r in rows]  # type: ignore[misc]

    # ------------------------------------------------------------ 访问策略（机主级通行模式）

    def get_access_policy(self, owner_id: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM access_policies WHERE owner_id=?", (owner_id,)
        ).fetchone()
        return dict(row) if row is not None else None

    def set_access_policy(
        self,
        owner_id: str,
        *,
        amber_mode: str,
        red_mode: str,
        updated_by: Optional[str] = None,
        updated_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        ts = updated_at or models.iso()
        actor = updated_by or owner_id
        with self.transaction():
            self.conn.execute(
                """INSERT INTO access_policies(owner_id, amber_mode, red_mode, updated_at, updated_by)
                   VALUES (?,?,?,?,?)
                   ON CONFLICT(owner_id) DO UPDATE SET
                     amber_mode=excluded.amber_mode,
                     red_mode=excluded.red_mode,
                     updated_at=excluded.updated_at,
                     updated_by=excluded.updated_by""",
                (owner_id, amber_mode, red_mode, ts, actor),
            )
        policy = self.get_access_policy(owner_id)
        if policy is None:  # pragma: no cover - 防御性
            raise NotFoundError(f"访问策略保存失败: {owner_id}")
        return policy

    # ------------------------------------------------------------ 资源

    @staticmethod
    def _row_to_resource(row: sqlite3.Row | None) -> Optional[Dict[str, Any]]:
        if row is None:
            return None
        wiki = None
        if row["wiki"]:
            try:
                wiki = json.loads(row["wiki"])
            except (TypeError, ValueError):
                wiki = None
        allowed_purposes = None
        if row["allowed_purposes"]:
            try:
                allowed_purposes = json.loads(row["allowed_purposes"])
            except (TypeError, ValueError):
                allowed_purposes = None
        return {
            "id": row["id"],
            "title": row["title"],
            "zone": row["zone"],
            "owner_id": row["owner_id"],
            "content": row["content"],
            "media_type": row["media_type"],
            "category": row["category"],
            "content_hash": row["content_hash"],
            "wiki": wiki,
            "wiki_version": row["wiki_version"],
            "allowed_purposes": allowed_purposes,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def upsert_resource(
        self,
        resource_id: str,
        *,
        title: str,
        zone: str,
        owner_id: str,
        content: str,
        media_type: str = "text/plain",
        category: str = "general",
        wiki: Optional[Dict[str, Any]] = None,
        wiki_version: Optional[int] = None,
        allowed_purposes: Optional[List[str]] = None,
        created_at: Optional[str] = None,
        updated_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        resource_id = models.normalize_user_id(resource_id)
        zone = models.normalize_zone(zone)
        title = models.clean_str(title, "title", required=True, max_len=200)
        if not isinstance(content, str):
            raise ValidationError("content 必须是字符串")
        if self.get_user(owner_id) is None:
            raise ValidationError(f"资源机主不存在: {owner_id}")
        content_hash = models.sha256_text(content)
        now = updated_at or models.iso()
        created = created_at or now
        wiki_json = models.canonical_json(wiki) if wiki is not None else None
        purposes_json = models.canonical_json(allowed_purposes) if allowed_purposes is not None else None
        with self.transaction():
            existing = self.get_resource(resource_id)
            if existing is None:
                self.conn.execute(
                    """INSERT INTO resources
                    (id, title, zone, owner_id, content, media_type, category, content_hash,
                     wiki, wiki_version, allowed_purposes, created_at, updated_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        resource_id,
                        title,
                        zone,
                        owner_id,
                        content,
                        media_type or "text/plain",
                        category or "general",
                        content_hash,
                        wiki_json,
                        int(wiki_version or 0),
                        purposes_json,
                        created,
                        now,
                    ),
                )
            else:
                new_version = existing["wiki_version"] if wiki_version is None else int(wiki_version)
                self.conn.execute(
                    """UPDATE resources SET title=?, zone=?, owner_id=?, content=?, media_type=?, category=?,
                       content_hash=?, wiki=?, wiki_version=?, allowed_purposes=?, updated_at=? WHERE id=?""",
                    (
                        title,
                        zone,
                        owner_id,
                        content,
                        media_type or "text/plain",
                        category or "general",
                        content_hash,
                        wiki_json,
                        new_version,
                        purposes_json,
                        now,
                        resource_id,
                    ),
                )
        return self.get_resource(resource_id)  # type: ignore[return-value]

    def get_resource(self, resource_id: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone()
        return self._row_to_resource(row)

    def list_resources(self, zone: Optional[str] = None) -> List[Dict[str, Any]]:
        if zone:
            rows = self.conn.execute("SELECT * FROM resources WHERE zone=? ORDER BY id", (zone,)).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM resources ORDER BY id").fetchall()
        return [self._row_to_resource(r) for r in rows]  # type: ignore[misc]

    def update_resource_wiki(
        self, resource_id: str, wiki: Dict[str, Any], wiki_version: int, updated_at: Optional[str] = None
    ) -> Dict[str, Any]:
        existing = self.get_resource(resource_id)
        if existing is None:
            raise NotFoundError(f"资源不存在: {resource_id}")
        ts = updated_at or models.iso()
        with self.transaction():
            self.conn.execute(
                "UPDATE resources SET wiki=?, wiki_version=?, updated_at=? WHERE id=?",
                (models.canonical_json(wiki), int(wiki_version), ts, resource_id),
            )
        return self.get_resource(resource_id)  # type: ignore[return-value]

    # ------------------------------------------------------------ 审批申请 / 条目

    @staticmethod
    def _row_to_request(row: sqlite3.Row | None) -> Optional[Dict[str, Any]]:
        if row is None:
            return None
        return dict(row)

    @staticmethod
    def _row_to_item(row: sqlite3.Row | None) -> Optional[Dict[str, Any]]:
        if row is None:
            return None
        return dict(row)

    def create_request(self, request: Dict[str, Any], items: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
        with self.transaction():
            self.conn.execute(
                """INSERT INTO approval_requests
                (id, requester_id, requester_agent, owner_id, purpose, question, status, created_at, expires_at, decided_at, decision_note)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    request["id"],
                    request["requester_id"],
                    request.get("requester_agent", ""),
                    request["owner_id"],
                    request["purpose"],
                    request.get("question", ""),
                    request.get("status", models.REQUEST_PENDING),
                    request["created_at"],
                    request["expires_at"],
                    request.get("decided_at"),
                    request.get("decision_note", ""),
                ),
            )
            for item in items:
                self.conn.execute(
                    """INSERT INTO approval_items
                    (id, request_id, resource_id, resource_title, content_hash, wiki_version,
                     requested_mode, approved_mode, reason, status, decided_by, decided_at, decision_note, grant_id)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        item["id"],
                        request["id"],
                        item["resource_id"],
                        item["resource_title"],
                        item["content_hash"],
                        int(item.get("wiki_version", 0)),
                        item["requested_mode"],
                        item.get("approved_mode"),
                        item.get("reason", ""),
                        item.get("status", models.ITEM_PENDING),
                        item.get("decided_by"),
                        item.get("decided_at"),
                        item.get("decision_note", ""),
                        item.get("grant_id"),
                    ),
                )
        return self.get_request(request["id"])  # type: ignore[return-value]

    def get_request(self, request_id: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM approval_requests WHERE id=?", (request_id,)).fetchone()
        return self._row_to_request(row)

    def list_requests(
        self,
        *,
        owner_id: Optional[str] = None,
        requester_id: Optional[str] = None,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if owner_id is not None:
            clauses.append("owner_id=?")
            params.append(owner_id)
        if requester_id is not None:
            clauses.append("requester_id=?")
            params.append(requester_id)
        if status is not None:
            clauses.append("status=?")
            params.append(status)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM approval_requests{where} ORDER BY created_at DESC, id DESC", params
        ).fetchall()
        return [dict(r) for r in rows]

    def update_request(self, request_id: str, **fields: Any) -> Dict[str, Any]:
        allowed = {"status", "decided_at", "decision_note", "expires_at"}
        updates = {k: v for k, v in fields.items() if k in allowed}
        if not updates:
            raise ValidationError("没有可更新的 request 字段")
        with self.transaction():
            sets = ", ".join(f"{k}=?" for k in updates)
            self.conn.execute(
                f"UPDATE approval_requests SET {sets} WHERE id=?",
                list(updates.values()) + [request_id],
            )
        req = self.get_request(request_id)
        if req is None:
            raise NotFoundError(f"审批请求不存在: {request_id}")
        return req

    def get_items_for_request(self, request_id: str) -> List[Dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM approval_items WHERE request_id=? ORDER BY id", (request_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def get_item(self, item_id: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM approval_items WHERE id=?", (item_id,)).fetchone()
        return self._row_to_item(row)

    def update_item(self, item_id: str, **fields: Any) -> Dict[str, Any]:
        allowed = {
            "status",
            "approved_mode",
            "decided_by",
            "decided_at",
            "decision_note",
            "grant_id",
        }
        updates = {k: v for k, v in fields.items() if k in allowed}
        if not updates:
            raise ValidationError("没有可更新的 item 字段")
        with self.transaction():
            sets = ", ".join(f"{k}=?" for k in updates)
            self.conn.execute(
                f"UPDATE approval_items SET {sets} WHERE id=?",
                list(updates.values()) + [item_id],
            )
        item = self.get_item(item_id)
        if item is None:
            raise NotFoundError(f"审批条目不存在: {item_id}")
        return item

    def list_pending_items(self) -> List[Dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM approval_items WHERE status=? ORDER BY request_id, id", (models.ITEM_PENDING,)
        ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------ 授权

    @staticmethod
    def _row_to_grant(row: sqlite3.Row | None) -> Optional[Dict[str, Any]]:
        if row is None:
            return None
        return dict(row)

    def create_grant(self, grant: Dict[str, Any]) -> Dict[str, Any]:
        with self.transaction():
            self.conn.execute(
                """INSERT INTO grants
                (id, request_id, item_id, resource_id, recipient_id, owner_id, zone, mode, content_hash,
                 issued_at, expires_at, uses_left, status, policy_version, approval_note,
                 revoked_at, revoked_by, revoke_reason, redeem_count, last_redeemed_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    grant["id"],
                    grant["request_id"],
                    grant["item_id"],
                    grant["resource_id"],
                    grant["recipient_id"],
                    grant["owner_id"],
                    grant.get("zone") or "",
                    grant["mode"],
                    grant["content_hash"],
                    grant["issued_at"],
                    grant["expires_at"],
                    int(grant.get("uses_left", 1)),
                    grant.get("status", models.GRANT_ACTIVE),
                    grant.get("policy_version", models.POLICY_VERSION),
                    grant.get("approval_note", ""),
                    grant.get("revoked_at"),
                    grant.get("revoked_by"),
                    grant.get("revoke_reason") or "",
                    int(grant.get("redeem_count") or 0),
                    grant.get("last_redeemed_at"),
                ),
            )
        return self.get_grant(grant["id"])  # type: ignore[return-value]

    def get_grant(self, grant_id: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM grants WHERE id=?", (grant_id,)).fetchone()
        return self._row_to_grant(row)

    def update_grant(self, grant_id: str, **fields: Any) -> Dict[str, Any]:
        allowed = {
            "uses_left",
            "status",
            "expires_at",
            "approval_note",
            "revoked_at",
            "revoked_by",
            "revoke_reason",
            "redeem_count",
            "last_redeemed_at",
        }
        updates = {k: v for k, v in fields.items() if k in allowed}
        if not updates:
            raise ValidationError("没有可更新的 grant 字段")
        with self.transaction():
            sets = ", ".join(f"{k}=?" for k in updates)
            self.conn.execute(
                f"UPDATE grants SET {sets} WHERE id=?",
                list(updates.values()) + [grant_id],
            )
        grant = self.get_grant(grant_id)
        if grant is None:
            raise NotFoundError(f"授权不存在: {grant_id}")
        return grant

    def list_grants(
        self,
        *,
        recipient_id: Optional[str] = None,
        owner_id: Optional[str] = None,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if recipient_id is not None:
            clauses.append("recipient_id=?")
            params.append(recipient_id)
        if owner_id is not None:
            clauses.append("owner_id=?")
            params.append(owner_id)
        if status is not None:
            clauses.append("status=?")
            params.append(status)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM grants{where} ORDER BY issued_at DESC, id DESC", params
        ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------ 通知

    def create_notification(self, record: Dict[str, Any]) -> Dict[str, Any]:
        notification_id = str(record.get("id") or models.new_id("ntf"))
        recipient_id = record.get("recipient_id")
        if not isinstance(recipient_id, str) or not recipient_id.strip():
            raise ValidationError("recipient_id 不能为空")
        recipient_id = recipient_id.strip()
        request_id = str(record.get("request_id") or "")
        kind = models.clean_str(
            record.get("kind"), "kind", max_len=60, default=""
        ) or "approval_requested"
        title = models.clean_str(record.get("title"), "title", required=True, max_len=200)
        summary = models.clean_str(record.get("summary"), "summary", max_len=500, default="")
        is_read = 1 if record.get("is_read") else 0
        created_at = str(record.get("created_at") or models.iso())
        read_at = record.get("read_at") if is_read else None
        with self.transaction():
            self.conn.execute(
                """INSERT INTO notifications
                (id, recipient_id, request_id, kind, title, summary, is_read, created_at, read_at)
                VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    notification_id,
                    recipient_id,
                    request_id,
                    kind,
                    title,
                    summary,
                    is_read,
                    created_at,
                    read_at,
                ),
            )
        created = self.get_notification(notification_id)
        if created is None:  # pragma: no cover - 防御性
            raise NotFoundError(f"通知保存失败: {notification_id}")
        return created

    def get_notification(self, notification_id: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM notifications WHERE id=?", (notification_id,)
        ).fetchone()
        return dict(row) if row is not None else None

    def list_notifications(
        self,
        recipient_id: str,
        *,
        unread_only: bool = False,
        limit: int = 30,
    ) -> List[Dict[str, Any]]:
        try:
            n = int(limit)
        except (TypeError, ValueError):
            n = 30
        n = max(1, min(n, 200))
        clauses = ["recipient_id=?"]
        params: List[Any] = [recipient_id]
        if unread_only:
            clauses.append("is_read=0")
        rows = self.conn.execute(
            f"SELECT * FROM notifications WHERE {' AND '.join(clauses)} "
            "ORDER BY created_at DESC, id DESC LIMIT ?",
            params + [n],
        ).fetchall()
        return [dict(r) for r in rows]

    def mark_notifications_read(
        self,
        recipient_id: str,
        notification_ids: Optional[List[str]] = None,
        *,
        read_at: Optional[str] = None,
    ) -> int:
        ts = read_at or models.iso()
        with self.transaction():
            if notification_ids is None:
                cur = self.conn.execute(
                    "UPDATE notifications SET is_read=1, read_at=? "
                    "WHERE recipient_id=? AND is_read=0",
                    (ts, recipient_id),
                )
                return int(cur.rowcount or 0)
            ids = [str(item).strip() for item in notification_ids if str(item).strip()]
            if not ids:
                return 0
            placeholders = ",".join("?" for _ in ids)
            cur = self.conn.execute(
                f"UPDATE notifications SET is_read=1, read_at=? "
                f"WHERE recipient_id=? AND is_read=0 AND id IN ({placeholders})",
                [ts, recipient_id] + ids,
            )
            return int(cur.rowcount or 0)

    def count_unread_notifications(self, recipient_id: str) -> int:
        row = self.conn.execute(
            "SELECT COUNT(*) AS c FROM notifications WHERE recipient_id=? AND is_read=0",
            (recipient_id,),
        ).fetchone()
        return int(row["c"]) if row is not None else 0

    # ------------------------------------------------------------ 审计哈希链

    def append_audit(
        self,
        actor_id: str,
        action: str,
        target_type: str,
        target_id: str,
        detail: Optional[Dict[str, Any]] = None,
        *,
        ts: Optional[str] = None,
    ) -> Dict[str, Any]:
        detail = detail or {}
        ts = ts or models.iso()
        event_id = models.new_id("evt")
        canonical = models.canonical_json(
            {
                "actor_id": actor_id,
                "action": action,
                "detail": detail,
                "target_id": target_id,
                "target_type": target_type,
                "ts": ts,
            }
        )
        with self.transaction():
            last = self.conn.execute(
                "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = last["event_hash"] if last else "GENESIS"
            event_hash = models.sha256_text(prev_hash + "|" + canonical)
            cur = self.conn.execute(
                """INSERT INTO audit_events(ts, id, actor_id, action, target_type, target_id, detail, prev_hash, event_hash)
                VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    ts,
                    event_id,
                    actor_id,
                    action,
                    target_type,
                    target_id,
                    models.canonical_json(detail),
                    prev_hash,
                    event_hash,
                ),
            )
            seq = int(cur.lastrowid)
        return {
            "seq": seq,
            "id": event_id,
            "ts": ts,
            "actor_id": actor_id,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "detail": detail,
            "prev_hash": prev_hash,
            "event_hash": event_hash,
        }

    def list_audit(self, limit: int = 50) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 1000))
        rows = self.conn.execute(
            "SELECT * FROM (SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?) ORDER BY seq ASC",
            (limit,),
        ).fetchall()
        events: List[Dict[str, Any]] = []
        for row in rows:
            event = dict(row)
            try:
                event["detail"] = json.loads(event.get("detail") or "{}")
            except (TypeError, ValueError):
                event["detail"] = {}
            events.append(event)
        return events

    def verify_audit_chain(self) -> Dict[str, Any]:
        rows = self.conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()
        expected_prev = "GENESIS"
        count = 0
        for row in rows:
            count += 1
            detail = {}
            try:
                detail = json.loads(row["detail"] or "{}")
            except (TypeError, ValueError):
                return {"valid": False, "count": count, "broken_at": row["seq"], "reason": "detail_json_invalid"}
            if row["prev_hash"] != expected_prev:
                return {"valid": False, "count": count, "broken_at": row["seq"], "reason": "prev_hash_mismatch"}
            canonical = models.canonical_json(
                {
                    "actor_id": row["actor_id"],
                    "action": row["action"],
                    "detail": detail,
                    "target_id": row["target_id"],
                    "target_type": row["target_type"],
                    "ts": row["ts"],
                }
            )
            expected_hash = models.sha256_text(expected_prev + "|" + canonical)
            if row["event_hash"] != expected_hash:
                return {"valid": False, "count": count, "broken_at": row["seq"], "reason": "event_hash_mismatch"}
            expected_prev = row["event_hash"]
        # 校验 DB 外 HMAC 锚点：检测尾部删除 / 整表清空 / 锚点篡改
        if self._anchor_enabled:
            anchor = self._read_anchor()
            if anchor is None:
                if count > 0:
                    return {"valid": False, "count": count, "broken_at": None, "reason": "anchor_missing"}
            else:
                try:
                    a_count = int(anchor.get("count"))
                    a_head = str(anchor.get("head_hash"))
                    a_hmac = str(anchor.get("hmac"))
                except (TypeError, ValueError):
                    return {"valid": False, "count": count, "broken_at": None, "reason": "anchor_invalid"}
                expected_hmac = self._anchor_signature(self._audit_key, a_count, a_head)
                if not hmac.compare_digest(a_hmac, expected_hmac):
                    return {"valid": False, "count": count, "broken_at": None, "reason": "anchor_signature_invalid"}
                if a_count != count or a_head != expected_prev:
                    return {"valid": False, "count": count, "broken_at": None, "reason": "anchor_mismatch"}
        return {"valid": True, "count": count, "broken_at": None, "reason": None}
