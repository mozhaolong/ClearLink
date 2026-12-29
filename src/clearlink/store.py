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
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from . import models
from .errors import NotFoundError, ValidationError

# 进程内已初始化数据库缓存与串行锁：按解析后的绝对路径记录文件身份，避免每请求重复全量 DDL
_DB_INIT_LOCK = threading.RLock()
_INITIALIZED_DBS: Dict[str, Tuple[int, int, int]] = {}

# 审计锚点跨进程文件锁的进程内线程锁注册表（同一进程多线程也要互斥）
_ANCHOR_THREAD_LOCKS_GUARD = threading.Lock()
_ANCHOR_THREAD_LOCKS: Dict[str, threading.RLock] = {}


def _db_identity(db_path: str) -> Optional[Tuple[int, int, int]]:
    """返回数据库文件的稳定身份（设备号 + inode + 创建时间）；失败返回 None。"""
    try:
        st = os.stat(db_path)
    except OSError:
        return None
    # Windows 上 st_ctime_ns 表示创建时间；POSIX 上优先 birthtime，缺失则用 0（inode 已足够识别重建）
    birth = getattr(st, "st_birthtime_ns", None)
    if birth is None and os.name == "nt":
        birth = st.st_ctime_ns
    return (int(st.st_dev), int(st.st_ino), int(birth or 0))


def _get_anchor_thread_lock(key: str) -> threading.RLock:
    with _ANCHOR_THREAD_LOCKS_GUARD:
        lock = _ANCHOR_THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _ANCHOR_THREAD_LOCKS[key] = lock
        return lock


def cleanup_audit_anchor_files(db_path: str | Path) -> None:
    """显式清理数据库对应的锚点、文件锁与残余临时锚点（供 --reset 重建库使用）。"""
    db_text = str(db_path)
    db_file = Path(db_text)
    candidates = [
        Path(db_text + ".audit_anchor.json"),
        Path(db_text + ".audit_anchor.lock"),
        Path(db_text + ".audit_anchor.json.tmp"),
    ]
    parent = db_file.parent
    if parent.is_dir():
        pattern = db_file.name + ".audit_anchor*.tmp"
        try:
            candidates.extend(parent.glob(pattern))
        except OSError:
            pass
    for target in candidates:
        try:
            target.unlink(missing_ok=True)
        except OSError:
            raise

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
    expires_at TEXT,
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
    pin_content_hash INTEGER NOT NULL DEFAULT 0,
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
CREATE INDEX IF NOT EXISTS idx_grants_status_expires ON grants(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_grants_owner_status ON grants(owner_id, status);
CREATE INDEX IF NOT EXISTS idx_grants_recipient_resource ON grants(recipient_id, resource_id);
CREATE INDEX IF NOT EXISTS idx_requests_status_expires ON approval_requests(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_items_resource_status ON approval_items(resource_id, status);
CREATE INDEX IF NOT EXISTS idx_notifications_recipient_read ON notifications(recipient_id, is_read, created_at);
"""

_EXTRA_INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_grants_status_expires ON grants(status, expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_grants_owner_status ON grants(owner_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_grants_recipient_resource ON grants(recipient_id, resource_id)",
    "CREATE INDEX IF NOT EXISTS idx_requests_status_expires ON approval_requests(status, expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_items_resource_status ON approval_items(resource_id, status)",
)


class Store:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._resolved_db_path = self.db_path
        if self.db_path != ":memory:":
            resolved = Path(self.db_path).expanduser().resolve()
            resolved.parent.mkdir(parents=True, exist_ok=True)
            self._resolved_db_path = str(resolved)
        self._lock = threading.RLock()
        self._tx_depth = 0
        self.conn = sqlite3.connect(self.db_path, timeout=30.0, isolation_level=None, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA busy_timeout = 30000")
        if self.db_path != ":memory:":
            try:
                self.conn.execute("PRAGMA journal_mode = WAL")
            except sqlite3.DatabaseError:
                pass
        self._ensure_schema_initialized()
        self._anchor_enabled = self.db_path != ":memory:"
        if self._anchor_enabled:
            self._audit_key_path = Path(self.db_path + ".audit_key")
            self._audit_anchor_path = Path(self.db_path + ".audit_anchor.json")
            self._audit_anchor_lock_path: Optional[Path] = Path(
                self.db_path + ".audit_anchor.lock"
            )
        else:
            self._audit_key_path = None
            self._audit_anchor_path = None
            self._audit_anchor_lock_path = None
        self._audit_key = self._load_or_create_audit_key()

    def _ensure_schema_initialized(self) -> None:
        """按数据库文件身份缓存建表结果，文件被删除/重建时自动重新初始化。"""
        if self.db_path == ":memory:":
            self.conn.executescript(_SCHEMA)
            self._migrate_schema()
            return
        cache_key = os.path.normcase(self._resolved_db_path)
        with _DB_INIT_LOCK:
            identity = _db_identity(self._resolved_db_path)
            cached = _INITIALIZED_DBS.get(cache_key)
            if cached is not None and identity is not None and cached == identity:
                # 轻查询兜底：确认核心表仍存在（防止同 inode 文件被外部清空重建）
                try:
                    row = self.conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_events' LIMIT 1"
                    ).fetchone()
                except sqlite3.DatabaseError:
                    row = None
                if row is not None:
                    return
            self.conn.executescript(_SCHEMA)
            self._migrate_schema()
            identity_after = _db_identity(self._resolved_db_path)
            if identity_after is not None:
                _INITIALIZED_DBS[cache_key] = identity_after

    def _migrate_schema(self) -> None:
        """无损迁移旧 SQLite 数据库：按需为 grants/access_policies 补充新增列并补齐索引。"""
        # grants 表补列（含版本锁定标记）
        try:
            rows = self.conn.execute("PRAGMA table_info(grants)").fetchall()
        except sqlite3.DatabaseError:
            rows = []
        existing = {str(row["name"]) for row in rows}
        grant_additions = (
            ("zone", "TEXT NOT NULL DEFAULT ''"),
            ("pin_content_hash", "INTEGER NOT NULL DEFAULT 0"),
            ("revoked_at", "TEXT"),
            ("revoked_by", "TEXT"),
            ("revoke_reason", "TEXT NOT NULL DEFAULT ''"),
            ("redeem_count", "INTEGER NOT NULL DEFAULT 0"),
            ("last_redeemed_at", "TEXT"),
        )
        for name, decl in grant_additions:
            if name in existing:
                continue
            try:
                self.conn.execute(f"ALTER TABLE grants ADD COLUMN {name} {decl}")
            except sqlite3.OperationalError:
                # 多连接并发启动时可能已被其他连接补列，忽略重复列错误
                pass
        # access_policies 表补列（通行模式自动过期时间）
        try:
            policy_rows = self.conn.execute("PRAGMA table_info(access_policies)").fetchall()
        except sqlite3.DatabaseError:
            policy_rows = []
        policy_existing = {str(row["name"]) for row in policy_rows}
        if policy_rows and "expires_at" not in policy_existing:
            try:
                self.conn.execute("ALTER TABLE access_policies ADD COLUMN expires_at TEXT")
            except sqlite3.OperationalError:
                pass
        for statement in _EXTRA_INDEXES:
            try:
                self.conn.execute(statement)
            except sqlite3.OperationalError:
                pass

    def close(self) -> None:
        with self._lock:
            try:
                self.conn.close()
            except sqlite3.Error:
                pass

    # ------------------------------------------------------------ 审计锚点（DB 外 HMAC）

    def _read_existing_audit_key(self) -> Optional[bytes]:
        if self._audit_key_path is None:
            return None
        try:
            if not self._audit_key_path.is_file():
                return None
            raw_bytes = self._audit_key_path.read_bytes()
        except OSError:
            return None
        # 老的 32 字节原始密钥文件直接使用，避免随机首尾空白被 strip 误缩短
        if len(raw_bytes) == 32:
            return raw_bytes
        stripped = raw_bytes.strip()
        if len(stripped) >= 32:
            return stripped[:64]
        return None

    def _repair_audit_key_under_lock(self) -> bytes:
        """在跨线程/跨进程文件锁保护下修复 0~31 字节残缺密钥文件并返回统一密钥。"""
        if self._audit_key_path is None:
            return secrets.token_hex(32).encode("ascii")
        with self._anchor_file_lock():
            existing = self._read_existing_audit_key()
            if existing is not None:
                return existing
            key = secrets.token_hex(32).encode("ascii")
            tmp = Path(
                f"{self._audit_key_path}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}.tmp"
            )
            try:
                with open(tmp, "wb") as handle:
                    handle.write(key)
                    handle.flush()
                    os.fsync(handle.fileno())
                try:
                    os.chmod(tmp, 0o600)
                except OSError:
                    pass
                os.replace(tmp, self._audit_key_path)
                try:
                    os.chmod(self._audit_key_path, 0o600)
                except OSError:
                    pass
            except OSError as exc:
                raise ValidationError(
                    f"审计密钥文件残缺且无法自动修复: {self._audit_key_path}"
                ) from exc
            finally:
                try:
                    if tmp.exists():
                        tmp.unlink()
                except OSError:
                    pass
            return key

    def _load_or_create_audit_key(self) -> bytes:
        env_key = os.environ.get("CLEARLINK_AUDIT_KEY", "")
        if env_key:
            return env_key.encode("utf-8")
        if not self._anchor_enabled or self._audit_key_path is None:
            return secrets.token_hex(32).encode("ascii")
        # 原子独占创建密钥文件：多线程/多进程首次启动只有一个能成功创建，
        # 其他实例遇到 FileExistsError 后重试读取既有密钥，避免出现两把不同密钥。
        for _ in range(40):
            existing = self._read_existing_audit_key()
            if existing is not None:
                return existing
            key = secrets.token_hex(32).encode("ascii")
            try:
                fd = os.open(
                    str(self._audit_key_path),
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
            except FileExistsError:
                # 另一写入者已创建文件但可能尚未写完，短暂退避后重新读取
                time.sleep(0.005)
                continue
            except OSError:
                # 极端只读场景仍返回内存 key（anchor 校验会失败，但不阻断读）
                return key
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(key)
                    handle.flush()
                    os.fsync(handle.fileno())
                try:
                    os.chmod(self._audit_key_path, 0o600)
                except OSError:
                    pass
            except OSError:
                try:
                    if self._audit_key_path.exists():
                        self._audit_key_path.unlink()
                except OSError:
                    pass
                return key
            written = self._read_existing_audit_key()
            return written if written is not None else key
        # 文件存在但长期为 0~31 字节残缺内容：加锁显式修复，避免各自退回不同内存密钥
        return self._repair_audit_key_under_lock()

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

    @contextmanager
    def _anchor_file_lock(self, timeout: float = 30.0) -> Iterator[None]:
        """零依赖跨进程 + 跨线程文件锁，保护审计锚点读改写临界区。"""
        if self._audit_anchor_lock_path is None:
            yield
            return
        lock_path_str = os.path.normcase(
            str(self._audit_anchor_lock_path.expanduser().resolve())
        )
        thread_lock = _get_anchor_thread_lock(lock_path_str)
        deadline = time.monotonic() + timeout
        with thread_lock:
            handle = None
            locked = False
            try:
                self._audit_anchor_lock_path.parent.mkdir(parents=True, exist_ok=True)
                handle = open(self._audit_anchor_lock_path, "a+b")
                handle.seek(0, os.SEEK_END)
                if handle.tell() == 0:
                    handle.write(b"\0")
                    handle.flush()
                    os.fsync(handle.fileno())
                while True:
                    try:
                        handle.seek(0)
                        if os.name == "nt":
                            import msvcrt

                            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                        else:
                            import fcntl

                            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        locked = True
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError("等待审计锚点文件锁超时")
                        time.sleep(0.005)
                yield
            finally:
                if locked and handle is not None:
                    try:
                        handle.seek(0)
                        if os.name == "nt":
                            import msvcrt

                            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                        else:
                            import fcntl

                            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                    except OSError:
                        pass
                if handle is not None:
                    try:
                        handle.close()
                    except OSError:
                        pass

    def _refresh_anchor(self) -> None:
        """在事务提交后刷新 DB 外的 HMAC 锚点（count + head_hash），用于检测截断/清空。"""
        if not self._anchor_enabled or self._audit_anchor_path is None:
            return
        with self._anchor_file_lock():
            # 单条查询读取同一快照下的 count 与链头，避免并发提交导致二者错配
            row = self.conn.execute(
                "SELECT COUNT(*) AS c, "
                "(SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1) AS head_hash "
                "FROM audit_events"
            ).fetchone()
            count = int(row["c"]) if row else 0
            head_hash = (row["head_hash"] if row and row["head_hash"] else "GENESIS")
            # 持锁期间读取磁盘锚点：若已有锚点签名有效，绝不覆盖单调旧锚点或历史不一致的旧锚点
            existing = self._read_anchor()
            if existing is not None:
                try:
                    a_count = int(existing.get("count"))
                    a_head = str(existing.get("head_hash"))
                    a_hmac = str(existing.get("hmac"))
                    expected_hmac = self._anchor_signature(self._audit_key, a_count, a_head)
                    if hmac.compare_digest(a_hmac, expected_hmac):
                        if a_count > count:
                            # 磁盘锚点计数更大：绝不回退覆盖，保留以持续暴露截断/回滚
                            return
                        if a_count == count and a_head != head_hash:
                            # 同计数但链头不同：说明尾部被删改或历史被替换，绝不覆盖洗白
                            return
                        if a_count > 0 and count > a_count:
                            # 历史锚点位置事件哈希必须仍然一致，防止删尾后追加新事件绕过检查
                            history_row = self.conn.execute(
                                "SELECT event_hash FROM audit_events ORDER BY seq ASC LIMIT 1 OFFSET ?",
                                (a_count - 1,),
                            ).fetchone()
                            if history_row is None or history_row["event_hash"] != a_head:
                                return
                except (TypeError, ValueError):
                    pass
            anchor = {
                "version": 1,
                "count": count,
                "head_hash": head_hash,
                "hmac": self._anchor_signature(self._audit_key, count, head_hash),
            }
            tmp = Path(
                f"{self.db_path}.audit_anchor.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}.tmp"
            )
            try:
                with open(tmp, "w", encoding="utf-8") as handle:
                    handle.write(models.canonical_json(anchor))
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp, self._audit_anchor_path)
                try:
                    os.chmod(self._audit_anchor_path, 0o600)
                except OSError:
                    pass
            except OSError:
                pass
            finally:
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

    def get_access_policy(
        self, owner_id: str, *, now: Optional[Any] = None
    ) -> Optional[Dict[str, Any]]:
        """读取机主访问策略；传入 now 时对已到期的通行模式做安全降级收敛。"""
        row = self.conn.execute(
            "SELECT * FROM access_policies WHERE owner_id=?", (owner_id,)
        ).fetchone()
        if row is None:
            return None
        policy = dict(row)
        current = now if now is not None else models.utcnow()
        expired = False
        expires_raw = policy.get("expires_at")
        if expires_raw:
            try:
                expires_at = models.parse_iso(expires_raw)
            except ValidationError:
                expires_at = None
            if expires_at is not None and expires_at <= current:
                expired = True
        if expired:
            # 通行模式到期后回退为安全默认策略，绝不再放行直读
            if policy.get("amber_mode") == models.AMBER_MODE_PASSTHROUGH:
                policy["amber_mode"] = models.AMBER_MODE_APPROVAL
            if policy.get("red_mode") == models.RED_MODE_PASSTHROUGH:
                policy["red_mode"] = models.RED_MODE_COMPANY
        policy["expired"] = expired
        return policy

    def set_access_policy(
        self,
        owner_id: str,
        *,
        amber_mode: str,
        red_mode: str,
        expires_at: Optional[str] = None,
        updated_by: Optional[str] = None,
        updated_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        ts = updated_at or models.iso()
        actor = updated_by or owner_id
        with self.transaction():
            self.conn.execute(
                """INSERT INTO access_policies(owner_id, amber_mode, red_mode, expires_at, updated_at, updated_by)
                   VALUES (?,?,?,?,?,?)
                   ON CONFLICT(owner_id) DO UPDATE SET
                     amber_mode=excluded.amber_mode,
                     red_mode=excluded.red_mode,
                     expires_at=excluded.expires_at,
                     updated_at=excluded.updated_at,
                     updated_by=excluded.updated_by""",
                (owner_id, amber_mode, red_mode, expires_at, ts, actor),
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

    def update_resource_zone(
        self, resource_id: str, zone: str, updated_at: Optional[str] = None
    ) -> Dict[str, Any]:
        """仅更新资源分区与更新时间，保持正文/哈希/Wiki 等字段不变。"""
        existing = self.get_resource(resource_id)
        if existing is None:
            raise NotFoundError(f"资源不存在: {resource_id}")
        normalized_zone = models.normalize_zone(zone)
        ts = updated_at or models.iso()
        with self.transaction():
            self.conn.execute(
                "UPDATE resources SET zone=?, updated_at=? WHERE id=?",
                (normalized_zone, ts, resource_id),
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
        # 按插入顺序（rowid）返回，保持提交时的批量条目顺序，避免随机 item_id 字典序重排
        rows = self.conn.execute(
            "SELECT * FROM approval_items WHERE request_id=? ORDER BY rowid ASC", (request_id,)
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
            "SELECT * FROM approval_items WHERE status=? ORDER BY request_id, rowid ASC",
            (models.ITEM_PENDING,),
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
                (id, request_id, item_id, resource_id, recipient_id, owner_id, zone, mode,
                 pin_content_hash, content_hash, issued_at, expires_at, uses_left, status,
                 policy_version, approval_note, revoked_at, revoked_by, revoke_reason,
                 redeem_count, last_redeemed_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    grant["id"],
                    grant["request_id"],
                    grant["item_id"],
                    grant["resource_id"],
                    grant["recipient_id"],
                    grant["owner_id"],
                    grant.get("zone") or "",
                    grant["mode"],
                    int(bool(grant.get("pin_content_hash"))),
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
            "pin_content_hash",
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
