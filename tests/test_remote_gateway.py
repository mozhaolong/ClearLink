"""远程身份/配对邀请与 MCP HTTP(S) 网关验收测试（零第三方依赖）。

覆盖：
- 一次性配对邀请创建、邀请链接编解码、一次兑换与重放拒绝；
- 过期/错误/已撤销配对码拒绝；现有用户不被覆盖、新用户自动注册；
- 数据库仅保存 code/token 哈希与前缀，审计链不含明文凭证与原文敏感值；
- `/api/whoami` 鉴权、`/mcp` 远程端到端协作（初始化→申请→机主本地审批→兑换→吊销）；
- `/pair/claim` 与鉴权失败限流（429）、请求体上限（413）、原生 HTTPS 包装。
"""

import _bootstrap  # noqa: F401

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from unittest import mock

from clearlink import __version__ as package_version
from clearlink.errors import (
    AuthenticationError,
    InvalidStateError,
    PermissionDeniedError,
    ValidationError,
)
from clearlink.gateway import MAX_REQUEST_BYTES, _RateLimiter, make_gateway_server
from clearlink.remote_auth import (
    RemoteAuthStore,
    decode_invite,
    encode_invite,
)
from clearlink.seed import seed_demo
from clearlink.service import ClearLinkService
from clearlink.store import Store

SENSITIVE_VALUES = [
    "zhangwei@example.com",
    "13800138000",
    "11010519491231002X",
    "6222020200112233446",
    "sk-demo-1234567890abcdef",
    "lina@vendor-example.com",
    "13900139000",
]


class FakeClock:
    """可控 UTC 时钟。"""

    def __init__(self, start: Optional[datetime] = None) -> None:
        self.now = start or datetime(2026, 12, 23, 8, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now = self.now + timedelta(seconds=seconds)


class RemoteGatewayTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_gateway_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.db_path = self.tmpdir / "clearlink.db"
        self.store = Store(self.db_path)
        self.addCleanup(self.store.close)
        self.clock = FakeClock()
        seed_demo(self.store, now=self.clock.now)
        self.auth = RemoteAuthStore(self.store, clock=self.clock)
        self.server = make_gateway_server(
            "127.0.0.1",
            0,
            db_path=self.db_path,
            clock=self.clock,
            access_log=False,
        )
        port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self.thread.start()
        self.addCleanup(self._stop_server, self.server, self.thread)
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self._next_rid = 0

    @staticmethod
    def _stop_server(server, thread) -> None:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    # ------------------------------------------------------------ HTTP 辅助

    def _http(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        raw_body: Optional[bytes] = None,
        token: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        base_url: Optional[str] = None,
        timeout: float = 15.0,
    ) -> Tuple[int, Any, Dict[str, str]]:
        if raw_body is not None:
            data = raw_body
        elif json_body is not None:
            data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        else:
            data = None
        req = urllib.request.Request(
            (base_url or self.base_url) + path, data=data, method=method
        )
        if data is not None:
            req.add_header("Content-Type", "application/json; charset=utf-8")
        if token is not None:
            req.add_header("Authorization", "Bearer " + token)
        for key, value in (headers or {}).items():
            req.add_header(key, value)
        if ssl_context is not None:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                urllib.request.HTTPSHandler(context=ssl_context),
            )
        else:
            opener = self.opener
        try:
            with opener.open(req, timeout=timeout) as resp:
                text = resp.read().decode("utf-8", errors="replace")
                payload = json.loads(text) if text else None
                normalized = {k.lower(): v for k, v in resp.headers.items()}
                return int(resp.status), payload, normalized
        except urllib.error.HTTPError as exc:
            text = exc.read().decode("utf-8", errors="replace")
            try:
                payload = json.loads(text) if text else None
            except ValueError:
                payload = text
            normalized = {k.lower(): v for k, v in exc.headers.items()}
            return int(exc.code), payload, normalized

    def _alloc_rid(self) -> int:
        self._next_rid += 1
        return self._next_rid

    def _start_extra_server(self, **kwargs: Any) -> str:
        kwargs.setdefault("access_log", False)
        server = make_gateway_server(
            "127.0.0.1", 0, db_path=self.db_path, clock=self.clock, **kwargs
        )
        base_url = f"http://127.0.0.1:{server.server_address[1]}"
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        thread.start()
        self.addCleanup(self._stop_server, server, thread)
        return base_url

    def _mcp_call(
        self,
        token: str,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        notification: bool = False,
        rid: Optional[int] = None,
    ) -> Tuple[int, Any, Dict[str, str]]:
        message: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        if not notification:
            message["id"] = rid if rid is not None else self._alloc_rid()
        return self._http("POST", "/mcp", json_body=message, token=token)

    def _tool_call(
        self, token: str, name: str, arguments: Optional[Dict[str, Any]] = None
    ) -> Tuple[int, bool, Dict[str, Any]]:
        status, response, _ = self._mcp_call(
            token, "tools/call", {"name": name, "arguments": arguments or {}}
        )
        self.assertEqual(status, 200, f"工具调用 HTTP 状态异常: {response!r}")
        result = response["result"]
        text = result["content"][0]["text"]
        return status, bool(result.get("isError")), json.loads(text)

    # ------------------------------------------------------------ 数据辅助

    def _invite_and_claim(
        self,
        target_user_id: str = "remote-bob",
        *,
        display_name: str = "Bob（远程合作方）",
        label: str = "Bob 笔记本",
        **kwargs: Any,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        kwargs.setdefault("public_url", "https://alice.example:8790")
        kwargs.setdefault("note", "跨网络协作")
        created = self.auth.create_invite("alice", target_user_id, display_name=display_name, **kwargs)
        claimed = self.auth.claim_invite(created["code"], label=label)
        return created, claimed

    def _db_dump(self, table: str) -> str:
        rows = self.store.conn.execute(f"SELECT * FROM {table}").fetchall()
        return json.dumps([dict(r) for r in rows], ensure_ascii=False)

    def _create_self_signed_cert(self) -> Tuple[Path, Path]:
        """用本机 openssl 生成临时自签证书（不可用时跳过 TLS 实测）。"""
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("环境未安装 openssl，跳过 HTTPS 实测")
        cert_path = self.tmpdir / "gateway-cert.pem"
        key_path = self.tmpdir / "gateway-key.pem"
        conf_path = self.tmpdir / "openssl-test.cnf"
        conf_path.write_text(
            "[req]\ndistinguished_name = req_distinguished_name\n"
            "[req_distinguished_name]\n",
            encoding="ascii",
        )
        env = os.environ.copy()
        env["OPENSSL_CONF"] = str(conf_path)
        try:
            subprocess.run(
                [
                    openssl,
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    str(key_path),
                    "-out",
                    str(cert_path),
                    "-days",
                    "1",
                    "-nodes",
                    "-subj",
                    "/CN=127.0.0.1",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=60,
                env=env,
            )
        except Exception as exc:  # noqa: BLE001 - 证书生成失败时跳过 TLS 实测
            self.skipTest(f"无法生成自签证书: {exc}")
        return cert_path, key_path

    # ------------------------------------------------------------ 测试用例

    def test_invite_encode_decode_claim_and_replay_rejected(self) -> None:
        created = self.auth.create_invite(
            "alice",
            "remote-bob",
            display_name="Bob（远程合作方）",
            role="member",
            org="remote-collab",
            clearance="AMBER",
            note="跨网络预算协作",
            public_url="https://alice.example:8790",
        )
        code = created["code"]
        self.assertTrue(code.startswith("clpair_"))
        self.assertIn("invite_uri", created)
        self.assertEqual(
            decode_invite(created["invite_uri"]),
            ("https://alice.example:8790", code),
        )
        self.assertEqual(
            encode_invite("https://alice.example:8790", code),
            created["invite_uri"],
        )
        self.assertTrue(created["invite_uri"].startswith("clearlink-invite://v1?url="))

        # 数据库中只存哈希与安全前缀，不存明文配对码
        row = self.store.conn.execute(
            "SELECT * FROM pairing_invites WHERE id=?", (created["invite_id"],)
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["code_hash"], hashlib.sha256(code.encode("utf-8")).hexdigest())
        self.assertEqual(row["code_prefix"], code[:12])
        self.assertLessEqual(len(row["code_prefix"]), 12)
        self.assertEqual(row["status"], "PENDING")
        self.assertNotIn(code, json.dumps(dict(row), ensure_ascii=False))

        # 一次 HTTP 兑换成功
        status, claimed, headers = self._http(
            "POST", "/pair/claim", json_body={"code": code, "label": "Bob 笔记本"}
        )
        self.assertEqual(status, 200, claimed)
        token = claimed["token"]
        self.assertTrue(token.startswith("cltok_"))
        self.assertTrue(claimed["token_id"].startswith("tok_"))
        self.assertLessEqual(len(claimed["token_prefix"]), 12)
        self.assertEqual(token[:12], claimed["token_prefix"])
        self.assertEqual(claimed["user"]["id"], "remote-bob")
        self.assertEqual(claimed["user"]["display_name"], "Bob（远程合作方）")
        self.assertEqual(claimed["user"]["role"], "member")
        self.assertEqual(claimed["user"]["org"], "remote-collab")
        self.assertEqual(claimed["user"]["clearance"], "AMBER")
        self.assertEqual(
            claimed["gateway"],
            {"mcp_path": "/mcp", "whoami_path": "/api/whoami", "version": package_version},
        )
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("cache-control"), "no-store")

        # api_tokens 只存 Token 哈希与前缀
        trow = self.store.conn.execute(
            "SELECT * FROM api_tokens WHERE id=?", (claimed["token_id"],)
        ).fetchone()
        self.assertIsNotNone(trow)
        self.assertEqual(
            trow["token_hash"], hashlib.sha256(token.encode("utf-8")).hexdigest()
        )
        self.assertEqual(trow["token_prefix"], token[:12])
        self.assertEqual(trow["user_id"], "remote-bob")
        self.assertEqual(trow["status"], "ACTIVE")
        self.assertIsNotNone(trow["expires_at"])
        self.assertNotIn(token, json.dumps(dict(trow), ensure_ascii=False))

        # 邀请标记 CLAIMED 并绑定 Token
        invite_after = self.store.conn.execute(
            "SELECT * FROM pairing_invites WHERE id=?", (created["invite_id"],)
        ).fetchone()
        self.assertEqual(invite_after["status"], "CLAIMED")
        self.assertIsNotNone(invite_after["claimed_at"])
        self.assertEqual(invite_after["claimed_token_id"], claimed["token_id"])

        # 二次重放兑换 -> 401 拒绝
        status2, body2, _ = self._http("POST", "/pair/claim", json_body={"code": code})
        self.assertEqual(status2, 401)
        self.assertEqual(body2["error"]["code"], "UNAUTHENTICATED")
        self.assertNotIn(code, json.dumps(body2, ensure_ascii=False))

    def test_invalid_expired_revoked_invites_rejected(self) -> None:
        # 错误配对码
        with self.assertRaises(AuthenticationError):
            self.auth.claim_invite("clpair_not-a-real-code")
        status, body, _ = self._http(
            "POST", "/pair/claim", json_body={"code": "clpair_wrong_code"}
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"]["code"], "UNAUTHENTICATED")

        # 过期的配对码（惰性标记为 EXPIRED）
        expired = self.auth.create_invite(
            "alice", "dave", display_name="Dave", ttl_seconds=60
        )
        self.clock.advance(61)
        with self.assertRaises(AuthenticationError):
            self.auth.claim_invite(expired["code"])
        status, body, _ = self._http(
            "POST", "/pair/claim", json_body={"code": expired["code"]}
        )
        self.assertEqual(status, 401)
        row = self.store.conn.execute(
            "SELECT status FROM pairing_invites WHERE id=?", (expired["invite_id"],)
        ).fetchone()
        self.assertEqual(row["status"], "EXPIRED")

        # 已撤销的配对码
        revoked = self.auth.create_invite("alice", "erin", display_name="Erin")
        result = self.auth.revoke_invite("alice", revoked["invite_id"])
        self.assertEqual(result["status"], "REVOKED")
        with self.assertRaises(AuthenticationError):
            self.auth.claim_invite(revoked["code"])
        status, body, _ = self._http(
            "POST", "/pair/claim", json_body={"code": revoked["code"]}
        )
        self.assertEqual(status, 401)

        # 非法链接格式
        with self.assertRaises(ValidationError):
            decode_invite("not-a-valid-uri")
        with self.assertRaises(ValidationError):
            decode_invite("clearlink-invite://v1?code=clpair_x")
        with self.assertRaises(ValidationError):
            encode_invite("", "clpair_x")

        # 非 owner/admin 不能创建邀请
        with self.assertRaises(PermissionDeniedError):
            self.auth.create_invite("bob", "zoe", display_name="Zoe")
        with self.assertRaises(AuthenticationError):
            self.auth.create_invite("ghost", "zoe", display_name="Zoe")

        # 已兑换的邀请不可再撤销
        claimed_invite = self.auth.create_invite("alice", "frank", display_name="Frank")
        # bob 无权限撤销 alice 创建的邀请
        with self.assertRaises(PermissionDeniedError):
            self.auth.revoke_invite("bob", claimed_invite["invite_id"])
        self.auth.claim_invite(claimed_invite["code"])
        with self.assertRaises(InvalidStateError):
            self.auth.revoke_invite("alice", claimed_invite["invite_id"])

    def test_claim_existing_user_not_overwritten_and_new_user_auto_registered(self) -> None:
        # 新用户自动注册，使用邀请中的资料
        created_new, claimed_new = self._invite_and_claim(
            "dave-new",
            display_name="Dave（外部合作者）",
            role="member",
            org="remote-lab",
            clearance="GREEN",
        )
        user = self.store.get_user("dave-new")
        self.assertIsNotNone(user)
        self.assertEqual(user["display_name"], "Dave（外部合作者）")
        self.assertEqual(user["role"], "member")
        self.assertEqual(user["org"], "remote-lab")
        self.assertEqual(user["clearance"], "GREEN")
        self.assertEqual(claimed_new["user"]["id"], "dave-new")

        # 已存在的 bob 不被降权/覆盖敏感字段，直接绑定现有用户
        created_bob, claimed_bob = self._invite_and_claim(
            "bob",
            display_name="改名尝试",
            role="owner",
            org="evil-org",
            clearance="GREEN",
        )
        bob = self.store.get_user("bob")
        self.assertEqual(bob["display_name"], "Bob（请求方学生）")
        self.assertEqual(bob["role"], "member")
        self.assertEqual(bob["org"], "demo-team")
        self.assertEqual(bob["clearance"], "AMBER")
        self.assertEqual(claimed_bob["user"]["display_name"], "Bob（请求方学生）")
        self.assertEqual(claimed_bob["user"]["role"], "member")
        self.assertEqual(claimed_bob["user"]["clearance"], "AMBER")

        # 审计动作齐全且不含明文凭证
        audit_blob = self._db_dump("audit_events")
        for action in ("pairing_invite_created", "pairing_invite_claimed", "api_token_issued"):
            rows = self.store.conn.execute(
                "SELECT action FROM audit_events WHERE action=?", (action,)
            ).fetchall()
            self.assertTrue(rows, f"缺少审计动作: {action}")
        for raw in (
            created_new["code"],
            created_bob["code"],
            claimed_new["token"],
            claimed_bob["token"],
        ):
            self.assertNotIn(raw, audit_blob)

    def test_database_never_stores_plaintext_code_or_token(self) -> None:
        created, claimed = self._invite_and_claim("db-check-user")
        code = created["code"]
        token = claimed["token"]

        invites_dump = self._db_dump("pairing_invites")
        tokens_dump = self._db_dump("api_tokens")
        self.assertNotIn(code, invites_dump)
        self.assertNotIn(token, tokens_dump)
        self.assertNotIn(token, invites_dump)
        self.assertNotIn(code, tokens_dump)

        # 直接读取 SQLite 文件再确认一次（绕过 Store 连接）
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.row_factory = sqlite3.Row
            invite_rows = [dict(r) for r in conn.execute("SELECT * FROM pairing_invites")]
            token_rows = [dict(r) for r in conn.execute("SELECT * FROM api_tokens")]
        finally:
            conn.close()
        self.assertNotIn(code, json.dumps(invite_rows, ensure_ascii=False))
        self.assertNotIn(token, json.dumps(token_rows, ensure_ascii=False))
        self.assertTrue(all("code" not in row for row in invite_rows))
        self.assertTrue(all("token" not in row for row in token_rows))
        self.assertTrue(all(row.get("code_hash") for row in invite_rows))
        self.assertTrue(all(row.get("token_hash") for row in token_rows))

    def test_token_auth_expiry_lists_and_revoke_permissions(self) -> None:
        created, claimed = self._invite_and_claim("remote-bob", label="Bob 的笔记本")
        token = claimed["token"]
        token_id = claimed["token_id"]

        info = self.auth.authenticate_token(token)
        self.assertEqual(info["token_id"], token_id)
        self.assertEqual(info["token_prefix"], claimed["token_prefix"])
        self.assertEqual(info["label"], "Bob 的笔记本")
        self.assertEqual(info["user_id"], "remote-bob")
        self.assertEqual(info["user"]["id"], "remote-bob")
        self.assertEqual(info["expires_at"], claimed["expires_at"])
        row = self.store.conn.execute(
            "SELECT last_used_at FROM api_tokens WHERE id=?", (token_id,)
        ).fetchone()
        self.assertIsNotNone(row["last_used_at"])

        # 列表接口：不泄露哈希
        invites = self.auth.list_invites(owner_id="alice", status="CLAIMED")
        self.assertEqual([i["id"] for i in invites], [created["invite_id"]])
        self.assertEqual(invites[0]["invite_id"], created["invite_id"])
        self.assertNotIn("code_hash", invites[0])
        self.assertEqual(self.auth.list_invites(owner_id="alice", status="PENDING"), [])
        self.assertEqual(self.auth.list_invites(owner_id="remote-bob"), [])

        tokens = self.auth.list_tokens(owner_id="alice", user_id="remote-bob", status="ACTIVE")
        self.assertEqual([t["id"] for t in tokens], [token_id])
        self.assertEqual(tokens[0]["token_id"], token_id)
        self.assertNotIn("token_hash", tokens[0])

        # 未授权用户不能吊销
        with self.assertRaises(PermissionDeniedError):
            self.auth.revoke_token("carol", token_id, reason="越权")
        # 创建者 alice 可以吊销
        revoked = self.auth.revoke_token("alice", token_id, reason="协作结束")
        self.assertEqual(revoked["status"], "REVOKED")
        self.assertEqual(revoked["revoked_by"], "alice")
        self.assertEqual(revoked["revoke_reason"], "协作结束")
        self.assertFalse(revoked["already_revoked"])
        again = self.auth.revoke_token("alice", token_id, reason="重复")
        self.assertTrue(again["already_revoked"])
        with self.assertRaises(AuthenticationError):
            self.auth.authenticate_token(token)

        # admin 角色可以吊销他人 Token
        self.store.upsert_user("rootadmin", "Root Admin", role="admin", org="demo-team", clearance="RED")
        _, claimed2 = self._invite_and_claim("erin-user", display_name="Erin")
        res2 = self.auth.revoke_token("rootadmin", claimed2["token_id"], reason="管理员吊销")
        self.assertEqual(res2["status"], "REVOKED")

        # admin 创建邀请并签发 Token 后，无关 owner（alice，非创建者且非绑定用户）不得越权吊销
        admin_invite = self.auth.create_invite(
            "rootadmin", "owner-revoke-user", display_name="Owner Revoke User"
        )
        admin_claimed = self.auth.claim_invite(admin_invite["code"], label="管理员签发 Token")
        self.assertEqual(admin_claimed["user"]["id"], "owner-revoke-user")
        with self.assertRaises(PermissionDeniedError):
            self.auth.revoke_token(
                "alice", admin_claimed["token_id"], reason="无关机主不得越权吊销"
            )
        # 创建者（admin）可正常吊销
        res_owner = self.auth.revoke_token(
            "rootadmin", admin_claimed["token_id"], reason="创建者管理员收回凭据"
        )
        self.assertEqual(res_owner["status"], "REVOKED")
        self.assertEqual(res_owner["revoked_by"], "rootadmin")
        with self.assertRaises(AuthenticationError):
            self.auth.authenticate_token(admin_claimed["token"])

        # Token 绑定用户本人可以吊销自己的 Token
        _, claimed3 = self._invite_and_claim("frank-user", display_name="Frank")
        res3 = self.auth.revoke_token("frank-user", claimed3["token_id"], reason="本人注销")
        self.assertEqual(res3["status"], "REVOKED")
        with self.assertRaises(AuthenticationError):
            self.auth.authenticate_token(claimed3["token"])

        # Token 过期：惰性标记为 EXPIRED
        _, claimed4 = self._invite_and_claim(
            "expiring-user", display_name="Expiring", token_ttl_seconds=60
        )
        self.clock.advance(61)
        with self.assertRaises(AuthenticationError):
            self.auth.authenticate_token(claimed4["token"])
        row4 = self.store.conn.execute(
            "SELECT status FROM api_tokens WHERE id=?", (claimed4["token_id"],)
        ).fetchone()
        self.assertEqual(row4["status"], "EXPIRED")
        self.assertEqual(len(self.auth.list_tokens(status="EXPIRED")), 1)

        # 吊销写审计且不含明文 Token
        audit_rows = self.store.conn.execute(
            "SELECT * FROM audit_events WHERE action='api_token_revoked'"
        ).fetchall()
        self.assertGreaterEqual(len(audit_rows), 4)
        audit_blob = self._db_dump("audit_events")
        for raw in (
            token,
            claimed2["token"],
            claimed3["token"],
            claimed4["token"],
            admin_claimed["token"],
        ):
            self.assertNotIn(raw, audit_blob)
        self.assertTrue(self.store.verify_audit_chain()["valid"])

    def test_whoami_authentication_and_security_headers(self) -> None:
        _, claimed = self._invite_and_claim("remote-bob", label="Bob 笔记本")
        token = claimed["token"]

        # 健康检查
        status, body, headers = self._http("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(
            body,
            {
                "status": "ok",
                "service": "clearlink-gateway",
                "version": package_version,
                "protocol": "mcp-http-jsonrpc",
            },
        )
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("cache-control"), "no-store")

        # 无 Token / 错 Token / 非 Bearer 一律 401
        status, body, headers = self._http("GET", "/api/whoami")
        self.assertEqual(status, 401)
        self.assertEqual(body["error"]["code"], "UNAUTHENTICATED")
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("cache-control"), "no-store")

        status, _, _ = self._http("GET", "/api/whoami", token="cltok_wrong_token")
        self.assertEqual(status, 401)

        status, _, _ = self._http(
            "GET", "/api/whoami", headers={"Authorization": "Basic dXNlcjpwYXNz"}
        )
        self.assertEqual(status, 401)

        # 有效 Token 返回正确合作方身份与 Token 元数据
        status, body, headers = self._http("GET", "/api/whoami", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(body["id"], "remote-bob")
        self.assertEqual(body["display_name"], "Bob（远程合作方）")
        self.assertEqual(body["role"], "member")
        self.assertEqual(body["org"], "remote-collab")
        self.assertEqual(body["clearance"], "AMBER")
        self.assertEqual(body["token_id"], claimed["token_id"])
        self.assertEqual(body["token_prefix"], claimed["token_prefix"])
        self.assertEqual(body["token_label"], "Bob 笔记本")
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")

        # 未知路由安全 404 JSON
        status, body, _ = self._http("GET", "/no-such-route")
        self.assertEqual(status, 404)
        self.assertEqual(body["error"]["code"], "NOT_FOUND")

    def test_mcp_remote_collaboration_end_to_end(self) -> None:
        created, claimed = self._invite_and_claim("remote-bob", label="Bob 远程 Agent")
        token = claimed["token"]
        token_id = claimed["token_id"]

        # 1) initialize
        status, resp, _ = self._mcp_call(
            token,
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "bob-remote-agent", "version": "1.0"},
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(resp["result"]["serverInfo"]["name"], "clearlink")
        self.assertEqual(resp["result"]["serverInfo"]["version"], package_version)

        # 2) notifications/initialized -> 202 accepted
        status, resp, _ = self._mcp_call(
            token, "notifications/initialized", notification=True
        )
        self.assertEqual(status, 202)
        self.assertEqual(resp, {"accepted": True})

        # 3) tools/list
        status, resp, _ = self._mcp_call(token, "tools/list", {})
        self.assertEqual(status, 200)
        tool_names = {tool["name"] for tool in resp["result"]["tools"]}
        for required_tool in (
            "clearlink_whoami",
            "clearlink_search_catalog",
            "clearlink_get_wiki",
            "clearlink_request_access",
            "clearlink_fetch_grant",
        ):
            self.assertIn(required_tool, tool_names)

        # 4) clearlink_whoami
        _, is_error, payload = self._tool_call(token, "clearlink_whoami")
        self.assertFalse(is_error)
        self.assertEqual(payload["id"], "remote-bob")
        self.assertEqual(payload["display_name"], "Bob（远程合作方）")
        self.assertEqual(payload["role"], "member")
        self.assertEqual(payload["clearance"], "AMBER")

        # 5) clearlink_search_catalog
        _, is_error, catalog = self._tool_call(token, "clearlink_search_catalog", {"query": ""})
        self.assertFalse(is_error)
        catalog_ids = {item["resource_id"] for item in catalog["items"]}
        self.assertIn("green-team-handbook", catalog_ids)
        self.assertIn("amber-q3-budget", catalog_ids)
        self.assertNotIn("red-ma-target", catalog_ids)

        # 6) clearlink_get_wiki
        _, is_error, wiki = self._tool_call(
            token, "clearlink_get_wiki", {"resource_id": "amber-q3-budget"}
        )
        self.assertFalse(is_error)
        self.assertEqual(wiki["access"], "approval_required")
        self.assertTrue(wiki["wiki_published"])
        self.assertIsNotNone(wiki["wiki"])

        # 7) clearlink_request_access -> Alice 收到通知
        _, is_error, request_result = self._tool_call(
            token,
            "clearlink_request_access",
            {
                "purpose": "跨网络预算评审",
                "question": "Q3 预算包含哪些科目？",
                "items": [
                    {
                        "resource_id": "amber-q3-budget",
                        "requested_mode": "original",
                        "reason": "审核预算草案",
                    }
                ],
            },
        )
        self.assertFalse(is_error, request_result)
        self.assertEqual(len(request_result["requests"]), 1)
        request_id = request_result["requests"][0]["request_id"]
        self.assertEqual(request_result["requests"][0]["owner_id"], "alice")
        self.assertEqual(request_result["requests"][0]["requester_id"], "remote-bob")
        item_id = request_result["requests"][0]["items"][0]["item_id"]

        alice_notifications = self.store.list_notifications("alice", unread_only=True)
        matching = [n for n in alice_notifications if n["request_id"] == request_id]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["kind"], "approval_requested")

        # 8) Alice 本机审批批准原文（与远端共享同一 SQLite 数据库）
        alice_service = ClearLinkService(self.store, "alice", clock=self.clock)
        decided = alice_service.decide_batch(
            request_id,
            [{"item_id": item_id, "decision": "approve", "approved_mode": "original"}],
            note="同意跨网络协作",
        )
        self.assertEqual(decided["status"], "APPROVED")
        self.assertEqual(len(decided["grants"]), 1)
        grant_id = decided["grants"][0]["grant_id"]
        self.assertEqual(decided["grants"][0]["mode"], "original")

        # 9) Bob 远程兑换授权拿到原文
        _, is_error, fetched = self._tool_call(
            token, "clearlink_fetch_grant", {"grant_id": grant_id}
        )
        self.assertFalse(is_error, fetched)
        self.assertEqual(fetched["mode"], "original")
        self.assertEqual(fetched["resource_id"], "amber-q3-budget")
        self.assertIn("供应商折扣底线：8.5 折", fetched["content"])
        self.assertIn("zhangwei@example.com", fetched["content"])

        # 10) Alice 懒主吊销 grant -> Bob 再次访问立即报 GRANT_INVALID
        alice_service.revoke_grant(grant_id, reason="跨网络协作结束")
        _, is_error, denied = self._tool_call(
            token, "clearlink_fetch_grant", {"grant_id": grant_id}
        )
        self.assertTrue(is_error)
        self.assertEqual(denied["error"]["code"], "GRANT_INVALID")

        # 11) Alice 吊销 Bob 的远程 Token -> whoami 与 /mcp 立即 401
        revoked = self.auth.revoke_token("alice", token_id, reason="收回远程访问权")
        self.assertEqual(revoked["status"], "REVOKED")
        status, body, _ = self._http("GET", "/api/whoami", token=token)
        self.assertEqual(status, 401)
        self.assertEqual(body["error"]["code"], "UNAUTHENTICATED")
        status, body, _ = self._mcp_call(token, "tools/list", {})
        self.assertEqual(status, 401)
        self.assertEqual(body["error"]["code"], "UNAUTHENTICATED")

        # 12) 审计链有效，且不含明文配对码/Token/原文敏感值
        chain = self.store.verify_audit_chain()
        self.assertTrue(chain["valid"], chain)
        audit_rows = self.store.list_audit(limit=1000)
        audit_blob = json.dumps(audit_rows, ensure_ascii=False)
        self.assertNotIn(created["code"], audit_blob)
        self.assertNotIn(token, audit_blob)
        for sensitive in SENSITIVE_VALUES:
            self.assertNotIn(sensitive, audit_blob)
        actions = {event["action"] for event in audit_rows}
        for expected_action in (
            "pairing_invite_created",
            "pairing_invite_claimed",
            "api_token_issued",
            "access_requested",
            "batch_decided",
            "grant_issued",
            "grant_redeemed",
            "grant_revoked",
            "api_token_revoked",
        ):
            self.assertIn(expected_action, actions)

    def test_pair_claim_rate_limit_and_request_size_limit(self) -> None:
        _, claimed = self._invite_and_claim("remote-bob")
        token = claimed["token"]

        # 连续失败（前 10 次 401，第 11 次触发 429 限流）
        statuses = []
        for _ in range(11):
            status, body, headers = self._http(
                "POST", "/pair/claim", json_body={"code": "clpair_nonexistent"}
            )
            statuses.append(status)
            if status == 429:
                self.assertEqual(body["error"]["code"], "RATE_LIMITED")
                self.assertEqual(headers.get("retry-after"), "60")
        self.assertEqual(statuses[:10], [401] * 10)
        self.assertEqual(statuses[10], 429)

        # 超过 1 MiB 请求体 -> 413（不读取进内存/不返回内部细节）
        oversized = b'{"code":"' + b"a" * (MAX_REQUEST_BYTES + 10) + b'"}'
        status, body, _ = self._http("POST", "/mcp", raw_body=oversized, token=token)
        self.assertEqual(status, 413)
        self.assertEqual(body["error"]["code"], "PAYLOAD_TOO_LARGE")

        status, body, _ = self._http("POST", "/pair/claim", raw_body=oversized)
        self.assertEqual(status, 413)
        self.assertEqual(body["error"]["code"], "PAYLOAD_TOO_LARGE")

        # 网关在超限请求后仍然可用
        status, body, _ = self._http("GET", "/healthz")
        self.assertEqual(status, 200)

        # 非法 JSON / 缺少字段 -> 400
        # 注意：配对限流已满，这里换新服务验证 400 分支
        extra_server = make_gateway_server(
            "127.0.0.1",
            0,
            db_path=self.db_path,
            clock=self.clock,
            access_log=False,
        )
        extra_url = f"http://127.0.0.1:{extra_server.server_address[1]}"
        extra_thread = threading.Thread(
            target=extra_server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        extra_thread.start()
        self.addCleanup(self._stop_server, extra_server, extra_thread)
        status, body, _ = self._http(
            "POST", "/pair/claim", raw_body=b"{not-json", base_url=extra_url
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["error"]["code"], "VALIDATION_ERROR")
        status, body, _ = self._http(
            "POST", "/pair/claim", json_body={"label": "missing-code"}, base_url=extra_url
        )
        self.assertEqual(status, 400)
        status, body, _ = self._http(
            "POST", "/pair/claim", json_body={"code": 123}, base_url=extra_url
        )
        self.assertEqual(status, 400)
        status, body, _ = self._http("POST", "/unknown", json_body={}, base_url=extra_url)
        self.assertEqual(status, 404)

    def test_auth_failure_rate_limit(self) -> None:
        # 默认每 IP 每分钟允许 20 次鉴权失败，第 21 次返回 429
        statuses = []
        for _ in range(21):
            status, body, _ = self._http(
                "GET", "/api/whoami", token="cltok_invalid_token"
            )
            statuses.append(status)
            if status == 429:
                self.assertEqual(body["error"]["code"], "RATE_LIMITED")
        self.assertEqual(statuses[:20], [401] * 20)
        self.assertEqual(statuses[20], 429)

    def test_rate_limiter_sliding_window(self) -> None:
        limiter = _RateLimiter(limit=2, window_seconds=60)
        self.assertTrue(limiter.allow("ip-a", now=0.0))
        self.assertTrue(limiter.allow("ip-a", now=10.0))
        self.assertFalse(limiter.allow("ip-a", now=20.0))
        # 其他 IP 不受影响
        self.assertTrue(limiter.allow("ip-b", now=20.0))
        # 滑动窗口：最早的一次过期后恢复一个名额
        self.assertTrue(limiter.allow("ip-a", now=61.0))
        self.assertFalse(limiter.allow("ip-a", now=62.0))
        # is_limited 非消费式预检：达到上限返回 True 且不增加计数/可用于前置拦截
        self.assertFalse(limiter.is_limited("ip-c", now=0.0))
        for _ in range(2):
            self.assertTrue(limiter.allow("ip-c", now=0.0))
        self.assertTrue(limiter.is_limited("ip-c", now=10.0))
        self.assertTrue(limiter.is_limited("ip-c", now=10.0))
        # 窗口过期后恢复可用
        self.assertFalse(limiter.is_limited("ip-c", now=61.0))
        # limit <= 0 表示不限流
        unlimited = _RateLimiter(limit=0, window_seconds=60)
        self.assertFalse(unlimited.is_limited("ip-c", now=0.0))
        for _ in range(5):
            self.assertTrue(unlimited.allow("ip-c", now=0.0))

    def test_per_token_rate_limit_whoami_and_mcp_without_leaking_token(self) -> None:
        _, claimed = self._invite_and_claim(
            "rate-limit-user", display_name="Rate Limit User"
        )
        token = claimed["token"]
        base_url = self._start_extra_server(whoami_rate_limit=2, mcp_rate_limit=2)

        # /api/whoami：默认按 token_id 限流，前 2 次 200，第 3 次 429
        for _ in range(2):
            status, body, headers = self._http(
                "GET", "/api/whoami", token=token, base_url=base_url
            )
            self.assertEqual(status, 200)
            self.assertRegex(headers.get("x-request-id", ""), r"^req_[0-9a-f]{12}$")
        status, body, headers = self._http(
            "GET", "/api/whoami", token=token, base_url=base_url
        )
        self.assertEqual(status, 429)
        self.assertEqual(body["error"]["code"], "RATE_LIMITED")
        self.assertTrue(headers.get("retry-after"))
        self.assertIn("x-request-id", headers)
        self.assertNotIn(token, json.dumps(body, ensure_ascii=False))
        self.assertNotIn(token, json.dumps(headers, ensure_ascii=False))

        # /mcp：前 2 次 200，第 3 次 429 + Retry-After + RATE_LIMITED，且不回显 Token
        mcp_message = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {},
        }
        for _ in range(2):
            status, body, headers = self._http(
                "POST",
                "/mcp",
                json_body=mcp_message,
                token=token,
                base_url=base_url,
            )
            self.assertEqual(status, 200, body)
            self.assertRegex(headers.get("x-request-id", ""), r"^req_[0-9a-f]{12}$")
        status, body, headers = self._http(
            "POST",
            "/mcp",
            json_body=mcp_message,
            token=token,
            base_url=base_url,
        )
        self.assertEqual(status, 429)
        self.assertEqual(body["error"]["code"], "RATE_LIMITED")
        self.assertTrue(headers.get("retry-after"))
        self.assertNotIn(token, json.dumps(body, ensure_ascii=False))

        # 配置为 0 表示禁用按 Token 限流
        unlimited_url = self._start_extra_server(
            whoami_rate_limit=0, mcp_rate_limit=0
        )
        for _ in range(4):
            status, _, _ = self._http(
                "GET", "/api/whoami", token=token, base_url=unlimited_url
            )
            self.assertEqual(status, 200)

    def test_x_request_id_and_500_redacted_logging(self) -> None:
        # 正常响应也带 X-Request-Id
        status, _, headers = self._http("GET", "/healthz")
        self.assertEqual(status, 200)
        request_id = headers.get("x-request-id", "")
        self.assertRegex(request_id, r"^req_[0-9a-f]{12}$")

        from clearlink import gateway as gateway_module

        secret_token = "cltok_log_redaction_secret_123456"
        secret_query = "query_token_secret"
        stderr_buf = io.StringIO()
        with mock.patch.object(
            gateway_module.ClearLinkGatewayRequestHandler,
            "_route_get",
            side_effect=RuntimeError("内部细节 " + secret_token),
        ):
            with contextlib.redirect_stderr(stderr_buf):
                status, body, headers = self._http(
                    "GET",
                    f"/api/whoami?token={secret_query}&extra=1",
                    token=secret_token,
                    headers={"Cookie": "session=super_secret_cookie"},
                )
        self.assertEqual(status, 500)
        self.assertEqual(body["error"]["code"], "INTERNAL_ERROR")
        body_request_id = body["error"].get("request_id")
        self.assertRegex(body_request_id or "", r"^req_[0-9a-f]{12}$")
        self.assertEqual(body_request_id, headers.get("x-request-id"))

        log_text = stderr_buf.getvalue()
        lines = [line for line in log_text.splitlines() if line.strip()]
        self.assertEqual(len(lines), 1, msg=log_text)
        entry = json.loads(lines[0])
        self.assertEqual(entry["request_id"], body_request_id)
        self.assertEqual(entry["method"], "GET")
        self.assertEqual(entry["path"], "/api/whoami")
        self.assertEqual(entry["error"], "RuntimeError")
        for forbidden in (
            secret_token,
            secret_query,
            "super_secret_cookie",
            "内部细节",
            "Authorization",
        ):
            self.assertNotIn(forbidden, log_text)
            self.assertNotIn(forbidden, json.dumps(body, ensure_ascii=False))

    def test_trusted_proxies_env_controls_forwarded_header_trust(self) -> None:
        old_env = os.environ.pop("CLEARLINK_TRUSTED_PROXIES", None)
        try:
            default_url = self._start_extra_server(auth_failure_limit=2)
        finally:
            if old_env is not None:
                os.environ["CLEARLINK_TRUSTED_PROXIES"] = old_env

        # 未设置环境变量：保持兼容，仅信任回环反代（不同 XFF 分属不同限流桶）
        for _ in range(2):
            status, _, _ = self._http(
                "GET",
                "/api/whoami",
                token="cltok_invalid_xff",
                headers={"X-Forwarded-For": "198.51.100.10"},
                base_url=default_url,
            )
            self.assertEqual(status, 401)
        status, body, _ = self._http(
            "GET",
            "/api/whoami",
            token="cltok_invalid_xff",
            headers={"X-Forwarded-For": "198.51.100.10"},
            base_url=default_url,
        )
        self.assertEqual(status, 429)
        self.assertEqual(body["error"]["code"], "RATE_LIMITED")
        status, _, _ = self._http(
            "GET",
            "/api/whoami",
            token="cltok_invalid_xff",
            headers={"X-Forwarded-For": "198.51.100.11"},
            base_url=default_url,
        )
        self.assertEqual(status, 401)

        # 设置 CLEARLINK_TRUSTED_PROXIES 后仅匹配来源 IP 才信任转发头：
        # 127.0.0.1 不在 10.0.0.0/8 中，因此伪造的 XFF 被忽略，共享同一回环桶
        with mock.patch.dict(
            os.environ,
            {"CLEARLINK_TRUSTED_PROXIES": "10.0.0.0/8, not-an-ip"},
            clear=False,
        ):
            restricted_url = self._start_extra_server(auth_failure_limit=2)
        for index in range(2):
            status, _, _ = self._http(
                "GET",
                "/api/whoami",
                token="cltok_invalid_restricted",
                headers={"X-Forwarded-For": f"198.51.100.{20 + index}"},
                base_url=restricted_url,
            )
            self.assertEqual(status, 401)
        status, body, _ = self._http(
            "GET",
            "/api/whoami",
            token="cltok_invalid_restricted",
            headers={"X-Forwarded-For": "198.51.100.99"},
            base_url=restricted_url,
        )
        self.assertEqual(status, 429)
        self.assertEqual(body["error"]["code"], "RATE_LIMITED")

    def test_proxy_header_canonical_xff_prioritized_and_blocks_spoofing(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CLEARLINK_TRUSTED_PROXIES", None)
            os.environ.pop("CLEARLINK_TRUSTED_PROXY_HEADER", None)
            base_url = self._start_extra_server(auth_failure_limit=2)

            # 多段 XFF：按规范从右向左取最近非受信客户端（203.0.113.77），
            # 客户端在左侧伪造不同首段不得绕过分桶
            for fake_left in ("198.51.100.1", "198.51.100.2"):
                status, _, _ = self._http(
                    "GET",
                    "/api/whoami",
                    token="cltok_invalid_xff_chain",
                    headers={
                        "X-Forwarded-For": f"{fake_left}, 203.0.113.77"
                    },
                    base_url=base_url,
                )
                self.assertEqual(status, 401)
            status, body, _ = self._http(
                "GET",
                "/api/whoami",
                token="cltok_invalid_xff_chain",
                headers={
                    "X-Forwarded-For": "198.51.100.3, 203.0.113.77"
                },
                base_url=base_url,
            )
            self.assertEqual(status, 429)
            self.assertEqual(body["error"]["code"], "RATE_LIMITED")

            # 伪造 CF-Connecting-IP 不能覆盖真实 XFF 尾部客户端 IP
            status, body, _ = self._http(
                "GET",
                "/api/whoami",
                token="cltok_invalid_forged_cf",
                headers={
                    "X-Forwarded-For": "203.0.113.77",
                    "CF-Connecting-IP": "198.51.100.200",
                },
                base_url=base_url,
            )
            self.assertEqual(status, 429)
            self.assertEqual(body["error"]["code"], "RATE_LIMITED")

            # 不同真实客户端（不同 XFF 尾部）独立计数
            status, _, _ = self._http(
                "GET",
                "/api/whoami",
                token="cltok_invalid_other_client",
                headers={
                    "X-Forwarded-For": "198.51.100.4, 203.0.113.88",
                    "CF-Connecting-IP": "198.51.100.200",
                },
                base_url=base_url,
            )
            self.assertEqual(status, 401)

            # 无 XFF 时回退 X-Real-IP（优先于 CF-Connecting-IP）
            for _ in range(2):
                status, _, _ = self._http(
                    "GET",
                    "/api/whoami",
                    token="cltok_invalid_xreal",
                    headers={
                        "X-Real-IP": "203.0.113.60",
                        "CF-Connecting-IP": "198.51.100.70",
                    },
                    base_url=base_url,
                )
                self.assertEqual(status, 401)
            status, body, _ = self._http(
                "GET",
                "/api/whoami",
                token="cltok_invalid_xreal",
                headers={
                    "X-Real-IP": "203.0.113.60",
                    "CF-Connecting-IP": "198.51.100.71",
                },
                base_url=base_url,
            )
            self.assertEqual(status, 429)
            self.assertEqual(body["error"]["code"], "RATE_LIMITED")

        # 配置受信代理 CIDR 后：右向左跳过受信代理跳点，取最近非受信真实客户端
        with mock.patch.dict(
            os.environ,
            {"CLEARLINK_TRUSTED_PROXIES": "127.0.0.0/8, 10.0.0.0/8"},
            clear=False,
        ):
            os.environ.pop("CLEARLINK_TRUSTED_PROXY_HEADER", None)
            chained_url = self._start_extra_server(auth_failure_limit=2)
        for last_proxy, fake_left in (
            ("10.0.0.5", "198.51.100.1"),
            ("10.0.0.6", "198.51.100.2"),
        ):
            status, _, _ = self._http(
                "GET",
                "/api/whoami",
                token="cltok_invalid_trusted_chain",
                headers={
                    "X-Forwarded-For": f"{fake_left}, 203.0.113.50, {last_proxy}"
                },
                base_url=chained_url,
            )
            self.assertEqual(status, 401)
        status, body, _ = self._http(
            "GET",
            "/api/whoami",
            token="cltok_invalid_trusted_chain",
            headers={
                "X-Forwarded-For": "198.51.100.9, 203.0.113.50, 10.0.0.7"
            },
            base_url=chained_url,
        )
        self.assertEqual(status, 429)
        self.assertEqual(body["error"]["code"], "RATE_LIMITED")
        status, _, _ = self._http(
            "GET",
            "/api/whoami",
            token="cltok_invalid_trusted_chain",
            headers={
                "X-Forwarded-For": "198.51.100.9, 203.0.113.51, 10.0.0.5"
            },
            base_url=chained_url,
        )
        self.assertEqual(status, 401)

        # 显式配置 CLEARLINK_TRUSTED_PROXY_HEADER=cf-connecting-ip 时允许 CF 头优先
        with mock.patch.dict(
            os.environ,
            {"CLEARLINK_TRUSTED_PROXY_HEADER": "cf-connecting-ip"},
            clear=False,
        ):
            os.environ.pop("CLEARLINK_TRUSTED_PROXIES", None)
            cf_url = self._start_extra_server(auth_failure_limit=2)
        for xff_value in ("203.0.113.10", "203.0.113.11"):
            status, _, _ = self._http(
                "GET",
                "/api/whoami",
                token="cltok_invalid_cf_explicit",
                headers={
                    "X-Forwarded-For": xff_value,
                    "CF-Connecting-IP": "198.51.100.80",
                },
                base_url=cf_url,
            )
            self.assertEqual(status, 401)
        status, body, _ = self._http(
            "GET",
            "/api/whoami",
            token="cltok_invalid_cf_explicit",
            headers={
                "X-Forwarded-For": "203.0.113.99",
                "CF-Connecting-IP": "198.51.100.80",
            },
            base_url=cf_url,
        )
        self.assertEqual(status, 429)
        self.assertEqual(body["error"]["code"], "RATE_LIMITED")

    def test_concurrency_limit_returns_503_fast(self) -> None:
        base_url = self._start_extra_server(max_concurrent_requests=1)
        port = int(base_url.rsplit(":", 1)[1])
        slow_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        self.addCleanup(slow_sock.close)
        # 只发送不完整请求头，占满唯一并发槽位
        slow_sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        time.sleep(0.25)

        status, body, headers = self._http(
            "GET", "/healthz", base_url=base_url, timeout=3.0
        )
        self.assertEqual(status, 503)
        self.assertTrue(headers.get("retry-after"))
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertIn("x-request-id", headers)
        self.assertIn("error", body)

        slow_sock.close()
        time.sleep(0.25)
        status2, body2, _ = self._http(
            "GET", "/healthz", base_url=base_url, timeout=3.0
        )
        self.assertEqual(status2, 200)
        self.assertEqual(body2["service"], "clearlink-gateway")

    def test_non_loopback_requires_tls_or_explicit_opt_in(self) -> None:
        expected_message = (
            "非本机监听默认要求启用 TLS（--tls-cert/--tls-key）；"
            "若在可信局域网临时使用明文 HTTP，请显式传入 --allow-insecure-http"
        )
        # 非回环地址 + 未启用 TLS + 未显式 opt-in -> 绑定前即抛 ValidationError
        with self.assertRaises(ValidationError) as ctx:
            make_gateway_server("0.0.0.0", 0, db_path=self.db_path, clock=self.clock)
        self.assertEqual(ctx.exception.message, expected_message)
        with self.assertRaises(ValidationError):
            make_gateway_server("192.168.1.10", 0, db_path=self.db_path, clock=self.clock)
        with self.assertRaises(ValidationError):
            make_gateway_server("LOCALHOST-REMOTE", 0, db_path=self.db_path, clock=self.clock)

        # 回环地址（含大小写）无需 TLS 也允许启动
        loopback = make_gateway_server("127.0.0.1", 0, db_path=self.db_path, clock=self.clock)
        try:
            self.assertFalse(loopback.tls_enabled)
        finally:
            loopback.server_close()

        # 显式 allow_insecure_http=True 允许非回环地址明文启动
        insecure = make_gateway_server(
            "0.0.0.0",
            0,
            db_path=self.db_path,
            clock=self.clock,
            allow_insecure_http=True,
        )
        try:
            self.assertFalse(insecure.tls_enabled)
            self.assertEqual(insecure.server_address[0], "0.0.0.0")
            self.assertGreater(int(insecure.server_address[1]), 0)
        finally:
            insecure.server_close()

        # CLI 正确透传 --allow-insecure-http
        from unittest import mock

        from clearlink import gateway as gateway_module

        with mock.patch.object(gateway_module, "run_gateway") as run_mock:
            rc = gateway_module.main(
                [
                    "--host",
                    "0.0.0.0",
                    "--port",
                    "0",
                    "--db",
                    str(self.db_path),
                    "--allow-insecure-http",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertTrue(run_mock.call_args.kwargs["allow_insecure_http"])

    def test_structured_access_log_uses_resolved_client_ip_and_redacts_secrets(self) -> None:
        from clearlink import gateway as gateway_module

        # 版本号统一引用包 __version__
        self.assertEqual(gateway_module.GATEWAY_VERSION, package_version)
        self.assertEqual(
            gateway_module.ClearLinkGatewayRequestHandler.server_version,
            f"ClearLinkGateway/{package_version}",
        )

        log_url = self._start_extra_server(
            access_log=True,
            trusted_proxies="127.0.0.1/32",
            auth_failure_limit=0,
            whoami_rate_limit=0,
            mcp_rate_limit=0,
        )
        secret_token = "cltok_access_log_secret_marker_123456"
        secret_pair = "clpair_access_log_pair_marker_654321"
        secret_claim = "clsec_access_log_claim_marker_987654"
        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            status, body, headers = self._http(
                "GET",
                f"/healthz?token={secret_token}&invite={secret_pair}&code={secret_claim}",
                headers={
                    "CF-Connecting-IP": "203.0.113.9",
                    "Authorization": "Bearer " + secret_token,
                    "Cookie": "clearlink_portal_token=" + secret_token,
                },
                base_url=log_url,
            )
        self.assertEqual(status, 200, body)
        log_text = stderr_buf.getvalue()
        lines = [line for line in log_text.splitlines() if line.strip()]
        self.assertEqual(len(lines), 1, msg=log_text)
        entry = json.loads(lines[0])
        self.assertEqual(entry["event"], "gateway_access")
        self.assertEqual(entry["client_ip"], "203.0.113.9")
        self.assertEqual(entry["method"], "GET")
        self.assertEqual(entry["path"], "/healthz")
        self.assertEqual(entry["status"], 200)
        self.assertEqual(entry["request_id"], headers.get("x-request-id"))
        self.assertIn("duration_ms", entry)
        self.assertRegex(entry["timestamp"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
        self.assertIn("client_ip=203.0.113.9", log_text)
        self.assertIn("request_id=" + headers.get("x-request-id", ""), log_text)
        self.assertIn("path=/healthz", log_text)
        self.assertNotIn("?", log_text)
        for forbidden in (
            secret_token,
            secret_pair,
            secret_claim,
            "cltok_",
            "clpair_",
            "clsec_",
            "Authorization",
            "Cookie",
        ):
            self.assertNotIn(forbidden, log_text)

        # access_log=False 可静音访问日志
        muted_url = self._start_extra_server(access_log=False)
        muted_buf = io.StringIO()
        with contextlib.redirect_stderr(muted_buf):
            status, _body, _headers = self._http("GET", "/healthz", base_url=muted_url)
        self.assertEqual(status, 200)
        self.assertEqual(muted_buf.getvalue(), "")

    def test_download_disposition_uses_semantic_ascii_fallback_for_chinese_title(self) -> None:
        from clearlink.gateway import _download_content_disposition

        disposition = _download_content_disposition(
            "供应商风险评估报告", "amber-vendor-risk", "grt_fallback_1"
        )
        self.assertIn('filename="clearlink-amber-vendor-risk.txt"', disposition)
        self.assertNotIn("txt.txt", disposition)
        self.assertIn(
            "filename*=UTF-8''"
            + urllib.parse.quote("供应商风险评估报告.txt", safe=""),
            disposition,
        )
        disposition2 = _download_content_disposition(
            "供应商风险评估报告.txt", "amber-vendor-risk", "grt_fallback_2"
        )
        self.assertIn('filename="clearlink-amber-vendor-risk.txt"', disposition2)
        self.assertNotIn("txt.txt", disposition2)
        self.assertIn(
            "filename*=UTF-8''"
            + urllib.parse.quote("供应商风险评估报告.txt", safe=""),
            disposition2,
        )

    def test_tls_slow_client_does_not_block_accept_loop(self) -> None:
        cert_path, key_path = self._create_self_signed_cert()
        tls_server = make_gateway_server(
            "127.0.0.1",
            0,
            db_path=self.db_path,
            clock=self.clock,
            tls_cert=str(cert_path),
            tls_key=str(key_path),
        )
        tls_thread = threading.Thread(
            target=tls_server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        tls_thread.start()
        self.addCleanup(self._stop_server, tls_server, tls_thread)
        port = int(tls_server.server_address[1])

        # 恶意客户端只建立 TCP 连接但不发送 ClientHello，长期占用握手
        raw_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        self.addCleanup(raw_sock.close)
        time.sleep(0.2)

        # 另一并发客户端应能在 2 秒内正常拿到 /healthz 200（主 accept 循环未被阻塞）
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        started = time.monotonic()
        status, body, _ = self._http(
            "GET",
            "/healthz",
            ssl_context=context,
            base_url=f"https://127.0.0.1:{port}",
            timeout=2.0,
        )
        elapsed = time.monotonic() - started
        self.assertEqual(status, 200)
        self.assertEqual(body["service"], "clearlink-gateway")
        self.assertLess(elapsed, 2.0)

    def test_tls_wrapping_with_self_signed_cert_when_openssl_available(self) -> None:
        cert_path, key_path = self._create_self_signed_cert()
        tls_server = make_gateway_server(
            "127.0.0.1",
            0,
            db_path=self.db_path,
            clock=self.clock,
            tls_cert=str(cert_path),
            tls_key=str(key_path),
        )
        self.assertTrue(tls_server.tls_enabled)
        tls_thread = threading.Thread(
            target=tls_server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        tls_thread.start()
        self.addCleanup(self._stop_server, tls_server, tls_thread)
        tls_url = f"https://127.0.0.1:{tls_server.server_address[1]}"
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        status, body, _ = self._http(
            "GET", "/healthz", ssl_context=context, base_url=tls_url
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["service"], "clearlink-gateway")

        _, claimed = self._invite_and_claim("tls-remote-user", display_name="TLS User")
        status, body, _ = self._http(
            "GET", "/api/whoami",
            token=claimed["token"],
            ssl_context=context,
            base_url=tls_url,
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["id"], "tls-remote-user")

        # 只提供证书或私钥之一应拒绝启动
        with self.assertRaises(ValueError):
            make_gateway_server(
                "127.0.0.1", 0, db_path=self.db_path, tls_cert=str(cert_path)
            )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
