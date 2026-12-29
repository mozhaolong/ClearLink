"""远程客户端（clearlink.remote_client）回归测试。

全部使用临时目录 + 本地随机端口 ThreadingHTTPServer 伪造网关，不依赖 R1 尚未落盘的
网关模块，也不访问外部网络或用户真实家目录。
"""

from __future__ import annotations

import _bootstrap  # noqa: F401

import io
import ipaddress
import json
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock
from urllib.parse import urlencode

from clearlink import __version__, portal, remote_client
from clearlink.errors import (
    AuthenticationError,
    NotFoundError,
    PermissionDeniedError,
    ValidationError,
)
from clearlink.remote_client import (
    RemoteAuthError,
    RemoteClearLinkClient,
    RemotePermissionError,
    RemoteProtocolError,
    RemoteRateLimitError,
    RemoteRedirectError,
    RemoteRequestError,
    RemoteUnavailableError,
    build_opencode_remote_config,
    build_workbuddy_remote_config,
    detect_network_hints,
    list_profiles,
    load_profile,
    make_client_from_profile,
    normalize_profile_name,
    parse_invite,
    run_remote_mcp_stdio,
    save_profile,
    validate_gateway_url,
)

ROOT = Path(__file__).resolve().parents[1]
RUN_MCP_SCRIPT = ROOT / "scripts" / "run_mcp.py"
SENSITIVE_TOKEN = "cltok_test_valid_token_0123456789abcdef"
PAIR_CODE = "clpair_testpair123456"


def _utc_iso_offset(hours: float = 0.0) -> str:
    """基于当前 UTC 时间生成相对偏移的 ISO 时间字符串，避免硬编码日期过期。"""
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat(
        timespec="seconds"
    )


# ---------------------------------------------------------------- 伪造网关


class MockGatewayState:
    """伪网关共享状态（按测试需要切换 mode / delay）。"""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: List[Dict[str, Any]] = []
        self.valid_token = SENSITIVE_TOKEN
        self.token_id = "tok_ab12cd34"
        self.pair_code = PAIR_CODE
        self.user = {
            "id": "bob",
            "display_name": "Bob",
            "role": "member",
            "org": "合作课题组",
            "clearance": "AMBER",
        }
        self.mode = "ok"
        self.redirect_url = ""
        self.delay = 0.0
        self.notification_200 = False
        self.join_request_id = "knk_test_join_123"
        self.claim_secret = "clsec_test_secret_abcdef123456"
        self.join_status = "PENDING"
        self.join_claimed = False
        self.join_last_payload: Optional[Dict[str, Any]] = None


class MockGatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ClearLinkMockGateway/0.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    # ------------------------------------------------------------ 响应辅助

    def _send_raw(
        self,
        status: int,
        data: bytes,
        content_type: str,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if data:
            self.wfile.write(data)

    def _send_json(
        self,
        status: int,
        payload: Optional[Dict[str, Any]],
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        if payload is None:
            data = b""
        else:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_raw(status, data, "application/json; charset=utf-8", extra_headers)

    def _authorized(self, state: MockGatewayState) -> bool:
        return self.headers.get("Authorization") == f"Bearer {state.valid_token}"

    # ------------------------------------------------------------ 分发

    def _dispatch(self) -> None:
        try:
            length_raw = self.headers.get("Content-Length") or "0"
            try:
                length = int(length_raw)
            except ValueError:
                length = 0
            length = max(0, min(length, 1024 * 1024))
            body_bytes = self.rfile.read(length) if length else b""
            state: MockGatewayState = self.server.state  # type: ignore[attr-defined]
            with state.lock:
                state.requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": body_bytes.decode("utf-8", errors="replace"),
                    }
                )
            if state.delay > 0:
                time.sleep(state.delay)

            mode = state.mode
            if mode == "redirect":
                self._send_json(
                    302, None, {"Location": state.redirect_url or "http://127.0.0.1:1/steal"}
                )
                return
            if mode == "401":
                self._send_json(
                    401,
                    {"error": {"code": "UNAUTHENTICATED", "message": "invalid token"}},
                )
                return
            if mode == "401_echo":
                self._send_json(
                    401,
                    {
                        "error": {
                            "code": "UNAUTHENTICATED",
                            "message": f"bad token supplied: {state.valid_token}",
                        }
                    },
                )
                return
            if mode == "403":
                self._send_json(
                    403,
                    {"error": {"code": "PERMISSION_DENIED", "message": "forbidden"}},
                )
                return
            if mode == "429":
                self._send_json(
                    429,
                    {"error": {"code": "RATE_LIMITED", "message": "too many requests"}},
                )
                return
            if mode == "500":
                self._send_json(
                    500, {"error": {"code": "INTERNAL", "message": "gateway unavailable"}}
                )
                return
            if mode == "html":
                self._send_raw(200, b"<html>not json</html>", "text/html; charset=utf-8")
                return

            if self.command == "GET" and self.path == "/healthz":
                self._send_json(
                    200,
                    {"status": "ok", "service": "clearlink-gateway", "version": __version__},
                )
                return
            if self.command == "GET" and self.path == "/api/whoami":
                if not self._authorized(state):
                    self._send_json(
                        401,
                        {"error": {"code": "UNAUTHENTICATED", "message": "invalid token"}},
                    )
                    return
                payload = dict(state.user)
                payload["token_id"] = state.token_id
                self._send_json(200, payload)
                return
            if self.command == "POST" and self.path == "/pair/claim":
                try:
                    payload = json.loads(body_bytes.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    payload = None
                if not isinstance(payload, dict) or payload.get("code") != state.pair_code:
                    self._send_json(
                        400,
                        {
                            "error": {
                                "code": "INVITE_INVALID",
                                "message": "pairing code invalid or expired",
                            }
                        },
                    )
                    return
                label = payload.get("label") if isinstance(payload.get("label"), str) else ""
                self._send_json(
                    200,
                    {
                        "token": state.valid_token,
                        "token_id": state.token_id,
                        "token_prefix": state.valid_token[:12],
                        "expires_at": "2027-01-02T00:00:00+00:00",
                        "user": dict(state.user),
                        "gateway": {
                            "mcp_path": "/mcp",
                            "whoami_path": "/api/whoami",
                            "version": __version__,
                            "claim_label": label,
                        },
                    },
                )
                return
            if self.command == "POST" and self.path == "/pair/request":
                try:
                    payload = json.loads(body_bytes.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    payload = None
                if (
                    not isinstance(payload, dict)
                    or not payload.get("requester_name")
                    or not payload.get("purpose")
                ):
                    self._send_json(
                        400,
                        {
                            "error": {
                                "code": "VALIDATION_ERROR",
                                "message": "requester_name 与 purpose 必填",
                            }
                        },
                    )
                    return
                state.join_last_payload = payload
                self._send_json(
                    200,
                    {
                        "request_id": state.join_request_id,
                        "claim_secret": state.claim_secret,
                        "status": state.join_status,
                        "requester_name": payload.get("requester_name"),
                        "purpose": payload.get("purpose"),
                        "requested_user_id": payload.get("requested_user_id"),
                        "org": payload.get("org"),
                        "label": payload.get("label"),
                    },
                )
                return
            if self.command == "POST" and self.path == "/pair/status":
                try:
                    payload = json.loads(body_bytes.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    payload = None
                if mode == "401_claim_echo":
                    echoed = (
                        payload.get("claim_secret")
                        if isinstance(payload, dict)
                        else ""
                    )
                    self._send_json(
                        401,
                        {
                            "error": {
                                "code": "UNAUTHENTICATED",
                                "message": f"bad claim secret supplied: {echoed}",
                            }
                        },
                    )
                    return
                if not isinstance(payload, dict):
                    self._send_json(
                        400,
                        {"error": {"code": "VALIDATION_ERROR", "message": "bad json"}},
                    )
                    return
                if (
                    payload.get("request_id") != state.join_request_id
                    or payload.get("claim_secret") != state.claim_secret
                ):
                    self._send_json(
                        401,
                        {
                            "error": {
                                "code": "UNAUTHENTICATED",
                                "message": "invalid request_id or claim secret",
                            }
                        },
                    )
                    return
                if state.join_status == "PENDING":
                    self._send_json(
                        200,
                        {
                            "request_id": state.join_request_id,
                            "status": "PENDING",
                            "requester_name": "李同学",
                            "purpose": (
                                (state.join_last_payload or {}).get("purpose", "")
                            ),
                        },
                    )
                    return
                if state.join_status in ("DENIED", "EXPIRED"):
                    self._send_json(
                        200,
                        {
                            "request_id": state.join_request_id,
                            "status": state.join_status,
                            "reason": (
                                "机主拒绝了本次建联申请"
                                if state.join_status == "DENIED"
                                else "申请已过期"
                            ),
                        },
                    )
                    return
                if not payload.get("claim"):
                    self._send_json(
                        200,
                        {"request_id": state.join_request_id, "status": "APPROVED"},
                    )
                    return
                if state.join_claimed:
                    self._send_json(
                        200,
                        {
                            "request_id": state.join_request_id,
                            "status": "CLAIMED",
                            "reason": "领取凭据已使用",
                        },
                    )
                    return
                state.join_claimed = True
                self._send_json(
                    200,
                    {
                        "request_id": state.join_request_id,
                        "status": "APPROVED",
                        "token": state.valid_token,
                        "token_id": state.token_id,
                        "token_prefix": state.valid_token[:12],
                        "expires_at": "2027-01-02T00:00:00+00:00",
                        "user": dict(state.user),
                        "gateway": {
                            "mcp_path": "/mcp",
                            "whoami_path": "/api/whoami",
                            "version": __version__,
                        },
                    },
                )
                return
            if self.command == "POST" and self.path == "/mcp":
                if not self._authorized(state):
                    self._send_json(
                        401,
                        {"error": {"code": "UNAUTHENTICATED", "message": "invalid token"}},
                    )
                    return
                try:
                    message = json.loads(body_bytes.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    message = None
                if not isinstance(message, dict):
                    self._send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32700, "message": "Parse error"},
                        },
                    )
                    return
                method = message.get("method")
                has_id = "id" in message
                if method == "notifications/initialized" and not has_id:
                    if state.notification_200:
                        self._send_json(200, {"jsonrpc": "2.0", "id": None, "result": {}})
                    else:
                        self._send_json(202, None)
                    return
                params = message.get("params")
                if not isinstance(params, dict):
                    params = {}
                if method == "initialize":
                    result: Dict[str, Any] = {
                        "protocolVersion": params.get("protocolVersion") or "2025-06-18",
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "clearlink-remote", "version": __version__},
                    }
                elif method == "tools/list":
                    result = {
                        "tools": [
                            {"name": "clearlink_whoami", "description": "whoami"},
                            {"name": "clearlink_search_catalog", "description": "catalog"},
                        ]
                    }
                elif method == "tools/call":
                    name = params.get("name")
                    arguments = params.get("arguments")
                    if not isinstance(arguments, dict):
                        arguments = {}
                    text = json.dumps(
                        {"tool": name, "arguments": arguments, "user": state.user["id"]},
                        ensure_ascii=False,
                    )
                    result = {"content": [{"type": "text", "text": text}], "isError": False}
                elif method == "ping":
                    result = {}
                else:
                    self._send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": message.get("id") if has_id else None,
                            "error": {
                                "code": -32601,
                                "message": f"Method not found: {method}",
                            },
                        },
                    )
                    return
                self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": message.get("id") if has_id else None,
                        "result": result,
                    },
                )
                return
            self._send_json(
                404, {"error": {"code": "NOT_FOUND", "message": "not found"}}
            )
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            self.close_connection = True

    def do_GET(self) -> None:
        self._dispatch()

    def do_POST(self) -> None:
        self._dispatch()


class _RecorderHandler(BaseHTTPRequestHandler):
    """记录是否收到跨源重定向后的请求（用于验证客户端绝不跟随 3xx）。"""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:
        self.server.hits.append(self.path)  # type: ignore[attr-defined]
        data = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


# ---------------------------------------------------------------- 测试基类


class RemoteClientTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_remote_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.home = self.tmpdir / "home"

    def start_gateway(self) -> Tuple[MockGatewayState, str]:
        state = MockGatewayState()
        server = ThreadingHTTPServer(("127.0.0.1", 0), MockGatewayHandler)
        server.daemon_threads = True
        server.state = state  # type: ignore[attr-defined]
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        thread.start()

        def _stop() -> None:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()

        self.addCleanup(_stop)
        base_url = f"http://127.0.0.1:{server.server_address[1]}"
        return state, base_url

    def start_recorder(self) -> Tuple[Any, str]:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _RecorderHandler)
        server.daemon_threads = True
        server.hits = []  # type: ignore[attr-defined]
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        thread.start()

        def _stop() -> None:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()

        self.addCleanup(_stop)
        return server, f"http://127.0.0.1:{server.server_address[1]}"

    def closed_port_url(self) -> str:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        finally:
            sock.close()
        return f"http://127.0.0.1:{port}"


# ---------------------------------------------------------------- URL 与邀请


class GatewayUrlAndInviteTests(RemoteClientTestBase):
    def test_validate_gateway_url_normalizes_and_allows_https(self) -> None:
        self.assertEqual(
            validate_gateway_url("https://gateway.example.com/"),
            "https://gateway.example.com",
        )
        self.assertEqual(
            validate_gateway_url("https://gateway.example.com:8443/base///"),
            "https://gateway.example.com:8443/base",
        )
        self.assertEqual(
            validate_gateway_url("HTTPS://Gateway.Example.com/prefix/"),
            "https://Gateway.Example.com/prefix",
        )
        self.assertEqual(
            validate_gateway_url("https://gateway.example.com"), "https://gateway.example.com"
        )

    def test_validate_gateway_url_blocks_non_local_plain_http_by_default(self) -> None:
        for url in (
            "http://gateway.example.com",
            "http://gateway.example.com/",
            "http://192.168.1.20:8790",
            "http://10.0.0.5:8790/base",
            "http://0.0.0.0:8790",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ValidationError) as ctx:
                    validate_gateway_url(url)
                self.assertEqual(
                    ctx.exception.message,
                    "远程网关默认要求使用 HTTPS；若在可信局域网内临时测试请显式传 --allow-insecure-http",
                )
                allowed = validate_gateway_url(url, allow_insecure_http=True)
                self.assertTrue(allowed.startswith("http://"))
                self.assertFalse(allowed.endswith("/"))

    def test_validate_gateway_url_allows_local_http(self) -> None:
        self.assertEqual(
            validate_gateway_url("http://127.0.0.1:8790/"), "http://127.0.0.1:8790"
        )
        self.assertEqual(
            validate_gateway_url("http://localhost:8790"), "http://localhost:8790"
        )
        self.assertEqual(
            validate_gateway_url("http://[::1]:8790/"), "http://[::1]:8790"
        )
        self.assertEqual(
            validate_gateway_url("http://127.0.0.1:8790/proxy/"),
            "http://127.0.0.1:8790/proxy",
        )

    def test_validate_gateway_url_rejects_credentials_whitespace_and_bad_schemes(self) -> None:
        invalid = [
            "",
            "   ",
            "https://gateway.example.com /x",
            "https://gateway.example.com/x\n",
            "\thttps://gateway.example.com",
            "https://user:pass@gateway.example.com",
            "https://user@gateway.example.com",
            "http://user:pass@127.0.0.1:8790",
            "http://@127.0.0.1:8790",
            "ftp://gateway.example.com",
            "file:///etc/passwd",
            "gateway.example.com",
            "https://",
            "https:///nohost",
            "https://gateway.example.com:abc",
            "https://gateway.example.com:0",
            "https://gateway.example.com:70000",
            "https://gateway.example.com/?token=leak",
            "https://gateway.example.com/#frag",
            "https://gateway.example.com\\evil",
            "https://gateway.example.com/a/../b",
            "https://bad%host.example.com",
            123,  # type: ignore[list-item]
            None,  # type: ignore[list-item]
        ]
        for url in invalid:
            with self.subTest(url=url):
                with self.assertRaises(ValidationError):
                    validate_gateway_url(url)  # type: ignore[arg-type]

    def _invite(self, **params: str) -> str:
        return "clearlink-invite://v1?" + urlencode(params)

    def test_parse_invite_valid(self) -> None:
        uri = self._invite(
            url="https://gateway.example.com/base/", code="clpair_inv_123456"
        )
        self.assertIn("url=https%3A%2F%2Fgateway.example.com%2Fbase%2F", uri)
        base_url, code = parse_invite(uri)
        self.assertEqual(base_url, "https://gateway.example.com/base")
        self.assertEqual(code, "clpair_inv_123456")

        local_uri = self._invite(
            url="http://127.0.0.1:8790/", code="clpair_local_abc"
        )
        self.assertEqual(
            parse_invite(local_uri),
            ("http://127.0.0.1:8790", "clpair_local_abc"),
        )
        # 外层空白可容忍（内部空白仍拒绝）
        self.assertEqual(parse_invite("  " + uri + "\n")[0], "https://gateway.example.com/base")

    def test_parse_invite_rejects_invalid(self) -> None:
        lan_uri = self._invite(url="http://192.168.1.20:8790", code="clpair_lan_123")
        with self.assertRaises(ValidationError):
            parse_invite(lan_uri)
        self.assertEqual(
            parse_invite(lan_uri, allow_insecure_http=True),
            ("http://192.168.1.20:8790", "clpair_lan_123"),
        )

        invalid = [
            "",
            "   ",
            "https://v1?url=x&code=clpair_a",
            "clearlink-invite://v2?url=https%3A%2F%2Fgw.example.com&code=clpair_a",
            "clearlink-invite://v1/extra?url=https%3A%2F%2Fgw.example.com&code=clpair_a",
            "clearlink-invite://v1?url=https%3A%2F%2Fgw.example.com",
            "clearlink-invite://v1?code=clpair_a",
            "clearlink-invite://v1?url=&code=clpair_a",
            "clearlink-invite://v1?url=https%3A%2F%2Fgw.example.com&code=",
            "clearlink-invite://v1?url=https%3A%2F%2Fgw.example.com&code=pair_abc",
            "clearlink-invite://v1?url=https%3A%2F%2Fgw.example.com&code=clpair",
            "clearlink-invite://v1?url=https%3A%2F%2Fgw.example.com&code=clpair_a&code=clpair_b",
            "clearlink-invite://v1?url=https%3A%2F%2Fgw.example.com&code=clpair_a&extra=1",
            "clearlink-invite://v1?url=http%3A%2F%2Fgw.example.com&code=clpair_a",
            "clearlink-invite://v1?url=https%3A%2F%2Fuser%3Apass%40gw.example.com&code=clpair_a",
            "clearlink-invite://v1?url=https%3A%2F%2Fgw.example.com&code=clpair_a#frag",
            "clearlink-invite://v1?url=https%3A%2F%2Fgw.example.com&code=clpair_a&code=",
            "clearlink-invite://v1? url=https%3A%2F%2Fgw.example.com&code=clpair_a",
            "clearlink-invite://v1?url=https%3A%2F%2Fgw.example.com%20x&code=clpair_a",
        ]
        for uri in invalid:
            with self.subTest(uri=uri):
                with self.assertRaises(ValidationError):
                    parse_invite(uri)


# ---------------------------------------------------------------- Profile 存储


class ProfileStorageTests(RemoteClientTestBase):
    def test_normalize_profile_name(self) -> None:
        for good in ("bob", "bob-remote", "alice_2", "A.b-c_1", "x" * 64):
            with self.subTest(name=good):
                self.assertEqual(normalize_profile_name(good), good)
        bad = [
            "",
            " ",
            " bob",
            "bob ",
            "../escape",
            "..",
            ".",
            ".hidden",
            "bob.",
            "a..b",
            "a/b",
            "a\\b",
            "a b",
            "bob@home",
            "中文",
            "x" * 65,
            "CON",
            "nul",
            "NUL.txt",
            "COM1",
            "lpt9.json",
            None,
            123,
        ]
        for name in bad:
            with self.subTest(name=name):
                with self.assertRaises(ValidationError):
                    normalize_profile_name(name)  # type: ignore[arg-type]

    def test_save_load_list_profiles_does_not_expose_token(self) -> None:
        token = "cltok_profile_secret_0123456789abcdef"
        data = {
            "url": "https://gateway.example.com",
            "token": token,
            "token_id": "tok_1",
            "user": {"id": "bob", "display_name": "Bob"},
        }
        path = save_profile("bob-remote", data, home=self.home)
        self.assertEqual(path, self.home / "remote-profiles" / "bob-remote.json")
        self.assertTrue(path.is_file())
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

        loaded = load_profile("bob-remote", home=self.home)
        self.assertEqual(loaded["token"], token)
        self.assertEqual(loaded["token_prefix"], token[:12])
        self.assertTrue(loaded["saved_at"])
        self.assertEqual(loaded["url"], "https://gateway.example.com")

        # 直接路径（Path / 字符串）也可加载
        self.assertEqual(load_profile(path)["token"], token)
        self.assertEqual(load_profile(str(path))["token"], token)

        save_profile(
            "alice-remote",
            {
                "url": "http://127.0.0.1:8790",
                "token": "cltok_second_secret_987654321",
                "user_id": "alice",
                "saved_at": _utc_iso_offset(-1),
            },
            home=self.home,
        )
        summaries = list_profiles(home=self.home)
        self.assertEqual([item["name"] for item in summaries], ["alice-remote", "bob-remote"])
        bob_summary = summaries[1]
        self.assertEqual(bob_summary["token_prefix"], token[:12])
        self.assertEqual(bob_summary["url"], "https://gateway.example.com")
        self.assertEqual(bob_summary["user_id"], "bob")
        self.assertTrue(bob_summary["saved_at"])
        for summary in summaries:
            self.assertNotIn("token", summary)
            self.assertNotIn("user", summary)
        dumped = json.dumps(summaries, ensure_ascii=False)
        self.assertNotIn(token, dumped)
        self.assertNotIn("cltok_second_secret_987654321", dumped)
        self.assertNotIn(token, repr(path))

        # 缺失目录返回空列表且不创建目录
        empty_home = self.tmpdir / "empty-home"
        self.assertEqual(list_profiles(home=empty_home), [])
        self.assertFalse((empty_home / "remote-profiles").exists())
        with self.assertRaises(NotFoundError):
            load_profile("missing", home=self.home)

    def test_profile_path_traversal_is_rejected(self) -> None:
        for bad_name in ("../escape", "..\\escape", "..", "."):
            with self.subTest(bad_name=bad_name):
                with self.assertRaises(ValidationError):
                    save_profile(bad_name, {"url": "https://gw.example.com"}, home=self.home)
                with self.assertRaises(ValidationError):
                    load_profile(bad_name, home=self.home)
                with self.assertRaises(ValidationError):
                    normalize_profile_name(bad_name)
        for bad_alias in ("sub/escape", "sub\\escape"):
            with self.subTest(bad_alias=bad_alias):
                with self.assertRaises(ValidationError):
                    save_profile(bad_alias, {"url": "https://gw.example.com"}, home=self.home)
                with self.assertRaises(NotFoundError):
                    load_profile(bad_alias, home=self.home)
        self.assertFalse((self.home / "escape.json").exists())
        self.assertFalse((self.tmpdir / "escape.json").exists())
        self.assertFalse((self.home / "sub" / "escape.json").exists())
        self.assertFalse(self.home.exists(), "被拒绝的 Profile 不应创建任何目录/文件")

    def test_load_direct_file_and_corrupt_entries_skipped_in_list(self) -> None:
        direct = self.tmpdir / "external-profile.json"
        direct.write_text(
            json.dumps(
                {
                    "url": "http://localhost:8790",
                    "token": "cltok_direct_secret_abcdef123456",
                    "user_id": "carol",
                }
            ),
            encoding="utf-8",
        )
        loaded = load_profile(direct)
        self.assertEqual(loaded["user_id"], "carol")
        self.assertEqual(load_profile(str(direct))["user_id"], "carol")

        save_profile("bob", {"url": "https://gw.example.com", "token": "cltok_bob_secret_123456"}, home=self.home)
        profiles_dir = self.home / "remote-profiles"
        (profiles_dir / "bad.json").write_text("{not valid json", encoding="utf-8")
        (profiles_dir / "array.json").write_text("[1, 2, 3]", encoding="utf-8")
        (profiles_dir / "note.txt").write_text("ignored", encoding="utf-8")
        (profiles_dir / ".hidden.json").write_text("{}", encoding="utf-8")
        (profiles_dir / "bad-name!.json").write_text("{}", encoding="utf-8")

        summaries = list_profiles(home=self.home)
        self.assertEqual([item["name"] for item in summaries], ["bob"])
        self.assertNotIn("token", summaries[0])
        with self.assertRaises(ValidationError):
            load_profile("bad", home=self.home)
        with self.assertRaises(ValidationError):
            load_profile("array", home=self.home)

    def test_make_client_from_profile(self) -> None:
        save_profile(
            "lan",
            {
                "url": "http://192.168.1.50:8790/",
                "token": "cltok_lan_secret_abcdef123456",
                "allow_insecure_http": True,
            },
            home=self.home,
        )
        client = make_client_from_profile("lan", home=self.home)
        self.assertEqual(client.base_url, "http://192.168.1.50:8790")
        self.assertEqual(client.token, "cltok_lan_secret_abcdef123456")
        self.assertNotIn("cltok_lan_secret_abcdef123456", repr(client))

        save_profile(
            "lan-no-flag",
            {"url": "http://192.168.1.50:8790", "token": "cltok_lan_secret_abcdef123456"},
            home=self.home,
        )
        with self.assertRaises(ValidationError):
            make_client_from_profile("lan-no-flag", home=self.home)
        client2 = make_client_from_profile(
            "lan-no-flag", home=self.home, allow_insecure_http=True
        )
        self.assertEqual(client2.base_url, "http://192.168.1.50:8790")


# ---------------------------------------------------------------- 客户端端点


class RemoteClientGatewayTests(RemoteClientTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.state, self.base_url = self.start_gateway()
        self.recorder, self.recorder_url = self.start_recorder()
        self.client = RemoteClearLinkClient(self.base_url, SENSITIVE_TOKEN)

    def _requests_for(self, path: str) -> List[Dict[str, Any]]:
        return [r for r in self.state.requests if r["path"] == path]

    def test_healthz_and_claim_invite_without_auth(self) -> None:
        anon = RemoteClearLinkClient(self.base_url + "/")
        health = anon.healthz()
        self.assertEqual(health["status"], "ok")
        health_req = self._requests_for("/healthz")[-1]
        self.assertNotIn("authorization", health_req["headers"])

        claim = anon.claim_invite(PAIR_CODE, "bob-laptop")
        self.assertEqual(claim["token"], SENSITIVE_TOKEN)
        self.assertEqual(claim["token_id"], "tok_ab12cd34")
        self.assertEqual(claim["user"]["id"], "bob")
        self.assertEqual(claim["gateway"]["mcp_path"], "/mcp")
        claim_req = self._requests_for("/pair/claim")[-1]
        self.assertNotIn("authorization", claim_req["headers"])
        body = json.loads(claim_req["body"])
        self.assertEqual(body, {"code": PAIR_CODE, "label": "bob-laptop"})

    def test_claim_invite_rejects_invalid_code_locally_and_remotely(self) -> None:
        anon = RemoteClearLinkClient(self.base_url)
        before = len(self.state.requests)
        for bad_code in ("", "pair_abc", "clpair_", "clpair_含中文", "clpair_a b", None):
            with self.subTest(bad_code=bad_code):
                with self.assertRaises(ValidationError):
                    anon.claim_invite(bad_code)  # type: ignore[arg-type]
        self.assertEqual(len(self.state.requests), before, "非法配对码不应发起网络请求")

        with self.assertRaises(RemoteRequestError) as ctx:
            anon.claim_invite("clpair_wrong_code")
        self.assertIn("HTTP 400", ctx.exception.message)
        self.assertNotIn("clpair_wrong_code", ctx.exception.message)
        with self.assertRaises(ValidationError):
            anon.claim_invite(PAIR_CODE, "x" * 121)
        with self.assertRaises(ValidationError):
            anon.claim_invite(PAIR_CODE, "bad\nlabel")

    def test_claim_invite_401_reports_invitation_error_and_redacts_token(self) -> None:
        anon = RemoteClearLinkClient(self.base_url)
        try:
            # 401_echo 模拟网关在错误体中恶意回显 Token，必须脱敏
            self.state.mode = "401_echo"
            with self.assertRaises(RemoteAuthError) as ctx:
                anon.claim_invite(PAIR_CODE, "bob-laptop")
        finally:
            self.state.mode = "ok"
        message = ctx.exception.message
        self.assertIn("HTTP 401", message)
        self.assertIn("配对邀请码无效、已使用或已过期", message)
        self.assertNotIn("Token 无效", message)
        self.assertNotIn(SENSITIVE_TOKEN, message)
        self.assertIn("[REDACTED]", message)
        # 普通 /api/whoami 的 401 仍保留 Token 失效提示，互不混淆
        with self.assertRaises(RemoteAuthError) as ctx2:
            RemoteClearLinkClient(self.base_url, "cltok_wrong_secret_token").whoami()
        self.assertIn("Token 无效", ctx2.exception.message)
        self.assertNotIn("配对邀请码", ctx2.exception.message)

    def test_whoami_and_mcp_success_with_bearer(self) -> None:
        me = self.client.whoami()
        self.assertEqual(me["id"], "bob")
        self.assertEqual(me["token_id"], "tok_ab12cd34")
        who_req = self._requests_for("/api/whoami")[-1]
        self.assertEqual(who_req["headers"].get("authorization"), f"Bearer {SENSITIVE_TOKEN}")

        init_response = self.client.mcp_call(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}},
            }
        )
        self.assertIsNotNone(init_response)
        assert init_response is not None
        self.assertEqual(init_response["id"], 1)
        self.assertEqual(init_response["result"]["serverInfo"]["name"], "clearlink-remote")

        tools_response = self.client.mcp_call(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        )
        assert tools_response is not None
        self.assertEqual(
            [t["name"] for t in tools_response["result"]["tools"]],
            ["clearlink_whoami", "clearlink_search_catalog"],
        )

        call_response = self.client.mcp_call(
            {
                "jsonrpc": "2.0",
                "id": "call-1",
                "method": "tools/call",
                "params": {"name": "clearlink_whoami", "arguments": {"x": 1}},
            }
        )
        assert call_response is not None
        payload = json.loads(call_response["result"]["content"][0]["text"])
        self.assertEqual(payload, {"tool": "clearlink_whoami", "arguments": {"x": 1}, "user": "bob"})
        mcp_req = self._requests_for("/mcp")[-1]
        self.assertEqual(mcp_req["headers"].get("authorization"), f"Bearer {SENSITIVE_TOKEN}")
        self.assertIn("application/json", mcp_req["headers"].get("content-type", ""))

    def test_mcp_notification_202_returns_none(self) -> None:
        result = self.client.mcp_call(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        )
        self.assertIsNone(result)

    def test_mcp_call_requires_token(self) -> None:
        anon = RemoteClearLinkClient(self.base_url)
        with self.assertRaises(AuthenticationError):
            anon.whoami()
        with self.assertRaises(AuthenticationError):
            anon.mcp_call({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        with self.assertRaises(ValidationError):
            self.client.mcp_call(["not", "a", "dict"])  # type: ignore[arg-type]

    def test_http_error_mapping_and_token_redaction(self) -> None:
        cases = [
            ("401", RemoteAuthError, "HTTP 401"),
            ("401_echo", RemoteAuthError, "HTTP 401"),
            ("403", RemotePermissionError, "HTTP 403"),
            ("429", RemoteRateLimitError, "HTTP 429"),
            ("500", RemoteUnavailableError, "HTTP 500"),
            ("html", RemoteProtocolError, "JSON"),
        ]
        try:
            for mode, exc_type, expected_text in cases:
                with self.subTest(mode=mode):
                    self.state.mode = mode
                    with self.assertRaises(exc_type) as ctx:
                        self.client.whoami()
                    message = str(ctx.exception)
                    self.assertIn(expected_text, message)
                    self.assertNotIn(SENSITIVE_TOKEN, message)
                    self.assertNotIn(SENSITIVE_TOKEN[:20], message)
                    if mode == "401_echo":
                        self.assertIn("[REDACTED]", message)
        finally:
            self.state.mode = "ok"

        # 错误 token 的 401 也不能回显错误 token
        wrong = "cltok_wrong_secret_token_should_not_leak"
        wrong_client = RemoteClearLinkClient(self.base_url, wrong)
        with self.assertRaises(RemoteAuthError) as ctx:
            wrong_client.whoami()
        self.assertNotIn(wrong, str(ctx.exception))

    def test_redirect_not_followed_and_token_not_leaked(self) -> None:
        self.state.mode = "redirect"
        self.state.redirect_url = f"{self.recorder_url}/steal"
        try:
            with self.assertRaises(RemoteRedirectError) as ctx:
                self.client.whoami()
        finally:
            self.state.mode = "ok"
            self.state.redirect_url = ""
        self.assertIn("重定向", ctx.exception.message)
        self.assertNotIn(SENSITIVE_TOKEN, ctx.exception.message)
        self.assertEqual(self.recorder.hits, [], "客户端不得自动跟随跨源重定向")
        self.assertTrue(all(r["path"] != "/steal" for r in self.state.requests))

    def test_network_failure_and_timeout_are_sanitized(self) -> None:
        dead_url = self.closed_port_url()
        dead_client = RemoteClearLinkClient(dead_url, SENSITIVE_TOKEN, timeout=0.5)
        with self.assertRaises(RemoteUnavailableError) as ctx:
            dead_client.whoami()
        message = ctx.exception.message
        self.assertTrue(
            "无法连接远程网关" in message or "超时" in message,
            msg=message,
        )
        self.assertIn("远程网关", message)
        self.assertNotIn(SENSITIVE_TOKEN, message)

        self.state.delay = 0.4
        slow_client = RemoteClearLinkClient(self.base_url, SENSITIVE_TOKEN, timeout=0.12)
        start = time.monotonic()
        try:
            with self.assertRaises(RemoteUnavailableError) as ctx2:
                slow_client.healthz()
        finally:
            self.state.delay = 0.0
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 0.39, "超时保护应在服务端延迟完成前返回")
        self.assertIn("超时", ctx2.exception.message)
        self.assertNotIn(SENSITIVE_TOKEN, ctx2.exception.message)

    def test_https_client_uses_ssl_context_with_ca_bundle(self) -> None:
        ca_path = self.tmpdir / "ca.pem"
        ca_path.write_text("dummy-ca", encoding="utf-8")
        sentinel = mock.MagicMock(name="ssl-context")
        with mock.patch.object(
            remote_client.ssl, "create_default_context", return_value=sentinel
        ) as create_ctx:
            client = RemoteClearLinkClient(
                "https://gateway.example.com/prefix/",
                "cltok_https_secret_123456",
                ca_bundle=ca_path,
                timeout=12.5,
                token_id="tok_https",
            )
        create_ctx.assert_called_once_with(cafile=str(ca_path))
        self.assertEqual(client.base_url, "https://gateway.example.com/prefix")
        self.assertEqual(client.timeout, 12.5)
        self.assertEqual(client.token_id, "tok_https")

        # 缺失 CA 文件时给出安全校验错误（不包含任何密钥）
        with self.assertRaises(ValidationError):
            RemoteClearLinkClient(
                "https://gateway.example.com", ca_bundle=self.tmpdir / "missing-ca.pem"
            )

    def test_repr_hides_token_and_validates_options(self) -> None:
        text = f"{self.client!r} {self.client}"
        self.assertNotIn(SENSITIVE_TOKEN, text)
        self.assertIn(self.client.token_prefix or "", text)
        anon = RemoteClearLinkClient(self.base_url)
        self.assertNotIn("None", repr(anon).split("token=")[1].split(",")[0])

        for bad_timeout in (0, -1, "abc", True, float("inf"), float("nan")):
            with self.subTest(bad_timeout=bad_timeout):
                with self.assertRaises(ValidationError):
                    RemoteClearLinkClient(self.base_url, timeout=bad_timeout)  # type: ignore[arg-type]
        with self.assertRaises(ValidationError):
            RemoteClearLinkClient(self.base_url, "bad token with space")
        with self.assertRaises(ValidationError):
            RemoteClearLinkClient("http://gateway.example.com", "cltok_abc")

    def test_response_size_limit(self) -> None:
        with mock.patch.object(remote_client, "MAX_RESPONSE_BYTES", 8):
            with self.assertRaises(RemoteProtocolError) as ctx:
                self.client.healthz()
        self.assertIn("大小上限", ctx.exception.message)


# ---------------------------------------------------------------- 双向敲门客户端


class RemoteJoinClientTests(RemoteClientTestBase):
    """远程客户端 `request_join` / `check_or_claim_join` 与 `/pair/request`、`/pair/status` 对接。"""

    def setUp(self) -> None:
        super().setUp()
        self.state, self.base_url = self.start_gateway()
        self.anon = RemoteClearLinkClient(self.base_url)
        self.secret = self.state.claim_secret

    def _requests_for(self, path: str) -> List[Dict[str, Any]]:
        return [r for r in self.state.requests if r["path"] == path]

    def test_request_join_sends_expected_payload_without_auth(self) -> None:
        data = self.anon.request_join(
            "李同学",
            "近岸赤潮联合研究",
            requested_user_id="bob",
            org="海洋科学学院",
            label="手机 Chrome",
        )
        self.assertEqual(data["request_id"], self.state.join_request_id)
        self.assertEqual(data["claim_secret"], self.secret)
        self.assertEqual(data["status"], "PENDING")
        req = self._requests_for("/pair/request")[-1]
        self.assertEqual(req["method"], "POST")
        self.assertNotIn("authorization", req["headers"])
        self.assertEqual(
            json.loads(req["body"]),
            {
                "requester_name": "李同学",
                "purpose": "近岸赤潮联合研究",
                "requested_user_id": "bob",
                "org": "海洋科学学院",
                "label": "手机 Chrome",
            },
        )

        # 默认参数：org=remote-collab，其余可选字段为空字符串；首尾空白被清理
        self.anon.request_join(" 王研究员 ", "  数据共享合作  ")
        payload = json.loads(self._requests_for("/pair/request")[-1]["body"])
        self.assertEqual(
            payload,
            {
                "requester_name": "王研究员",
                "purpose": "数据共享合作",
                "requested_user_id": "",
                "org": "remote-collab",
                "label": "",
            },
        )
        self.assertNotIn(self.secret, repr(self.anon))

    def test_request_join_validates_inputs_locally(self) -> None:
        before = len(self.state.requests)
        invalid_cases = [
            lambda: self.anon.request_join("", "合作研究"),
            lambda: self.anon.request_join("   ", "合作研究"),
            lambda: self.anon.request_join("Bob", "   "),
            lambda: self.anon.request_join(None, "合作研究"),  # type: ignore[arg-type]
            lambda: self.anon.request_join("Bob", 123),  # type: ignore[arg-type]
            lambda: self.anon.request_join("Bad\nName", "合作研究"),
            lambda: self.anon.request_join("x" * 81, "合作研究"),
            lambda: self.anon.request_join("Bob", "y" * 501),
            lambda: self.anon.request_join(
                "Bob", "合作研究", requested_user_id="a" * 65
            ),
            lambda: self.anon.request_join("Bob", "合作研究", org="o" * 81),
            lambda: self.anon.request_join("Bob", "合作研究", label="bad\tlabel"),
            lambda: self.anon.request_join("Bob", "合作研究", label="x" * 121),
        ]
        for idx, call in enumerate(invalid_cases):
            with self.subTest(case=idx):
                with self.assertRaises(ValidationError):
                    call()
        self.assertEqual(len(self.state.requests), before, "非法输入不应发起网络请求")

    def test_request_join_remote_error_scrubs_echoed_default_credentials(self) -> None:
        self.state.mode = "401_echo"
        try:
            with self.assertRaises(RemoteAuthError) as ctx:
                self.anon.request_join("Bob", "合作研究")
        finally:
            self.state.mode = "ok"
        message = ctx.exception.message
        self.assertIn("HTTP 401", message)
        self.assertNotIn(SENSITIVE_TOKEN, message)
        self.assertIn("[REDACTED]", message)

    def test_check_or_claim_join_pending_then_approved_claim(self) -> None:
        # 1) PENDING 轮询
        pending = self.anon.check_or_claim_join(
            self.state.join_request_id, self.secret
        )
        self.assertEqual(pending["status"], "PENDING")
        first = self._requests_for("/pair/status")[-1]
        self.assertEqual(first["method"], "POST")
        self.assertNotIn("authorization", first["headers"])
        self.assertEqual(
            json.loads(first["body"]),
            {
                "request_id": self.state.join_request_id,
                "claim_secret": self.secret,
                "claim": True,
                "label": "",
            },
        )
        # 2) 机主已同意：claim=False 只查询状态，不发放 token
        self.state.join_status = "APPROVED"
        queried = self.anon.check_or_claim_join(
            self.state.join_request_id, self.secret, claim=False
        )
        self.assertEqual(queried["status"], "APPROVED")
        self.assertNotIn("token", queried)
        query_payload = json.loads(self._requests_for("/pair/status")[-1]["body"])
        self.assertIs(query_payload["claim"], False)

        # 3) 领取 Token
        claimed = self.anon.check_or_claim_join(
            self.state.join_request_id, self.secret, claim=True, label="手机 Safari"
        )
        self.assertEqual(claimed["status"], "APPROVED")
        self.assertEqual(claimed["token"], SENSITIVE_TOKEN)
        self.assertEqual(claimed["user"]["id"], "bob")
        claim_payload = json.loads(self._requests_for("/pair/status")[-1]["body"])
        self.assertIs(claim_payload["claim"], True)
        self.assertEqual(claim_payload["label"], "手机 Safari")
        self.assertTrue(self.state.join_claimed)

        # 4) 再次领取返回 CLAIMED（无 token）
        again = self.anon.check_or_claim_join(
            self.state.join_request_id, self.secret
        )
        self.assertEqual(again["status"], "CLAIMED")
        self.assertNotIn("token", again)

    def test_check_or_claim_join_401_redacts_claim_secret(self) -> None:
        wrong_secret = "clsec_wrong_secret_value"
        with self.assertRaises(RemoteAuthError) as ctx:
            self.anon.check_or_claim_join(self.state.join_request_id, wrong_secret)
        self.assertIn("HTTP 401", ctx.exception.message)
        self.assertIn("建联申请", ctx.exception.message)
        self.assertNotIn(wrong_secret, ctx.exception.message)
        self.assertNotIn("clsec_", ctx.exception.message)

        # 恶意网关在 401 错误体中原样回显 claim_secret 也必须被脱敏
        self.state.mode = "401_claim_echo"
        try:
            with self.assertRaises(RemoteAuthError) as ctx2:
                self.anon.check_or_claim_join(self.state.join_request_id, self.secret)
        finally:
            self.state.mode = "ok"
        message = ctx2.exception.message
        self.assertIn("HTTP 401", message)
        self.assertNotIn(self.secret, message)
        self.assertNotIn("clsec_test_secret", message)
        self.assertIn("[REDACTED]", message)

    def test_check_or_claim_join_validates_inputs_and_scrubs_clsec_regex(self) -> None:
        before = len(self.state.requests)
        bad_secrets: List[Any] = [
            "",
            "secret_without_prefix",
            "clsec_",
            "clsec_bad secret",
            "clsec_ok\nnext",
            None,
            123,
        ]
        for bad_secret in bad_secrets:
            with self.subTest(bad_secret=bad_secret):
                with self.assertRaises(ValidationError) as ctx:
                    self.anon.check_or_claim_join(
                        self.state.join_request_id, bad_secret
                    )
                # 错误消息只提示格式要求，绝不回显调用方传入的凭据值（允许出现说明中的前缀 clsec_）
                if isinstance(bad_secret, str) and bad_secret not in ("", "clsec_"):
                    self.assertNotIn(bad_secret, ctx.exception.message)
        for bad_request_id in ("", "   ", "req bad", "r" * 201, None):
            with self.subTest(bad_request_id=bad_request_id):
                with self.assertRaises(ValidationError):
                    self.anon.check_or_claim_join(bad_request_id, self.secret)
        with self.assertRaises(ValidationError):
            self.anon.check_or_claim_join(
                self.state.join_request_id, self.secret, claim="yes"  # type: ignore[arg-type]
            )
        with self.assertRaises(ValidationError):
            self.anon.check_or_claim_join(
                self.state.join_request_id, self.secret, label="bad\x01label"
            )
        with self.assertRaises(ValidationError):
            self.anon.check_or_claim_join(
                self.state.join_request_id, self.secret, label="x" * 121
            )
        self.assertEqual(len(self.state.requests), before, "非法参数不应发起网络请求")

        # 正则本身对 cltok_ / clpair_ / clsec_ 三类凭据统一脱敏
        scrubbed = remote_client._scrub_secrets(
            "a cltok_abc123 b clpair_def456 c clsec_ghi789", []
        )
        self.assertEqual(
            scrubbed,
            "a [REDACTED] b [REDACTED] c [REDACTED]",
        )


# ---------------------------------------------------------------- 门户视图层


def _assert_mobile_document(case: unittest.TestCase, html_text: str) -> None:
    """断言门户文档具备移动端 viewport、CSP meta 且页面不含任何脚本标签。"""
    case.assertIn("<!doctype html>", html_text)
    case.assertIn('<html lang="zh-CN">', html_text)
    case.assertIn('<meta charset="utf-8">', html_text)
    case.assertIn(
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        html_text,
    )
    case.assertIn('http-equiv="Content-Security-Policy"', html_text)
    case.assertIn(portal.PORTAL_CSP, html_text.replace("&#x27;", "'"))
    case.assertNotIn("<script", html_text.lower())


class PortalSecurityHelperTests(unittest.TestCase):
    def test_portal_csp_constant(self) -> None:
        self.assertEqual(
            portal.PORTAL_CSP,
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'",
        )

    def test_esc_escapes_html_and_none(self) -> None:
        self.assertEqual(portal.esc(None), "")
        self.assertEqual(
            portal.esc('<script>alert("x&y")</script>'),
            "&lt;script&gt;alert(&quot;x&amp;y&quot;)&lt;/script&gt;",
        )
        self.assertEqual(portal.esc("'single'"), "&#x27;single&#x27;")

    def test_parse_cookies(self) -> None:
        parsed = portal.parse_cookies(
            'portal_session=abc123; portal_csrf=xyz; malformed; empty=; '
            'quoted="v=1"; portal_session=overwrite'
        )
        self.assertEqual(parsed["portal_session"], "abc123")
        self.assertEqual(parsed["portal_csrf"], "xyz")
        self.assertEqual(parsed["empty"], "")
        self.assertEqual(parsed["quoted"], "v=1")
        self.assertEqual(parsed["portal_session"], "abc123", "同名 Cookie 保留首个")
        self.assertEqual(portal.parse_cookies(""), {})
        self.assertEqual(portal.parse_cookies(";;;"), {})
        self.assertEqual(portal.parse_cookies(None), {})  # type: ignore[arg-type]

    def test_build_cookie_and_clear_cookie(self) -> None:
        cookie = portal.build_cookie("portal_session", "sess_123", max_age=3600)
        self.assertEqual(
            cookie,
            "portal_session=sess_123; Path=/portal; Max-Age=3600; HttpOnly; SameSite=Strict",
        )
        cookie2 = portal.build_cookie(
            "portal_csrf",
            "csrf-abc",
            max_age=600,
            http_only=False,
            secure=True,
            same_site="lax",
            path="/",
        )
        self.assertIn("Path=/", cookie2)
        self.assertIn("Max-Age=600", cookie2)
        self.assertIn("Secure", cookie2)
        self.assertIn("SameSite=Lax", cookie2)
        self.assertNotIn("HttpOnly", cookie2)

        cleared = portal.clear_cookie("portal_session")
        self.assertIn("portal_session=", cleared)
        self.assertIn("Max-Age=0", cleared)
        self.assertIn("Expires=Thu, 01 Jan 1970 00:00:00 GMT", cleared)
        self.assertIn("Path=/portal", cleared)
        self.assertIn("HttpOnly", cleared)
        self.assertIn("SameSite=Strict", cleared)
        self.assertIn("Secure", portal.clear_cookie("portal_session", secure=True))

        for bad_name in ("", "bad name", "bad;name", "bad\r\nname", None):
            with self.subTest(bad_name=bad_name):
                with self.assertRaises(ValueError):
                    portal.build_cookie(bad_name, "v")  # type: ignore[arg-type]
        for bad_value in ("a\r\nX-Injected: 1", "a;b", "a b", 'a"b', "a\\b", None):
            with self.subTest(bad_value=bad_value):
                with self.assertRaises(ValueError):
                    portal.build_cookie("portal_session", bad_value)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            portal.build_cookie("portal_session", "v", max_age=-1)
        with self.assertRaises(ValueError):
            portal.build_cookie("portal_session", "v", max_age=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            portal.build_cookie("portal_session", "v", same_site="Invalid")
        with self.assertRaises(ValueError):
            portal.build_cookie("portal_session", "v", path="no-slash")


class PortalLoginViewTests(unittest.TestCase):
    def test_render_portal_login_forms_and_escaping(self) -> None:
        html_text = portal.render_portal_login(
            csrf_token="csrf_<1>",
            message="欢迎 <b>回来</b>",
            error="错误：<img src=x onerror=alert(1)>",
            gateway_hint="网关 <script>hint</script>",
        )
        _assert_mobile_document(self, html_text)
        for needle in (
            '<form method="post" action="/portal/claim"',
            '<form method="post" action="/portal/knock"',
            'name="csrf_token" value="csrf_&lt;1&gt;"',
            'name="code"',
            'name="label"',
            'name="requester_name"',
            'name="requested_user_id"',
            'name="org"',
            'name="purpose"',
            "方式一：输入机主发的配对邀请码",
            "方式二：向机主主动申请建立协作（敲门）",
            "使用配对码加入协作",
            "提交建联申请",
        ):
            self.assertIn(needle, html_text)
        self.assertEqual(html_text.count('name="csrf_token"'), 2)
        self.assertNotIn("<script>alert", html_text)
        self.assertNotIn("<img src=x", html_text)
        self.assertIn("&lt;script&gt;hint&lt;/script&gt;", html_text)
        self.assertIn("&lt;b&gt;回来&lt;/b&gt;", html_text)
        self.assertNotIn("<b>回来</b>", html_text)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html_text)


class PortalKnockStatusViewTests(unittest.TestCase):
    def test_pending_auto_refresh_and_manual_refresh(self) -> None:
        html_text = portal.render_knock_status(
            {
                "request_id": "knk_123",
                "status": "PENDING",
                "requester_name": "李同学 <script>alert(1)</script>",
                "purpose": "近岸赤潮联合研究",
                "requested_user_id": "bob",
                "org": "海洋学院",
            },
            csrf_token="csrf-k",
        )
        _assert_mobile_document(self, html_text)
        self.assertIn('<meta http-equiv="refresh" content="6">', html_text)
        self.assertIn("knk_123", html_text)
        self.assertIn("近岸赤潮联合研究", html_text)
        self.assertIn("刷新审批状态", html_text)
        self.assertIn('action="/portal/knock-status"', html_text)
        self.assertNotIn('action="/portal/knock-claim"', html_text)
        self.assertNotIn("<script>alert(1)</script>", html_text)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_text)

    def test_approved_claim_form(self) -> None:
        html_text = portal.render_knock_status(
            {
                "request_id": "knk_123",
                "status": "APPROVED",
                "requester_name": "李同学",
                "purpose": "合作研究",
            },
            csrf_token="csrf-k",
            message="机主已同意",
        )
        _assert_mobile_document(self, html_text)
        self.assertNotIn('http-equiv="refresh"', html_text)
        self.assertIn('action="/portal/knock-claim"', html_text)
        self.assertIn('method="post"', html_text)
        self.assertIn('name="csrf_token" value="csrf-k"', html_text)
        self.assertIn('name="request_id" value="knk_123"', html_text)
        self.assertIn("机主已同意 · 立即进入协作工作台", html_text)
        self.assertIn("success-card", html_text)

    def test_denied_expired_claimed_reasons_and_back_link(self) -> None:
        cases = [
            ("DENIED", "机主拒绝", "拒绝"),
            ("EXPIRED", "已过期", "过期"),
            ("CLAIMED", "已领取", "领取"),
        ]
        for status, reason, expected in cases:
            with self.subTest(status=status):
                html_text = portal.render_knock_status(
                    {"request_id": "knk_1", "status": status, "reason": reason},
                    csrf_token="csrf-k",
                )
                _assert_mobile_document(self, html_text)
                self.assertIn(reason, html_text)
                self.assertIn(expected, html_text)
                self.assertIn('href="/portal"', html_text)
                self.assertIn("返回登录页", html_text)
                self.assertNotIn('action="/portal/knock-claim"', html_text)
                self.assertNotIn('http-equiv="refresh"', html_text)


class PortalWorkspaceViewTests(unittest.TestCase):
    def _catalog(self) -> List[Dict[str, Any]]:
        return [
            {
                "resource_id": "res_green_1",
                "title": "公开潮汐表 <script>alert('g')</script>",
                "zone": "GREEN",
                "zone_label": "绿色区（自由区，可直接读取）",
                "access": "free",
                "category": "公开数据",
                "content": "RAW_GREEN_SECRET_SHOULD_NOT_RENDER",
            },
            {
                "resource_id": "res_amber_1",
                "title": "近岸赤潮监测数据",
                "zone": "AMBER",
                "zone_label": "黄色区（需机主审批）",
                "access": "approval_required",
                "category": "监测",
                "content": "RAW_AMBER_SECRET_SHOULD_NOT_RENDER",
                "allowed_purposes": [
                    "近岸赤潮联合研究",
                    "教学演练 <script>p</script>",
                ],
                "wiki": {
                    "wiki_version": 3,
                    "abstract": "该数据集包含 <script>alert('w')</script> 近岸站点。",
                    "topics": ["赤潮", "水质 <b>x</b>"],
                    "entities": ["叶绿素 a"],
                    "highlights": [
                        "覆盖 12 个站点",
                        "含 <img src=x onerror=alert(1)> 说明",
                    ],
                    "suggested_questions": ["赤潮高发期？"],
                    "content": "RAW_WIKI_SECRET_SHOULD_NOT_RENDER",
                },
            },
            {
                "resource_id": "res_amber_2",
                "title": "尚未发布摘要的资料",
                "zone": "AMBER",
                "access": "approval_required",
                "wiki": None,
            },
            {
                "resource_id": "res_red_pass_1",
                "title": "红色区通行模式资料",
                "zone": "RED",
                "zone_label": "红色区（通行模式）",
                "access": "passthrough",
                "wiki": {"abstract": "红色区 Wiki 摘要", "topics": ["航行"]},
            },
            {
                "resource_id": "res_red_manual_1",
                "title": "红色区人工审批资料",
                "zone": "RED",
                "zone_label": "红色区（机主人工审批模式）",
                "access": "approval_required",
                "wiki": {
                    "abstract": "红色区人工审批摘要",
                    "highlights": ["需逐项审批"],
                },
            },
        ]

    def test_workspace_sections_forms_navigation_and_escaping(self) -> None:
        html_text = portal.render_portal_workspace(
            user={
                "id": "bob",
                "display_name": "Bob <script>alert('u')</script>",
                "role": "member",
                "org": "合作课题组",
            },
            catalog_items=self._catalog(),
            csrf_token="csrf-ws",
            query="赤潮 <script>q</script>",
            message="已提交 <b>成功</b>",
            error="错误 <i>提示</i>",
            pending_requests_count=2,
        )
        _assert_mobile_document(self, html_text)
        # 顶部导航与身份 / 退出登录
        self.assertIn('href="/portal" class="active"', html_text)
        self.assertIn('href="/portal/requests"', html_text)
        self.assertIn("浏览资料与申请", html_text)
        self.assertIn("我的申请与原文", html_text)
        self.assertIn('action="/portal/logout"', html_text)
        self.assertIn("退出登录", html_text)
        self.assertIn(
            "Bob &lt;script&gt;alert(&#x27;u&#x27;)&lt;/script&gt;", html_text
        )
        self.assertIn("待审批申请 2 条", html_text)
        self.assertIn("你有 <strong>2</strong> 条待审批申请", html_text)
        # 搜索框
        self.assertIn(
            '<form class="search-form" method="get" action="/portal"', html_text
        )
        self.assertIn('value="赤潮 &lt;script&gt;q&lt;/script&gt;"', html_text)
        # 绿色区直读
        self.assertIn("绿色区（自由区，可直接读取）", html_text)
        self.assertIn('href="/portal/resource?id=res_green_1"', html_text)
        self.assertIn("直接读取正文", html_text)
        # 黄色区批量申请表单
        self.assertIn('action="/portal/request-access"', html_text)
        self.assertIn('name="csrf_token" value="csrf-ws"', html_text)
        self.assertIn('name="resource_id" value="res_amber_1"', html_text)
        self.assertIn('name="resource_id" value="res_amber_2"', html_text)
        self.assertIn('name="resource_id" value="res_red_manual_1"', html_text)
        self.assertNotIn('name="resource_id" value="res_green_1"', html_text)
        self.assertNotIn('name="resource_id" value="res_red_pass_1"', html_text)
        self.assertIn('name="purpose"', html_text)
        self.assertIn('name="question"', html_text)
        self.assertIn("提交所选文件的批量申请", html_text)
        self.assertIn("申请用途 purpose（必填）", html_text)
        # Wiki 摘要安全渲染与用途提示
        self.assertIn("Wiki 摘要", html_text)
        self.assertIn("覆盖 12 个站点", html_text)
        self.assertIn("赤潮高发期？", html_text)
        self.assertIn("叶绿素 a", html_text)
        self.assertIn("推荐 / 允许用途", html_text)
        self.assertIn("近岸赤潮联合研究", html_text)
        self.assertIn("机主尚未发布 Wiki 摘要", html_text)
        # 通行模式
        self.assertIn("通行模式", html_text)
        self.assertIn('href="/portal/resource?id=res_red_pass_1"', html_text)
        # 严格不输出原文 / 未转义脚本
        for secret in (
            "RAW_GREEN_SECRET_SHOULD_NOT_RENDER",
            "RAW_AMBER_SECRET_SHOULD_NOT_RENDER",
            "RAW_WIKI_SECRET_SHOULD_NOT_RENDER",
            "<script>alert",
            "<img src=x",
        ):
            self.assertNotIn(secret, html_text)
        self.assertIn("&lt;script&gt;alert(&#x27;w&#x27;)&lt;/script&gt;", html_text)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", html_text)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html_text)
        self.assertIn("已提交 &lt;b&gt;成功&lt;/b&gt;", html_text)
        self.assertIn("错误 &lt;i&gt;提示&lt;/i&gt;", html_text)

    def test_workspace_empty_catalog_and_no_query(self) -> None:
        html_text = portal.render_portal_workspace(
            user={"id": "carol"},
            catalog_items=[],
            csrf_token="csrf-empty",
        )
        _assert_mobile_document(self, html_text)
        self.assertIn("当前没有可直接读取的绿色区资料", html_text)
        self.assertIn("当前没有需要审批的黄色区或受限红色区资料", html_text)
        self.assertIn('action="/portal/request-access"', html_text)
        self.assertNotIn("当前搜索：", html_text)


class PortalResourceViewTests(unittest.TestCase):
    def test_render_resource_from_grant_escapes_content_and_shows_grant_meta(self) -> None:
        content = '<script>alert("xss")</script>\n第二行 & "引号"'
        html_text = portal.render_portal_resource(
            user={"id": "bob", "display_name": "Bob", "role": "member"},
            resource_data={
                "resource_id": "res_amber_1",
                "title": "赤潮 <b>数据</b>",
                "zone": "AMBER",
                "zone_label": "黄色区（需机主审批）",
                "grant_id": "gr_abc123",
                "expires_at": "2027-01-02T00:00:00+00:00",
                "unlimited": True,
                "mode": "original",
                "mode_label": "原文（仅机主显式批准）",
                "content": content,
            },
            csrf_token="csrf-res",
            from_grant=True,
        )
        _assert_mobile_document(self, html_text)
        self.assertIn("赤潮 &lt;b&gt;数据&lt;/b&gt;", html_text)
        self.assertIn("<pre", html_text)
        self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", html_text)
        self.assertIn("第二行 &amp; &quot;引号&quot;", html_text)
        self.assertNotIn("<script>alert", html_text)
        self.assertNotIn("<b>数据</b>", html_text)
        self.assertIn("gr_abc123", html_text)
        self.assertIn("2027-01-02T00:00:00+00:00", html_text)
        self.assertIn("不限次数", html_text)
        self.assertIn("授权读取", html_text)
        self.assertIn('href="/portal"', html_text)
        self.assertIn('href="/portal/requests"', html_text)
        self.assertIn("返回工作台", html_text)
        self.assertIn("返回我的申请", html_text)

    def test_render_resource_direct_read_without_grant_meta(self) -> None:
        html_text = portal.render_portal_resource(
            user={"id": "bob"},
            resource_data={
                "resource_id": "res_green_1",
                "title": "公开潮汐表",
                "zone": "GREEN",
                "content": "08:00 高潮 2.3m",
            },
            csrf_token="csrf-res2",
            from_grant=False,
        )
        _assert_mobile_document(self, html_text)
        self.assertIn("08:00 高潮 2.3m", html_text)
        self.assertIn("直接读取", html_text)
        self.assertNotIn("授权编号 grant_id", html_text)
        self.assertNotIn("不限次数", html_text)


class PortalRequestsViewTests(unittest.TestCase):
    def test_requests_statuses_redeem_and_revoked_expired(self) -> None:
        requests_list = [
            {
                "request_id": "req_pending_1",
                "status": "PENDING",
                "purpose": "近岸赤潮 <script>alert('p')</script>",
                "question": "何时可以拿到？",
                "created_at": _utc_iso_offset(-1),
                "expires_at": _utc_iso_offset(23),
                "items": [
                    {
                        "resource_id": "res_amber_1",
                        "resource_title": "赤潮数据 <b>x</b>",
                        "zone": "AMBER",
                        "status": "PENDING",
                        "decision_note": "",
                    }
                ],
            },
            {
                "request_id": "req_decided_1",
                "status": "PARTIAL",
                "purpose": "联合研究",
                "decision_note": "仅批准部分 <script>note</script>",
                "items": [
                    {
                        "resource_id": "res_a",
                        "resource_title": "已批准资源",
                        "zone": "AMBER",
                        "status": "APPROVED",
                        "grant_id": "gr_active_1",
                        "grant_status": "ACTIVE",
                        "grant_expires_at": "2027-01-02T00:00:00+00:00",
                        "decision_note": "可用于本次课题",
                    },
                    {
                        "resource_id": "res_b",
                        "resource_title": "已吊销资源",
                        "zone": "AMBER",
                        "status": "APPROVED",
                        "grant_id": "gr_revoked_1",
                        "grant_status": "REVOKED",
                    },
                    {
                        "resource_id": "res_c",
                        "resource_title": "已过期资源",
                        "zone": "RED",
                        "status": "APPROVED",
                        "grant_id": "gr_expired_1",
                        "grant_status": "EXPIRED",
                    },
                    {
                        "resource_id": "res_d",
                        "resource_title": "已拒绝资源",
                        "zone": "AMBER",
                        "status": "DENIED",
                        "decision_note": "范围过大",
                    },
                    {
                        "resource_id": "res_e",
                        "resource_title": "已失效资源",
                        "zone": "AMBER",
                        "status": "STALE",
                    },
                    {
                        "resource_id": "res_f",
                        "resource_title": "条目过期",
                        "zone": "AMBER",
                        "status": "EXPIRED",
                    },
                ],
            },
        ]
        grants_list = [
            {
                "id": "gr_active_1",
                "resource_id": "res_a",
                "resource_title": "已批准资源",
                "zone": "AMBER",
                "status": "ACTIVE",
                "expires_at": "2027-01-02T00:00:00+00:00",
                "uses_left": -1,
                "unlimited": True,
            },
            {
                "grant_id": "gr_revoked_1",
                "resource_id": "res_b",
                "resource_title": "已吊销资源 <script>g</script>",
                "zone": "AMBER",
                "status": "REVOKED",
                "uses_left": 0,
                "revoke_reason": "合作结束",
            },
            {
                "id": "gr_expired_1",
                "resource_id": "res_c",
                "resource_title": "已过期资源",
                "zone": "RED",
                "status": "EXPIRED",
                "uses_left": 0,
            },
        ]
        html_text = portal.render_portal_requests(
            user={"id": "bob", "display_name": "Bob", "role": "member"},
            requests_list=requests_list,
            grants_list=grants_list,
            csrf_token="csrf-req",
            message="已刷新 <i>状态</i>",
            error="出错了 <b>!</b>",
        )
        _assert_mobile_document(self, html_text)
        self.assertIn("我的申请与原文", html_text)
        self.assertIn("刷新申请状态", html_text)
        self.assertIn("req_pending_1", html_text)
        self.assertIn("req_decided_1", html_text)
        self.assertIn("PENDING · 待审批", html_text)
        self.assertIn("APPROVED · 已批准", html_text)
        self.assertIn("DENIED · 已拒绝", html_text)
        self.assertIn("STALE · 已失效", html_text)
        self.assertIn("EXPIRED · 已过期", html_text)
        self.assertIn("仅批准部分 &lt;script&gt;note&lt;/script&gt;", html_text)
        self.assertIn("机主备注", html_text)
        # 有效授权 -> 大按钮兑换表单
        self.assertIn('action="/portal/redeem"', html_text)
        self.assertIn('name="grant_id" value="gr_active_1"', html_text)
        self.assertIn("读取已批准原文", html_text)
        self.assertNotIn('name="grant_id" value="gr_revoked_1"', html_text)
        self.assertNotIn('name="grant_id" value="gr_expired_1"', html_text)
        # 吊销 / 过期明确标红提示
        self.assertIn("授权已被机主吊销，无法读取", html_text)
        self.assertIn("授权已过期，无法读取", html_text)
        self.assertIn("REVOKED · 已吊销", html_text)
        # 授权简表
        self.assertIn("我名下的授权清单", html_text)
        self.assertIn("gr_revoked_1", html_text)
        self.assertIn("不限次数", html_text)
        self.assertIn("合作结束", html_text)
        # XSS 防护
        for raw in (
            "<script>alert",
            "<script>note",
            "<script>g",
            "<b>x</b>",
            "<i>状态</i>",
            "<b>!</b>",
        ):
            self.assertNotIn(raw, html_text)
        self.assertIn(
            "近岸赤潮 &lt;script&gt;alert(&#x27;p&#x27;)&lt;/script&gt;", html_text
        )
        self.assertIn("已吊销资源 &lt;script&gt;g&lt;/script&gt;", html_text)
        self.assertIn("已刷新 &lt;i&gt;状态&lt;/i&gt;", html_text)
        self.assertIn("出错了 &lt;b&gt;!&lt;/b&gt;", html_text)

    def test_requests_empty_lists(self) -> None:
        html_text = portal.render_portal_requests(
            user={"id": "newbie"},
            requests_list=[],
            grants_list=[],
            csrf_token="csrf-empty",
        )
        _assert_mobile_document(self, html_text)
        self.assertIn("你还没有发起过批量申请", html_text)
        self.assertIn("我名下暂无授权记录", html_text)
        self.assertNotIn('action="/portal/redeem"', html_text)


class PortalErrorViewTests(unittest.TestCase):
    def test_render_portal_error_escapes_and_restricts_back_href(self) -> None:
        html_text = portal.render_portal_error(
            404, "NOT_FOUND", '未找到 <script>alert("e")</script> & 资源'
        )
        _assert_mobile_document(self, html_text)
        self.assertIn("HTTP 404 · NOT_FOUND", html_text)
        self.assertIn("&lt;script&gt;alert(&quot;e&quot;)&lt;/script&gt;", html_text)
        self.assertNotIn("<script>alert", html_text)
        self.assertIn('href="/portal"', html_text)
        self.assertIn("返回协作门户", html_text)

        custom = portal.render_portal_error(
            403, "FORBIDDEN", "无权限 <b>访问</b>", back_href="/portal/requests"
        )
        self.assertIn("HTTP 403 · FORBIDDEN", custom)
        self.assertIn('href="/portal/requests"', custom)
        self.assertIn("无权限 &lt;b&gt;访问&lt;/b&gt;", custom)

        for bad_back in (
            "javascript:alert(1)",
            "https://evil.example/x",
            "//evil.example",
            "/portal\n",
            "",
        ):
            with self.subTest(bad_back=bad_back):
                safe_html = portal.render_portal_error(
                    400, "BAD_REQUEST", "参数非法", back_href=bad_back
                )
                self.assertIn('href="/portal"', safe_html)
                self.assertNotIn("evil.example", safe_html)
                self.assertNotIn("javascript:", safe_html)


# ---------------------------------------------------------------- stdio 代理


class StdioProxyTests(RemoteClientTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.state, self.base_url = self.start_gateway()
        self.client = RemoteClearLinkClient(self.base_url, SENSITIVE_TOKEN)

    def _run_proxy(
        self, client: Any, items: List[Any]
    ) -> Tuple[int, List[Dict[str, Any]], str, str]:
        lines: List[str] = []
        for item in items:
            if isinstance(item, str):
                lines.append(item)
            else:
                lines.append(json.dumps(item, ensure_ascii=False))
        stdin = io.StringIO("\n".join(lines) + ("\n" if lines else ""))
        stdout = io.StringIO()
        stderr = io.StringIO()
        rc = run_remote_mcp_stdio(client, stdin=stdin, stdout=stdout, stderr=stderr)
        raw_out = stdout.getvalue()
        parsed = [json.loads(line) for line in raw_out.splitlines() if line.strip()]
        return rc, parsed, raw_out, stderr.getvalue()

    def test_proxy_forwards_requests_and_suppresses_notification(self) -> None:
        messages = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}},
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "clearlink_whoami", "arguments": {}},
            },
            "{this is not json",
            "",
        ]
        rc, responses, raw_out, stderr_text = self._run_proxy(self.client, messages)
        self.assertEqual(rc, 0)
        self.assertEqual(stderr_text, "")
        self.assertEqual([r.get("id") for r in responses], [1, 2, 3, None])
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "clearlink-remote")
        self.assertEqual(
            [t["name"] for t in responses[1]["result"]["tools"]],
            ["clearlink_whoami", "clearlink_search_catalog"],
        )
        payload = json.loads(responses[2]["result"]["content"][0]["text"])
        self.assertEqual(payload["tool"], "clearlink_whoami")
        self.assertEqual(payload["user"], "bob")
        self.assertEqual(responses[3]["error"]["code"], -32700)
        self.assertEqual(responses[3]["error"]["message"], "Parse error")
        self.assertNotIn(SENSITIVE_TOKEN, raw_out)
        self.assertNotIn(SENSITIVE_TOKEN, stderr_text)
        # 通知没有产生 stdout 行（输出 4 行 = initialize / tools/list / tools/call / parse error）
        self.assertEqual(len(responses), 4)

        mcp_paths = [r for r in self.state.requests if r["path"] == "/mcp"]
        self.assertEqual(len(mcp_paths), 4, "合法 JSON 消息（含通知）应转发，非法 JSON 不应转发")
        forwarded = [json.loads(r["body"]) for r in mcp_paths]
        self.assertEqual(
            [m.get("method") for m in forwarded],
            ["initialize", "notifications/initialized", "tools/list", "tools/call"],
        )
        for req in mcp_paths:
            self.assertEqual(req["headers"].get("authorization"), f"Bearer {SENSITIVE_TOKEN}")

    def test_proxy_invalid_structure_returns_standard_jsonrpc_errors(self) -> None:
        messages = [
            [],
            "123",
            {"jsonrpc": "2.0", "id": 9},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 10, "method": "ping"},
        ]
        rc, responses, raw_out, _stderr = self._run_proxy(self.client, messages)
        self.assertEqual(rc, 0)
        # [] / "123" / 无 method 请求 / ping 各 1 行；无 id 通知不回写
        self.assertEqual(len(responses), 4)
        self.assertEqual(responses[0]["id"], None)
        self.assertEqual(responses[0]["error"]["code"], -32600)
        self.assertEqual(responses[1]["id"], None)
        self.assertEqual(responses[1]["error"]["code"], -32600)
        self.assertEqual(responses[2]["id"], 9)
        self.assertEqual(responses[2]["error"]["code"], -32600)
        self.assertEqual(responses[3]["id"], 10)
        self.assertEqual(responses[3]["result"], {})
        self.assertNotIn(SENSITIVE_TOKEN, raw_out)
        mcp_paths = [r for r in self.state.requests if r["path"] == "/mcp"]
        # 仅合法 ping 与无 id 通知被转发（后者是合法 notification 结构）
        self.assertEqual(len(mcp_paths), 2)

    def test_proxy_auth_failure_returns_32001_without_leaking_token(self) -> None:
        wrong = "cltok_wrong_token_that_must_not_leak_987654"
        bad_client = RemoteClearLinkClient(self.base_url, wrong)
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ]
        rc, responses, raw_out, stderr_text = self._run_proxy(bad_client, messages)
        self.assertEqual(rc, 0)
        self.assertEqual([r.get("id") for r in responses], [1, 2])
        for response in responses:
            self.assertEqual(response["error"]["code"], -32001)
            self.assertNotIn(wrong, response["error"]["message"])
            self.assertNotIn(SENSITIVE_TOKEN, response["error"]["message"])
        self.assertNotIn(wrong, raw_out)
        self.assertNotIn(wrong, stderr_text)
        self.assertIn("401", " ".join(r["error"]["message"] for r in responses))
        # 通知失败也不向 stdout 写响应，但仍安全记录到 stderr
        self.assertIn("notifications/initialized", stderr_text)

        # 网关错误体恶意回显 Token 时也必须在 JSON-RPC 错误中脱敏
        self.state.mode = "401_echo"
        try:
            rc2, responses2, raw_out2, stderr2 = self._run_proxy(
                self.client, [{"jsonrpc": "2.0", "id": 7, "method": "ping"}]
            )
        finally:
            self.state.mode = "ok"
        self.assertEqual(rc2, 0)
        self.assertEqual(responses2[0]["error"]["code"], -32001)
        self.assertNotIn(SENSITIVE_TOKEN, raw_out2)
        self.assertNotIn(SENSITIVE_TOKEN, stderr2)

    def test_proxy_network_failure_returns_32002_and_continues(self) -> None:
        dead_url = self.closed_port_url()
        dead_client = RemoteClearLinkClient(dead_url, SENSITIVE_TOKEN, timeout=0.5)
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ]
        rc, responses, raw_out, stderr_text = self._run_proxy(dead_client, messages)
        self.assertEqual(rc, 0)
        self.assertEqual([r.get("id") for r in responses], [1, 2])
        for response in responses:
            self.assertEqual(response["error"]["code"], -32002)
            self.assertNotIn(SENSITIVE_TOKEN, response["error"]["message"])
        self.assertNotIn(SENSITIVE_TOKEN, raw_out)
        self.assertNotIn(SENSITIVE_TOKEN, stderr_text)
        # 两条都尝试转发，说明一次失败后循环继续
        self.assertEqual(stderr_text.count("转发失败"), 2)

    def test_proxy_maps_429_5xx_redirect_and_protocol_errors_to_32002(self) -> None:
        cases = ["429", "500", "redirect", "html"]
        try:
            for mode in cases:
                with self.subTest(mode=mode):
                    self.state.mode = mode
                    self.state.redirect_url = "http://127.0.0.1:1/steal"
                    rc, responses, raw_out, stderr_text = self._run_proxy(
                        self.client, [{"jsonrpc": "2.0", "id": 5, "method": "ping"}]
                    )
                    self.assertEqual(rc, 0)
                    self.assertEqual(len(responses), 1)
                    self.assertEqual(responses[0]["id"], 5)
                    self.assertEqual(responses[0]["error"]["code"], -32002)
                    self.assertNotIn(SENSITIVE_TOKEN, raw_out)
                    self.assertNotIn(SENSITIVE_TOKEN, stderr_text)
                    self.assertNotIn("<html>", raw_out)
        finally:
            self.state.mode = "ok"
            self.state.redirect_url = ""

    def test_proxy_ignores_gateway_200_for_notification(self) -> None:
        self.state.notification_200 = True
        try:
            rc, responses, raw_out, stderr_text = self._run_proxy(
                self.client,
                [
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                ],
            )
        finally:
            self.state.notification_200 = False
        self.assertEqual(rc, 0)
        self.assertEqual(stderr_text, "")
        self.assertEqual([r.get("id") for r in responses], [2])
        self.assertEqual(responses[0]["result"], {})
        # 通知确实被转发到了网关（虽然后者误回 200）
        self.assertEqual(
            [json.loads(r["body"]).get("method") for r in self.state.requests if r["path"] == "/mcp"],
            ["notifications/initialized", "ping"],
        )

    def test_proxy_empty_input_and_eof_returns_zero(self) -> None:
        rc, responses, raw_out, stderr_text = self._run_proxy(self.client, [])
        self.assertEqual(rc, 0)
        self.assertEqual(responses, [])
        self.assertEqual(raw_out, "")
        self.assertEqual(stderr_text, "")

        # 非法 JSON 之后仍继续读取后续请求
        rc2, responses2, _raw, _stderr = self._run_proxy(
            self.client, ["not-json", {"jsonrpc": "2.0", "id": 3, "method": "ping"}]
        )
        self.assertEqual(rc2, 0)
        self.assertEqual(responses2[0]["error"]["code"], -32700)
        self.assertEqual(responses2[1]["id"], 3)
        self.assertEqual(responses2[1]["result"], {})


# ---------------------------------------------------------------- 配置与隧道


class RemoteConfigAndHintsTests(RemoteClientTestBase):
    PROFILE_TOKEN = "cltok_config_profile_secret_never_in_config_0123456789"

    def setUp(self) -> None:
        super().setUp()
        self.profile_path = save_profile(
            "bob-remote",
            {
                "url": "http://127.0.0.1:8790",
                "token": self.PROFILE_TOKEN,
                "token_id": "tok_cfg",
                "user": {"id": "bob", "display_name": "Bob"},
                "saved_at": _utc_iso_offset(-1),
            },
            home=self.home,
        )

    def test_opencode_and_workbuddy_configs_never_contain_token(self) -> None:
        script = RUN_MCP_SCRIPT
        expected_script = str(script.resolve())
        expected_home = str(self.home.resolve())

        oc = build_opencode_remote_config(
            "bob-remote",
            script_path=script,
            home=self.home,
            python_executable="python",
        )
        self.assertEqual(oc["$schema"], "https://opencode.ai/config.json")
        entry = oc["mcp"]["clearlink"]
        self.assertEqual(entry["type"], "local")
        self.assertEqual(
            entry["command"], ["python", expected_script, "--profile", "bob-remote"]
        )
        self.assertTrue(entry["enabled"])
        self.assertEqual(entry["environment"], {"CLEARLINK_HOME": expected_home})
        oc_dump = json.dumps(oc, ensure_ascii=False)
        self.assertNotIn(self.PROFILE_TOKEN, oc_dump)
        self.assertNotIn("cltok_", oc_dump)
        self.assertNotIn("token", oc_dump.lower())

        # 默认脚本路径指向仓库 scripts/run_mcp.py
        oc_default = build_opencode_remote_config(
            "bob-remote", home=self.home, python_executable="python"
        )
        self.assertEqual(
            oc_default["mcp"]["clearlink"]["command"],
            ["python", expected_script, "--profile", "bob-remote"],
        )

        wb = build_workbuddy_remote_config(
            "bob-remote",
            script_path=script,
            home=self.home,
            python_executable=r"D:\Python\python.exe",
        )
        wb_entry = wb["mcpServers"]["clearlink"]
        self.assertEqual(wb_entry["command"], r"D:\Python\python.exe")
        self.assertEqual(wb_entry["args"], [expected_script, "--profile", "bob-remote"])
        self.assertEqual(wb_entry["env"], {"CLEARLINK_HOME": expected_home})
        self.assertEqual(wb_entry["cwd"], str(ROOT.resolve()))
        wb_dump = json.dumps(wb, ensure_ascii=False)
        self.assertNotIn(self.PROFILE_TOKEN, wb_dump)
        self.assertNotIn("cltok_", wb_dump)

        # 自定义服务名与校验
        custom = build_workbuddy_remote_config(
            "bob-remote",
            script_path=script,
            home=self.home,
            python_executable="python",
            server_name="clearlink-remote",
        )
        self.assertIn("clearlink-remote", custom["mcpServers"])
        with self.assertRaises(ValidationError):
            build_opencode_remote_config("bob-remote", home=self.home, server_name="bad name")

    def test_config_by_explicit_token_file_path(self) -> None:
        script = str(RUN_MCP_SCRIPT.resolve())
        expected_path = str(self.profile_path.resolve())

        oc = build_opencode_remote_config(
            self.profile_path,
            script_path=RUN_MCP_SCRIPT,
            home=self.home,
            python_executable="python",
        )
        self.assertEqual(
            oc["mcp"]["clearlink"]["command"],
            ["python", script, "--token-file", expected_path],
        )
        self.assertNotIn(self.PROFILE_TOKEN, json.dumps(oc, ensure_ascii=False))

        wb = build_workbuddy_remote_config(
            str(self.profile_path),
            script_path=RUN_MCP_SCRIPT,
            home=self.home,
            python_executable="python",
        )
        self.assertEqual(
            wb["mcpServers"]["clearlink"]["args"],
            [script, "--token-file", expected_path],
        )
        self.assertNotIn(self.PROFILE_TOKEN, json.dumps(wb, ensure_ascii=False))

        with self.assertRaises(NotFoundError):
            build_opencode_remote_config("missing-profile", home=self.home)
        with self.assertRaises(NotFoundError):
            build_workbuddy_remote_config(self.tmpdir / "missing.json", home=self.home)

    def test_detect_network_hints_with_tools_and_lan(self) -> None:
        fake_which = lambda name: {
            "cloudflared": r"C:\Tools\cloudflared.exe",
            "tailscale": None,
        }.get(name)
        with mock.patch.object(
            remote_client,
            "_detect_lan_ipv4_addresses",
            return_value=["192.168.1.23", "10.0.0.8"],
        ), mock.patch.object(remote_client.shutil, "which", side_effect=fake_which):
            info = detect_network_hints(8790)

        self.assertEqual(info["port"], 8790)
        self.assertEqual(info["local_url"], "http://127.0.0.1:8790")
        self.assertEqual(info["lan_ipv4"], ["192.168.1.23", "10.0.0.8"])
        self.assertEqual(
            info["lan_urls"],
            ["http://192.168.1.23:8790", "http://10.0.0.8:8790"],
        )
        self.assertTrue(info["cloudflared"]["available"])
        self.assertEqual(info["cloudflared"]["path"], r"C:\Tools\cloudflared.exe")
        self.assertEqual(
            info["cloudflared"]["command"], "cloudflared tunnel --url http://127.0.0.1:8790"
        )
        self.assertFalse(info["tailscale"]["available"])
        self.assertIsNone(info["tailscale"]["path"])
        self.assertEqual(
            info["tailscale"]["command"], "tailscale serve --bg http://127.0.0.1:8790"
        )
        hints = "\n".join(info["hints"])
        self.assertIn("192.168.1.23:8790", hints)
        self.assertIn("--allow-insecure-http", hints)
        self.assertIn("https://xxx.trycloudflare.com", hints)
        self.assertIn("未检测到 tailscale", hints)

        with mock.patch.object(
            remote_client, "_detect_lan_ipv4_addresses", return_value=[]
        ), mock.patch.object(
            remote_client.shutil, "which", side_effect=lambda name: r"C:\Tools\tailscale.exe"
        ):
            info2 = detect_network_hints(9001)
        self.assertEqual(info2["local_url"], "http://127.0.0.1:9001")
        self.assertEqual(info2["lan_urls"], [])
        self.assertEqual(
            info2["cloudflared"]["command"], "cloudflared tunnel --url http://127.0.0.1:9001"
        )
        self.assertEqual(
            info2["tailscale"]["command"], "tailscale serve --bg http://127.0.0.1:9001"
        )
        self.assertTrue(info2["cloudflared"]["available"])
        self.assertTrue(info2["tailscale"]["available"])
        hints2 = "\n".join(info2["hints"])
        self.assertIn("未探测到本机私有局域网 IPv4", hints2)
        self.assertIn("0.0.0.0:9001", hints2)
        self.assertIn("检测到 tailscale", hints2)

    def test_detect_network_hints_without_tools(self) -> None:
        with mock.patch.object(
            remote_client, "_detect_lan_ipv4_addresses", return_value=[]
        ), mock.patch.object(remote_client.shutil, "which", return_value=None):
            info = detect_network_hints()
        self.assertEqual(info["port"], 8790)
        self.assertFalse(info["cloudflared"]["available"])
        self.assertFalse(info["tailscale"]["available"])
        self.assertIsNone(info["cloudflared"]["path"])
        self.assertEqual(
            info["cloudflared"]["command"], "cloudflared tunnel --url http://127.0.0.1:8790"
        )
        hints = "\n".join(info["hints"])
        self.assertIn("未检测到 cloudflared", hints)
        self.assertIn("未检测到 tailscale", hints)

    def test_detect_network_hints_port_validation_and_real_environment(self) -> None:
        for bad_port in (0, 65536, -1, True, "abc", None, 8790.5):
            with self.subTest(bad_port=bad_port):
                with self.assertRaises(ValidationError):
                    detect_network_hints(bad_port)  # type: ignore[arg-type]

        # 真实环境探测必须安全返回（不抛异常；不访问外网）
        info = detect_network_hints(8790)
        self.assertEqual(info["port"], 8790)
        self.assertEqual(info["local_url"], "http://127.0.0.1:8790")
        self.assertIsInstance(info["lan_ipv4"], list)
        self.assertIsInstance(info["lan_urls"], list)
        self.assertIsInstance(info["hints"], list)
        self.assertGreaterEqual(len(info["hints"]), 3)
        self.assertIsInstance(info["cloudflared"]["available"], bool)
        self.assertIsInstance(info["tailscale"]["available"], bool)
        for raw_ip in info["lan_ipv4"]:
            ip = ipaddress.ip_address(raw_ip)
            self.assertEqual(ip.version, 4)
            self.assertFalse(ip.is_loopback)
            self.assertTrue(ip.is_private)
        for url in info["lan_urls"]:
            self.assertTrue(url.startswith("http://"))
            self.assertTrue(url.endswith(":8790"))


if __name__ == "__main__":
    unittest.main()
