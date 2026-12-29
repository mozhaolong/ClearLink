"""远程网关访客协作门户与双向敲门 JSON API 集成测试（零第三方依赖）。

覆盖：
- JSON 敲门 API：`/pair/request` 创建申请、`/pair/status` 查询/领取、二次领取不重复发 Token、
  错误凭证 401、配对限流 429；
- `GET /` 303 跳转 `/portal`；
- `/portal` 主动敲门完整生命周期（提交 → 等待 → 机主批准 → 领取会话 → 浏览绿区/黄区 Wiki →
  批量申请 → 机主部分批准 → 凭 grant 兑换原文 → 吊销 grant 拒绝 → 吊销 Token 会话失效）；
- `/portal` 配对码加入路径（完整 `clearlink-invite://` 邀请链接与纯 `clpair_...` 配对码，
  以及重放/格式非法拒绝）；
- 安全校验：CSRF 缺失/错误 403、跨站 Origin/Referer 403、`Origin: null` 放行、
  反向代理 `X-Forwarded-Proto: https` 下 Cookie 带 `Secure`、审计链有效且无明文凭据泄漏。
"""

import _bootstrap  # noqa: F401

import html
import http.client
import json
import re
import tempfile
import threading
import unittest
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from clearlink import portal
from clearlink.gateway import make_gateway_server
from clearlink.remote_auth import RemoteAuthStore
from clearlink.seed import seed_demo
from clearlink.service import ClearLinkService
from clearlink.store import Store

RAW_SENSITIVE_VALUES = [
    "zhangwei@example.com",
    "13800138000",
    "11010519491231002X",
    "6222020200112233446",
    "sk-demo-1234567890abcdef",
    "lina@vendor-example.com",
    "13900139000",
    "13700137000",
    "zhaomin@example.com",
    "8.5 折",
    "违约金底线 15 万元",
    "服务器采购 12 万元",
    "80 万元/年",
    "2.4 亿元",
    "深蓝智能科技有限公司",
]


class FakeClock:
    """可控 UTC 时钟。"""

    def __init__(self, start: Optional[datetime] = None) -> None:
        self.now = start or datetime(2026, 12, 23, 8, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now = self.now + timedelta(seconds=seconds)


class _Resp:
    """HTTP 响应封装：保留多条 Set-Cookie 头以便测试 Cookie 属性。"""

    def __init__(
        self,
        status: int,
        headers: Sequence[Tuple[str, str]],
        text: str,
        reason: str = "",
    ) -> None:
        self.status = int(status)
        self.reason = reason
        self.headers: Dict[str, str] = {}
        self.set_cookies: List[str] = []
        for key, value in headers:
            lower = str(key).lower()
            if lower == "set-cookie":
                self.set_cookies.append(str(value))
            else:
                self.headers[lower] = str(value)
        self.text = text

    def json(self) -> Any:
        return json.loads(self.text)


class _HttpClient:
    """基于 http.client 的测试客户端：不自动跟随重定向，手动维护 Cookie Jar。"""

    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = int(port)
        self.jar: Dict[str, str] = {}

    @staticmethod
    def _apply_set_cookie(jar: Dict[str, str], header: str) -> None:
        parts = [part.strip() for part in header.split(";")]
        if not parts:
            return
        name, sep, value = parts[0].partition("=")
        name = name.strip()
        if not sep or not name:
            return
        attrs: Dict[str, str] = {}
        for part in parts[1:]:
            key, _, attr_value = part.partition("=")
            attrs[key.strip().lower()] = attr_value.strip()
        if value == "" or attrs.get("max-age") == "0":
            jar.pop(name, None)
        else:
            jar[name] = value

    def request(
        self,
        method: str,
        path: str,
        *,
        form: Optional[Sequence[Tuple[str, str]]] = None,
        json_body: Any = None,
        raw_body: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
        send_cookies: bool = True,
        update_cookies: bool = True,
        timeout: float = 15.0,
    ) -> _Resp:
        request_headers: Dict[str, str] = dict(headers or {})
        lower_names = {key.lower() for key in request_headers}
        data: Optional[bytes]
        if form is not None:
            data = urllib.parse.urlencode(list(form), doseq=True).encode("utf-8")
            if "content-type" not in lower_names:
                request_headers["Content-Type"] = (
                    "application/x-www-form-urlencoded"
                )
        elif json_body is not None:
            data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            if "content-type" not in lower_names:
                request_headers["Content-Type"] = "application/json; charset=utf-8"
        elif raw_body is not None:
            data = raw_body
        else:
            data = None
        if send_cookies and self.jar and "cookie" not in lower_names:
            request_headers["Cookie"] = "; ".join(
                f"{key}={value}" for key, value in self.jar.items()
            )
        conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        try:
            conn.request(method.upper(), path, body=data, headers=request_headers)
            raw_resp = conn.getresponse()
            raw_bytes = raw_resp.read()
            text = raw_bytes.decode("utf-8", errors="replace")
            resp = _Resp(
                raw_resp.status,
                raw_resp.getheaders(),
                text,
                reason=str(raw_resp.reason or ""),
            )
        finally:
            conn.close()
        if update_cookies:
            for set_cookie in resp.set_cookies:
                self._apply_set_cookie(self.jar, set_cookie)
        return resp


class PortalGatewayTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_portal_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.db_path = self.tmpdir / "clearlink.db"
        self.store = Store(self.db_path)
        self.addCleanup(self.store.close)
        self.clock = FakeClock()
        seed_demo(self.store, now=self.clock.now)
        self.auth = RemoteAuthStore(self.store, clock=self.clock)
        # 主测试服务不限流，便于长流程多次提交；限流用独立服务单独验证
        self.server = make_gateway_server(
            "127.0.0.1",
            0,
            db_path=self.db_path,
            clock=self.clock,
            pair_rate_limit=0,
            access_log=False,
        )
        self.port = int(self.server.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self.thread.start()
        self.addCleanup(self._stop_server, self.server, self.thread)

    @staticmethod
    def _stop_server(server: Any, thread: threading.Thread) -> None:
        try:
            server.shutdown()
        finally:
            server.server_close()
            thread.join(timeout=5)

    # ------------------------------------------------------------ 测试辅助

    def _new_client(self) -> _HttpClient:
        return _HttpClient("127.0.0.1", self.port)

    def _start_extra_server(
        self,
        *,
        pair_rate_limit: int,
        status_rate_limit: Optional[int] = None,
        auth_failure_limit: Optional[int] = None,
    ) -> Tuple[_HttpClient, int]:
        kwargs: Dict[str, Any] = {
            "db_path": self.db_path,
            "clock": self.clock,
            "pair_rate_limit": pair_rate_limit,
            "access_log": False,
        }
        if status_rate_limit is not None:
            kwargs["status_rate_limit"] = status_rate_limit
        if auth_failure_limit is not None:
            kwargs["auth_failure_limit"] = auth_failure_limit
        server = make_gateway_server("127.0.0.1", 0, **kwargs)
        port = int(server.server_address[1])
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        thread.start()
        self.addCleanup(self._stop_server, server, thread)
        return _HttpClient("127.0.0.1", port), port

    def _assert_html_security_headers(self, resp: _Resp) -> None:
        self.assertIn("text/html", resp.headers.get("content-type", "").lower())
        self.assertIn("charset=utf-8", resp.headers.get("content-type", "").lower())
        self.assertEqual(
            resp.headers.get("content-security-policy"), portal.PORTAL_CSP
        )
        self.assertEqual(resp.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(resp.headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(resp.headers.get("cache-control"), "no-store")

    def _assert_no_raw_sensitive(self, text: str, *, msg: str = "") -> None:
        for sensitive in RAW_SENSITIVE_VALUES:
            self.assertNotIn(sensitive, text, msg=f"页面泄漏原文敏感值: {sensitive} {msg}")

    @staticmethod
    def _cookie_header(resp: _Resp, name: str) -> Optional[str]:
        prefix = name + "="
        for header in resp.set_cookies:
            first = header.split(";", 1)[0].strip()
            if first.startswith(prefix):
                return header
        return None

    @staticmethod
    def _csrf_from_html(text: str) -> str:
        match = re.search(
            r'name="csrf_token"\s+value="([^"]+)"', text or ""
        )
        if not match:
            return ""
        return html.unescape(match.group(1))

    def _bootstrap_csrf(
        self, client: _HttpClient, *, headers: Optional[Dict[str, str]] = None
    ) -> Tuple[_Resp, str]:
        resp = client.request("GET", "/portal", headers=headers)
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        csrf = client.jar.get("clearlink_portal_csrf", "")
        self.assertTrue(csrf, "GET /portal 未下发 clearlink_portal_csrf Cookie")
        self.assertEqual(self._csrf_from_html(resp.text), csrf)
        return resp, csrf

    def _post_form(
        self,
        client: _HttpClient,
        path: str,
        fields: Optional[Dict[str, Any]] = None,
        *,
        csrf: Optional[str] = None,
        include_csrf: bool = True,
        headers: Optional[Dict[str, str]] = None,
        update_cookies: bool = True,
    ) -> _Resp:
        pairs: List[Tuple[str, str]] = []
        if include_csrf:
            token = (
                csrf
                if csrf is not None
                else client.jar.get("clearlink_portal_csrf", "")
            )
            pairs.append(("csrf_token", token))
        for key, value in (fields or {}).items():
            if isinstance(value, (list, tuple)):
                for entry in value:
                    pairs.append((key, str(entry)))
            else:
                pairs.append((key, str(value)))
        return client.request(
            "POST",
            path,
            form=pairs,
            headers=headers,
            update_cookies=update_cookies,
        )

    # ------------------------------------------------------------ 用例 1：JSON 敲门 API

    def test_pair_json_api_request_status_claim_replay_and_rate_limit(self) -> None:
        client = self._new_client()

        # 1) 提交主动敲门申请
        resp = client.request(
            "POST",
            "/pair/request",
            json_body={
                "requester_name": "访客小李",
                "purpose": "跨网络联合研究赤潮遥感数据",
                "requested_user_id": "remote-lin",
                "org": "海洋科学学院",
                "label": "手机 Chrome",
            },
        )
        self.assertEqual(resp.status, 200, msg=resp.text)
        created = resp.json()
        request_id = created["request_id"]
        claim_secret = created["claim_secret"]
        self.assertTrue(str(request_id).startswith("join_"))
        self.assertTrue(str(claim_secret).startswith("clsec_"))
        self.assertEqual(created["status"], "PENDING")
        self.assertEqual(created["requester_name"], "访客小李")
        self.assertEqual(created["requested_user_id"], "remote-lin")
        self.assertEqual(created["org"], "海洋科学学院")
        self.assertTrue(created["expires_at"])

        # 2) claim=False 仅查询状态，不发放 Token
        resp = client.request(
            "POST",
            "/pair/status",
            json_body={
                "request_id": request_id,
                "claim_secret": claim_secret,
                "claim": False,
            },
        )
        self.assertEqual(resp.status, 200, msg=resp.text)
        pending_view = resp.json()
        self.assertEqual(pending_view["status"], "PENDING")
        self.assertNotIn("token", pending_view)
        self.assertNotIn("cltok_", resp.text)

        # 缺少凭证 -> 400
        resp = client.request(
            "POST", "/pair/status", json_body={"request_id": request_id}
        )
        self.assertEqual(resp.status, 400)
        self.assertEqual(resp.json()["error"]["code"], "VALIDATION_ERROR")

        # 3) 机主审批通过
        decided = self.auth.decide_join_request(
            "alice", request_id, "approve", note="同意加入协作"
        )
        self.assertEqual(decided["status"], "APPROVED")
        self.assertEqual(decided["approved_user_id"], "remote-lin")

        # 4) 访客领取 Token（claim 默认 True）
        resp = client.request(
            "POST",
            "/pair/status",
            json_body={
                "request_id": request_id,
                "claim_secret": claim_secret,
                "label": "手机客户端",
            },
        )
        self.assertEqual(resp.status, 200, msg=resp.text)
        claimed = resp.json()
        self.assertEqual(claimed["status"], "CLAIMED")
        token = claimed["token"]
        token_id = claimed["token_id"]
        self.assertTrue(str(token).startswith("cltok_"))
        self.assertEqual(claimed["user"]["id"], "remote-lin")
        self.assertEqual(claimed["user"]["role"], "member")

        # 5) 二次调用不重复发 Token
        resp2 = client.request(
            "POST",
            "/pair/status",
            json_body={"request_id": request_id, "claim_secret": claim_secret},
        )
        self.assertEqual(resp2.status, 200, msg=resp2.text)
        again = resp2.json()
        self.assertEqual(again["status"], "CLAIMED")
        self.assertNotIn("token", again)
        self.assertNotIn("cltok_", resp2.text)
        self.assertNotIn(claim_secret, resp2.text)
        tokens = self.auth.list_tokens(user_id="remote-lin", status="ACTIVE")
        self.assertEqual([row["id"] for row in tokens], [token_id])

        # 6) 错误 secret -> 401，且不回显明文 secret/token
        wrong_secret = "clsec_WRONG_SECRET_MARKER_123"
        resp3 = client.request(
            "POST",
            "/pair/status",
            json_body={"request_id": request_id, "claim_secret": wrong_secret},
        )
        self.assertEqual(resp3.status, 401)
        error_payload = resp3.json()
        self.assertEqual(error_payload["error"]["code"], "UNAUTHENTICATED")
        self.assertNotIn(wrong_secret, resp3.text)
        self.assertNotIn(claim_secret, resp3.text)
        self.assertNotIn(token, resp3.text)

        # 7) 配对写操作 IP 限流：同一 IP 超过配额返回 429
        extra_client, _extra_port = self._start_extra_server(pair_rate_limit=2)
        for index in range(2):
            allowed = extra_client.request(
                "POST",
                "/pair/request",
                json_body={
                    "requester_name": f"限流访客{index}",
                    "purpose": "验证配对请求限流策略",
                    "requested_user_id": f"rate-user-{index}",
                },
            )
            self.assertEqual(allowed.status, 200, msg=allowed.text)
        limited = extra_client.request(
            "POST",
            "/pair/request",
            json_body={
                "requester_name": "超限访客",
                "purpose": "第三次配对写操作应触发限流",
                "requested_user_id": "rate-user-over",
            },
        )
        self.assertEqual(limited.status, 429, msg=limited.text)
        self.assertEqual(limited.json()["error"]["code"], "RATE_LIMITED")
        self.assertEqual(limited.headers.get("retry-after"), "60")
        self.assertEqual(limited.headers.get("cache-control"), "no-store")
        self.assertEqual(limited.headers.get("x-content-type-options"), "nosniff")
        # 配对写操作配额耗尽时，状态轮询走独立 status_limiter 仍可正常返回
        status_after = extra_client.request(
            "POST",
            "/pair/status",
            json_body={"request_id": request_id, "claim_secret": claim_secret},
        )
        self.assertEqual(status_after.status, 200, msg=status_after.text)

    def test_status_limiter_independent_from_pair_quota(self) -> None:
        # 默认 status_rate_limit=60：2 秒轮询连续 12 次（约 24 秒等效）不自限流
        client, _port = self._start_extra_server(pair_rate_limit=2)
        created = client.request(
            "POST",
            "/pair/request",
            json_body={
                "requester_name": "轮询访客",
                "purpose": "验证状态轮询独立限流桶",
                "requested_user_id": "remote-poll",
            },
        )
        self.assertEqual(created.status, 200, msg=created.text)
        created_body = created.json()
        request_id = created_body["request_id"]
        claim_secret = created_body["claim_secret"]
        for index in range(12):
            polled = client.request(
                "POST",
                "/pair/status",
                json_body={
                    "request_id": request_id,
                    "claim_secret": claim_secret,
                    "claim": False,
                },
            )
            self.assertEqual(
                polled.status,
                200,
                msg=f"第 {index + 1} 次状态轮询不应限流: {polled.text}",
            )
            self.assertEqual(polled.json()["status"], "PENDING")
        # 12 次轮询未消耗 pair_limiter 配额：第二次写申请仍 200，第三次才 429
        second = client.request(
            "POST",
            "/pair/request",
            json_body={
                "requester_name": "轮询访客2",
                "purpose": "验证状态轮询未耗尽配对配额",
                "requested_user_id": "remote-poll-2",
            },
        )
        self.assertEqual(second.status, 200, msg=second.text)
        third = client.request(
            "POST",
            "/pair/request",
            json_body={
                "requester_name": "轮询访客3",
                "purpose": "第三次配对写操作应被限流",
                "requested_user_id": "remote-poll-3",
            },
        )
        self.assertEqual(third.status, 429, msg=third.text)

        # status_rate_limit 可配置：设为 2 时第 3 次轮询触发 429，但不影响写操作桶
        limited_client, _limited_port = self._start_extra_server(
            pair_rate_limit=10, status_rate_limit=2
        )
        created2 = limited_client.request(
            "POST",
            "/pair/request",
            json_body={
                "requester_name": "低配额轮询访客",
                "purpose": "验证可配置状态轮询限流",
                "requested_user_id": "remote-poll-low",
            },
        )
        self.assertEqual(created2.status, 200, msg=created2.text)
        body2 = created2.json()
        for _ in range(2):
            polled2 = limited_client.request(
                "POST",
                "/pair/status",
                json_body={
                    "request_id": body2["request_id"],
                    "claim_secret": body2["claim_secret"],
                    "claim": False,
                },
            )
            self.assertEqual(polled2.status, 200, msg=polled2.text)
        limited_status = limited_client.request(
            "POST",
            "/pair/status",
            json_body={
                "request_id": body2["request_id"],
                "claim_secret": body2["claim_secret"],
                "claim": False,
            },
        )
        self.assertEqual(limited_status.status, 429, msg=limited_status.text)
        self.assertEqual(limited_status.json()["error"]["code"], "RATE_LIMITED")
        # 状态桶耗尽后写操作桶仍有余量
        still_writable = limited_client.request(
            "POST",
            "/pair/request",
            json_body={
                "requester_name": "写操作不受影响",
                "purpose": "验证状态桶与写操作桶完全隔离",
                "requested_user_id": "remote-poll-low-2",
            },
        )
        self.assertEqual(still_writable.status, 200, msg=still_writable.text)

    def test_reverse_proxy_client_ip_buckets_and_invalid_header_fallback(self) -> None:
        # 回环反代下：默认规范 XFF 右向左解析优先于 CF-Connecting-IP，不同客户端独立计数
        client, _port = self._start_extra_server(pair_rate_limit=2)
        headers_a = {
            "CF-Connecting-IP": "198.51.100.10",
            "X-Forwarded-For": "203.0.113.10",
        }
        for index in range(2):
            resp = client.request(
                "POST",
                "/pair/request",
                headers=headers_a,
                json_body={
                    "requester_name": f"反代客户端A{index}",
                    "purpose": "验证反代客户端独立限流分桶",
                    "requested_user_id": f"remote-a-{index}",
                },
            )
            self.assertEqual(resp.status, 200, msg=resp.text)
        # 更换 CF 但保持同一 XFF：仍命中已打满的桶 -> 429（证明默认优先取 XFF 链）
        resp = client.request(
            "POST",
            "/pair/request",
            headers={
                "CF-Connecting-IP": "198.51.100.99",
                "X-Forwarded-For": "203.0.113.10",
            },
            json_body={
                "requester_name": "反代客户端A超限",
                "purpose": "验证规范 XFF 优先级",
                "requested_user_id": "remote-a-over",
            },
        )
        self.assertEqual(resp.status, 429, msg=resp.text)
        # 客户端 B 使用不同 XFF（即使 CF 与 A 相同）：独立计数仍可 200
        resp_b = client.request(
            "POST",
            "/pair/request",
            headers={
                "CF-Connecting-IP": "198.51.100.10",
                "X-Forwarded-For": "203.0.113.20",
            },
            json_body={
                "requester_name": "反代客户端B",
                "purpose": "验证不同反代客户端独立计数",
                "requested_user_id": "remote-b",
            },
        )
        self.assertEqual(resp_b.status, 200, msg=resp_b.text)

        # 多段 XFF 右向左跳过受信回环代理：取最近非受信客户端分桶，互不干扰
        xff_headers_c = {"X-Forwarded-For": "203.0.113.30, 127.0.0.1"}
        for index in range(2):
            resp = client.request(
                "POST",
                "/pair/request",
                headers=xff_headers_c,
                json_body={
                    "requester_name": f"XFF客户端C{index}",
                    "purpose": "验证跳过受信代理后的客户端独立计数",
                    "requested_user_id": f"remote-c-{index}",
                },
            )
            self.assertEqual(resp.status, 200, msg=resp.text)
        resp_c_limit = client.request(
            "POST",
            "/pair/request",
            headers={"X-Forwarded-For": "203.0.113.30, 127.0.0.2"},
            json_body={
                "requester_name": "XFF客户端C超限",
                "purpose": "验证跳过可信回环代理后同一客户端命中限流",
                "requested_user_id": "remote-c-over",
            },
        )
        self.assertEqual(resp_c_limit.status, 429, msg=resp_c_limit.text)
        resp_d = client.request(
            "POST",
            "/pair/request",
            headers={"X-Forwarded-For": "203.0.113.40"},
            json_body={
                "requester_name": "XFF客户端D",
                "purpose": "验证另一 XFF 客户端不受影响",
                "requested_user_id": "remote-d",
            },
        )
        self.assertEqual(resp_d.status, 200, msg=resp_d.text)

        # 非法反代头值被忽略：全部安全回落到对端回环地址 127.0.0.1 同一桶
        fallback_client, _fallback_port = self._start_extra_server(
            pair_rate_limit=2
        )
        statuses = []
        for index, bad_value in enumerate(
            ["not-an-ip", "999.999.999.999", "garbage, not-an-ip"]
        ):
            resp = fallback_client.request(
                "POST",
                "/pair/request",
                headers={"X-Forwarded-For": bad_value},
                json_body={
                    "requester_name": f"非法头访客{index}",
                    "purpose": "验证非法 XFF 回落到 127.0.0.1",
                    "requested_user_id": f"remote-bad-{index}",
                },
            )
            statuses.append(resp.status)
        self.assertEqual(statuses, [200, 200, 429])
        # 非法头回落桶打满后，合法不同 IP 仍可正常请求
        valid_after_fallback = fallback_client.request(
            "POST",
            "/pair/request",
            headers={"X-Forwarded-For": "198.51.100.55"},
            json_body={
                "requester_name": "合法反代来源",
                "purpose": "验证非法头不影响合法来源分桶",
                "requested_user_id": "remote-fallback-ok",
            },
        )
        self.assertEqual(valid_after_fallback.status, 200, msg=valid_after_fallback.text)

        # 错误凭证计入 auth_failure_limiter（即使状态桶仍有余量）
        auth_client, _auth_port = self._start_extra_server(
            pair_rate_limit=0, auth_failure_limit=2
        )
        wrong_secret = "clsec_INVALID_FOR_AUTH_LIMIT"
        statuses = []
        for _ in range(3):
            resp = auth_client.request(
                "POST",
                "/pair/status",
                json_body={
                    "request_id": "join_nonexistent_any",
                    "claim_secret": wrong_secret,
                },
            )
            statuses.append(resp.status)
        self.assertEqual(statuses, [401, 401, 429])

    # ------------------------------------------------------------ 用例 2：根路径跳转

    def test_root_redirects_to_portal_and_login_sets_csrf_cookie(self) -> None:
        client = self._new_client()
        resp = client.request("GET", "/")
        self.assertEqual(resp.status, 303)
        self.assertEqual(resp.headers.get("location"), "/portal")
        self.assertEqual(resp.headers.get("cache-control"), "no-store")

        resp = client.request("GET", "/portal")
        self.assertEqual(resp.status, 200)
        self._assert_html_security_headers(resp)
        self.assertIn("ClearLink 访客协作门户", resp.text)
        self.assertIn('action="/portal/claim"', resp.text)
        self.assertIn('action="/portal/knock"', resp.text)
        csrf = client.jar.get("clearlink_portal_csrf", "")
        self.assertTrue(csrf)
        self.assertEqual(self._csrf_from_html(resp.text), csrf)
        csrf_header = self._cookie_header(resp, "clearlink_portal_csrf")
        self.assertIsNotNone(csrf_header)
        assert csrf_header is not None
        self.assertIn("HttpOnly", csrf_header)
        self.assertIn("SameSite=Strict", csrf_header)
        self.assertIn("Path=/portal", csrf_header)
        self.assertNotIn("Secure", csrf_header)
        self.assertNotIn("clearlink_portal_token", client.jar)

    # ------------------------------------------------------------ 用例 3：主动敲门完整流程

    def test_proactive_knock_full_lifecycle(self) -> None:
        client = self._new_client()
        login_resp, _csrf = self._bootstrap_csrf(client)
        self.assertIn('action="/portal/knock"', login_resp.text)

        # 1) 访客提交敲门表单
        resp = self._post_form(
            client,
            "/portal/knock",
            {
                "requester_name": "李同学（海洋学院）",
                "requested_user_id": "remote-lin",
                "org": "海洋科学学院",
                "purpose": "跨网络联合研究赤潮遥感数据",
                "label": "手机 Chrome",
            },
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("location"), "/portal/knock-status")
        join_id = client.jar.get("clearlink_knock_id", "")
        join_secret = client.jar.get("clearlink_knock_secret", "")
        self.assertTrue(join_id.startswith("join_"))
        self.assertTrue(join_secret.startswith("clsec_"))
        for cookie_name in ("clearlink_knock_id", "clearlink_knock_secret"):
            cookie_header = self._cookie_header(resp, cookie_name)
            self.assertIsNotNone(cookie_header)
            assert cookie_header is not None
            self.assertIn("HttpOnly", cookie_header)
            self.assertIn("SameSite=Strict", cookie_header)
            self.assertIn("Path=/portal", cookie_header)
            self.assertNotIn("Secure", cookie_header)

        # 2) 状态页展示 PENDING，且不泄漏 claim_secret
        resp = client.request("GET", "/portal/knock-status")
        self.assertEqual(resp.status, 200)
        self._assert_html_security_headers(resp)
        self.assertIn("等待机主审批", resp.text)
        self.assertIn("PENDING", resp.text)
        self.assertIn(join_id, resp.text)
        self.assertNotIn(join_secret, resp.text)
        # 新增取消敲门表单：携带 CSRF 令牌（与 Cookie 一致）与当前申请编号
        self.assertIn('action="/portal/knock-cancel"', resp.text)
        self.assertIn('name="csrf_token"', resp.text)
        self.assertEqual(
            self._csrf_from_html(resp.text),
            client.jar.get("clearlink_portal_csrf"),
        )

        # 3) 机主批准
        decided = self.auth.decide_join_request(
            "alice", join_id, "approve", note="同意加入协作"
        )
        self.assertEqual(decided["status"], "APPROVED")
        self.assertEqual(decided["approved_user_id"], "remote-lin")

        # 4) 状态页出现领取按钮
        resp = client.request("GET", "/portal/knock-status")
        self.assertEqual(resp.status, 200)
        self._assert_html_security_headers(resp)
        self.assertIn("机主已同意你的建联申请", resp.text)
        self.assertIn('action="/portal/knock-claim"', resp.text)
        self.assertNotIn(join_secret, resp.text)
        self.assertEqual(
            self._csrf_from_html(resp.text),
            client.jar.get("clearlink_portal_csrf"),
        )

        # 5) 领取会话 Token，清除敲门临时 Cookie
        resp = self._post_form(client, "/portal/knock-claim", {})
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("location"), "/portal")
        token_header = self._cookie_header(resp, "clearlink_portal_token")
        self.assertIsNotNone(token_header)
        assert token_header is not None
        self.assertIn("HttpOnly", token_header)
        self.assertIn("SameSite=Strict", token_header)
        self.assertIn("Path=/portal", token_header)
        self.assertNotIn("Secure", token_header)
        token = client.jar.get("clearlink_portal_token", "")
        self.assertTrue(token.startswith("cltok_"))
        self.assertNotIn("clearlink_knock_id", client.jar)
        self.assertNotIn("clearlink_knock_secret", client.jar)
        for cookie_name in ("clearlink_knock_id", "clearlink_knock_secret"):
            cleared = self._cookie_header(resp, cookie_name)
            self.assertIsNotNone(cleared)
            assert cleared is not None
            self.assertIn("Max-Age=0", cleared)

        # 6) 进入工作台：可见绿区/黄区目录与 Wiki 摘要，绝不暴露敏感原文
        resp = client.request("GET", "/portal")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        workspace_html = resp.text
        self.assertIn("资源目录与协作申请", workspace_html)
        self.assertIn("李同学（海洋学院）", workspace_html)
        self.assertIn("@remote-lin", workspace_html)
        self.assertIn("团队协作手册（公开版）", workspace_html)
        self.assertIn("2026 Q3 项目预算草案（内部）", workspace_html)
        self.assertIn("供应商风险评估报告（草稿）", workspace_html)
        self.assertIn("Wiki 摘要", workspace_html)
        self.assertIn("这份文件是 ClearLink 2026 年 Q3 项目预算草案", workspace_html)
        self.assertIn('action="/portal/request-access"', workspace_html)
        self.assertNotIn("并购意向书（绝密）", workspace_html)
        self.assertNotIn("red-ma-target", workspace_html)
        self._assert_no_raw_sensitive(workspace_html, msg="工作台")

        # 搜索仅返回匹配项
        resp = client.request(
            "GET", "/portal?q=" + urllib.parse.quote("秋季招聘")
        )
        self.assertEqual(resp.status, 200)
        self._assert_html_security_headers(resp)
        self.assertIn("2026 秋季招聘计划（内部）", resp.text)
        self.assertNotIn("团队协作手册（公开版）", resp.text)
        self._assert_no_raw_sensitive(resp.text, msg="搜索结果")

        # 7) 直读绿色区正文
        resp = client.request("GET", "/portal/resource?id=green-team-handbook")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("团队协作手册（公开版）", resp.text)
        self.assertIn("所有跨 Agent 协作都先建立任务契约", resp.text)
        self.assertIn("正文内容", resp.text)
        self.assertNotIn("授权读取", resp.text)

        # 未获授权的黄色区资源 -> 清晰错误页
        resp = client.request("GET", "/portal/resource?id=amber-q3-budget")
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("APPROVAL_REQUIRED", resp.text)
        self.assertIn("需机主审批", resp.text)
        self._assert_no_raw_sensitive(resp.text, msg="黄区未授权错误页")

        # 8) 勾选 2 个黄色区资源提交批量申请
        resp = self._post_form(
            client,
            "/portal/request-access",
            {
                "resource_id": ["amber-q3-budget", "amber-vendor-risk"],
                "purpose": "跨网络联合评审 Q3 预算与供应商风险",
                "question": "请提供预算科目与供应商风险结论",
            },
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(
            resp.headers.get("location"), "/portal/requests?msg=submitted"
        )

        resp = client.request("GET", "/portal/requests?msg=submitted")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("批量申请已提交", resp.text)
        self.assertIn("2026 Q3 项目预算草案（内部）", resp.text)
        self.assertIn("供应商风险评估报告（草稿）", resp.text)
        self.assertIn("PENDING", resp.text)
        self.assertIn("待审批", resp.text)
        self._assert_no_raw_sensitive(resp.text, msg="申请列表待审批")

        pending_requests = self.store.list_requests(
            requester_id="remote-lin", status="PENDING"
        )
        self.assertEqual(len(pending_requests), 1)
        request_id = pending_requests[0]["id"]

        # 9) 机主批准 1 项、拒绝 1 项
        alice_service = ClearLinkService(self.store, "alice", clock=self.clock)
        approvals = alice_service.list_approvals("PENDING")
        pending_detail = next(
            row for row in approvals["requests"] if row["request_id"] == request_id
        )
        items_by_resource = {
            item["resource_id"]: item for item in pending_detail["items"]
        }
        self.assertEqual(
            set(items_by_resource),
            {"amber-q3-budget", "amber-vendor-risk"},
        )
        decided = alice_service.decide_batch(
            request_id,
            [
                {
                    "item_id": items_by_resource["amber-q3-budget"]["item_id"],
                    "decision": "approve",
                    "approved_mode": "original",
                    "note": "批准提供 Q3 预算原文",
                },
                {
                    "item_id": items_by_resource["amber-vendor-risk"]["item_id"],
                    "decision": "deny",
                    "note": "供应商风险暂不对外提供",
                },
            ],
            note="跨网络协作批量审批：批准一项、拒绝一项",
        )
        self.assertEqual(decided["status"], "PARTIAL")
        grants = list(decided["grants"])
        self.assertEqual(len(grants), 1)
        grant_id = grants[0]["grant_id"]
        self.assertEqual(grants[0]["resource_id"], "amber-q3-budget")
        self.assertEqual(grants[0]["mode"], "original")

        # 10) 申请页展示 PARTIAL 与批准按钮
        resp = client.request("GET", "/portal/requests")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("PARTIAL", resp.text)
        self.assertIn("部分批准", resp.text)
        self.assertIn("批准提供 Q3 预算原文", resp.text)
        self.assertIn("读取已批准原文", resp.text)
        self.assertIn('action="/portal/redeem"', resp.text)
        self.assertIn(grant_id, resp.text)
        self._assert_no_raw_sensitive(resp.text, msg="批准后申请列表")

        # 11) 凭 grant 兑换原文全文：PRG 303 跳转独立阅读页（刷新不重提 POST）
        resp = self._post_form(client, "/portal/redeem", {"grant_id": grant_id})
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("location"), f"/portal/read/{grant_id}")
        read_path = resp.headers.get("location") or ""
        resp = client.request("GET", read_path)
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("授权读取", resp.text)
        self.assertIn("已通过机主批准并凭授权读取原文", resp.text)
        self.assertIn(grant_id, resp.text)
        self.assertIn("下载文件", resp.text)
        self.assertIn(f"/portal/download/{grant_id}", resp.text)
        self.assertIn("返回我的申请", resp.text)
        self.assertIn("返回工作台", resp.text)
        self.assertIn("8.5 折", resp.text)
        self.assertIn("zhangwei@example.com", resp.text)
        self.assertIn("服务器采购 12 万元", resp.text)
        self.assertIn("sk-demo-1234567890abcdef", resp.text)
        # 刷新阅读页 GET 不再弹出重提 POST 表单确认
        refresh_resp = client.request("GET", read_path)
        self.assertEqual(refresh_resp.status, 200, msg=refresh_resp.text[:500])
        self.assertIn("8.5 折", refresh_resp.text)
        # 原生文件下载
        download = client.request("GET", f"/portal/download/{grant_id}")
        self.assertEqual(download.status, 200, msg=download.text[:500])
        disposition = download.headers.get("content-disposition", "")
        self.assertIn("attachment", disposition)
        self.assertIn("filename=", disposition)
        self.assertEqual(
            download.headers.get("content-type"), "text/plain; charset=utf-8"
        )
        self.assertEqual(download.headers.get("x-content-type-options"), "nosniff")
        self.assertIn("8.5 折", download.text)
        self.assertNotIn("<html", download.text.lower())

        # 12) 机主吊销 grant 后再次兑换/阅读/下载被拒
        revoked_grant = alice_service.revoke_grant(grant_id, reason="跨网络协作结束")
        self.assertEqual(revoked_grant["status"], "REVOKED")
        resp = self._post_form(client, "/portal/redeem", {"grant_id": grant_id})
        self.assertGreaterEqual(resp.status, 400)
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("GRANT_INVALID", resp.text)
        self.assertIn("吊销", resp.text)
        self._assert_no_raw_sensitive(resp.text, msg="吊销后兑换错误页")
        resp = client.request("GET", read_path)
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("GRANT_INVALID", resp.text)
        self._assert_no_raw_sensitive(resp.text, msg="吊销后阅读错误页")
        resp = client.request("GET", f"/portal/download/{grant_id}")
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self._assert_no_raw_sensitive(resp.text, msg="吊销后下载错误页")

        # 13) 机主吊销远程 Token 后，访客刷新 /portal 自动失效并清除 Cookie
        tokens = self.auth.list_tokens(
            owner_id="alice", user_id="remote-lin", status="ACTIVE"
        )
        self.assertEqual(len(tokens), 1)
        revoked_token = self.auth.revoke_token(
            "alice", tokens[0]["id"], reason="合作结束收回凭据"
        )
        self.assertEqual(revoked_token["status"], "REVOKED")
        self.assertIn("clearlink_portal_token", client.jar)
        resp = client.request("GET", "/portal")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("会话已失效或访问凭证已被机主吊销，请重新加入", resp.text)
        self.assertIn('action="/portal/knock"', resp.text)
        self.assertNotIn("资源目录与协作申请", resp.text)
        self.assertNotIn(token, resp.text)
        cleared = self._cookie_header(resp, "clearlink_portal_token")
        self.assertIsNotNone(cleared)
        assert cleared is not None
        self.assertIn("Max-Age=0", cleared)
        self.assertNotIn("clearlink_portal_token", client.jar)

        # 无有效会话访问受限页面 -> 303 回登录页并带会话过期提示
        resp = client.request(
            "GET", "/portal/resource?id=green-team-handbook"
        )
        self.assertEqual(resp.status, 303)
        self.assertEqual(resp.headers.get("location"), "/portal?notice=session_expired")
        resp = client.request("GET", "/portal/requests")
        self.assertEqual(resp.status, 303)
        self.assertEqual(resp.headers.get("location"), "/portal?notice=session_expired")

        # 审计链有效且不包含明文配对码/Token/claim_secret
        chain = self.store.verify_audit_chain()
        self.assertIs(chain["valid"], True, msg=chain)
        audit_blob = json.dumps(
            self.store.list_audit(limit=1000), ensure_ascii=False
        )
        self.assertNotIn(token, audit_blob)
        self.assertNotIn(join_secret, audit_blob)
        for sensitive in RAW_SENSITIVE_VALUES:
            self.assertNotIn(sensitive, audit_blob)

    # ------------------------------------------------------------ 用例 4：配对码加入路径

    def test_invite_join_path_full_link_and_raw_code(self) -> None:
        invite_link = self.auth.create_invite(
            "alice",
            "remote-dave",
            display_name="Dave（链接加入）",
            role="member",
            org="remote-lab",
            clearance="AMBER",
            public_url=self.base_url,
        )
        invite_uri = invite_link["invite_uri"]
        self.assertTrue(invite_uri.startswith("clearlink-invite://v1?url="))

        invite_code = self.auth.create_invite(
            "alice",
            "remote-erin",
            display_name="Erin（纯码加入）",
            role="member",
            org="remote-lab",
            clearance="AMBER",
            public_url=self.base_url,
        )
        raw_code = invite_code["code"]
        self.assertTrue(raw_code.startswith("clpair_"))

        # 1) 完整邀请链接直接粘贴
        client_link = self._new_client()
        self._bootstrap_csrf(client_link)
        resp = self._post_form(
            client_link,
            "/portal/claim",
            {"code": invite_uri, "label": "图书馆电脑"},
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("location"), "/portal")
        token_header = self._cookie_header(resp, "clearlink_portal_token")
        self.assertIsNotNone(token_header)
        assert token_header is not None
        self.assertIn("HttpOnly", token_header)
        self.assertIn("SameSite=Strict", token_header)
        self.assertIn("Path=/portal", token_header)
        self.assertNotIn("Secure", token_header)
        token_link = client_link.jar.get("clearlink_portal_token", "")
        self.assertTrue(token_link.startswith("cltok_"))
        self.assertNotIn(token_link, resp.text)
        self.assertNotIn(raw_code, resp.text)

        resp = client_link.request("GET", "/portal")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("Dave（链接加入）", resp.text)
        self.assertIn("@remote-dave", resp.text)
        self.assertIn("资源目录与协作申请", resp.text)
        self._assert_no_raw_sensitive(resp.text, msg="邀请链接加入后工作台")

        # 2) 纯 clpair_ 配对码
        client_code = self._new_client()
        self._bootstrap_csrf(client_code)
        resp = self._post_form(
            client_code,
            "/portal/claim",
            {"code": raw_code, "label": "手机 Safari"},
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("location"), "/portal")
        token_code = client_code.jar.get("clearlink_portal_token", "")
        self.assertTrue(token_code.startswith("cltok_"))
        self.assertNotEqual(token_link, token_code)
        resp = client_code.request("GET", "/portal")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("Erin（纯码加入）", resp.text)
        self.assertIn("@remote-erin", resp.text)
        self._assert_no_raw_sensitive(resp.text, msg="纯码加入后工作台")

        # 3) 重放已使用配对码 -> 重新渲染登录页并带明确错误，不发 Token
        client_replay = self._new_client()
        self._bootstrap_csrf(client_replay)
        resp = self._post_form(
            client_replay, "/portal/claim", {"code": raw_code}
        )
        self.assertEqual(resp.status, 401, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("配对邀请码无效", resp.text)
        self.assertNotIn("clearlink_portal_token", client_replay.jar)
        self.assertNotIn(token_code, resp.text)
        self.assertNotIn(raw_code, resp.text)

        # 4) 格式非法的邀请链接 -> 400 提示，不发 Token
        client_bad = self._new_client()
        self._bootstrap_csrf(client_bad)
        resp = self._post_form(
            client_bad,
            "/portal/claim",
            {"code": "clearlink-invite://v1?code=clpair_only"},
        )
        self.assertEqual(resp.status, 400, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("邀请链接", resp.text)
        self.assertNotIn("clearlink_portal_token", client_bad.jar)

        # 审计链有效且无明文配对码/Token
        chain = self.store.verify_audit_chain()
        self.assertIs(chain["valid"], True, msg=chain)
        audit_blob = json.dumps(
            self.store.list_audit(limit=1000), ensure_ascii=False
        )
        for raw in (raw_code, invite_link["code"], token_link, token_code):
            self.assertNotIn(raw, audit_blob)

    # ------------------------------------------------------------ 用例 5：安全校验

    def test_csrf_origin_proxy_cookie_and_audit_security(self) -> None:
        client = self._new_client()
        _login_resp, _csrf = self._bootstrap_csrf(client)
        csrf_value = client.jar.get("clearlink_portal_csrf", "")

        # 1) 缺少 CSRF 字段 -> 403
        before_count = len(self.auth.list_join_requests())
        resp = self._post_form(
            client,
            "/portal/knock",
            {
                "requester_name": "攻击者",
                "requested_user_id": "remote-bad",
                "purpose": "缺少 CSRF 的提交",
            },
            include_csrf=False,
            headers={"Origin": self.base_url},
        )
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("CSRF", resp.text)
        self.assertNotIn("clearlink_knock_id", client.jar)
        self.assertEqual(len(self.auth.list_join_requests()), before_count)

        # 2) 错误 CSRF token -> 403
        resp = self._post_form(
            client,
            "/portal/knock",
            {
                "requester_name": "攻击者",
                "requested_user_id": "remote-bad",
                "purpose": "错误 CSRF 的提交",
            },
            csrf="wrong-csrf-token",
            headers={"Origin": self.base_url},
        )
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("CSRF", resp.text)
        self.assertNotIn("clearlink_knock_id", client.jar)
        self.assertEqual(len(self.auth.list_join_requests()), before_count)

        # 3) 完全没有 CSRF Cookie -> 403
        fresh_client = self._new_client()
        resp = self._post_form(
            fresh_client,
            "/portal/knock",
            {
                "requester_name": "攻击者",
                "requested_user_id": "remote-bad",
                "purpose": "缺少 CSRF Cookie 的提交",
            },
            csrf="forged-csrf-token",
            headers={"Origin": self.base_url},
        )
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertNotIn("clearlink_knock_id", fresh_client.jar)
        self.assertEqual(len(self.auth.list_join_requests()), before_count)

        # 4) 跨站 Origin -> 403，不创建建联申请
        resp = self._post_form(
            client,
            "/portal/knock",
            {
                "requester_name": "跨站攻击者",
                "requested_user_id": "remote-evil",
                "purpose": "跨站 Origin 提交应被拒绝",
            },
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("跨站", resp.text)
        self.assertNotIn("clearlink_knock_id", client.jar)
        self.assertEqual(len(self.auth.list_join_requests()), before_count)

        # 5) 无 Origin 但跨站 Referer -> 403
        resp = self._post_form(
            client,
            "/portal/knock",
            {
                "requester_name": "跨站攻击者",
                "requested_user_id": "remote-evil",
                "purpose": "跨站 Referer 提交应被拒绝",
            },
            headers={"Referer": "https://evil.example/attack"},
        )
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("跨站", resp.text)
        self.assertNotIn("clearlink_knock_id", client.jar)
        self.assertEqual(len(self.auth.list_join_requests()), before_count)

        # 6) Origin: null 但带跨站 Referer -> 403
        resp = self._post_form(
            client,
            "/portal/knock",
            {
                "requester_name": "跨站攻击者",
                "requested_user_id": "remote-evil",
                "purpose": "Origin null 但跨站 Referer 应被拒绝",
            },
            headers={
                "Origin": "null",
                "Referer": "https://evil.example/attack",
            },
        )
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self.assertNotIn("clearlink_knock_id", client.jar)
        self.assertEqual(len(self.auth.list_join_requests()), before_count)

        # 7) Origin: null 且无跨站 Referer -> 放行
        resp = self._post_form(
            client,
            "/portal/knock",
            {
                "requester_name": "空来源访客",
                "requested_user_id": "remote-null",
                "purpose": "验证 Origin null 在无跨站 Referer 时放行",
            },
            headers={"Origin": "null"},
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("location"), "/portal/knock-status")
        null_knock_secret = client.jar.get("clearlink_knock_secret", "")
        self.assertTrue(null_knock_secret.startswith("clsec_"))

        # 8) 请求 Host 与 Origin 匹配 -> 正常放行
        host_client = self._new_client()
        self._bootstrap_csrf(host_client)
        public_host = f"portal.local.test:{self.port}"
        resp = self._post_form(
            host_client,
            "/portal/knock",
            {
                "requester_name": "同源 Host 访客",
                "requested_user_id": "remote-host",
                "purpose": "验证按请求 Host 校验同源",
            },
            headers={
                "Host": public_host,
                "Origin": f"http://{public_host}",
            },
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("location"), "/portal/knock-status")
        host_knock_secret = host_client.jar.get("clearlink_knock_secret", "")
        self.assertTrue(host_knock_secret.startswith("clsec_"))

        # 9) 反向代理：X-Forwarded-Proto https + X-Forwarded-Host 匹配 -> 放行，
        #    且所有下发 Cookie 均带 Secure 属性
        proxy_headers = {
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "portal.example.test",
        }
        proxy_client = self._new_client()
        resp = proxy_client.request("GET", "/portal", headers=proxy_headers)
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        proxy_csrf_header = self._cookie_header(resp, "clearlink_portal_csrf")
        self.assertIsNotNone(proxy_csrf_header)
        assert proxy_csrf_header is not None
        self.assertIn("Secure", proxy_csrf_header)
        self.assertIn("HttpOnly", proxy_csrf_header)
        self.assertIn("SameSite=Strict", proxy_csrf_header)
        self.assertEqual(self._csrf_from_html(resp.text), proxy_client.jar.get("clearlink_portal_csrf"))

        resp = self._post_form(
            proxy_client,
            "/portal/knock",
            {
                "requester_name": "反代访客",
                "requested_user_id": "remote-proxy",
                "purpose": "验证反向代理场景同源放行与 Secure Cookie",
            },
            headers={
                **proxy_headers,
                "Origin": "https://portal.example.test",
            },
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("location"), "/portal/knock-status")
        proxy_knock_secret = proxy_client.jar.get("clearlink_knock_secret", "")
        self.assertTrue(proxy_knock_secret.startswith("clsec_"))
        for cookie_name in ("clearlink_knock_id", "clearlink_knock_secret"):
            cookie_header = self._cookie_header(resp, cookie_name)
            self.assertIsNotNone(cookie_header)
            assert cookie_header is not None
            self.assertIn("Secure", cookie_header)
            self.assertIn("HttpOnly", cookie_header)
            self.assertIn("SameSite=Strict", cookie_header)

        # 反代场景下跨站 Origin 仍一律 403
        resp = self._post_form(
            proxy_client,
            "/portal/knock",
            {
                "requester_name": "跨站攻击者",
                "purpose": "反代场景跨站 Origin 应被拒绝",
            },
            headers={
                **proxy_headers,
                "Origin": "https://evil.example",
            },
        )
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("跨站", resp.text)

        # 10) 反向代理 HTTPS 下配对加入：会话 Cookie 同样带 Secure
        invite = self.auth.create_invite(
            "alice",
            "remote-proxy-user",
            display_name="Proxy User（反代加入）",
            public_url="https://portal.example.test",
        )
        resp = self._post_form(
            proxy_client,
            "/portal/claim",
            {"code": invite["code"], "label": "反代浏览器"},
            headers={
                **proxy_headers,
                "Origin": "https://portal.example.test",
            },
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("location"), "/portal")
        proxy_token_header = self._cookie_header(resp, "clearlink_portal_token")
        self.assertIsNotNone(proxy_token_header)
        assert proxy_token_header is not None
        self.assertIn("Secure", proxy_token_header)
        self.assertIn("HttpOnly", proxy_token_header)
        self.assertIn("SameSite=Strict", proxy_token_header)
        proxy_token = proxy_client.jar.get("clearlink_portal_token", "")
        self.assertTrue(proxy_token.startswith("cltok_"))
        self.assertNotIn(proxy_token, resp.text)
        resp = proxy_client.request("GET", "/portal", headers=proxy_headers)
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("Proxy User（反代加入）", resp.text)
        self._assert_no_raw_sensitive(resp.text, msg="反代会话工作台")

        # 11) 审计链有效，且不含明文配对码、Token、敲门凭证或 CSRF 令牌
        chain = self.store.verify_audit_chain()
        self.assertIs(chain["valid"], True, msg=chain)
        audit_blob = json.dumps(
            self.store.list_audit(limit=1000), ensure_ascii=False
        )
        for secret_value in (
            invite["code"],
            invite["invite_uri"],
            proxy_token,
            null_knock_secret,
            host_knock_secret,
            proxy_knock_secret,
            csrf_value,
        ):
            self.assertNotIn(secret_value, audit_blob)
        actions = {row["action"] for row in self.store.list_audit(limit=1000)}
        self.assertIn("join_request_created", actions)
        self.assertIn("pairing_invite_claimed", actions)


    # ------------------------------------------------------------ T5-3 新增回归用例

    def _login_via_invite(
        self,
        client: _HttpClient,
        user_id: str,
        *,
        display_name: str = "",
        clearance: str = "AMBER",
    ) -> None:
        invite = self.auth.create_invite(
            "alice",
            user_id,
            display_name=display_name or user_id,
            role="member",
            org="remote-lab",
            clearance=clearance,
            public_url=self.base_url,
        )
        self._bootstrap_csrf(client)
        resp = self._post_form(
            client,
            "/portal/claim",
            {"code": invite["code"], "label": "测试浏览器"},
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertTrue(client.jar.get("clearlink_portal_token", "").startswith("cltok_"))

    def test_invite_prefill_xss_and_session_expired_notice(self) -> None:
        # GET /portal?invite=... 自动安全预填，不自动消费配对码
        client = self._new_client()
        invite = self.auth.create_invite(
            "alice",
            "remote-prefill",
            display_name="Prefill",
            public_url=self.base_url,
        )
        resp = client.request(
            "GET", "/portal?invite=" + urllib.parse.quote(invite["code"])
        )
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn(f'value="{html.escape(invite["code"], quote=True)}"', resp.text)
        self.assertNotIn("clearlink_portal_token", client.jar)
        # 只是预填，服务端配对码仍有效可正常兑换
        csrf = client.jar.get("clearlink_portal_csrf", "")
        resp = self._post_form(
            client, "/portal/claim", {"code": invite["code"], "label": "手机"}
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("location"), "/portal")

        # 恶意 invite 参数必须转义，不产生未转义脚本
        evil = '"> <script>alert("invite")</script> & clpair_x'
        client2 = self._new_client()
        resp = client2.request("GET", "/portal?invite=" + urllib.parse.quote(evil))
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertNotIn('<script>alert("invite")</script>', resp.text)
        self.assertIn("&lt;script&gt;alert(&quot;invite&quot;)&lt;/script&gt;", resp.text)

        # 会话过期：POST 受限接口跳 /portal?notice=session_expired
        fresh = self._new_client()
        self._bootstrap_csrf(fresh)
        resp = self._post_form(
            fresh,
            "/portal/request-access",
            {
                "resource_id": "amber-q3-budget",
                "purpose": "无会话提交应跳登录页",
            },
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("location"), "/portal?notice=session_expired")
        resp = fresh.request("GET", "/portal?notice=session_expired")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("banner-warn", resp.text)
        self.assertIn(
            "登录会话已过期或已退出，请重新通过配对码或敲门加入", resp.text
        )

    def test_knock_failure_and_request_access_validation_preserve_inputs(self) -> None:
        # 1) 敲门校验失败：保留称呼/账号/团队/用途（含 XSS 转义）
        client = self._new_client()
        self._bootstrap_csrf(client)
        resp = self._post_form(
            client,
            "/portal/knock",
            {
                "requester_name": '访客甲 <script>alert("k")</script>',
                "requested_user_id": "remote-keep",
                "org": "海洋学院 & 实验室",
                "purpose": "短",  # 少于 3 字符触发 ValidationError
            },
        )
        self.assertEqual(resp.status, 400, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertNotIn('<script>alert("k")</script>', resp.text)
        self.assertIn("&lt;script&gt;alert(&quot;k&quot;)&lt;/script&gt;", resp.text)
        self.assertIn('value="remote-keep"', resp.text)
        self.assertIn('value="海洋学院 &amp; 实验室"', resp.text)
        self.assertIn(">短</textarea>", resp.text)

        # 配对码失败保留设备名称（不回显无效配对码本身）
        resp = self._post_form(
            client,
            "/portal/claim",
            {"code": "clpair_invalid_marker_xyz", "label": "我的手机 Chrome"},
        )
        self.assertEqual(resp.status, 401, msg=resp.text[:500])
        self.assertIn('value="我的手机 Chrome"', resp.text)
        self.assertNotIn("clpair_invalid_marker_xyz", resp.text)

        # 2) 已登录访客提交批量申请校验失败：保留 purpose/question/勾选 resource_ids
        visitor = self._new_client()
        self._login_via_invite(visitor, "remote-keep-form", display_name="保留表单访客")
        resp = self._post_form(
            visitor,
            "/portal/request-access",
            {
                "resource_id": ["amber-q3-budget", "no-such-resource-id"],
                "purpose": '保留用途 <b>&"',
                "question": "保留的具体问题 <script>alert('q')</script>",
            },
        )
        self.assertGreaterEqual(resp.status, 400, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("保留用途 &lt;b&gt;&amp;&quot;", resp.text)
        self.assertIn(
            "保留的具体问题 &lt;script&gt;alert(&#x27;q&#x27;)&lt;/script&gt;",
            resp.text,
        )
        self.assertNotIn("<script>alert('q')</script>", resp.text)
        self.assertIn(
            'name="resource_id" value="amber-q3-budget" checked', resp.text
        )

        # 缺少用途时同样保留问题与已勾选资料
        resp = self._post_form(
            visitor,
            "/portal/request-access",
            {
                "resource_id": ["amber-q3-budget"],
                "purpose": "",
                "question": "空用途也要保留问题",
            },
        )
        self.assertEqual(resp.status, 400, msg=resp.text[:500])
        self.assertIn("空用途也要保留问题", resp.text)
        self.assertIn(
            'name="resource_id" value="amber-q3-budget" checked', resp.text
        )

    def test_multi_knock_records_switch_backward_compat_and_cancel(self) -> None:
        import base64 as _b64
        import json as _json

        def _knock_ids(jar_value: str) -> List[str]:
            if not jar_value:
                return []
            padded = jar_value + "=" * (-len(jar_value) % 4)
            parsed = _json.loads(_b64.urlsafe_b64decode(padded.encode("ascii")))
            return [str(pair[0]) for pair in parsed]

        client = self._new_client()
        self._bootstrap_csrf(client)
        resp = self._post_form(
            client,
            "/portal/knock",
            {
                "requester_name": "访客甲",
                "requested_user_id": "remote-knock-a",
                "org": "甲团队",
                "purpose": "第一条敲门：联合研究赤潮",
            },
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        join_a = client.jar.get("clearlink_knock_id", "")
        self.assertTrue(join_a.startswith("join_"))
        self.assertIn("clearlink_knocks", client.jar)
        # 新 Cookie 保持安全属性与长度上限
        cookie_header = self._cookie_header(resp, "clearlink_knocks")
        self.assertIsNotNone(cookie_header)
        assert cookie_header is not None
        self.assertIn("HttpOnly", cookie_header)
        self.assertIn("SameSite=Strict", cookie_header)
        self.assertIn("Path=/portal", cookie_header)
        self.assertLessEqual(len(client.jar["clearlink_knocks"]), 1800)

        # 第二次敲门不丢第一条记录
        resp = self._post_form(
            client,
            "/portal/knock",
            {
                "requester_name": "访客乙",
                "requested_user_id": "remote-knock-b",
                "org": "乙团队",
                "purpose": "第二条敲门：复核潮汐数据",
            },
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        join_b = client.jar.get("clearlink_knock_id", "")
        self.assertTrue(join_b.startswith("join_"))
        self.assertNotEqual(join_a, join_b)

        # 状态页展示两条历史记录与称呼/用途摘要，并可切换查看
        resp = client.request("GET", "/portal/knock-status")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("访客甲", resp.text)
        self.assertIn("访客乙", resp.text)
        self.assertIn(join_a, resp.text)
        self.assertIn(join_b, resp.text)
        self.assertIn("/portal/knock-status?request_id=" + join_a, resp.text)
        self.assertIn("/portal/knock-status?request_id=" + join_b, resp.text)
        self.assertIn("第一条敲门", resp.text)
        self.assertIn("第二条敲门", resp.text)
        self.assertIn("我的敲门申请记录", resp.text)

        resp = client.request(
            "GET", "/portal/knock-status?request_id=" + urllib.parse.quote(join_a)
        )
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self.assertIn("第一条敲门：联合研究赤潮", resp.text)
        self.assertIn('<li class="current">', resp.text)

        # 旧版单值 Cookie 向后兼容（仅设置旧 id/secret 两个 Cookie）
        legacy_created = self.auth.create_join_request(
            "旧版访客", "旧版单值 Cookie 兼容验证", requested_user_id="remote-legacy"
        )
        legacy = self._new_client()
        legacy.jar["clearlink_knock_id"] = legacy_created["request_id"]
        legacy.jar["clearlink_knock_secret"] = legacy_created["claim_secret"]
        resp = legacy.request("GET", "/portal/knock-status")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self.assertIn("旧版访客", resp.text)
        self.assertIn("旧版单值 Cookie 兼容验证", resp.text)

        # 取消敲门缺少 CSRF -> 403，记录不被清除
        resp = client.request(
            "POST",
            "/portal/knock-cancel",
            form=[("request_id", join_a)],
        )
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self.assertIn(join_a, _knock_ids(client.jar.get("clearlink_knocks", "")))

        # 取消第一条：本地记录清除并给出确认提示，第二条仍保留
        resp = self._post_form(
            client, "/portal/knock-cancel", {"request_id": join_a}
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertIn("cancelled", resp.headers.get("location", ""))
        ids_after_cancel_a = _knock_ids(client.jar.get("clearlink_knocks", ""))
        self.assertNotIn(join_a, ids_after_cancel_a)
        self.assertIn(join_b, ids_after_cancel_a)
        resp = client.request("GET", resp.headers.get("location") or "/portal")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self.assertIn("已放弃当前等待，可重新提交", resp.text)
        self.assertNotIn(join_a, resp.text)
        self.assertIn(join_b, resp.text)

        # 取消最后一条：回到登录页并展示确认提示，全部敲门 Cookie 清除
        resp = self._post_form(
            client, "/portal/knock-cancel", {"request_id": join_b}
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("location"), "/portal?msg=knock_cancelled")
        for name in (
            "clearlink_knocks",
            "clearlink_knock_id",
            "clearlink_knock_secret",
        ):
            self.assertNotIn(name, client.jar)
        resp = client.request("GET", "/portal?msg=knock_cancelled")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self.assertIn("已放弃当前等待，可重新提交", resp.text)

    def test_workspace_zone_split_search_highlight_and_requests_refresh(self) -> None:
        # 机主开启红色区人工审批模式，红色资源进入门户目录
        alice_service = ClearLinkService(self.store, "alice", clock=self.clock)
        alice_service.set_access_policy(red_mode="manual")

        visitor = self._new_client()
        self._login_via_invite(
            visitor, "remote-ux", display_name="体验访客", clearance="RED"
        )
        resp = visitor.request("GET", "/portal")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        page = resp.text
        # 黄色区与红色人工审批区分开展示
        self.assertIn("黄色区 · 需机主审批", page)
        self.assertIn("红色区 · 机主人工审批", page)
        self.assertIn("黄色区 AMBER", page)
        self.assertIn("红色区 RED", page)
        self.assertIn("2026 Q3 项目预算草案（内部）", page)
        self.assertIn("并购意向书（绝密）", page)
        # 顶部锚点链接直达 batch-box
        self.assertIn('href="#batch-box"', page)
        self.assertIn('id="batch-box"', page)
        # 卡片阅读流：Wiki 摘要与允许用途位于复选框之前
        card_start = page.index('data-resource-id="amber-q3-budget"')
        card_end = page.index("</article>", card_start)
        card_html = page[card_start:card_end]
        self.assertLess(card_html.index("Wiki 摘要"), card_html.index('name="resource_id"'))
        self.assertNotIn("allowed_purposes", page)
        self.assertNotIn("requester_name", page)

        # 搜索关键词安全高亮 + 共匹配 N 项
        resp = visitor.request(
            "GET", "/portal?q=" + urllib.parse.quote("秋季招聘")
        )
        self.assertEqual(resp.status, 200)
        self._assert_html_security_headers(resp)
        self.assertIn("<mark>秋季招聘</mark>", resp.text)
        self.assertIn("共匹配", resp.text)
        self.assertIn("2026 ", resp.text)
        self.assertIn("计划（内部）", resp.text)
        self.assertNotIn("团队协作手册（公开版）", resp.text)

        # 搜索词中的 XSS 必须转义
        evil_query = "<script>alert('search')</script>"
        resp = visitor.request(
            "GET", "/portal?q=" + urllib.parse.quote(evil_query)
        )
        self.assertEqual(resp.status, 200)
        self.assertNotIn(evil_query, resp.text)
        self.assertIn("&lt;script&gt;alert(&#x27;search&#x27;)&lt;/script&gt;", resp.text)

        # /portal/requests 无待审批时不自动刷新
        resp = visitor.request("GET", "/portal/requests")
        self.assertEqual(resp.status, 200)
        self.assertNotIn('http-equiv="refresh" content="15"', resp.text)

        # 提交一条待审批申请后：15 秒自动刷新 + 中文友好标签
        resp = self._post_form(
            visitor,
            "/portal/request-access",
            {
                "resource_id": ["amber-q3-budget"],
                "purpose": "验证待审批自动刷新",
                "question": "状态何时更新？",
            },
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        resp = visitor.request("GET", "/portal/requests")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn('<meta http-equiv="refresh" content="15">', resp.text)
        self.assertIn("待审批", resp.text)
        self.assertIn("申请用途", resp.text)
        self.assertIn("具体问题", resp.text)
        for leaked in ("allowed_purposes", "requester_name", "用途 purpose", "问题 question"):
            self.assertNotIn(leaked, resp.text)

    def test_read_page_prg_markdown_safety_download_auth_and_headers(self) -> None:
        # 1) 创建访客并取得 amber 资源授权
        owner = self._new_client()
        self._login_via_invite(owner, "remote-reader", display_name="阅读访客")
        resp = self._post_form(
            owner,
            "/portal/request-access",
            {
                "resource_id": ["amber-q3-budget"],
                "purpose": "验证 PRG 阅读与下载",
            },
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        pending = self.store.list_requests(
            requester_id="remote-reader", status="PENDING"
        )
        self.assertEqual(len(pending), 1)
        request_id = pending[0]["id"]
        alice_service = ClearLinkService(self.store, "alice", clock=self.clock)
        approvals = alice_service.list_approvals("PENDING")
        detail = next(
            row for row in approvals["requests"] if row["request_id"] == request_id
        )
        item_id = detail["items"][0]["item_id"]
        decided = alice_service.decide_batch(
            request_id,
            [
                {
                    "item_id": item_id,
                    "decision": "approve",
                    "approved_mode": "original",
                }
            ],
        )
        grant_id = list(decided["grants"])[0]["grant_id"]

        # POST redeem -> 303 PRG；GET read -> 200；GET download -> 附件
        resp = self._post_form(owner, "/portal/redeem", {"grant_id": grant_id})
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("location"), f"/portal/read/{grant_id}")
        resp = owner.request("GET", f"/portal/read/{grant_id}")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("2026 Q3 项目预算草案（内部）", resp.text)
        self.assertIn("下载文件", resp.text)
        self.assertIn(f"/portal/download/{grant_id}", resp.text)
        self.assertIn("剩余", resp.text)
        self.assertIn("原文", resp.text)
        download = owner.request("GET", f"/portal/download/{grant_id}")
        self.assertEqual(download.status, 200, msg=download.text[:500])
        self.assertIn("attachment", download.headers.get("content-disposition", ""))
        self.assertEqual(
            download.headers.get("content-type"), "text/plain; charset=utf-8"
        )
        self.assertEqual(download.headers.get("x-content-type-options"), "nosniff")
        self.assertIn("8.5 折", download.text)

        # 非授权用户（已登录他人）-> 403
        other = self._new_client()
        self._login_via_invite(other, "remote-other", display_name="其他访客")
        resp = other.request("GET", f"/portal/read/{grant_id}")
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertNotIn("8.5 折", resp.text)
        resp = other.request("GET", f"/portal/download/{grant_id}")
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self.assertNotIn("8.5 折", resp.text)

        # 未登录用户 -> 303 回登录页提示会话过期
        anonymous = self._new_client()
        resp = anonymous.request("GET", f"/portal/download/{grant_id}")
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("location"), "/portal?notice=session_expired")

        # 2) Markdown 纯服务端安全渲染与 raw/pretty 切换
        danger = (
            "# 标题 <script>alert(1)</script>\n\n"
            "**加粗** 与 `code` 以及 *斜体*\n\n"
            "- 项一\n- 项二\n\n"
            "> 引用<img src=x onerror=alert(1)>\n"
        )
        rendered = portal.render_markdown_safe(danger)
        self.assertNotIn("<script>alert(1)</script>", rendered)
        self.assertNotIn("<img src=x", rendered)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", rendered)
        self.assertIn("<h1>", rendered)
        self.assertIn("<strong>", rendered)
        self.assertIn("<code>", rendered)
        self.assertIn("<li>", rendered)
        self.assertIn("<blockquote>", rendered)

        markdown_data = {
            "resource_id": "md-demo",
            "title": "说明文档 <b>草稿</b>",
            "zone": "AMBER",
            "mode": "original",
            "mode_label": "原文",
            "media_type": "text/markdown",
            "grant_id": "grt_md_demo",
            "expires_at": "2027-01-01T00:00:00Z",
            "content": "# 说明\n\n<script>alert('md')</script>\n",
        }
        pretty_html = portal.render_portal_reading(
            user={"id": "remote-reader", "display_name": "阅读访客"},
            resource_data=markdown_data,
            csrf_token="csrf-read",
            grant_id="grt_md_demo",
            view="pretty",
            remaining_text="剩余 6 天",
        )
        self.assertIn("<h1>说明</h1>", pretty_html)
        self.assertNotIn("<script>alert('md')</script>", pretty_html)
        self.assertIn("&lt;script&gt;alert(&#x27;md&#x27;)&lt;/script&gt;", pretty_html)
        self.assertIn("下载文件", pretty_html)
        self.assertIn("/portal/download/grt_md_demo", pretty_html)
        self.assertIn("剩余 6 天", pretty_html)
        self.assertIn("?view=raw", pretty_html)
        self.assertIn("?view=pretty", pretty_html)
        self.assertNotIn("<script", pretty_html.lower())
        raw_html = portal.render_portal_reading(
            user={"id": "remote-reader", "display_name": "阅读访客"},
            resource_data=markdown_data,
            csrf_token="csrf-read",
            grant_id="grt_md_demo",
            view="raw",
        )
        self.assertIn("<pre", raw_html)
        self.assertIn("&lt;script&gt;", raw_html)
        self.assertNotIn("<h1>说明</h1>", raw_html)
        # 纯文本始终使用等宽 pre
        plain_html = portal.render_portal_reading(
            user={"id": "remote-reader"},
            resource_data={
                "resource_id": "plain-demo",
                "title": "纯文本",
                "media_type": "text/plain",
                "grant_id": "grt_plain",
                "content": "# 不是标题 <script>x</script>",
            },
            csrf_token="csrf-read",
            view="pretty",
        )
        self.assertIn("<pre", plain_html)
        self.assertNotIn("<h1>", plain_html)
        self.assertIn("&lt;script&gt;x&lt;/script&gt;", plain_html)

        # 3) 下载文件名严格净化，防响应头注入与路径穿越
        from clearlink.gateway import _download_content_disposition

        disposition = _download_content_disposition(
            '报告\r\nX-Injected: 1/../../etc/passwd"evil".md',
            "res_1",
            "grt_1",
        )
        self.assertIn("attachment;", disposition)
        self.assertNotIn("\r", disposition)
        self.assertNotIn("\n", disposition)
        self.assertNotIn("/", disposition)
        self.assertNotIn("\\", disposition)
        self.assertNotIn('""', disposition)
        self.assertIn("filename=", disposition)


    def test_redeem_prg_readonly_and_revoke_between_post_and_get(self) -> None:
        """POST redeem 只预检不消费；POST 与 GET 之间吊销授权，GET 立即拒绝。"""
        owner = self._new_client()
        self._login_via_invite(owner, "remote-race", display_name="吊销窗口访客")
        alice_service = ClearLinkService(self.store, "alice", clock=self.clock)

        def _submit_and_approve(purpose: str, *, one_time: bool = False) -> str:
            resp = self._post_form(
                owner,
                "/portal/request-access",
                {
                    "resource_id": ["amber-q3-budget"],
                    "purpose": purpose,
                },
            )
            self.assertEqual(resp.status, 303, msg=resp.text[:500])
            pending = self.store.list_requests(
                requester_id="remote-race", status="PENDING"
            )
            self.assertEqual(len(pending), 1)
            request_id = pending[0]["id"]
            approvals = alice_service.list_approvals("PENDING")
            detail = next(
                row
                for row in approvals["requests"]
                if row["request_id"] == request_id
            )
            decision = {
                "item_id": detail["items"][0]["item_id"],
                "decision": "approve",
                "approved_mode": "original",
            }
            if one_time:
                decision["one_time"] = True
            decided = alice_service.decide_batch(request_id, [decision])
            return list(decided["grants"])[0]["grant_id"]

        # 1) 吊销窗口：POST redeem 返回 303 后、GET 前机主立即吊销
        grant_id = _submit_and_approve("验证 PRG 吊销即时生效")
        resp = self._post_form(owner, "/portal/redeem", {"grant_id": grant_id})
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("location"), f"/portal/read/{grant_id}")
        # POST 阶段不提前消耗次数
        stored = self.store.get_grant(grant_id)
        self.assertEqual(stored["status"], "ACTIVE")
        self.assertEqual(int(stored["redeem_count"] or 0), 0)
        self.assertEqual(int(stored["uses_left"]), -1)

        alice_service.revoke_grant(grant_id, reason="POST 与 GET 之间立即吊销")
        resp = owner.request("GET", f"/portal/read/{grant_id}")
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("GRANT_INVALID", resp.text)
        self.assertIn("吊销", resp.text)
        self.assertNotIn("8.5 折", resp.text)
        self.assertNotIn("zhangwei@example.com", resp.text)
        resp = owner.request("GET", f"/portal/download/{grant_id}")
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self.assertNotIn("8.5 折", resp.text)
        self.assertNotIn("zhangwei@example.com", resp.text)

        # 2) 单次授权 one_time=True：POST 不消费，首次 GET read 恰好消费 1 次，刷新即拒绝
        one_time_grant = _submit_and_approve("验证单次授权 PRG 只消费一次", one_time=True)
        before = self.store.get_grant(one_time_grant)
        self.assertEqual(before["status"], "ACTIVE")
        self.assertEqual(int(before["uses_left"]), 1)
        self.assertEqual(int(before["redeem_count"] or 0), 0)

        resp = self._post_form(owner, "/portal/redeem", {"grant_id": one_time_grant})
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        after_post = self.store.get_grant(one_time_grant)
        self.assertEqual(after_post["status"], "ACTIVE")
        self.assertEqual(int(after_post["uses_left"]), 1)
        self.assertEqual(int(after_post["redeem_count"] or 0), 0)

        resp = owner.request("GET", f"/portal/read/{one_time_grant}")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self.assertIn("8.5 折", resp.text)
        after_read = self.store.get_grant(one_time_grant)
        self.assertEqual(after_read["status"], "USED")
        self.assertEqual(int(after_read["uses_left"]), 0)
        self.assertEqual(int(after_read["redeem_count"] or 0), 1)

        # 第二次读取/下载均因单次授权已用完而拒绝且不泄漏原文
        resp = owner.request("GET", f"/portal/read/{one_time_grant}")
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self.assertIn("GRANT_INVALID", resp.text)
        self.assertNotIn("8.5 折", resp.text)
        resp = owner.request("GET", f"/portal/download/{one_time_grant}")
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self.assertNotIn("8.5 折", resp.text)

    def _approve_single_original_grant(self, user_id: str, purpose: str) -> str:
        alice_service = ClearLinkService(self.store, "alice", clock=self.clock)
        pending = self.store.list_requests(requester_id=user_id, status="PENDING")
        self.assertEqual(len(pending), 1)
        request_id = pending[0]["id"]
        approvals = alice_service.list_approvals("PENDING")
        detail = next(
            row for row in approvals["requests"] if row["request_id"] == request_id
        )
        decided = alice_service.decide_batch(
            request_id,
            [
                {
                    "item_id": detail["items"][0]["item_id"],
                    "decision": "approve",
                    "approved_mode": "original",
                }
            ],
        )
        return list(decided["grants"])[0]["grant_id"]

    def test_cloudflare_email_off_wraps_read_and_green_content(self) -> None:
        # 绿区直读页面同样包裹 email_off
        visitor = self._new_client()
        self._login_via_invite(visitor, "remote-email-green", display_name="绿区访客")
        resp = visitor.request("GET", "/portal/resource?id=green-team-handbook")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        start = resp.text.index("<!--email_off-->")
        end = resp.text.index("<!--/email_off-->")
        content_pos = resp.text.index("所有跨 Agent 协作都先建立任务契约")
        self.assertLess(start, content_pos)
        self.assertLess(content_pos, end)

        # 授权读取页面：正文与邮箱原文位于 email_off 注释之间
        resp = self._post_form(
            visitor,
            "/portal/request-access",
            {"resource_id": ["amber-q3-budget"], "purpose": "验证 email_off 包裹"},
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        grant_id = self._approve_single_original_grant(
            "remote-email-green", "验证 email_off 包裹"
        )
        resp = visitor.request("GET", f"/portal/read/{grant_id}")
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        start = resp.text.index("<!--email_off-->")
        end = resp.text.index("<!--/email_off-->")
        for marker in ("zhangwei@example.com", "服务器采购 12 万元"):
            position = resp.text.index(marker)
            self.assertLess(start, position)
            self.assertLess(position, end)

    def test_portal_token_login_validation_success_revoke_and_rate_limit(self) -> None:
        # 准备一个有效访问令牌
        invite = self.auth.create_invite(
            "alice",
            "remote-token-login",
            display_name="令牌登录访客",
            public_url=self.base_url,
        )
        claimed = self.auth.claim_invite(invite["code"], label="令牌登录测试")
        token = claimed["token"]

        client = self._new_client()
        login_page, csrf = self._bootstrap_csrf(client)
        self.assertIn('action="/portal/login"', login_page.text)
        self.assertIn("已有访问令牌（Token）直接登录", login_page.text)
        self.assertIn('type="password"', login_page.text)
        self.assertIn('name="token"', login_page.text)

        # 缺 CSRF -> 403
        resp = self._post_form(
            client,
            "/portal/login",
            {"token": token},
            include_csrf=False,
        )
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self.assertNotIn("clearlink_portal_token", client.jar)

        # 错误令牌：200 友好错误、不回填明文、no-store、不种会话 Cookie
        wrong_token = "cltok_wrong_login_marker_123456"
        resp = self._post_form(client, "/portal/login", {"token": wrong_token})
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("banner-error", resp.text)
        self.assertNotIn(wrong_token, resp.text)
        self.assertEqual(resp.headers.get("cache-control"), "no-store")
        self.assertNotIn("clearlink_portal_token", client.jar)

        # 空令牌 -> 400 且不回显
        resp = self._post_form(client, "/portal/login", {"token": ""})
        self.assertEqual(resp.status, 400, msg=resp.text[:500])
        self.assertNotIn("clearlink_portal_token", client.jar)

        # 有效令牌 + 可信反代 HTTPS：303 /portal，Cookie 带 Secure/HttpOnly/SameSite=Strict
        proxy_headers = {"X-Forwarded-Proto": "https"}
        resp = self._post_form(
            client,
            "/portal/login",
            {"token": token},
            headers=proxy_headers,
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("location"), "/portal")
        token_cookie = self._cookie_header(resp, "clearlink_portal_token")
        self.assertIsNotNone(token_cookie)
        assert token_cookie is not None
        self.assertIn("HttpOnly", token_cookie)
        self.assertIn("SameSite=Strict", token_cookie)
        self.assertIn("Path=/portal", token_cookie)
        self.assertIn("Secure", token_cookie)
        self.assertNotIn(token, resp.text)
        resp = client.request("GET", "/portal", headers=proxy_headers)
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("资源目录与协作申请", resp.text)
        self.assertIn("@remote-token-login", resp.text)

        # 已吊销令牌登录被拒（200 错误、不发 Cookie）
        revoked = self.auth.revoke_token("alice", claimed["token_id"], reason="测试吊销")
        self.assertEqual(revoked["status"], "REVOKED")
        revoked_client = self._new_client()
        self._bootstrap_csrf(revoked_client)
        resp = self._post_form(
            revoked_client, "/portal/login", {"token": token}
        )
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self.assertIn("banner-error", resp.text)
        self.assertNotIn(token, resp.text)
        self.assertNotIn("clearlink_portal_token", revoked_client.jar)

        # 高频错误登录触发 429 限流（独立 auth_failure_limiter）
        limited_client, _limited_port = self._start_extra_server(
            pair_rate_limit=0, auth_failure_limit=2
        )
        self._bootstrap_csrf(limited_client)
        statuses = []
        for _ in range(3):
            resp = self._post_form(
                limited_client,
                "/portal/login",
                {"token": "cltok_rate_limit_wrong_token"},
            )
            statuses.append(resp.status)
        self.assertEqual(statuses, [200, 200, 429])
        self.assertIn("RATE_LIMITED", resp.text)
        self.assertNotIn("clearlink_portal_token", limited_client.jar)

        # H1 回归：触发 429 后，紧接着提交真实有效 Token 也必须直接 429，
        # 绝不调用 authenticate_token / 下发会话 Cookie（防止限速后猜测 oracle）
        valid_invite = self.auth.create_invite(
            "alice",
            "remote-rate-limited-valid",
            display_name="限流后有效令牌访客",
            public_url=self.base_url,
        )
        valid_token = self.auth.claim_invite(
            valid_invite["code"], label="限流后有效令牌"
        )["token"]
        from unittest import mock as _mock
        from clearlink.remote_auth import RemoteAuthStore as _RemoteAuthStore

        with _mock.patch.object(
            _RemoteAuthStore,
            "authenticate_token",
            side_effect=AssertionError("超限后不应调用 authenticate_token"),
        ) as auth_mock:
            resp = self._post_form(
                limited_client,
                "/portal/login",
                {"token": valid_token},
            )
        self.assertEqual(resp.status, 429, msg=resp.text[:500])
        self.assertEqual(resp.headers.get("cache-control"), "no-store")
        self.assertIn("RATE_LIMITED", resp.text)
        self.assertNotIn("clearlink_portal_token", limited_client.jar)
        self.assertIsNone(self._cookie_header(resp, "clearlink_portal_token"))
        self.assertNotIn(valid_token, resp.text)
        self.assertFalse(auth_mock.called)

    def test_pair_cancel_and_portal_knock_cancel_update_server_state(self) -> None:
        from clearlink.errors import InvalidStateError

        # 1) JSON /pair/cancel：错误凭证拒绝且保持 PENDING
        api_client = self._new_client()
        resp = api_client.request(
            "POST",
            "/pair/request",
            json_body={
                "requester_name": "取消测试访客",
                "purpose": "验证服务端真取消",
                "requested_user_id": "remote-cancel-api",
            },
        )
        self.assertEqual(resp.status, 200, msg=resp.text)
        created = resp.json()
        request_id = created["request_id"]
        claim_secret = created["claim_secret"]
        wrong_secret = "clsec_wrong_cancel_secret_123"

        resp = api_client.request(
            "POST",
            "/pair/cancel",
            json_body={"request_id": request_id, "claim_secret": wrong_secret},
        )
        self.assertEqual(resp.status, 401, msg=resp.text)
        self.assertEqual(resp.json()["error"]["code"], "UNAUTHENTICATED")
        self.assertNotIn(wrong_secret, resp.text)
        self.assertNotIn(claim_secret, resp.text)
        self.assertEqual(
            self.auth.get_join_request(request_id)["status"], "PENDING"
        )
        self.assertEqual(
            [r["request_id"] for r in self.auth.list_join_requests(status="PENDING")],
            [request_id],
        )

        resp = api_client.request(
            "POST",
            "/pair/cancel",
            json_body={"request_id": request_id, "claim_secret": claim_secret},
        )
        self.assertEqual(resp.status, 200, msg=resp.text)
        cancelled = resp.json()
        self.assertEqual(cancelled["status"], "CANCELLED")
        self.assertEqual(cancelled["decision_note"], "cancelled_by_requester")
        self.assertNotIn(claim_secret, resp.text)
        self.assertEqual(
            self.auth.list_join_requests(status="PENDING"), []
        )
        self.assertEqual(
            [r["request_id"] for r in self.auth.list_join_requests(status="CANCELLED")],
            [request_id],
        )
        with self.assertRaises(InvalidStateError):
            self.auth.decide_join_request("alice", request_id, "approve")
        checked = self.auth.check_and_claim_join_request(
            request_id, claim_secret, claim=True
        )
        self.assertEqual(checked["status"], "CANCELLED")
        self.assertNotIn("token", checked)
        # 幂等再次取消
        again = self.auth.cancel_join_request(request_id, claim_secret)
        self.assertEqual(again["status"], "CANCELLED")
        self.assertTrue(again.get("already_cancelled"))
        audit_blob = json.dumps(
            self.store.list_audit(limit=1000), ensure_ascii=False
        )
        self.assertIn("join_request_cancelled", audit_blob)
        self.assertNotIn(claim_secret, audit_blob)

        # 2) /portal/knock-cancel：服务端 PENDING -> CANCELLED，机主列表不再见孤儿
        client = self._new_client()
        self._bootstrap_csrf(client)
        resp = self._post_form(
            client,
            "/portal/knock",
            {
                "requester_name": "门户取消失败访客",
                "requested_user_id": "remote-knock-cancel",
                "purpose": "门户取消应真撤销服务端 PENDING",
            },
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        portal_join_id = client.jar.get("clearlink_knock_id", "")
        portal_secret = client.jar.get("clearlink_knock_secret", "")
        self.assertTrue(portal_join_id.startswith("join_"))
        self.assertEqual(
            self.auth.get_join_request(portal_join_id)["status"], "PENDING"
        )
        self.assertIn(
            portal_join_id,
            [r["request_id"] for r in self.auth.list_join_requests(status="PENDING")],
        )
        resp = self._post_form(
            client, "/portal/knock-cancel", {"request_id": portal_join_id}
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(
            self.auth.get_join_request(portal_join_id)["status"], "CANCELLED"
        )
        self.assertEqual(self.auth.list_join_requests(status="PENDING"), [])
        with self.assertRaises(InvalidStateError):
            self.auth.decide_join_request("alice", portal_join_id, "approve")
        cancelled_view = self.auth.check_and_claim_join_request(
            portal_join_id, portal_secret, claim=True
        )
        self.assertEqual(cancelled_view["status"], "CANCELLED")
        self.assertNotIn("token", cancelled_view)
        self.assertNotIn("clearlink_knocks", client.jar)

        # 3) 已批准/已失效记录取消时优雅降级继续清理 Cookie，不 500
        client2 = self._new_client()
        self._bootstrap_csrf(client2)
        resp = self._post_form(
            client2,
            "/portal/knock",
            {
                "requester_name": "已批准后取消",
                "requested_user_id": "remote-knock-approved",
                "purpose": "服务端已批准时取消应优雅降级",
            },
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        approved_id = client2.jar.get("clearlink_knock_id", "")
        self.auth.decide_join_request("alice", approved_id, "approve")
        resp = self._post_form(
            client2, "/portal/knock-cancel", {"request_id": approved_id}
        )
        self.assertEqual(resp.status, 303, msg=resp.text[:500])
        self.assertEqual(
            self.auth.get_join_request(approved_id)["status"], "APPROVED"
        )
        self.assertEqual(resp.headers.get("location"), "/portal?msg=knock_cancelled")

    def test_download_ascii_fallback_for_chinese_titles(self) -> None:
        from clearlink.gateway import _download_content_disposition

        disposition = _download_content_disposition(
            "供应商风险评估报告", "amber-vendor-risk", "grt_1"
        )
        self.assertIn('filename="clearlink-amber-vendor-risk.txt"', disposition)
        self.assertNotIn("txt.txt", disposition)
        encoded_title = urllib.parse.quote("供应商风险评估报告.txt", safe="")
        self.assertIn(f"filename*=UTF-8''{encoded_title}", disposition)
        self.assertNotIn("供应商风险评估报告", disposition)

        with_ext = _download_content_disposition(
            "供应商风险评估报告.txt", "amber-vendor-risk", "grt_2"
        )
        self.assertIn('filename="clearlink-amber-vendor-risk.txt"', with_ext)
        self.assertNotIn("txt.txt", with_ext)
        self.assertIn(
            "filename*=UTF-8''"
            + urllib.parse.quote("供应商风险评估报告.txt", safe=""),
            with_ext,
        )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
