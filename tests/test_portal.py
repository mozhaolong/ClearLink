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
        # 回环反代下：CF-Connecting-IP 优先生效，不同客户端独立计数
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
        # 更换 XFF 但保持同一 CF-Connecting-IP：仍命中已打满的桶 -> 429（证明优先取 CF 头）
        resp = client.request(
            "POST",
            "/pair/request",
            headers={
                "CF-Connecting-IP": "198.51.100.10",
                "X-Forwarded-For": "203.0.113.99",
            },
            json_body={
                "requester_name": "反代客户端A超限",
                "purpose": "验证 CF-Connecting-IP 优先级",
                "requested_user_id": "remote-a-over",
            },
        )
        self.assertEqual(resp.status, 429, msg=resp.text)
        # 客户端 B 使用不同 CF-Connecting-IP：独立计数仍可 200
        resp_b = client.request(
            "POST",
            "/pair/request",
            headers={
                "CF-Connecting-IP": "198.51.100.20",
                "X-Forwarded-For": "203.0.113.10",
            },
            json_body={
                "requester_name": "反代客户端B",
                "purpose": "验证不同反代客户端独立计数",
                "requested_user_id": "remote-b",
            },
        )
        self.assertEqual(resp_b.status, 200, msg=resp_b.text)

        # X-Forwarded-For 取第一段分桶：两个不同来源互不干扰
        xff_headers_c = {"X-Forwarded-For": "203.0.113.30, 10.0.0.1"}
        for index in range(2):
            resp = client.request(
                "POST",
                "/pair/request",
                headers=xff_headers_c,
                json_body={
                    "requester_name": f"XFF客户端C{index}",
                    "purpose": "验证 XFF 第一段独立计数",
                    "requested_user_id": f"remote-c-{index}",
                },
            )
            self.assertEqual(resp.status, 200, msg=resp.text)
        resp_c_limit = client.request(
            "POST",
            "/pair/request",
            headers={"X-Forwarded-For": "203.0.113.30, 10.0.0.2"},
            json_body={
                "requester_name": "XFF客户端C超限",
                "purpose": "验证 XFF 第一段作为限流键",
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
            ["not-an-ip", "999.999.999.999", "garbage, 203.0.113.5"]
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
        self.assertNotIn("csrf_token", resp.text)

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

        # 11) 凭 grant 兑换原文全文
        resp = self._post_form(client, "/portal/redeem", {"grant_id": grant_id})
        self.assertEqual(resp.status, 200, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("授权读取", resp.text)
        self.assertIn("已通过机主批准并凭授权读取原文", resp.text)
        self.assertIn(grant_id, resp.text)
        self.assertIn("8.5 折", resp.text)
        self.assertIn("zhangwei@example.com", resp.text)
        self.assertIn("服务器采购 12 万元", resp.text)
        self.assertIn("sk-demo-1234567890abcdef", resp.text)

        # 12) 机主吊销 grant 后再次兑换被拒
        revoked_grant = alice_service.revoke_grant(grant_id, reason="跨网络协作结束")
        self.assertEqual(revoked_grant["status"], "REVOKED")
        resp = self._post_form(client, "/portal/redeem", {"grant_id": grant_id})
        self.assertGreaterEqual(resp.status, 400)
        self.assertEqual(resp.status, 403, msg=resp.text[:500])
        self._assert_html_security_headers(resp)
        self.assertIn("GRANT_INVALID", resp.text)
        self.assertIn("吊销", resp.text)
        self._assert_no_raw_sensitive(resp.text, msg="吊销后兑换错误页")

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

        # 无有效会话访问受限页面 -> 303 回 /portal
        resp = client.request(
            "GET", "/portal/resource?id=green-team-handbook"
        )
        self.assertEqual(resp.status, 303)
        self.assertEqual(resp.headers.get("location"), "/portal")
        resp = client.request("GET", "/portal/requests")
        self.assertEqual(resp.status, 303)
        self.assertEqual(resp.headers.get("location"), "/portal")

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


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
