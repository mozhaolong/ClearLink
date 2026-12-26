"""本地 Web 审批台测试：零第三方依赖，urllib.request 驱动真实 HTTP 服务。

覆盖：访问令牌、固定审批身份（禁止 user 切换）、CSRF/Origin 校验、批量审批、HTML 转义与 4xx 边界。
"""

import _bootstrap  # noqa: F401

import json
import re
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from clearlink.seed import seed_demo
from clearlink.service import ClearLinkService
from clearlink.store import Store
from clearlink.web import make_server


class _RedirectCaught(Exception):
    """捕获 303 重定向，避免 urllib 自动跟随（用于断言状态码与 Location）。"""

    def __init__(self, status, location, headers, body):
        super().__init__(f"redirect {status}")
        self.status = status
        self.location = location
        self.headers = headers
        self.body = body


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            body = fp.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
        raise _RedirectCaught(code, headers.get("Location", ""), dict(headers), body)


class WebUITestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_web_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.db_path = self.tmpdir / "clearlink.db"
        self.store = Store(self.db_path)
        self.addCleanup(self.store.close)
        seed_demo(self.store)
        self.server = make_server("127.0.0.1", 0, db_path=self.db_path, default_user="alice")
        self.assertTrue(self.server.daemon_threads)
        self.token = self.server.access_token
        self.csrf = self.server.csrf_token
        self.assertTrue(self.token)
        self.assertTrue(self.csrf)
        self.assertNotEqual(self.token, self.csrf)
        self.base_url, self.thread = self._serve(self.server)
        self.addCleanup(self._stop_server, self.server, self.thread)
        self.opener = urllib.request.build_opener(_NoRedirectHandler())

    def _serve(self, server):
        port = server.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        thread.start()
        return base_url, thread

    def _stop_server(self, server, thread):
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    def _extra_server(self, user):
        server = make_server("127.0.0.1", 0, db_path=self.db_path, default_user=user)
        base_url, thread = self._serve(server)
        self.addCleanup(self._stop_server, server, thread)
        return server, base_url, thread

    # ------------------------------------------------------------ 测试工具

    def _create_batch(
        self,
        *,
        purpose="Q3 项目联合风险评估",
        question="请提供预算科目与供应商风险评估结论",
        items=None,
    ):
        service = ClearLinkService(self.store, "bob", request_ttl_seconds=10**7)
        if items is None:
            items = [
                {
                    "resource_id": "amber-q3-budget",
                    "requested_mode": "redacted",
                    "reason": "需要预算科目用于评估",
                },
                {
                    "resource_id": "amber-vendor-risk",
                    "requested_mode": "summary",
                    "reason": "先了解风险结论",
                },
            ]
        created = service.request_access(purpose=purpose, question=question, items=items)
        self.assertEqual(len(created["requests"]), 1, msg="应创建一个批量申请")
        return created["requests"][0]

    def _fetch(
        self,
        path,
        *,
        form=None,
        headers=None,
        add_csrf=True,
        token=True,
        base_url=None,
        access_token=None,
    ):
        """返回 (status, body_text, headers_dict, location)。"""
        base = base_url or self.base_url
        tok = self.token if access_token is None else access_token
        url = base + path
        if token and tok:
            sep = "&" if "?" in url else "?"
            url = url + sep + urllib.parse.urlencode({"token": tok})
        if form is not None:
            items = list(form.items()) if isinstance(form, dict) else list(form)
            if add_csrf and not any(key == "csrf_token" for key, _ in items):
                items.append(("csrf_token", self.csrf))
            data = urllib.parse.urlencode(items).encode("utf-8")
            req_headers = {"Content-Type": "application/x-www-form-urlencoded"}
            if headers:
                req_headers.update(headers)
            req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
        else:
            req = urllib.request.Request(url, headers=headers or {}, method="GET")
        try:
            with self.opener.open(req, timeout=15) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return resp.status, body, dict(resp.headers), ""
        except _RedirectCaught as exc:
            return exc.status, exc.body, exc.headers, exc.location
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read().decode("utf-8", errors="replace")
            finally:
                exc.close()
            return exc.code, body, dict(exc.headers or {}), ""

    @staticmethod
    def _select_fragment(body: str, name: str) -> str:
        marker = f'name="{name}"'
        start = body.index(marker)
        end = body.index("</select>", start)
        return body[start:end]

    # ------------------------------------------------------------ a) 机主待审批页

    def test_owner_home_shows_pending_batch_wiki_and_mode_limits(self):
        req = self._create_batch()
        status, body, headers, _ = self._fetch("/")
        self.assertEqual(status, 200)

        self.assertIn(req["request_id"], body)
        self.assertIn("bob", body)
        self.assertIn("Q3 项目联合风险评估", body)
        self.assertIn("请提供预算科目与供应商风险评估结论", body)
        self.assertIn("2026 Q3 项目预算草案（内部）", body)
        self.assertIn("供应商风险评估报告（草稿）", body)
        self.assertIn("这份文件是 ClearLink 2026 年 Q3 项目预算草案", body)
        self.assertIn("供应商折扣底线", body)
        self.assertIn("内容哈希匹配", body)
        self.assertIn('action="/decide"', body)
        self.assertIn('name="csrf_token"', body)
        self.assertIn(f'value="{self.csrf}"', body)
        self.assertIn('name="request_id"', body)
        self.assertIn('name="note"', body)
        self.assertIn("amber-q3-budget", body)
        self.assertIn("amber-vendor-risk", body)

        for item in req["items"]:
            iid = item["item_id"]
            self.assertIn(f'name="decision__{iid}"', body)
            self.assertIn(f'name="mode__{iid}"', body)
            self.assertIn(f'name="note__{iid}"', body)
            self.assertIn(f'<input type="hidden" name="mode__{iid}" value="original">', body)
            # 旧版只剩一个选项的下拉框已移除，改为只读徽章 + 隐藏字段
            self.assertNotIn(f'<select id="mode__{iid}"', body)
            self.assertIn(
                '<option value="approve" selected>批准（approve）</option>', body
            )

        self.assertIn("批准即按原文（original）发放 · 不限次数 · 内容更新仍有效", body)
        self.assertIn('name="grant_ttl_seconds"', body)
        self.assertIn('<option value="604800" selected>7 天（默认）</option>', body)
        self.assertIn('placeholder="可选：说明批准范围或拒绝理由"', body)
        self.assertIn("7 天内有效", body)

        self.assertNotIn("sk-demo-1234567890abcdef", body)
        self.assertNotIn("8.5 折", body)
        self.assertNotIn("11010519491231002X", body)
        # 通过查询令牌首次访问后下发 HttpOnly + SameSite=Strict 会话 Cookie
        cookie = headers.get("Set-Cookie", "")
        self.assertIn("clearlink_session=", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)

    # ------------------------------------------------------------ b) 提交审批决定

    def test_post_decide_approve_and_deny_updates_request_to_partial(self):
        req = self._create_batch()
        by_resource = {item["resource_id"]: item for item in req["items"]}
        budget = by_resource["amber-q3-budget"]
        vendor = by_resource["amber-vendor-risk"]
        request_id = req["request_id"]
        form = [
            ("request_id", request_id),
            ("note", "本次仅提供摘要"),
            (f"decision__{budget['item_id']}", "approve"),
            (f"mode__{budget['item_id']}", "summary"),
            (f"note__{budget['item_id']}", "预算仅给摘要"),
            (f"decision__{vendor['item_id']}", "deny"),
            (f"mode__{vendor['item_id']}", "summary"),
            (f"note__{vendor['item_id']}", "风险报告暂不提供"),
        ]
        status, body, headers, location = self._fetch(
            "/decide", form=form, headers={"Origin": self.base_url}
        )
        self.assertEqual(status, 303)
        self.assertTrue(location.startswith("/?token="), location)
        self.assertTrue(location.endswith("#decided"), location)
        self.assertIn("已提交审批决定", body)
        self.assertIn("Content-Type", headers)

        # 跟随重定向（token 已包含在 Location 中）
        status2, body2, _, _ = self._fetch(location, token=False)
        self.assertEqual(status2, 200)
        self.assertIn("待审批批量申请", body2)
        self.assertNotIn(request_id, body2)

        fresh = Store(self.db_path)
        try:
            request_row = fresh.get_request(request_id)
            self.assertIsNotNone(request_row)
            self.assertEqual(request_row["status"], "PARTIAL")
            self.assertEqual(request_row["decision_note"], "本次仅提供摘要")
            budget_row = fresh.get_item(budget["item_id"])
            vendor_row = fresh.get_item(vendor["item_id"])
            self.assertEqual(budget_row["status"], "APPROVED")
            # 批准后统一按原文（original）发放
            self.assertEqual(budget_row["approved_mode"], "original")
            self.assertEqual(budget_row["decided_by"], "alice")
            self.assertIsNotNone(budget_row["grant_id"])
            self.assertEqual(vendor_row["status"], "DENIED")
            self.assertIsNone(vendor_row["grant_id"])
            grant = fresh.get_grant(budget_row["grant_id"])
            self.assertEqual(grant["recipient_id"], "bob")
            self.assertEqual(grant["mode"], "original")
            self.assertEqual(grant["status"], "ACTIVE")
            self.assertEqual(grant["uses_left"], -1)
        finally:
            fresh.close()

    # ------------------------------------------------------------ c) 请求方视图（独立服务身份）

    def test_member_server_view_only_shows_own_status_without_decision_controls(self):
        req = self._create_batch()
        bob_server, bob_base, _ = self._extra_server("bob")
        status, body, _, _ = self._fetch(
            "/", base_url=bob_base, access_token=bob_server.access_token
        )
        self.assertEqual(status, 200)
        self.assertNotIn('name="decision__', body)
        self.assertNotIn('action="/decide"', body)
        self.assertNotIn('name="csrf_token"', body)
        self.assertIn("我的审批申请", body)
        self.assertIn(req["request_id"], body)
        self.assertIn("2026 Q3 项目预算草案（内部）", body)
        self.assertIn("PENDING", body)
        self.assertNotIn("sk-demo-1234567890abcdef", body)
        # 机主服务仍有审批控件
        status_alice, body_alice, _, _ = self._fetch("/")
        self.assertEqual(status_alice, 200)
        self.assertIn('name="decision__', body_alice)

    # ------------------------------------------------------------ c2) 身份伪造 / CSRF / 访问令牌

    def test_identity_cannot_be_switched_and_spoofed_approval_rejected(self):
        req = self._create_batch(
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "original", "reason": "尝试骗取原文"}]
        )
        request_id = req["request_id"]
        item = req["items"][0]
        # 查询参数切身份被拒
        for path in ("/?user=bob", "/?user=ghost", "/catalog?user=bob", "/audit?user=bob"):
            status, body, _, _ = self._fetch(path)
            self.assertEqual(status, 403, path)
            self.assertIn("PERMISSION_DENIED", body)

        # 表单 user=bob 冒充审批（即使带有效 token+csrf）→ 403，状态仍 PENDING
        spoof_form = [
            ("user", "bob"),
            ("request_id", request_id),
            (f"decision__{item['item_id']}", "approve"),
            (f"mode__{item['item_id']}", "original"),
        ]
        status, body, _, _ = self._fetch("/decide", form=spoof_form)
        self.assertEqual(status, 403)
        self.assertEqual(self.store.get_request(request_id)["status"], "PENDING")

        # 缺少/错误 CSRF → 403，状态仍 PENDING
        good_form = [
            ("user", "alice"),
            ("request_id", request_id),
            (f"decision__{item['item_id']}", "deny"),
        ]
        status, _, _, _ = self._fetch("/decide", form=good_form, add_csrf=False)
        self.assertEqual(status, 403)
        status, _, _, _ = self._fetch(
            "/decide", form=good_form, add_csrf=False, headers={"X-Test": "1"}
        )
        # 额外参数不带 csrf
        self.assertEqual(status, 403)
        self.assertEqual(self.store.get_request(request_id)["status"], "PENDING")

        # 正确 csrf 但跨站 Origin → 403
        status, _, _, _ = self._fetch(
            "/decide", form=good_form, headers={"Origin": "https://evil.example"}
        )
        self.assertEqual(status, 403)
        self.assertEqual(self.store.get_request(request_id)["status"], "PENDING")

        # 正确 csrf 但跨站 Referer → 403
        status, _, _, _ = self._fetch(
            "/decide", form=good_form, headers={"Referer": "https://evil.example/form"}
        )
        self.assertEqual(status, 403)
        self.assertEqual(self.store.get_request(request_id)["status"], "PENDING")

        # 同源 + 正确 csrf + 固定身份 → 成功
        status, _, _, _ = self._fetch(
            "/decide", form=good_form, headers={"Origin": self.base_url, "Referer": self.base_url + "/"}
        )
        self.assertEqual(status, 303)
        self.assertEqual(self.store.get_request(request_id)["status"], "DENIED")

    def test_access_token_required_and_cookie_session_works(self):
        # 无令牌访问页面/提交均 401；健康检查公开
        for path in ("/", "/catalog", "/audit", "/?user=alice"):
            status, body, _, _ = self._fetch(path, token=False)
            self.assertEqual(status, 401, path)
        status, body, _, _ = self._fetch("/healthz", token=False)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"status": "ok"})

        status, _, _, _ = self._fetch("/decide", form={"request_id": "req_x"}, token=False)
        self.assertEqual(status, 401)
        status, _, _, _ = self._fetch("/", token=False, headers={"Cookie": "clearlink_session=wrong"})
        self.assertEqual(status, 401)

        # 首次带 token 获取 Cookie 后，仅凭 Cookie 可继续访问页面
        status, _, headers, _ = self._fetch("/")
        self.assertEqual(status, 200)
        cookie_value = headers.get("Set-Cookie", "").split(";", 1)[0]
        self.assertTrue(cookie_value.startswith("clearlink_session="))
        status2, body2, _, _ = self._fetch(
            "/catalog", token=False, headers={"Cookie": cookie_value}
        )
        self.assertEqual(status2, 200)
        self.assertIn("数据目录", body2)

    # ------------------------------------------------------------ d) 审计页权限

    def test_audit_requires_owner_and_shows_batch_decided(self):
        req = self._create_batch()
        alice = ClearLinkService(self.store, "alice")
        pending = alice.list_approvals("PENDING")["requests"]
        target = next(r for r in pending if r["request_id"] == req["request_id"])
        decisions = [
            {
                "item_id": item["item_id"],
                "decision": "approve",
                "approved_mode": item["requested_mode"],
            }
            for item in target["items"]
        ]
        alice.decide_batch(req["request_id"], decisions, note="全批通过")

        status_owner, body_owner, _, _ = self._fetch("/audit")
        self.assertEqual(status_owner, 200)
        self.assertIn("batch_decided", body_owner)
        self.assertIn("grant_issued", body_owner)
        self.assertIn("审计哈希链校验通过", body_owner)
        self.assertIn(req["request_id"], body_owner)

        # member 身份的独立审批台访问审计 → 403
        bob_server, bob_base, _ = self._extra_server("bob")
        status_member, body_member, _, _ = self._fetch(
            "/audit", base_url=bob_base, access_token=bob_server.access_token
        )
        self.assertEqual(status_member, 403)
        self.assertIn("PERMISSION_DENIED", body_member)

    # ------------------------------------------------------------ e) XSS 转义

    def test_purpose_with_script_is_escaped(self):
        self._create_batch(
            purpose="联合审查<script>alert(1)</script>",
            question='"><img src=x onerror=alert(2)>',
        )
        status, body, headers, _ = self._fetch("/")
        self.assertEqual(status, 200)
        self.assertNotIn("<script>alert(1)</script>", body)
        self.assertNotIn("<img src=x", body)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", body)
        self.assertIn("&lt;img src=x onerror=alert(2)&gt;", body)
        # 可信内联脚本必须全部带 CSP nonce，且响应头 CSP 的 nonce 与之一致
        script_tags = re.findall(r"<script[^>]*>", body)
        self.assertTrue(script_tags)
        nonces = set()
        for tag in script_tags:
            match = re.match(r'^<script nonce="([^"]+)">$', tag)
            self.assertIsNotNone(match, tag)
            nonces.add(match.group(1))
        self.assertEqual(len(nonces), 1)
        csp = headers.get("Content-Security-Policy", "")
        nonce = next(iter(nonces))
        self.assertIn(f"script-src 'nonce-{nonce}'", csp)
        self.assertIn("default-src 'none'", csp)
        self.assertIn("connect-src 'self'", csp)

        query = urllib.parse.quote("<script>alert(1)</script>")
        status2, body2, _, _ = self._fetch(f"/catalog?q={query}")
        self.assertEqual(status2, 200)
        self.assertNotIn("<script", body2)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", body2)

        status3, body3, _, _ = self._fetch(
            "/decide",
            form={
                "request_id": "<script>alert(3)</script>",
                "decision__itm_x": "approve",
            },
        )
        self.assertEqual(status3, 404)
        self.assertNotIn("<script", body3)
        self.assertIn("&lt;script&gt;alert(3)&lt;/script&gt;", body3)

    # ------------------------------------------------------------ f) 非法请求 4xx

    def test_invalid_requests_return_4xx_not_500(self):
        req = self._create_batch()
        request_id = req["request_id"]
        first_item = req["items"][0]["item_id"]
        error_statuses = []

        status, body, _, _ = self._fetch(
            "/decide",
            form={"request_id": "req_does_not_exist", f"decision__{first_item}": "approve"},
            headers={"Origin": self.base_url},
        )
        error_statuses.append(status)
        self.assertEqual(status, 404)
        self.assertIn("NOT_FOUND", body)
        self.assertIn("<html", body.lower())

        status, body, _, _ = self._fetch(
            "/decide",
            form={"request_id": request_id, f"decision__{first_item}": "approve", f"mode__{first_item}": "summary"},
            headers={"Origin": self.base_url},
        )
        error_statuses.append(status)
        self.assertEqual(status, 400)
        self.assertIn("VALIDATION_ERROR", body)
        fresh = Store(self.db_path)
        try:
            self.assertEqual(fresh.get_request(request_id)["status"], "PENDING")
            self.assertEqual(fresh.get_item(first_item)["status"], "PENDING")
        finally:
            fresh.close()

        # 缺少 request_id -> 400
        status, body, _, _ = self._fetch("/decide", form={"note": "x"}, headers={"Origin": self.base_url})
        error_statuses.append(status)
        self.assertEqual(status, 400)
        self.assertIn("VALIDATION_ERROR", body)

        # 非法 decision 值 -> 400
        status, body, _, _ = self._fetch(
            "/decide",
            form={"request_id": request_id, f"decision__{first_item}": "maybe"},
            headers={"Origin": self.base_url},
        )
        error_statuses.append(status)
        self.assertEqual(status, 400)
        self.assertIn("VALIDATION_ERROR", body)

        # 非法 released mode 枚举 -> 400
        summary_item = next(i["item_id"] for i in req["items"] if i["requested_mode"] == "summary")
        form = [
            ("request_id", request_id),
            (f"decision__{first_item}", "deny"),
            (f"decision__{summary_item}", "approve"),
            (f"mode__{summary_item}", "not-a-mode"),
        ]
        status, body, _, _ = self._fetch("/decide", form=form, headers={"Origin": self.base_url})
        error_statuses.append(status)
        self.assertEqual(status, 400)
        self.assertIn("VALIDATION_ERROR", body)

        status, body, _, _ = self._fetch("/not-a-route")
        error_statuses.append(status)
        self.assertEqual(status, 404)
        self.assertIn("NOT_FOUND", body)

        self.assertTrue(error_statuses)
        for code in error_statuses:
            self.assertGreaterEqual(code, 400)
            self.assertLess(code, 500)

    # ------------------------------------------------------------ g) 健康检查与目录

    def test_healthz_returns_json_ok(self):
        status, body, headers, _ = self._fetch("/healthz", token=False)
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers.get("Content-Type", ""))
        self.assertEqual(json.loads(body), {"status": "ok"})

    def test_catalog_shows_green_and_amber_wiki_not_red(self):
        status, body, _, _ = self._fetch("/catalog")
        self.assertEqual(status, 200)
        self.assertIn("green-team-handbook", body)
        self.assertIn("amber-q3-budget", body)
        self.assertIn("供应商风险评估报告（草稿）", body)
        self.assertIn("这份文件是 ClearLink 2026 年 Q3 项目预算草案", body)
        self.assertIn("供应商折扣底线", body)
        self.assertNotIn("red-ma-target", body)
        self.assertNotIn("并购意向书", body)
        self.assertNotIn("sk-demo-1234567890abcdef", body)

        query = urllib.parse.quote("候选人 薪资")
        status2, body2, _, _ = self._fetch(f"/catalog?q={query}")
        self.assertEqual(status2, 200)
        self.assertIn("amber-hiring-plan", body2)
        self.assertNotIn("amber-q3-budget", body2)


if __name__ == "__main__":
    unittest.main()
