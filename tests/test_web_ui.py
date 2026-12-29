"""本地 Web 审批台测试：零第三方依赖，urllib.request 驱动真实 HTTP 服务。

覆盖：访问令牌、固定审批身份（禁止 user 切换）、CSRF/Origin 校验、批量审批、HTML 转义与 4xx 边界。
"""

import _bootstrap  # noqa: F401

import concurrent.futures
import json
import os
import re
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

from clearlink.errors import ValidationError
from clearlink.seed import seed_demo
from clearlink.service import ClearLinkService
from clearlink.store import Store
from clearlink.web import load_or_create_ui_token, make_server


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
        service = ClearLinkService(self.store, "bob", request_ttl_seconds=604800)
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
            self.assertIn(f'<select id="mode__{iid}" name="mode__{iid}" data-mode-select>', body)
            self.assertIn(f'name="one_time__{iid}"', body)
            self.assertIn(f'name="pin_content_hash__{iid}"', body)
            self.assertNotIn(f'<input type="hidden" name="mode__{iid}" value="original">', body)
            self.assertIn('value="original" selected', body)
            for mode in ("redacted", "excerpt", "summary"):
                self.assertIn(f'<option value="{mode}"', body)

        # 高敏项（预算文档命中身份证/银行卡/API 密钥）默认不预选 approve；普通项保持低摩擦默认批准
        by_resource = {item["resource_id"]: item for item in req["items"]}
        high_iid = by_resource["amber-q3-budget"]["item_id"]
        normal_iid = by_resource["amber-vendor-risk"]["item_id"]
        def _item_fragment(item_id):
            start = body.index(f'data-item-id="{item_id}"')
            next_item = body.find('<div class="item"', start + 1)
            next_actions = body.find('<div class="actions">', start + 1)
            candidates = [pos for pos in (next_item, next_actions) if pos != -1]
            end = min(candidates) if candidates else len(body)
            return body[start:end]

        high_frag = _item_fragment(high_iid)
        self.assertIn('<option value="" selected>— 请选择 —</option>', high_frag)
        self.assertNotIn('<option value="approve" selected>', high_frag)
        self.assertIn("命中高敏信息，请审阅后决定", high_frag)
        normal_frag = _item_fragment(normal_iid)
        self.assertIn('<option value="approve" selected>批准（approve）</option>', normal_frag)
        self.assertIn("命中", body)
        self.assertIn("处敏感信息", body)
        self.assertIn("预览正文与敏感点", body)
        self.assertIn("确认已阅", body)
        self.assertIn("全部批准", body)
        self.assertIn("全部拒绝", body)
        self.assertIn('id="confirm-modal"', body)
        self.assertIn('id="preview-drawer"', body)
        self.assertIn("提交前汇总确认", body)

        self.assertIn('name="grant_ttl_seconds"', body)
        self.assertIn('<option value="604800" selected>7 天（默认）</option>', body)
        self.assertIn('placeholder="可选：说明批准范围或拒绝理由"', body)
        self.assertIn("7 天有效", body)

        self.assertNotIn("sk-demo-1234567890abcdef", body)
        self.assertNotIn("8.5 折", body)
        self.assertNotIn("11010519491231002X", body)
        # 通过查询令牌首次访问后下发 HttpOnly + SameSite=Lax + Max-Age 会话 Cookie
        cookie = headers.get("Set-Cookie", "")
        self.assertIn("clearlink_session=", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertIn("Max-Age=2592000", cookie)
        # 全站公共模板包含深色模式与通知轮询脚本，且不再出现 demo/无生产级鉴权文案
        self.assertIn("prefers-color-scheme: dark", body)
        self.assertNotIn("无生产级登录鉴权", body)
        self.assertNotIn("本地审批台 · demo", body)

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
        self.assertEqual(location, "/#decided")
        self.assertNotIn("token=", location)
        self.assertIn("正在跳转", body)
        self.assertNotIn("已提交审批决定", body)
        self.assertIn("Content-Type", headers)

        # 跟随重定向：使用会话 Cookie（不再依赖 URL 里的 token）
        set_cookie = headers.get("Set-Cookie", "")
        self.assertIn("clearlink_session=", set_cookie)
        cookie_value = set_cookie.split(";", 1)[0]
        status2, body2, _, _ = self._fetch(
            "/", token=False, headers={"Cookie": cookie_value}
        )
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
            # 机主在表单显式选择 summary 时按摘要形态发放
            self.assertEqual(budget_row["approved_mode"], "summary")
            self.assertEqual(budget_row["decided_by"], "alice")
            self.assertIsNotNone(budget_row["grant_id"])
            self.assertEqual(vendor_row["status"], "DENIED")
            self.assertIsNone(vendor_row["grant_id"])
            grant = fresh.get_grant(budget_row["grant_id"])
            self.assertEqual(grant["recipient_id"], "bob")
            self.assertEqual(grant["mode"], "summary")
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
        status2, body2, headers2, _ = self._fetch(f"/catalog?q={query}")
        self.assertEqual(status2, 200)
        # 全站模板自带的可信内联脚本必须全部带 CSP nonce，注入脚本只能以转义文本出现
        self.assertNotIn("<script>alert(1)</script>", body2)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", body2)
        script_tags2 = re.findall(r"<script[^>]*>", body2)
        nonce_match = re.search(r"script-src 'nonce-([^']+)'", headers2["Content-Security-Policy"])
        self.assertIsNotNone(nonce_match)
        for tag in script_tags2:
            self.assertEqual(tag, f'<script nonce="{nonce_match.group(1)}">')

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

    # ------------------------------------------------------------ h) 正文预览 API 与分级释放参数

    def test_preview_endpoint_and_tiered_release_flags(self):
        req = self._create_batch(
            items=[
                {
                    "resource_id": "amber-q3-budget",
                    "requested_mode": "summary",
                    "reason": "预算摘要核对",
                }
            ]
        )
        request_id = req["request_id"]
        item = req["items"][0]
        iid = item["item_id"]

        # 机主带令牌可读取预览 JSON：返回截断正文、命中位置与高敏标记，且禁止缓存
        status, body, headers, _ = self._fetch("/api/preview/amber-q3-budget")
        self.assertEqual(status, 200)
        self.assertIn("no-store", headers.get("Cache-Control", ""))
        preview = json.loads(body)
        self.assertEqual(preview["resource_id"], "amber-q3-budget")
        self.assertTrue(preview["high_risk"])
        self.assertIn("ClearLink 2026 Q3 项目预算草案", preview["content"])
        self.assertTrue(preview["highlights"])
        self.assertGreater(preview["dlp_counts"].get("api_key", 0), 0)
        self.assertTrue(preview["truncated"] is False or preview["returned_chars"] <= 8000)
        # 预览审计只记录元数据，不写入原文敏感值
        preview_events = [
            event for event in self.store.list_audit(500)
            if event.get("action") == "owner_preview_viewed"
        ]
        self.assertTrue(preview_events)
        audit_dump = json.dumps(preview_events, ensure_ascii=False)
        self.assertNotIn("sk-demo-1234567890abcdef", audit_dump)
        self.assertNotIn("11010519491231002X", audit_dump)

        # 未鉴权 -> 401 JSON + no-store
        status, body, headers, _ = self._fetch("/api/preview/amber-q3-budget", token=False)
        self.assertEqual(status, 401)
        self.assertIn("no-store", headers.get("Cache-Control", ""))
        self.assertEqual(json.loads(body)["error"], "UNAUTHENTICATED")
        self.assertNotIn("ClearLink 2026 Q3", body)

        # 非机主（bob 为普通成员）-> 403 JSON + no-store
        bob_server, bob_base, _ = self._extra_server("bob")
        status, body, headers, _ = self._fetch(
            "/api/preview/amber-q3-budget",
            base_url=bob_base,
            access_token=bob_server.access_token,
        )
        self.assertEqual(status, 403)
        self.assertIn("no-store", headers.get("Cache-Control", ""))
        self.assertEqual(json.loads(body)["error"], "PERMISSION_DENIED")
        self.assertNotIn("ClearLink 2026 Q3", body)

        # 机主尝试通过 user 参数切身份 -> 403
        status, body, _, _ = self._fetch("/api/preview/amber-q3-budget?user=bob")
        self.assertEqual(status, 403)
        self.assertNotIn("ClearLink 2026 Q3", body)

        # 空决定（高敏项默认「— 请选择 —」）提交 -> 清晰 400，不改变状态
        status, body, _, _ = self._fetch(
            "/decide",
            form={"request_id": request_id, f"decision__{iid}": ""},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 400)
        self.assertIn("VALIDATION_ERROR", body)
        self.assertIn("请", body)
        self.assertEqual(self.store.get_request(request_id)["status"], "PENDING")
        self.assertEqual(self.store.get_item(iid)["status"], "PENDING")

        # approved_mode=redacted + one_time=1 + pin_content_hash=1 真正按新形态生效
        form = [
            ("request_id", request_id),
            (f"decision__{iid}", "approve"),
            (f"mode__{iid}", "redacted"),
            (f"one_time__{iid}", "1"),
            (f"pin_content_hash__{iid}", "1"),
            (f"note__{iid}", "仅提供脱敏一次"),
        ]
        status, body, _, location = self._fetch(
            "/decide", form=form, headers={"Origin": self.base_url}
        )
        self.assertEqual(status, 303, body[:400])
        self.assertEqual(location, "/#decided")
        fresh = Store(self.db_path)
        try:
            request_row = fresh.get_request(request_id)
            item_row = fresh.get_item(iid)
            self.assertEqual(request_row["status"], "APPROVED")
            self.assertEqual(item_row["approved_mode"], "redacted")
            self.assertIsNotNone(item_row["grant_id"])
            grant = fresh.get_grant(item_row["grant_id"])
            self.assertEqual(grant["mode"], "redacted")
            self.assertEqual(grant["uses_left"], 1)
            self.assertEqual(grant["pin_content_hash"], 1)
            self.assertEqual(grant["content_hash"], item["content_hash"])
        finally:
            fresh.close()

    # ------------------------------------------------------------ i) 401 解锁、Cookie 与令牌持久化

    def test_401_unlock_form_cookie_lax_redirect_clean_and_token_persistence(self):
        # 401 页面包含令牌解锁表单，而不是只给死链
        status, body, _, _ = self._fetch("/catalog", token=False)
        self.assertEqual(status, 401)
        self.assertIn('action="/unlock"', body)
        self.assertIn('name="token_or_url"', body)
        self.assertIn("粘贴终端访问令牌或完整启动 URL 解锁", body)
        self.assertIn("解锁并继续", body)
        csrf_match = re.search(r'name="csrf_token" value="([^"]+)"', body)
        self.assertIsNotNone(csrf_match)
        form_csrf = csrf_match.group(1)

        # 错误令牌 -> 401 并停留在解锁页
        status, body, _, _ = self._fetch(
            "/unlock",
            form={
                "csrf_token": form_csrf,
                "token_or_url": "not-a-valid-token",
                "next": "/catalog",
            },
            headers={"Origin": self.base_url},
            token=False,
            add_csrf=False,
        )
        self.assertEqual(status, 401)
        self.assertIn("令牌无效", body)
        self.assertIn('action="/unlock"', body)

        # 粘贴完整启动 URL 解锁成功 -> 303 跳回原路径且 Location 不含 token，Cookie 为 Lax + Max-Age
        status, body, headers, location = self._fetch(
            "/unlock",
            form={
                "csrf_token": form_csrf,
                "token_or_url": f"{self.base_url}/?token={self.token}",
                "next": "/catalog",
            },
            headers={"Origin": self.base_url},
            token=False,
            add_csrf=False,
        )
        self.assertEqual(status, 303, body[:400])
        self.assertEqual(location, "/catalog")
        self.assertNotIn("token=", location)
        set_cookie = headers.get("Set-Cookie", "")
        self.assertIn("clearlink_session=", set_cookie)
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Lax", set_cookie)
        self.assertIn("Max-Age=2592000", set_cookie)
        cookie_value = set_cookie.split(";", 1)[0]
        status, body, _, _ = self._fetch(
            "/catalog", token=False, headers={"Cookie": cookie_value}
        )
        self.assertEqual(status, 200)
        self.assertIn("数据目录", body)

        # 解锁表单也拒绝跨站 Origin
        status, body, _, _ = self._fetch(
            "/unlock",
            form={"csrf_token": form_csrf, "token_or_url": self.token, "next": "/"},
            headers={"Origin": "https://evil.example"},
            token=False,
            add_csrf=False,
        )
        self.assertEqual(status, 403)
        self.assertIn("Origin 校验失败", body)

        # load_or_create_ui_token 写入 <home>/.ui-token 并跨重启复用；显式 access_token 优先
        persist_home = self.tmpdir / "persist-home"
        token1 = load_or_create_ui_token(persist_home)
        token2 = load_or_create_ui_token(persist_home)
        self.assertEqual(token1, token2)
        token_file = persist_home / ".ui-token"
        self.assertTrue(token_file.exists())
        self.assertEqual(token_file.read_text(encoding="utf-8").strip(), token1)
        if os.name != "nt":
            self.assertEqual(token_file.stat().st_mode & 0o777, 0o600)

        s1 = make_server("127.0.0.1", 0, db_path=self.db_path, home=persist_home)
        s2 = make_server("127.0.0.1", 0, db_path=self.db_path, home=persist_home)
        explicit = make_server(
            "127.0.0.1", 0, db_path=self.db_path, home=persist_home, access_token="explicit-token-xyz"
        )
        try:
            self.assertEqual(s1.access_token, token1)
            self.assertEqual(s2.access_token, token1)
            self.assertEqual(explicit.access_token, "explicit-token-xyz")
            self.assertNotEqual(s1.csrf_token, s2.csrf_token)
        finally:
            s1.server_close()
            s2.server_close()
            explicit.server_close()

    def test_ui_token_hardening_rejects_symlink_and_is_concurrency_safe(self):
        # 并发创建：O_EXCL 保证只有一个胜出者，其余线程重试读取同一令牌
        concurrent_home = self.tmpdir / "concurrent-token-home"
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            tokens = list(
                pool.map(lambda _i: load_or_create_ui_token(concurrent_home), range(8))
            )
        self.assertEqual(len(set(tokens)), 1, tokens)
        token_file = concurrent_home / ".ui-token"
        self.assertEqual(token_file.read_text(encoding="utf-8").strip(), tokens[0])

        # 目标 .ui-token 为符号链接时必须拒绝，且不得改写链接指向文件
        symlink_home = self.tmpdir / "symlink-token-home"
        symlink_home.mkdir(parents=True, exist_ok=True)
        target = self.tmpdir / "outside-target.txt"
        target.write_text("outside-content", encoding="utf-8")
        link_path = symlink_home / ".ui-token"
        try:
            link_path.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("当前环境不允许创建符号链接")
        with self.assertRaises(PermissionError):
            load_or_create_ui_token(symlink_home)
        self.assertEqual(target.read_text(encoding="utf-8"), "outside-content")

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

    # ------------------------------------------------------------ T51-4 public_url 与 /remote 门户二维码

    def test_remote_prefills_public_url_and_renders_portal_qr_without_secrets(self):
        # 未配置 public_url：/remote 不展示门户入口卡片，也不渲染二维码
        status0, body0, _, _ = self._fetch("/remote")
        self.assertEqual(status0, 200)
        self.assertNotIn('id="remote-portal-card"', body0)
        self.assertNotIn("<svg", body0)

        owner_token = "owner-secret-token-1234567890abcdef"
        server = make_server(
            "127.0.0.1",
            0,
            db_path=self.db_path,
            default_user="alice",
            access_token=owner_token,
            public_url="https://demo.trycloudflare.com/",
        )
        base_url, thread = self._serve(server)
        self.addCleanup(self._stop_server, server, thread)
        self.assertEqual(server.public_url, "https://demo.trycloudflare.com")

        status, body, headers, _ = self._fetch(
            "/remote", base_url=base_url, access_token=owner_token
        )
        self.assertEqual(status, 200)
        self.assertIn("default-src 'none'", headers.get("Content-Security-Policy", ""))
        self.assertIn("script-src 'nonce-", headers.get("Content-Security-Policy", ""))
        # 自动预填对外网关地址输入框（已去掉尾斜杠）
        self.assertIn(
            'id="invite-public-url" name="public_url" maxlength="300" '
            'value="https://demo.trycloudflare.com"',
            body,
        )
        # 当前公网访客门户入口卡片 + 内联原生 SVG 二维码（仅指向公开 /portal）
        self.assertIn('id="remote-portal-card"', body)
        self.assertIn("当前公网访客门户入口", body)
        self.assertIn('id="portal-qr"', body)
        self.assertIn("<svg", body)
        self.assertIn('data-qr-url="https://demo.trycloudflare.com/portal"', body)
        self.assertIn("https://demo.trycloudflare.com/portal", body)
        # 页面与二维码绝不含访问令牌、明文配对码或 token 查询参数
        self.assertNotIn(owner_token, body)
        self.assertNotIn("?token=", body)
        self.assertNotIn("?invite=", body)
        self.assertNotIn("clpair_", body)
        self.assertNotIn("javascript:", body.lower())

    def test_public_url_env_fallback_and_invalid_values_rejected(self):
        with mock.patch.dict(
            os.environ, {"CLEARLINK_PUBLIC_URL": "https://env-portal.example.test"}, clear=False
        ):
            server = make_server("127.0.0.1", 0, db_path=self.db_path, default_user="alice")
        try:
            self.assertEqual(server.public_url, "https://env-portal.example.test")
        finally:
            server.server_close()

        for bad in (
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "https://example.com/\nonload=alert(1)",
            "https://example.com/\" onmouseover=\"alert(1)",
            "ftp://example.com",
            "//example.com/no-scheme",
            "https://example.com/a b",
            "https://user:pass@example.com",
            "https://example.com/?token=SECRET",
            "https://example.com/#frag",
            "https://example.com/\x9bpath",
            "https://example.com:99999",
            "https://example.com:abc",
        ):
            with self.assertRaises(ValidationError, msg=bad):
                make_server(
                    "127.0.0.1",
                    0,
                    db_path=self.db_path,
                    default_user="alice",
                    public_url=bad,
                )
        # 环境变量中的非法值同样严格拒绝
        with mock.patch.dict(
            os.environ, {"CLEARLINK_PUBLIC_URL": "javascript:alert(1)"}, clear=False
        ):
            with self.assertRaises(ValidationError):
                make_server("127.0.0.1", 0, db_path=self.db_path, default_user="alice")

    def test_public_url_normalizes_path_and_builds_clean_portal_urls(self):
        from clearlink.web import _build_portal_url, _normalize_public_url

        self.assertEqual(
            _normalize_public_url("https://demo.trycloudflare.com/gateway///"),
            "https://demo.trycloudflare.com/gateway",
        )
        self.assertEqual(
            _build_portal_url("https://demo.trycloudflare.com/gateway"),
            "https://demo.trycloudflare.com/gateway/portal",
        )
        server = make_server(
            "127.0.0.1",
            0,
            db_path=self.db_path,
            default_user="alice",
            access_token="owner-token-normalize-check",
            public_url="https://demo.trycloudflare.com/gateway/",
        )
        base_url, thread = self._serve(server)
        self.addCleanup(self._stop_server, server, thread)
        status, body, _, _ = self._fetch(
            "/remote",
            base_url=base_url,
            access_token="owner-token-normalize-check",
        )
        self.assertEqual(status, 200)
        self.assertIn('value="https://demo.trycloudflare.com/gateway"', body)
        self.assertIn(
            'data-qr-url="https://demo.trycloudflare.com/gateway/portal"', body
        )
        self.assertIn(
            'href="https://demo.trycloudflare.com/gateway/portal"', body
        )
        self.assertNotIn("?token=", body)
        self.assertNotIn("user:pass", body)
        self.assertNotIn("#frag", body)


if __name__ == "__main__":
    unittest.main()
