"""ClearLink 本地 Web 审批台增强功能测试（T4）。

覆盖：
1. 顶部导航（机主 5 项 + 待审批角标 / 成员 3 项）；
2. 审批自选授权有效期（grant_ttl_seconds）与授权过期时间断言；
3. 待审批项默认 approve + 未浏览偏暗/鼠标划过永久高亮脚本 + CSP nonce；
4. 「已发授权」页面与单条/多选/一键全部吊销（含 CSRF/Origin/越权拒绝）；
5. 「审批历史」页面（含过滤、授权最新状态）与非机主 403；
6. 通知触达（/api/notifications 鉴权、首页横幅、标为已读、Origin: null 兼容）；
7. 敏感原文不泄漏到页面/API。
"""

from __future__ import annotations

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

from clearlink.errors import ApprovalRequiredError
from clearlink.models import parse_iso
from clearlink.seed import seed_demo
from clearlink.service import ClearLinkService
from clearlink.store import Store
from clearlink.web import make_server


class _RedirectCaught(Exception):
    """捕获 303 重定向，避免 urllib 自动跟随。"""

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


class WebEnhancementsTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_web_enh_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.db_path = self.tmpdir / "clearlink.db"
        self.store = Store(self.db_path)
        self.addCleanup(self.store.close)
        seed_demo(self.store)
        self.server = make_server("127.0.0.1", 0, db_path=self.db_path, default_user="alice")
        self.token = self.server.access_token
        self.csrf = self.server.csrf_token
        self.base_url, self.thread = self._serve(self.server)
        self.addCleanup(self._stop_server, self.server, self.thread)
        self.opener = urllib.request.build_opener(_NoRedirectHandler())

    # ------------------------------------------------------------ 基础设施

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
        return server, base_url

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
        csrf=None,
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
            csrf_token = self.csrf if csrf is None else csrf
            if add_csrf and not any(key == "csrf_token" for key, _ in items):
                items.append(("csrf_token", csrf_token))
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

    def _create_batch(self, *, purpose="Q3 项目联合风险评估", items=None):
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
        created = service.request_access(
            purpose=purpose,
            question="请提供预算科目与供应商风险评估结论",
            items=items,
        )
        self.assertEqual(len(created["requests"]), 1)
        return created["requests"][0]

    def _approve_batch(self, req, *, note="", decisions=None, ttl=None):
        service = ClearLinkService(self.store, "alice")
        if decisions is None:
            decisions = [
                {"item_id": item["item_id"], "decision": "approve", "note": ""}
                for item in req["items"]
            ]
        service.decide_batch(
            req["request_id"], decisions, note=note, grant_ttl_seconds=ttl
        )
        items = self.store.get_items_for_request(req["request_id"])
        return [it["grant_id"] for it in items if it.get("grant_id")]

    # ------------------------------------------------------------ 1) 导航

    def test_owner_and_member_navigation_items(self):
        self._create_batch()
        status, body, _, _ = self._fetch("/")
        self.assertEqual(status, 200)
        for label, href in (
            ("待审批", 'href="/"'),
            ("已发授权", 'href="/grants"'),
            ("审批历史", 'href="/history"'),
            ("数据目录", 'href="/catalog"'),
            ("审计日志", 'href="/audit"'),
        ):
            self.assertIn(label, body)
            self.assertIn(href, body)
        self.assertIn('id="nav-pending-badge"', body)
        self.assertRegex(body, r'id="nav-pending-badge">1</span>')

        bob_server, bob_base = self._extra_server("bob")
        status_m, body_m, _, _ = self._fetch(
            "/",
            base_url=bob_base,
            access_token=bob_server.access_token,
        )
        self.assertEqual(status_m, 200)
        self.assertIn('href="/"', body_m)
        self.assertIn("我的申请", body_m)
        self.assertIn("我的授权", body_m)
        self.assertIn('href="/grants"', body_m)
        self.assertIn('href="/catalog"', body_m)
        self.assertNotIn("审批历史", body_m)
        self.assertNotIn('href="/audit"', body_m)
        self.assertNotIn('id="nav-pending-badge"', body_m)

    # ------------------------------------------------------------ 2) 自选授权有效期

    def test_owner_can_choose_grant_ttl_and_grant_expires_matches(self):
        req = self._create_batch(
            items=[
                {
                    "resource_id": "amber-q3-budget",
                    "requested_mode": "redacted",
                    "reason": "自定义TTL测试",
                }
            ]
        )
        item = req["items"][0]
        request_id = req["request_id"]
        # 先验证页面下拉选项来自 models.GRANT_TTL_OPTIONS 且默认选中 7 天（604800）
        status, page, _, _ = self._fetch("/")
        self.assertEqual(status, 200)
        self.assertIn('name="grant_ttl_seconds"', page)
        self.assertIn('<option value="86400">1 天</option>', page)
        self.assertIn('<option value="259200">3 天</option>', page)
        self.assertIn('<option value="604800" selected>7 天（默认）</option>', page)
        self.assertIn('<option value="1209600">14 天</option>', page)
        self.assertIn('<option value="2592000">30 天</option>', page)

        # 选择 30 天（2592000 秒）提交审批
        form = [
            ("user", "alice"),
            ("request_id", request_id),
            ("grant_ttl_seconds", "2592000"),
            (f"decision__{item['item_id']}", "approve"),
            (f"mode__{item['item_id']}", "original"),
            (f"note__{item['item_id']}", "按 30 天发放"),
        ]
        status, body, _, location = self._fetch(
            "/decide", form=form, headers={"Origin": self.base_url}
        )
        self.assertEqual(status, 303, body)
        self.assertTrue(location.startswith("/?token="))
        self.assertTrue(location.endswith("#decided"))
        self.assertEqual(self.store.get_request(request_id)["status"], "APPROVED")

        item_row = self.store.get_item(item["item_id"])
        self.assertEqual(item_row["approved_mode"], "original")
        grant = self.store.get_grant(item_row["grant_id"])
        self.assertIsNotNone(grant)
        self.assertEqual(grant["status"], "ACTIVE")
        issued = parse_iso(grant["issued_at"])
        expires = parse_iso(grant["expires_at"])
        self.assertEqual(int((expires - issued).total_seconds()), 2592000)

        # 非法有效期拒绝且状态保持 PENDING
        req2 = self._create_batch(
            items=[
                {
                    "resource_id": "amber-q3-budget",
                    "requested_mode": "summary",
                    "reason": "非法TTL测试",
                }
            ]
        )
        item2 = req2["items"][0]
        bad_form = [
            ("request_id", req2["request_id"]),
            ("grant_ttl_seconds", "5"),
            (f"decision__{item2['item_id']}", "approve"),
        ]
        status_bad, body_bad, _, _ = self._fetch(
            "/decide", form=bad_form, headers={"Origin": self.base_url}
        )
        self.assertEqual(status_bad, 400)
        self.assertIn("VALIDATION_ERROR", body_bad)
        self.assertEqual(self.store.get_request(req2["request_id"])["status"], "PENDING")

    # ------------------------------------------------------------ 3) 默认 approve + 浏览追踪 + CSP

    def test_pending_items_default_approve_review_tracking_and_csp_nonce(self):
        req = self._create_batch()
        status, body, headers, _ = self._fetch("/")
        self.assertEqual(status, 200)
        item_card = '<div class="item" data-reviewed="false" data-item-card="1">'
        self.assertEqual(body.count(item_card), len(req["items"]))
        self.assertEqual(body.count('data-item-card="1"'), len(req["items"]))
        self.assertEqual(body.count('<div class="item" data-reviewed="true"'), 0)
        self.assertIn('class="review-pill" data-review-pill>未浏览</span>', body)
        self.assertIn('<option value="approve" selected>批准（approve）</option>', body)
        self.assertEqual(
            body.count('<option value="approve" selected>批准（approve）</option>'),
            len(req["items"]),
        )
        self.assertIn("data-review-progress", body)
        self.assertIn('<strong data-reviewed-count>0</strong>', body)
        self.assertIn("鼠标划过条目后变亮，未划过保持偏暗提醒查看", body)
        self.assertIn("已浏览 ✓", body)

        # 鼠标划过/focus 永久高亮脚本 + 无退回暗态赋值
        self.assertIn('item.setAttribute("data-reviewed", "true")', body)
        self.assertNotIn('setAttribute("data-reviewed", "false")', body)
        self.assertIn('addEventListener("mouseenter", mark)', body)
        self.assertIn('addEventListener("mousemove", mark)', body)
        self.assertIn('addEventListener("focusin", mark)', body)

        # CSP 头含随机 nonce，页面脚本全部带同一 nonce 且无外部脚本
        csp = headers.get("Content-Security-Policy", "")
        self.assertIn("default-src 'none'", csp)
        self.assertIn("style-src 'unsafe-inline'", csp)
        self.assertIn("connect-src 'self'", csp)
        self.assertIn("form-action 'self'", csp)
        self.assertIn("base-uri 'none'", csp)
        match = re.search(r"script-src 'nonce-([^']+)'", csp)
        self.assertIsNotNone(match, csp)
        nonce = match.group(1)
        script_tags = re.findall(r"<script[^>]*>", body)
        self.assertTrue(script_tags)
        for tag in script_tags:
            self.assertEqual(tag, f'<script nonce="{nonce}">')
        self.assertNotIn("<script src=", body)

        # 每次渲染 random nonce 不同
        _, body2, headers2, _ = self._fetch("/")
        csp2 = headers2.get("Content-Security-Policy", "")
        match2 = re.search(r"script-src 'nonce-([^']+)'", csp2)
        self.assertIsNotNone(match2)
        self.assertNotEqual(nonce, match2.group(1))
        self.assertIn(f"<script nonce=\"{match2.group(1)}\">", body2)

    # ------------------------------------------------------------ 4) 已发授权与吊销

    def test_grants_page_lists_issued_and_member_received_readonly(self):
        req = self._create_batch()
        gids = self._approve_batch(req)
        self.assertEqual(len(gids), 2)

        status, body, _, _ = self._fetch("/grants")
        self.assertEqual(status, 200)
        self.assertIn("已发授权", body)
        self.assertIn("共 2 张", body)
        for gid in gids:
            self.assertIn(gid, body)
            self.assertIn(f'value="{gid}"', body)
        self.assertIn("2026 Q3 项目预算草案（内部）", body)
        self.assertIn("amber-q3-budget", body)
        self.assertIn("黄色区 AMBER", body)
        self.assertIn("Bob（请求方学生）", body)
        self.assertIn("ACTIVE", body)
        self.assertIn("兑换次数", body)
        self.assertIn("最近：", body)
        self.assertIn("签发：", body)
        self.assertIn("过期：", body)
        # 筛选 Tab
        for tab in ("ALL", "ACTIVE", "REVOKED", "EXPIRED"):
            self.assertIn(tab, body)
        self.assertIn('href="/grants?status=ALL"', body)
        self.assertIn('href="/grants?status=ACTIVE"', body)
        self.assertIn('href="/grants?status=REVOKED"', body)
        self.assertIn('href="/grants?status=EXPIRED"', body)
        # 机主吊销交互
        self.assertIn('action="/grants/revoke"', body)
        self.assertIn('action="/grants/revoke"', body)
        self.assertIn('name="grant_id"', body)
        self.assertIn('form="grants-bulk-form"', body)
        self.assertIn('name="reason"', body)
        self.assertIn('name="action" value="selected"', body)
        self.assertIn('name="action" value="all_active"', body)
        self.assertIn("吊销所选授权", body)
        self.assertIn("一键吊销全部有效授权", body)
        self.assertIn('name="single_grant_id"', body)
        self.assertIn(">吊销</button>", body)

        # 普通成员只读查看自己收到的授权
        bob_server, bob_base = self._extra_server("bob")
        status_m, body_m, _, _ = self._fetch(
            "/grants",
            base_url=bob_base,
            access_token=bob_server.access_token,
        )
        self.assertEqual(status_m, 200)
        self.assertIn("我的授权", body_m)
        self.assertIn("只读", body_m)
        for gid in gids:
            self.assertIn(gid, body_m)
        self.assertNotIn('action="/grants/revoke"', body_m)
        self.assertNotIn('name="single_grant_id"', body_m)
        self.assertNotIn('name="action" value="all_active"', body_m)
        self.assertNotIn('name="grant_id"', body_m)
        # 不泄漏资源原文敏感值
        self.assertNotIn("sk-demo-1234567890abcdef", body)
        self.assertNotIn("8.5 折", body)
        self.assertNotIn("11010519491231002X", body)
        self.assertNotIn("sk-demo-1234567890abcdef", body_m)

    def test_revoke_single_grant_via_post(self):
        req = self._create_batch()
        gid1, gid2 = self._approve_batch(req)
        status, body, _, location = self._fetch(
            "/grants/revoke",
            form={
                "user": "alice",
                "single_grant_id": gid1,
                "reason": "单条吊销测试",
            },
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 303, body)
        self.assertIn("/grants?", location)
        self.assertIn("revoked=1", location)
        self.assertTrue(location.endswith("#revoked"), location)

        g1 = self.store.get_grant(gid1)
        self.assertEqual(g1["status"], "REVOKED")
        self.assertEqual(g1["revoke_reason"], "单条吊销测试")
        self.assertEqual(g1["revoked_by"], "alice")
        self.assertTrue(g1["revoked_at"])
        self.assertEqual(self.store.get_grant(gid2)["status"], "ACTIVE")

        status2, body2, _, _ = self._fetch(location, token=False)
        self.assertEqual(status2, 200)
        self.assertIn("已吊销", body2)
        self.assertIn("单条吊销测试", body2)
        self.assertIn('id="revoked"', body2)
        # 过滤已吊销 Tab
        status3, body3, _, _ = self._fetch("/grants?status=REVOKED")
        self.assertEqual(status3, 200)
        self.assertIn(gid1, body3)
        self.assertNotIn(gid2, body3)
        # 审计记录
        actions = [e["action"] for e in self.store.list_audit(500)]
        self.assertIn("grant_revoked", actions)
        self.assertIn("grants_revoked_batch", actions)

    def test_revoke_selected_grants_via_post(self):
        req = self._create_batch()
        gid1, gid2 = self._approve_batch(req)
        form = [
            ("user", "alice"),
            ("action", "selected"),
            ("reason", "批量所选吊销"),
            ("grant_id", gid1),
            ("grant_id", gid2),
        ]
        status, body, _, location = self._fetch(
            "/grants/revoke", form=form, headers={"Origin": self.base_url}
        )
        self.assertEqual(status, 303, body)
        self.assertIn("revoked=2", location)
        self.assertTrue(location.endswith("#revoked"))
        self.assertEqual(self.store.get_grant(gid1)["status"], "REVOKED")
        self.assertEqual(self.store.get_grant(gid2)["status"], "REVOKED")
        self.assertEqual(self.store.get_grant(gid1)["revoke_reason"], "批量所选吊销")
        self.assertEqual(self.store.get_grant(gid2)["revoke_reason"], "批量所选吊销")

        # 未勾选任何授权提交「吊销所选」→ 400 校验错误
        status_bad, body_bad, _, _ = self._fetch(
            "/grants/revoke",
            form={"user": "alice", "action": "selected"},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status_bad, 400)
        self.assertIn("VALIDATION_ERROR", body_bad)

    def test_revoke_all_active_grants_via_post(self):
        req = self._create_batch()
        gid1, gid2 = self._approve_batch(req)
        # 先单条吊销一张，验证一键全部只吊销剩余有效授权并跳过非 ACTIVE
        self._fetch(
            "/grants/revoke",
            form={"user": "alice", "single_grant_id": gid1, "reason": "先吊销一条"},
            headers={"Origin": self.base_url},
        )
        status, body, _, location = self._fetch(
            "/grants/revoke",
            form={"user": "alice", "action": "all_active", "reason": "一键全部吊销"},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 303, body)
        self.assertIn("revoked=1", location)
        self.assertTrue(location.endswith("#revoked"))
        self.assertEqual(self.store.get_grant(gid1)["status"], "REVOKED")
        self.assertEqual(self.store.get_grant(gid2)["status"], "REVOKED")
        self.assertEqual(self.store.get_grant(gid2)["revoke_reason"], "一键全部吊销")
        # 已吊销授权被跳过，不会重复计入吊销条数
        status_follow, follow_body, _, _ = self._fetch(location, token=False)
        self.assertEqual(status_follow, 200)
        self.assertIn("已吊销", follow_body)
        self.assertIn('id="revoked"', follow_body)
        # 已吊销授权复选框不可选
        _, page, _, _ = self._fetch("/grants?status=REVOKED")
        self.assertIn("disabled", page)
        # 过滤 ACTIVE 页面为空
        status_active, body_active, _, _ = self._fetch("/grants?status=ACTIVE")
        self.assertEqual(status_active, 200)
        self.assertIn("当前筛选条件下没有授权记录", body_active)

    def test_grants_page_passthrough_warning_and_disable_button(self):
        req = self._create_batch()
        self._approve_batch(req)
        ClearLinkService(self.store, "alice").set_access_policy(
            amber_mode="passthrough", red_mode="passthrough"
        )

        status, body, _, _ = self._fetch("/grants")
        self.assertEqual(status, 200)
        self.assertIn('id="passthrough-warning"', body)
        self.assertIn("当前处于通行模式", body)
        self.assertIn("吊销单条授权会立即拦住该资源的直读", body)
        self.assertIn("一键吊销全部会自动同步关闭通行模式", body)
        self.assertIn("立即关闭通行模式（恢复审批）", body)
        self.assertIn('action="/policy"', body)
        self.assertIn('name="csrf_token"', body)
        self.assertIn('name="user" value="alice"', body)
        self.assertIn('name="amber_mode" value="approval"', body)
        self.assertIn('name="red_mode" value="company"', body)
        self.assertIn("一键吊销全部有效授权（同时自动关闭通行模式）", body)

        # 点击“立即关闭通行模式（恢复审批）”对应 POST /policy
        status_post, body_post, _, location = self._fetch(
            "/policy",
            form={"user": "alice", "amber_mode": "approval", "red_mode": "company"},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status_post, 303, body_post)
        self.assertIn("#policy", location)
        policy = self.store.get_access_policy("alice")
        self.assertEqual(policy["amber_mode"], "approval")
        self.assertEqual(policy["red_mode"], "company")

        status2, body2, _, _ = self._fetch("/grants")
        self.assertEqual(status2, 200)
        self.assertNotIn('id="passthrough-warning"', body2)
        self.assertNotIn("立即关闭通行模式（恢复审批）", body2)

    def test_grants_revoke_all_via_web_auto_disables_passthrough_and_blocks_bob(self):
        req = self._create_batch()
        gids = self._approve_batch(req)
        self.assertEqual(len(gids), 2)
        ClearLinkService(self.store, "alice").set_access_policy(amber_mode="passthrough")
        bob_service = ClearLinkService(self.store, "bob")
        self.assertEqual(
            bob_service.read_resource("amber-q3-budget")["access"], "passthrough"
        )

        status, body, _, location = self._fetch(
            "/grants/revoke",
            form={"user": "alice", "action": "all_active", "reason": "Web 一键吊销"},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 303, body)
        self.assertIn("revoked=2", location)
        self.assertIn("policy_reset=1", location)
        self.assertTrue(location.endswith("#revoked"))
        self.assertEqual(self.store.get_grant(gids[0])["status"], "REVOKED")
        self.assertEqual(self.store.get_grant(gids[1])["status"], "REVOKED")
        self.assertEqual(
            self.store.get_access_policy("alice")["amber_mode"], "approval"
        )

        status2, page, _, _ = self._fetch(location, token=False)
        self.assertEqual(status2, 200)
        self.assertIn('id="revoked"', page)
        self.assertIn("已吊销", page)
        self.assertIn("自动关闭通行模式", page)
        self.assertIn("恢复审批", page)
        self.assertIn("对方无法再读取", page)
        self.assertNotIn('id="passthrough-warning"', page)

        with self.assertRaises(ApprovalRequiredError):
            ClearLinkService(self.store, "bob").read_resource("amber-q3-budget")
        catalog = {
            i["resource_id"]: i
            for i in ClearLinkService(self.store, "bob").search_catalog()["items"]
        }
        self.assertEqual(catalog["amber-q3-budget"]["access"], "approval_required")

    def test_grants_revoke_rejects_bad_token_csrf_origin_identity_and_member(self):
        req = self._create_batch()
        gid1, gid2 = self._approve_batch(req)

        # 缺少访问令牌 → 401
        status, _, _, _ = self._fetch(
            "/grants/revoke",
            form={"user": "alice", "single_grant_id": gid1},
            token=False,
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 401)

        # 缺少 CSRF → 403
        status, body, _, _ = self._fetch(
            "/grants/revoke",
            form={"user": "alice", "single_grant_id": gid1},
            add_csrf=False,
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 403)
        self.assertIn("CSRF 校验失败", body)

        # 跨站 Origin → 403
        status, body, _, _ = self._fetch(
            "/grants/revoke",
            form={"user": "alice", "single_grant_id": gid1},
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(status, 403)
        self.assertIn("Origin 校验失败", body)

        # 跨站 Referer → 403
        status, body, _, _ = self._fetch(
            "/grants/revoke",
            form={"user": "alice", "single_grant_id": gid1},
            headers={"Referer": "https://evil.example/form"},
        )
        self.assertEqual(status, 403)
        self.assertIn("Referer 校验失败", body)

        # 表单切身份 user=bob → 403
        status, body, _, _ = self._fetch(
            "/grants/revoke",
            form={"user": "bob", "single_grant_id": gid1},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 403)
        self.assertIn("PERMISSION_DENIED", body)

        # 普通成员（bob 自己的服务）越权吊销 alice 签发给自己的授权 → 403
        bob_server, bob_base = self._extra_server("bob")
        status, body, _, _ = self._fetch(
            "/grants/revoke",
            form={"user": "bob", "single_grant_id": gid1},
            headers={"Origin": bob_base},
            base_url=bob_base,
            access_token=bob_server.access_token,
            csrf=bob_server.csrf_token,
        )
        self.assertEqual(status, 403)
        self.assertIn("PERMISSION_DENIED", body)

        # 以上拒绝均不得改变授权状态
        self.assertEqual(self.store.get_grant(gid1)["status"], "ACTIVE")
        self.assertEqual(self.store.get_grant(gid2)["status"], "ACTIVE")

        # Origin: null（内嵌 WebView）仍允许（令牌 + CSRF + 固定身份通过）→ 303
        status, body, _, location = self._fetch(
            "/grants/revoke",
            form={"user": "alice", "single_grant_id": gid1},
            headers={"Origin": "null"},
        )
        self.assertEqual(status, 303, body)
        self.assertIn("revoked=1", location)
        self.assertEqual(self.store.get_grant(gid1)["status"], "REVOKED")

    # ------------------------------------------------------------ 5) 审批历史

    def test_history_shows_processed_batches_filters_and_grant_status(self):
        req_partial = self._create_batch(
            purpose="部分批准历史测试",
            items=[
                {
                    "resource_id": "amber-q3-budget",
                    "requested_mode": "redacted",
                    "reason": "预算审查",
                },
                {
                    "resource_id": "amber-vendor-risk",
                    "requested_mode": "summary",
                    "reason": "风险结论",
                },
            ],
        )
        budget_item = next(
            it for it in req_partial["items"] if it["resource_id"] == "amber-q3-budget"
        )
        vendor_item = next(
            it for it in req_partial["items"] if it["resource_id"] == "amber-vendor-risk"
        )
        grant_ids = self._approve_batch(
            req_partial,
            note="整批备注：预算通过、风险不发",
            decisions=[
                {
                    "item_id": budget_item["item_id"],
                    "decision": "approve",
                    "note": "单项备注：预算可提供",
                },
                {
                    "item_id": vendor_item["item_id"],
                    "decision": "deny",
                    "note": "单项备注：风险报告暂不提供",
                },
            ],
        )
        self.assertEqual(len(grant_ids), 1)
        grant_id = grant_ids[0]

        req_denied = self._create_batch(
            purpose="整批拒绝历史测试",
            items=[
                {
                    "resource_id": "amber-q3-budget",
                    "requested_mode": "summary",
                    "reason": "拒绝测试",
                }
            ],
        )
        self._approve_batch(
            req_denied,
            note="整批拒绝备注",
            decisions=[
                {
                    "item_id": req_denied["items"][0]["item_id"],
                    "decision": "deny",
                    "note": "拒绝理由：用途不符",
                }
            ],
        )
        # 另建一个仍在 PENDING 的批次，不应出现在历史中
        req_pending = self._create_batch(purpose="仍在待审批的批次")

        status, body, _, _ = self._fetch("/history")
        self.assertEqual(status, 200)
        self.assertIn("审批历史", body)
        self.assertIn(req_partial["request_id"], body)
        self.assertIn(req_denied["request_id"], body)
        self.assertNotIn(req_pending["request_id"], body)
        self.assertIn("Bob（请求方学生）", body)
        self.assertIn("部分批准历史测试", body)
        self.assertIn("整批备注：预算通过、风险不发", body)
        self.assertIn("预算可提供", body)
        self.assertIn("风险报告暂不提供", body)
        self.assertIn("整批拒绝历史测试", body)
        self.assertIn("整批拒绝备注", body)
        self.assertIn("拒绝理由：用途不符", body)
        self.assertIn("APPROVED", body)
        self.assertIn("DENIED", body)
        self.assertIn("PARTIAL", body)
        self.assertIn(grant_id, body)
        self.assertIn("original", body)
        self.assertIn("创建时间 UTC", body)
        self.assertIn("决定时间 UTC", body)
        for tab in ("ALL", "APPROVED", "PARTIAL", "DENIED", "EXPIRED"):
            self.assertIn(f'href="/history?status={tab}"', body)
            self.assertIn(tab, body)

        # 过滤 PARTIAL 不包含整批拒绝批次
        status_p, body_p, _, _ = self._fetch("/history?status=PARTIAL")
        self.assertEqual(status_p, 200)
        self.assertIn(req_partial["request_id"], body_p)
        self.assertNotIn(req_denied["request_id"], body_p)
        self.assertNotIn(req_pending["request_id"], body_p)

        # 过滤 DENIED 不包含部分批准批次
        status_d, body_d, _, _ = self._fetch("/history?status=DENIED")
        self.assertEqual(status_d, 200)
        self.assertIn(req_denied["request_id"], body_d)
        self.assertNotIn(req_partial["request_id"], body_d)

        # 吊销授权后历史显示最新状态 REVOKED
        ClearLinkService(self.store, "alice").revoke_grant(grant_id, reason="历史测试吊销")
        status_r, body_r, _, _ = self._fetch("/history?status=PARTIAL")
        self.assertEqual(status_r, 200)
        self.assertIn(grant_id, body_r)
        self.assertIn("REVOKED", body_r)

        # 非机主访问 → 403 PERMISSION_DENIED
        bob_server, bob_base = self._extra_server("bob")
        status_m, body_m, _, _ = self._fetch(
            "/history",
            base_url=bob_base,
            access_token=bob_server.access_token,
        )
        self.assertEqual(status_m, 403)
        self.assertIn("PERMISSION_DENIED", body_m)
        # 历史页不泄漏原文敏感值
        self.assertNotIn("sk-demo-1234567890abcdef", body)
        self.assertNotIn("8.5 折", body)
        self.assertNotIn("11010519491231002X", body)

    # ------------------------------------------------------------ 6) 通知触达

    def test_api_notifications_auth_banner_polling_and_mark_read(self):
        # 无访问令牌 → 401
        status, _, _, _ = self._fetch("/api/notifications", token=False)
        self.assertEqual(status, 401)

        # 初始无待审批
        status, body, headers, _ = self._fetch("/api/notifications")
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers.get("Content-Type", ""))
        data = json.loads(body)
        self.assertEqual(data["pending_count"], 0)
        self.assertEqual(data["unread_count"], 0)
        self.assertIsNone(data["latest_request_id"])
        self.assertEqual(data["notifications"], [])

        # 查询参数切身份 → 403
        status, body, _, _ = self._fetch("/api/notifications?user=bob")
        self.assertEqual(status, 403)
        self.assertIn("PERMISSION_DENIED", body)

        # 提交新申请后出现未读通知与最新请求 ID
        req1 = self._create_batch(purpose="新申请通知触达测试一")
        status, body, _, _ = self._fetch("/api/notifications")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["pending_count"], 1)
        self.assertGreaterEqual(data["unread_count"], 1)
        self.assertEqual(data["latest_request_id"], req1["request_id"])
        self.assertTrue(data["notifications"])
        note = data["notifications"][0]
        self.assertEqual(note["request_id"], req1["request_id"])
        self.assertIn("待审批", note["title"])
        self.assertIn("新申请通知触达测试一", note["summary"])
        # 只输出元数据，不含资源原文敏感值
        self.assertNotIn("sk-demo-1234567890abcdef", body)
        self.assertNotIn("8.5 折", body)
        self.assertNotIn("11010519491231002X", body)

        # 机主首页展示未读通知横幅、锚点链接、标已读/开启桌面通知按钮、轮询脚本、标题前缀
        status, home, home_headers, _ = self._fetch("/")
        self.assertEqual(status, 200)
        self.assertIn('id="notify-banner"', home)
        self.assertIn("新申请通知", home)
        self.assertIn(f'href="#req-{req1["request_id"]}"', home)
        self.assertIn('action="/notifications/read"', home)
        self.assertIn("全部标为已读", home)
        self.assertIn('id="enable-desktop-notify"', home)
        self.assertIn("开启桌面通知提醒", home)
        self.assertIn(f"<title>[1 待审批] 待审批 · ClearLink</title>", home)
        self.assertIn('fetch("/api/notifications"', home)
        self.assertIn('credentials: "same-origin"', home)
        self.assertIn("setInterval(poll, 5000)", home)
        self.assertIn("document.title", home)
        self.assertIn("Notification", home)
        self.assertIn("待审批] ", home)
        self.assertIn("nav-pending-badge", home)
        # 首屏横幅有未读时不应带 hidden
        banner_match = re.search(r'<section id="notify-banner"[^>]*>', home)
        self.assertIsNotNone(banner_match)
        self.assertNotIn(" hidden", banner_match.group(0))
        self.assertIn('data-unread-count="1"', banner_match.group(0))
        # 主页也不泄漏原文敏感值
        self.assertNotIn("sk-demo-1234567890abcdef", home)
        self.assertNotIn("8.5 折", home)

        # 再提交一条新申请 → 未读与待审批数量增长，最新 ID 更新
        req2 = self._create_batch(purpose="新申请通知触达测试二")
        status, body, _, _ = self._fetch("/api/notifications")
        data2 = json.loads(body)
        self.assertEqual(data2["pending_count"], 2)
        self.assertGreaterEqual(data2["unread_count"], 2)
        # 同一秒内创建的批次按 (created_at, request_id) 逆序，二者之一即最新
        self.assertIn(
            data2["latest_request_id"],
            {req1["request_id"], req2["request_id"]},
        )
        self.assertTrue(
            any(n.get("request_id") == req2["request_id"] for n in data2["notifications"])
        )

        # POST /notifications/read 安全校验：无令牌/无 CSRF/跨站 Origin/切身份均拒绝
        status, _, _, _ = self._fetch(
            "/notifications/read", form={"user": "alice"}, token=False
        )
        self.assertEqual(status, 401)
        status, body, _, _ = self._fetch(
            "/notifications/read",
            form={"user": "alice"},
            add_csrf=False,
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 403)
        self.assertIn("CSRF 校验失败", body)
        status, body, _, _ = self._fetch(
            "/notifications/read",
            form={"user": "alice"},
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(status, 403)
        self.assertIn("Origin 校验失败", body)
        status, body, _, _ = self._fetch(
            "/notifications/read",
            form={"user": "bob"},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 403)
        self.assertIn("PERMISSION_DENIED", body)
        # 以上拒绝后仍未读
        self.assertGreaterEqual(
            json.loads(self._fetch("/api/notifications")[1])["unread_count"], 2
        )

        # 合法标为已读（同源 Origin）→ 303 跳回首页 #notifications
        status, body, _, location = self._fetch(
            "/notifications/read",
            form={"user": "alice"},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 303, body)
        self.assertTrue(location.startswith("/?token="), location)
        self.assertTrue(location.endswith("#notifications"), location)
        data3 = json.loads(self._fetch("/api/notifications")[1])
        self.assertEqual(data3["unread_count"], 0)
        self.assertEqual(data3["notifications"], [])
        self.assertIn("未读新申请通知已全部标为已读", self._fetch("/")[1])

        # 新申请到达后，使用 Origin: null（WebView）标为已读也应成功
        self._create_batch(purpose="Origin null 标记已读")
        self.assertGreaterEqual(
            json.loads(self._fetch("/api/notifications")[1])["unread_count"], 1
        )
        status, body, _, location = self._fetch(
            "/notifications/read",
            form={"user": "alice"},
            headers={"Origin": "null"},
        )
        self.assertEqual(status, 303, body)
        self.assertTrue(location.startswith("/?token="), location)
        data4 = json.loads(self._fetch("/api/notifications")[1])
        self.assertEqual(data4["unread_count"], 0)
        # 未读清零后首页横幅隐藏
        status, home2, _, _ = self._fetch("/")
        runner = re.search(r'<section id="notify-banner"[^>]*>', home2)
        self.assertIsNotNone(runner)
        self.assertIn(" hidden", runner.group(0))
        self.assertIn('data-unread-count="0"', runner.group(0))


if __name__ == "__main__":
    unittest.main()
