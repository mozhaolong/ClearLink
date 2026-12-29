"""Web 审批台访问策略（通行模式）与同源校验回归测试。"""

from __future__ import annotations

import _bootstrap  # noqa: F401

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
    def __init__(self, status, location, body):
        super().__init__(f"redirect {status}")
        self.status = status
        self.location = location
        self.body = body


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            body = fp.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
        raise _RedirectCaught(code, headers.get("Location", ""), body)


class _HttpResult:
    def __init__(self, status, body, location=""):
        self.status = status
        self.body = body
        self.location = location


class PolicyUITestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_policy_ui_")
        self.addCleanup(self._tmp.cleanup)
        self.db_path = Path(self._tmp.name) / "clearlink.db"
        self.store = Store(self.db_path)
        self.addCleanup(self.store.close)
        seed_demo(self.store)
        # 本测试模拟两名各自拥有资料的机主（实验室中 alice/bob 均为 owner）
        self.store.upsert_user(
            "bob", "Bob（请求方学生）", role="owner", org="demo-team", clearance="AMBER"
        )
        self.opener = urllib.request.build_opener(_NoRedirectHandler())
        self.servers = {}
        for user in ("alice", "bob"):
            server = make_server("127.0.0.1", 0, db_path=self.db_path, default_user=user)
            port = server.server_address[1]
            base_url = f"http://127.0.0.1:{port}"
            thread = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
            )
            thread.start()
            self.addCleanup(self._stop, server, thread)
            self.servers[user] = {"server": server, "base": base_url, "thread": thread}

    @staticmethod
    def _stop(server, thread):
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    def _get(self, user: str, path: str, *, token: bool = True) -> _HttpResult:
        info = self.servers[user]
        url = info["base"] + path
        if token:
            sep = "&" if "?" in url else "?"
            url += sep + urllib.parse.urlencode({"token": info["server"].access_token})
        try:
            with self.opener.open(urllib.request.Request(url, method="GET"), timeout=10) as resp:
                return _HttpResult(resp.status, resp.read().decode("utf-8", errors="replace"))
        except _RedirectCaught as exc:
            return _HttpResult(exc.status, exc.body, exc.location)
        except urllib.error.HTTPError as exc:
            return _HttpResult(exc.code, exc.read().decode("utf-8", errors="replace"))

    def _post(
        self,
        user: str,
        path: str,
        form: dict,
        *,
        headers: dict | None = None,
        add_csrf: bool = True,
        token: bool = True,
    ) -> _HttpResult:
        info = self.servers[user]
        url = info["base"] + path
        if token:
            sep = "&" if "?" in url else "?"
            url += sep + urllib.parse.urlencode({"token": info["server"].access_token})
        items = list(form.items())
        if add_csrf and not any(k == "csrf_token" for k, _ in items):
            items.append(("csrf_token", info["server"].csrf_token))
        data = urllib.parse.urlencode(items).encode("utf-8")
        req_headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if headers:
            req_headers.update(headers)
        try:
            with self.opener.open(
                urllib.request.Request(url, data=data, headers=req_headers, method="POST"),
                timeout=10,
            ) as resp:
                return _HttpResult(resp.status, resp.read().decode("utf-8", errors="replace"))
        except _RedirectCaught as exc:
            return _HttpResult(exc.status, exc.body, exc.location)
        except urllib.error.HTTPError as exc:
            return _HttpResult(exc.code, exc.read().decode("utf-8", errors="replace"))

    def test_two_owner_consoles_show_own_identity_and_policy_card(self) -> None:
        alice = self._get("alice", "/")
        self.assertEqual(alice.status, 200)
        self.assertIn("@alice", alice.body)
        self.assertIn('action="/policy"', alice.body)
        self.assertIn('name="amber_mode"', alice.body)
        self.assertIn('value="approval"', alice.body)
        self.assertIn('value="passthrough"', alice.body)
        self.assertIn('name="red_mode"', alice.body)
        self.assertIn('value="company"', alice.body)
        self.assertIn('value="manual"', alice.body)
        self.assertIn("选项 1", alice.body)
        self.assertIn("选项 2", alice.body)
        self.assertIn("选项 3", alice.body)
        self.assertIn("通行模式", alice.body)

        bob = self._get("bob", "/")
        self.assertEqual(bob.status, 200)
        self.assertIn("@bob", bob.body)
        self.assertNotIn("@alice", bob.body)
        self.assertIn("访问策略", bob.body)

    def test_policy_post_saves_per_user_and_ui_reflects_selection(self) -> None:
        alice = self.servers["alice"]
        res = self._post(
            "alice",
            "/policy",
            {"user": "alice", "amber_mode": "passthrough", "red_mode": "manual"},
            headers={"Origin": alice["base"]},
        )
        self.assertEqual(res.status, 303, res.body)
        self.assertIn("#policy", res.location)
        policy_alice = self.store.get_access_policy("alice")
        self.assertEqual(policy_alice["amber_mode"], "passthrough")
        self.assertEqual(policy_alice["red_mode"], "manual")
        self.assertIsNone(self.store.get_access_policy("bob"))

        bob = self.servers["bob"]
        res_bob = self._post(
            "bob",
            "/policy",
            {"user": "bob", "amber_mode": "approval", "red_mode": "passthrough"},
            headers={"Origin": bob["base"]},
        )
        self.assertEqual(res_bob.status, 303, res_bob.body)
        self.assertEqual(self.store.get_access_policy("bob")["red_mode"], "passthrough")
        self.assertEqual(self.store.get_access_policy("alice")["red_mode"], "manual")

        home = self._get("alice", "/")
        self.assertIn('value="passthrough" checked', home.body)
        self.assertIn('value="manual" checked', home.body)
        self.assertIn("access_policy_updated", home.body)
        events = [e for e in self.store.list_audit(500) if e["action"] == "access_policy_updated"]
        self.assertEqual(len(events), 2)

    def test_policy_post_rejects_bad_csrf_origin_and_identity_switch(self) -> None:
        no_csrf = self._post(
            "alice",
            "/policy",
            {"amber_mode": "passthrough", "red_mode": "company"},
            add_csrf=False,
        )
        self.assertEqual(no_csrf.status, 403)
        self.assertIn("CSRF 校验失败", no_csrf.body)

        evil = self._post(
            "alice",
            "/policy",
            {"amber_mode": "passthrough", "red_mode": "company"},
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(evil.status, 403)
        self.assertIn("Origin 校验失败", evil.body)

        switch = self._post(
            "alice",
            "/policy",
            {"user": "bob", "amber_mode": "passthrough", "red_mode": "company"},
            headers={"Origin": self.servers["alice"]["base"]},
        )
        self.assertEqual(switch.status, 403)
        self.assertIn("PERMISSION_DENIED", switch.body)
        self.assertIsNone(self.store.get_access_policy("alice"))

        # 内嵌 WebView / sandbox 可能送 Origin: null：无跨站 Referer 时允许（仍强制令牌 + CSRF）
        null_origin = self._post(
            "alice",
            "/policy",
            {"user": "alice", "amber_mode": "passthrough", "red_mode": "company"},
            headers={"Origin": "null"},
        )
        self.assertEqual(null_origin.status, 303, null_origin.body)
        self.assertEqual(self.store.get_access_policy("alice")["amber_mode"], "passthrough")

        null_evil_ref = self._post(
            "alice",
            "/policy",
            {"user": "alice", "amber_mode": "approval", "red_mode": "company"},
            headers={"Origin": "null", "Referer": "https://evil.example/form"},
        )
        self.assertEqual(null_evil_ref.status, 403)
        self.assertIn("Origin 校验失败", null_evil_ref.body)
        self.assertEqual(self.store.get_access_policy("alice")["amber_mode"], "passthrough")

        bad_ref = self._post(
            "alice",
            "/policy",
            {"user": "alice", "amber_mode": "approval", "red_mode": "company"},
            headers={"Referer": "https://evil.example/form"},
        )
        self.assertEqual(bad_ref.status, 403)
        self.assertIn("Referer 校验失败", bad_ref.body)

    def test_decide_with_origin_null_succeeds(self) -> None:
        bob_service = ClearLinkService(self.store, "bob")
        created = bob_service.request_access(
            purpose="Origin null 审批回归测试",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary", "reason": "测试"}],
        )
        request_id = created["requests"][0]["request_id"]
        item_id = created["requests"][0]["items"][0]["item_id"]
        form = {
            "user": "alice",
            "request_id": request_id,
            f"decision__{item_id}": "approve",
            f"mode__{item_id}": "summary",
            f"note__{item_id}": "同意摘要",
            "note": "内嵌浏览器 Origin null 回归",
        }
        res = self._post("alice", "/decide", form, headers={"Origin": "null"})
        self.assertEqual(res.status, 303, res.body)
        self.assertIn("#decided", res.location)
        req = ClearLinkService(self.store, "alice").check_request(request_id)
        self.assertEqual(req["status"], "APPROVED")
        # 表单显式选择 summary 时按摘要形态发放
        self.assertEqual(req["items"][0]["approved_mode"], "summary")

    def test_policy_expiry_reason_and_global_countdown_banner(self) -> None:
        home = self._get("alice", "/")
        self.assertEqual(home.status, 200)
        self.assertIn('name="expires_in_seconds"', home.body)
        self.assertIn('<option value="3600"', home.body)
        self.assertIn('<option value="14400"', home.body)
        self.assertIn('<option value="86400"', home.body)
        self.assertIn('<option value="0"', home.body)
        self.assertIn("1 小时", home.body)
        self.assertIn("4 小时", home.body)
        self.assertIn("24 小时", home.body)
        self.assertIn("手动关闭", home.body)
        self.assertIn('name="reason"', home.body)
        self.assertIn("开启原因", home.body)
        self.assertIn("黄色区（AMBER）策略", home.body)
        self.assertIn("红色区（RED）策略", home.body)
        self.assertIn("policy-option-danger", home.body)
        self.assertIn("高危", home.body)

        alice = self.servers["alice"]
        res = self._post(
            "alice",
            "/policy",
            {
                "user": "alice",
                "amber_mode": "passthrough",
                "red_mode": "company",
                "expires_in_seconds": "3600",
                "reason": "紧急联合核验，1小时后自动关闭",
            },
            headers={"Origin": alice["base"]},
        )
        self.assertEqual(res.status, 303, res.body[:400])
        self.assertIn("#policy", res.location)
        self.assertNotIn("token=", res.location)
        policy = self.store.get_access_policy("alice")
        self.assertEqual(policy["amber_mode"], "passthrough")
        self.assertIsNotNone(policy["expires_at"])
        events = [
            e for e in self.store.list_audit(500) if e["action"] == "access_policy_updated"
        ]
        self.assertTrue(events)
        self.assertEqual(events[-1]["detail"].get("reason"), "紧急联合核验，1小时后自动关闭")
        self.assertEqual(events[-1]["detail"].get("expires_at"), policy["expires_at"])

        # 全站顶栏下方均展示倒计时警示横幅与一键立即恢复审批按钮
        for path in ("/", "/grants", "/catalog", "/audit", "/history", "/remote"):
            page = self._get("alice", path)
            self.assertEqual(page.status, 200, path)
            self.assertIn('id="passthrough-warning"', page.body, path)
            self.assertIn("自动关闭倒计时剩余", page.body, path)
            self.assertIn(
                f'data-countdown-to="{policy["expires_at"]}"', page.body, path
            )
            self.assertIn("剩余", page.body, path)
            self.assertIn("立即恢复审批", page.body, path)
            self.assertIn("立即关闭通行模式（恢复审批）", page.body, path)
            self.assertIn('action="/policy"', page.body, path)
            self.assertIn('name="amber_mode" value="approval"', page.body, path)

        # 非法自动关闭时长 -> 400 校验错误，策略不被改写
        bad = self._post(
            "alice",
            "/policy",
            {
                "user": "alice",
                "amber_mode": "passthrough",
                "red_mode": "company",
                "expires_in_seconds": "10",
            },
            headers={"Origin": alice["base"]},
        )
        self.assertEqual(bad.status, 400, bad.body[:400])
        self.assertIn("expires_in_seconds", bad.body)
        self.assertEqual(self.store.get_access_policy("alice")["amber_mode"], "passthrough")

        # 一键恢复审批：POST /policy 后横幅消失且 Location 不回拼 token
        restored = self._post(
            "alice",
            "/policy",
            {"user": "alice", "amber_mode": "approval", "red_mode": "company"},
            headers={"Origin": alice["base"]},
        )
        self.assertEqual(restored.status, 303, restored.body[:400])
        self.assertEqual(restored.location, "/#policy")
        self.assertEqual(self.store.get_access_policy("alice")["amber_mode"], "approval")
        self.assertIsNone(self.store.get_access_policy("alice")["expires_at"])
        home2 = self._get("alice", "/")
        self.assertNotIn('id="passthrough-warning"', home2.body)

    def test_catalog_reflects_policy_modes(self) -> None:
        alice_service = ClearLinkService(self.store, "alice")
        alice_service.set_access_policy(amber_mode="passthrough", red_mode="manual")
        # AMBER 密级用户（bob）在目录中不应看到红色区条目
        catalog_amber = self._get("bob", "/catalog")
        self.assertEqual(catalog_amber.status, 200)
        self.assertIn("机主已开启通行模式", catalog_amber.body)
        self.assertNotIn("并购意向书（绝密）", catalog_amber.body)
        self.assertNotIn("红色区（机主人工审批模式）", catalog_amber.body)
        # RED 密级用户才能查看红色区人工审批条目
        self.store.upsert_user(
            "bob", "Bob（请求方学生）", role="owner", org="demo-team", clearance="RED"
        )
        catalog = self._get("bob", "/catalog")
        self.assertEqual(catalog.status, 200)
        self.assertIn("机主已开启通行模式", catalog.body)
        self.assertIn("红色区（机主人工审批模式）", catalog.body)
        self.assertIn("并购意向书（绝密）", catalog.body)
        self.assertIn("无需 Wiki 摘要", catalog.body)


if __name__ == "__main__":
    unittest.main()
