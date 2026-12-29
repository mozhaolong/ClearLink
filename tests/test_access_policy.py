"""访问策略（正常审批 / 通行模式 / 红色区三种模式）核心测试。"""

from __future__ import annotations

import _bootstrap  # noqa: F401

import tempfile
import unittest
from pathlib import Path

from clearlink.errors import (
    ApprovalRequiredError,
    CompanyApprovalRequiredError,
    GrantInvalidError,
    InsufficientClearanceError,
    PermissionDeniedError,
    StaleResourceError,
    ValidationError,
)
from clearlink.seed import seed_demo
from clearlink.service import ClearLinkService
from clearlink.store import Store

RED_CONTENT = (
    "# 绝密测试文档\n"
    "联系人邮箱：secret@example.com\n"
    "报价底线：99 万元，不得对外泄露。\n"
)


class AccessPolicyTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_policy_test_")
        self.addCleanup(self._tmp.cleanup)
        self.db_path = Path(self._tmp.name) / "clearlink.db"
        self.store = Store(self.db_path)
        self.addCleanup(self.store.close)
        seed_demo(self.store)
        self.alice = ClearLinkService(self.store, "alice")
        self.bob = ClearLinkService(self.store, "bob")
        self.carol = ClearLinkService(self.store, "carol")
        # 红色区强密级校验：新增一名 RED 密级协作者，用于验证 RED 成功路径
        self.store.upsert_user("dave", "Dave（红色区协作方）", role="member", clearance="RED")
        self.dave = ClearLinkService(self.store, "dave")
        self.store.upsert_resource(
            "red-secret-doc",
            title="绝密测试文档（内部）",
            zone="RED",
            owner_id="alice",
            content=RED_CONTENT,
            category="restricted",
        )

    def _actions(self) -> list:
        return [e["action"] for e in self.store.list_audit(500)]

    def test_policy_defaults_validation_permission_and_audit(self) -> None:
        default = self.alice.get_my_access_policy()
        self.assertEqual(default["amber_mode"], "approval")
        self.assertEqual(default["red_mode"], "company")
        self.assertEqual([o["value"] for o in default["amber_options"]], ["approval", "passthrough"])
        self.assertEqual(
            [o["value"] for o in default["red_options"]], ["company", "manual", "passthrough"]
        )
        with self.assertRaises(ValidationError):
            self.alice.set_access_policy(amber_mode="open")
        with self.assertRaises(ValidationError):
            self.alice.set_access_policy(red_mode="public")
        with self.assertRaises(ValidationError):
            self.alice.set_access_policy()
        with self.assertRaises(PermissionDeniedError):
            self.carol.set_access_policy(amber_mode="passthrough")

        updated = self.alice.set_access_policy(amber_mode="passthrough", red_mode="manual")
        self.assertTrue(updated["changed"])
        self.assertEqual(updated["amber_mode"], "passthrough")
        self.assertEqual(updated["red_mode"], "manual")
        self.assertEqual(updated["updated_by"], "alice")
        unchanged = self.alice.set_access_policy(amber_mode="passthrough")
        self.assertFalse(unchanged["changed"])
        # Bob 的策略不受 Alice 影响
        self.assertEqual(self.bob.get_my_access_policy()["amber_mode"], "approval")
        self.assertEqual(self.bob.get_my_access_policy()["red_mode"], "company")
        events = [e for e in self.store.list_audit(500) if e["action"] == "access_policy_updated"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["detail"]["amber_mode_after"], "passthrough")
        self.assertEqual(events[0]["detail"]["red_mode_after"], "manual")

    def test_amber_passthrough_allows_direct_read_then_restores(self) -> None:
        self.alice.set_access_policy(amber_mode="passthrough")
        catalog = {i["resource_id"]: i for i in self.bob.search_catalog()["items"]}
        self.assertEqual(catalog["amber-q3-budget"]["access"], "passthrough")
        self.assertEqual(catalog["amber-q3-budget"]["policy_mode"], "passthrough")
        self.assertNotIn("red-ma-target", catalog)

        released = self.bob.read_resource("amber-q3-budget")
        self.assertEqual(released["zone"], "AMBER")
        self.assertEqual(released["access"], "passthrough")
        self.assertIn("zhangwei@example.com", released["content"])  # 通行模式返回原文
        self.assertTrue(released["manifest"]["passthrough"])
        self.assertGreaterEqual(released["manifest"]["dlp_findings"].get("email", 0), 1)
        self.assertIn("resource_read_passthrough", self._actions())

        requested = self.bob.request_access(
            purpose="通行模式测试",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        self.assertEqual(requested["requests"], [])
        self.assertEqual(requested["non_approval_items"][0]["status"], "PASSTHROUGH")
        self.assertIn("无需审批", requested["non_approval_items"][0]["message"])
        wiki = self.bob.get_wiki("amber-q3-budget")
        self.assertEqual(wiki["access"], "passthrough")
        self.assertNotIn("content", wiki)

        self.alice.set_access_policy(amber_mode="approval")
        catalog2 = {i["resource_id"]: i for i in self.bob.search_catalog()["items"]}
        self.assertEqual(catalog2["amber-q3-budget"]["access"], "approval_required")
        with self.assertRaises(ApprovalRequiredError):
            self.bob.read_resource("amber-q3-budget")

    def test_red_manual_mode_batch_approval_and_release(self) -> None:
        self.alice.set_access_policy(red_mode="manual")
        # AMBER 用户（bob）不得在目录看到或申请 RED 资源
        bob_catalog = {i["resource_id"]: i for i in self.bob.search_catalog()["items"]}
        self.assertNotIn("red-secret-doc", bob_catalog)
        self.assertNotIn("red-ma-target", bob_catalog)
        # RED 密级协作者（dave）可正常看到机主人工审批条目
        catalog = {i["resource_id"]: i for i in self.dave.search_catalog()["items"]}
        red_item = catalog["red-secret-doc"]
        self.assertEqual(red_item["zone"], "RED")
        self.assertEqual(red_item["access"], "approval_required")
        self.assertEqual(red_item["policy_mode"], "manual")
        self.assertIn("人工审批", red_item["zone_label"])
        with self.assertRaises(ApprovalRequiredError):
            self.dave.read_resource("red-secret-doc")

        created = self.dave.request_access(
            purpose="联合研究",
            items=[
                {"resource_id": "amber-q3-budget", "requested_mode": "summary", "reason": "预算"},
                {"resource_id": "red-secret-doc", "requested_mode": "original", "reason": "查看原文"},
                {"resource_id": "red-ma-target", "requested_mode": "original", "reason": "并购评估"},
            ],
        )
        self.assertEqual(len(created["requests"]), 1)
        batch = created["requests"][0]
        self.assertEqual(len(batch["items"]), 3)
        self.assertEqual(batch["status"], "PENDING")
        by_res = {it["resource_id"]: it["item_id"] for it in batch["items"]}
        decided = self.alice.decide_batch(
            batch["request_id"],
            [
                {"item_id": by_res["amber-q3-budget"], "decision": "approve", "approved_mode": "summary"},
                {"item_id": by_res["red-secret-doc"], "decision": "approve", "approved_mode": "redacted"},
                {"item_id": by_res["red-ma-target"], "decision": "approve", "approved_mode": "original"},
            ],
            note="测试红色区人工审批",
        )
        self.assertEqual(decided["status"], "APPROVED")
        grants = {g["resource_id"]: g for g in decided["grants"]}
        self.assertEqual(set(grants), {"amber-q3-budget", "red-secret-doc", "red-ma-target"})
        # 审批按机主显式选择的形态发放，且默认不限次数
        self.assertEqual(grants["amber-q3-budget"]["mode"], "summary")
        self.assertEqual(grants["red-secret-doc"]["mode"], "redacted")
        self.assertEqual(grants["red-ma-target"]["mode"], "original")
        for g in grants.values():
            self.assertEqual(g["uses_left"], -1)
            self.assertTrue(g["unlimited"])

        red_redacted = self.dave.fetch_grant(grants["red-secret-doc"]["grant_id"])
        self.assertEqual(red_redacted["zone"], "RED")
        self.assertEqual(red_redacted["mode"], "redacted")
        self.assertNotIn("secret@example.com", red_redacted["content"])
        self.assertIn("[REDACTED:EMAIL]", red_redacted["content"])
        self.assertIn("99 万元", red_redacted["content"])
        self.assertEqual(red_redacted["manifest"]["zone"], "RED")
        self.assertEqual(red_redacted["uses_left"], -1)
        # 不限次数：再次兑换仍成功
        self.assertEqual(
            self.dave.fetch_grant(grants["red-secret-doc"]["grant_id"])["content"],
            red_redacted["content"],
        )

        red_original2 = self.dave.fetch_grant(grants["red-ma-target"]["grant_id"])
        self.assertEqual(red_original2["mode"], "original")
        self.assertIn("并购意向书", red_original2["content"])

    def test_red_manual_grant_revoked_when_switched_to_company(self) -> None:
        self.alice.set_access_policy(red_mode="manual")
        created = self.dave.request_access(
            purpose="联合研究",
            items=[{"resource_id": "red-secret-doc", "requested_mode": "summary"}],
        )
        batch = created["requests"][0]
        item_id = batch["items"][0]["item_id"]
        decided = self.alice.decide_batch(
            batch["request_id"], [{"item_id": item_id, "decision": "approve", "approved_mode": "summary"}]
        )
        grant_id = decided["grants"][0]["grant_id"]
        self.alice.set_access_policy(red_mode="company")
        with self.assertRaises(CompanyApprovalRequiredError):
            self.dave.fetch_grant(grant_id)
        self.assertEqual(self.store.get_grant(grant_id)["status"], "REVOKED")
        self.assertIn("grant_revoked_red_zone", self._actions())

    def test_red_manual_pending_item_stale_when_switched_to_passthrough(self) -> None:
        self.alice.set_access_policy(red_mode="manual")
        created = self.dave.request_access(
            purpose="联合研究",
            items=[{"resource_id": "red-secret-doc", "requested_mode": "summary"}],
        )
        batch = created["requests"][0]
        item_id = batch["items"][0]["item_id"]
        self.alice.set_access_policy(red_mode="passthrough")
        decided = self.alice.decide_batch(
            batch["request_id"], [{"item_id": item_id, "decision": "approve", "approved_mode": "summary"}]
        )
        self.assertEqual(decided["status"], "DENIED")
        self.assertEqual(decided["items"][0]["status"], "STALE")
        self.assertEqual(decided["grants"], [])
        stale_events = [e for e in self.store.list_audit(500) if e["action"] == "approval_item_stale"]
        self.assertTrue(
            any(e["detail"].get("reason") == "resource_red_policy_passthrough" for e in stale_events)
        )

    def test_red_passthrough_direct_read_and_switch_back(self) -> None:
        self.alice.set_access_policy(red_mode="passthrough")
        catalog = {i["resource_id"]: i for i in self.dave.search_catalog()["items"]}
        self.assertEqual(catalog["red-secret-doc"]["access"], "passthrough")
        self.assertIn("通行模式", catalog["red-secret-doc"]["zone_label"])
        self.assertIn("resource_id", catalog["red-secret-doc"])
        # 黄色区不受红色区通行模式影响；AMBER 用户 bob 看不到 RED 条目
        self.assertEqual(catalog["amber-q3-budget"]["access"], "approval_required")
        bob_catalog = {i["resource_id"]: i for i in self.bob.search_catalog()["items"]}
        self.assertNotIn("red-secret-doc", bob_catalog)
        with self.assertRaises(InsufficientClearanceError):
            self.bob.read_resource("red-secret-doc")
        with self.assertRaises(InsufficientClearanceError):
            self.bob.get_wiki("red-secret-doc")

        out = self.dave.read_resource("red-secret-doc")
        self.assertEqual(out["zone"], "RED")
        self.assertEqual(out["access"], "passthrough")
        self.assertIn("secret@example.com", out["content"])
        self.assertTrue(out["manifest"]["passthrough"])
        wiki = self.dave.get_wiki("red-secret-doc")
        self.assertEqual(wiki["access"], "passthrough")
        requested = self.dave.request_access(
            purpose="联合研究",
            items=[{"resource_id": "red-secret-doc", "requested_mode": "summary"}],
        )
        self.assertEqual(requested["requests"], [])
        self.assertEqual(requested["non_approval_items"][0]["status"], "PASSTHROUGH")

        self.alice.set_access_policy(red_mode="company")
        catalog2 = {i["resource_id"]: i for i in self.dave.search_catalog()["items"]}
        self.assertNotIn("red-secret-doc", catalog2)
        with self.assertRaises(CompanyApprovalRequiredError):
            self.dave.read_resource("red-secret-doc")
        blocked = self.dave.request_access(
            purpose="联合研究",
            items=[{"resource_id": "red-secret-doc", "requested_mode": "summary"}],
        )
        self.assertEqual(blocked["non_approval_items"][0]["status"], "BLOCKED_RED")
        wiki_blocked = self.dave.get_wiki("red-secret-doc")
        self.assertEqual(wiki_blocked["access"], "company_approval_required")

    def test_low_clearance_blocked_in_amber_passthrough(self) -> None:
        self.alice.set_access_policy(amber_mode="passthrough")
        # carol（clearance=GREEN）不得因通行模式绕过密级门槛
        catalog = {i["resource_id"]: i for i in self.carol.search_catalog()["items"]}
        self.assertEqual(catalog["amber-q3-budget"]["access"], "approval_required")
        with self.assertRaises(InsufficientClearanceError):
            self.carol.read_resource("amber-q3-budget")
        events = [
            e
            for e in self.store.list_audit(500)
            if e["action"] == "resource_read_denied"
            and e["detail"].get("reason") == "insufficient_clearance"
        ]
        self.assertTrue(events)
        self.assertEqual(events[-1]["detail"]["zone"], "AMBER")
        self.assertEqual(events[-1]["detail"]["requester_id"], "carol")

        requested = self.carol.request_access(
            purpose="低权限申请黄色区通行资源",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        self.assertEqual(requested["requests"], [])
        self.assertEqual(requested["non_approval_items"][0]["status"], "BLOCKED_CLEARANCE")
        self.assertEqual(self.store.list_requests(), [])
        self.assertEqual(self.carol.get_wiki("amber-q3-budget")["access"], "approval_required")

        # bob（clearance=AMBER）在通行模式下仍正常通行
        bob_catalog = {i["resource_id"]: i for i in self.bob.search_catalog()["items"]}
        self.assertEqual(bob_catalog["amber-q3-budget"]["access"], "passthrough")
        self.assertEqual(self.bob.read_resource("amber-q3-budget")["access"], "passthrough")
        bob_requested = self.bob.request_access(
            purpose="通行模式测试",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        self.assertEqual(bob_requested["requests"], [])
        self.assertEqual(bob_requested["non_approval_items"][0]["status"], "PASSTHROUGH")

    def test_low_clearance_blocked_in_red_manual_mode(self) -> None:
        self.alice.set_access_policy(red_mode="manual")
        # GREEN（carol）与 AMBER（bob）均不得触及 RED 资源
        for svc in (self.carol, self.bob):
            with self.subTest(user=svc.user_id):
                catalog = {i["resource_id"]: i for i in svc.search_catalog()["items"]}
                self.assertNotIn("red-secret-doc", catalog)
                with self.assertRaises(InsufficientClearanceError):
                    svc.read_resource("red-secret-doc")
                with self.assertRaises(InsufficientClearanceError):
                    svc.get_wiki("red-secret-doc")
                requested = svc.request_access(
                    purpose="低权限申请红色区人工审批资源",
                    items=[{"resource_id": "red-secret-doc", "requested_mode": "original"}],
                )
                self.assertEqual(requested["requests"], [])
                self.assertEqual(requested["non_approval_items"][0]["status"], "BLOCKED_CLEARANCE")
        self.assertEqual(self.store.list_requests(), [])

        # dave（clearance=RED）可提交红色区人工审批申请并获得授权
        dave_created = self.dave.request_access(
            purpose="联合研究",
            items=[{"resource_id": "red-secret-doc", "requested_mode": "original"}],
        )
        self.assertEqual(len(dave_created["requests"]), 1)
        batch = dave_created["requests"][0]
        decided = self.alice.decide_batch(
            batch["request_id"],
            [{"item_id": batch["items"][0]["item_id"], "decision": "approve", "approved_mode": "original"}],
        )
        self.assertEqual(decided["status"], "APPROVED")
        self.assertIn("secret@example.com", self.dave.fetch_grant(decided["grants"][0]["grant_id"])["content"])

    def test_low_clearance_blocked_in_red_passthrough(self) -> None:
        self.alice.set_access_policy(red_mode="passthrough")
        # GREEN（carol）与 AMBER（bob）均不得因通行模式绕过 RED 密级门槛
        for svc in (self.carol, self.bob):
            with self.subTest(user=svc.user_id):
                catalog = {i["resource_id"]: i for i in svc.search_catalog()["items"]}
                self.assertNotIn("red-secret-doc", catalog)
                with self.assertRaises(InsufficientClearanceError):
                    svc.read_resource("red-secret-doc")
                with self.assertRaises(InsufficientClearanceError):
                    svc.get_wiki("red-secret-doc")
                requested = svc.request_access(
                    purpose="低权限申请红色区通行资源",
                    items=[{"resource_id": "red-secret-doc", "requested_mode": "original"}],
                )
                self.assertEqual(requested["requests"], [])
                self.assertEqual(requested["non_approval_items"][0]["status"], "BLOCKED_CLEARANCE")
        self.assertEqual(self.store.list_requests(), [])

        # dave（clearance=RED）在红色区通行模式下可直读
        dave_catalog = {i["resource_id"]: i for i in self.dave.search_catalog()["items"]}
        self.assertEqual(dave_catalog["red-secret-doc"]["access"], "passthrough")
        self.assertEqual(self.dave.read_resource("red-secret-doc")["access"], "passthrough")
        self.assertEqual(self.dave.get_wiki("red-secret-doc")["access"], "passthrough")
        dave_requested = self.dave.request_access(
            purpose="联合研究",
            items=[{"resource_id": "red-secret-doc", "requested_mode": "summary"}],
        )
        self.assertEqual(dave_requested["requests"], [])
        self.assertEqual(dave_requested["non_approval_items"][0]["status"], "PASSTHROUGH")

    def test_low_clearance_red_probe_never_echoes_sensitive_title_in_manual_mode(self) -> None:
        self.alice.set_access_policy(red_mode="manual")
        forbidden_title = "绝密测试文档"
        for svc in (self.bob, self.carol):
            with self.subTest(user=svc.user_id):
                with self.assertRaises(InsufficientClearanceError) as ctx:
                    svc.read_resource("red-secret-doc")
                self.assertNotIn(forbidden_title, str(ctx.exception))
                with self.assertRaises(InsufficientClearanceError) as wiki_ctx:
                    svc.get_wiki("red-secret-doc")
                self.assertNotIn(forbidden_title, str(wiki_ctx.exception))
                self.assertNotIn(forbidden_title, str(wiki_ctx.exception.details))
                blocked = svc.request_access(
                    purpose="低权限红色区标题探测",
                    items=[{"resource_id": "red-secret-doc", "requested_mode": "summary"}],
                )
                self.assertEqual(blocked["requests"], [])
                self.assertNotIn(forbidden_title, str(blocked))
                self.assertNotIn(forbidden_title, str(blocked.get("non_approval_items")))

        # RED 密级非机主走 read_resource 阻断错误也不得回显标题
        with self.assertRaises(ApprovalRequiredError) as ctx:
            self.dave.read_resource("red-secret-doc")
        self.assertNotIn(forbidden_title, str(ctx.exception))
        self.assertNotIn(forbidden_title, str(ctx.exception.details))

    def test_grant_fetch_blocked_after_recipient_clearance_downgraded(self) -> None:
        created = self.bob.request_access(
            purpose="联合研究",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        batch = created["requests"][0]
        decided = self.alice.decide_batch(
            batch["request_id"],
            [{"item_id": batch["items"][0]["item_id"], "decision": "approve", "approved_mode": "summary"}],
        )
        grant_id = decided["grants"][0]["grant_id"]
        self.assertEqual(self.bob.fetch_grant(grant_id)["zone"], "AMBER")

        # 获批后 bob 被降级为 GREEN：旧 grant 不得继续兑换原文
        self.store.upsert_user(
            "bob", "Bob（请求方学生）", role="member", org="demo-team", clearance="GREEN"
        )
        with self.assertRaises(InsufficientClearanceError):
            self.bob.fetch_grant(grant_id)
        events = [
            e
            for e in self.store.list_audit(500)
            if e["action"] == "grant_redeem_denied"
            and e["detail"].get("reason") == "insufficient_clearance"
        ]
        self.assertTrue(events)
        self.assertEqual(events[-1]["detail"]["resource_id"], "amber-q3-budget")

    def test_decide_batch_marks_stale_after_requester_downgraded(self) -> None:
        created = self.bob.request_access(
            purpose="联合研究",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        batch = created["requests"][0]
        self.store.upsert_user(
            "bob", "Bob（请求方学生）", role="member", org="demo-team", clearance="GREEN"
        )
        decided = self.alice.decide_batch(
            batch["request_id"],
            [{"item_id": batch["items"][0]["item_id"], "decision": "approve", "approved_mode": "summary"}],
        )
        self.assertEqual(decided["status"], "DENIED")
        self.assertEqual(decided["items"][0]["status"], "STALE")
        self.assertEqual(decided["grants"], [])
        stale_events = [
            e
            for e in self.store.list_audit(500)
            if e["action"] == "approval_item_stale"
            and e["detail"].get("reason") == "insufficient_clearance"
        ]
        self.assertTrue(stale_events)

    def test_red_manual_does_not_affect_unrelated_user_policy(self) -> None:
        self.alice.set_access_policy(red_mode="manual")
        # Bob 仍然是默认策略（company）：Bob 自己不能直接读取 Alice 红色区，也不能审批
        created = self.dave.request_access(
            purpose="联合研究",
            items=[{"resource_id": "red-secret-doc", "requested_mode": "summary"}],
        )
        req = created["requests"][0]
        with self.assertRaises(PermissionDeniedError):
            self.bob.decide_batch(
                req["request_id"], [{"item_id": req["items"][0]["item_id"], "decision": "approve"}]
            )
        self.assertEqual(self.bob.get_my_access_policy()["red_mode"], "company")
        self.assertEqual(self.store.get_access_policy("bob"), None)

    def test_red_grant_fetch_blocked_after_recipient_clearance_downgraded(self) -> None:
        self.alice.set_access_policy(red_mode="manual")
        created = self.dave.request_access(
            purpose="红色区降级回归",
            items=[{"resource_id": "red-secret-doc", "requested_mode": "original"}],
        )
        batch = created["requests"][0]
        decided = self.alice.decide_batch(
            batch["request_id"],
            [{"item_id": batch["items"][0]["item_id"], "decision": "approve"}],
        )
        grant_id = decided["grants"][0]["grant_id"]
        self.assertEqual(self.dave.fetch_grant(grant_id)["zone"], "RED")
        for low_clearance in ("AMBER", "GREEN"):
            with self.subTest(clearance=low_clearance):
                self.store.upsert_user(
                    "dave", "Dave（被降级）", role="member", org="demo-team", clearance=low_clearance
                )
                with self.assertRaises(InsufficientClearanceError):
                    self.dave.fetch_grant(grant_id)
        self.assertEqual(self.store.get_grant(grant_id)["status"], "ACTIVE")


if __name__ == "__main__":
    unittest.main()
