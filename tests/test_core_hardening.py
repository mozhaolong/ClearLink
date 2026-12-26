"""核心安全加固回归测试（针对红队审查发现的缺口）。"""

import _bootstrap  # noqa: F401

import unittest

from clearlink import models, release
from clearlink.errors import (
    CompanyApprovalRequiredError,
    PermissionDeniedError,
    ValidationError,
)
from helpers import DemoTestCase


class HardeningTests(DemoTestCase):
    def setUp(self):
        super().setUp()
        self.store.upsert_user("root", "Root（管理员）", role="admin", clearance="RED")
        self.root = self.make_service("root")
        self.store.upsert_user("dave", "Dave（另一机主）", role="owner", clearance="RED")
        self.dave = self.make_service("dave")

    def _update_zone_keep_hash(self, resource_id: str, zone: str) -> None:
        res = self.store.get_resource(resource_id)
        self.store.upsert_resource(
            resource_id,
            title=res["title"],
            zone=zone,
            owner_id=res["owner_id"],
            content=res["content"],
            media_type=res["media_type"],
            category=res["category"],
            wiki=res["wiki"],
            wiki_version=res["wiki_version"],
            allowed_purposes=res["allowed_purposes"],
        )

    def test_admin_cannot_list_or_check_others_requests(self):
        created = self.bob.request_access(
            purpose="管理员隔离测试",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        req = created["requests"][0]
        self.assertEqual(self.root.list_approvals("PENDING")["count"], 0)
        with self.assertRaises(PermissionDeniedError):
            self.root.check_request(req["request_id"])
        with self.assertRaises(PermissionDeniedError):
            self.root.decide_batch(
                req["request_id"], [{"item_id": req["items"][0]["item_id"], "decision": "approve"}]
            )
        # admin 的 audit_tail 仍可用（R2 允许），但看不到他人 grant 列表
        self.assertTrue(self.root.audit_tail(5)["chain"]["valid"])
        self.assertEqual(self.root.list_grants()["count"], 0)

    def test_zone_upgrade_to_red_before_approval_blocks_grant(self):
        created = self.bob.request_access(
            purpose="审批前升级红色区测试",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        req = created["requests"][0]
        self._update_zone_keep_hash("amber-q3-budget", "RED")
        decided = self.alice.decide_batch(
            req["request_id"], [{"item_id": req["items"][0]["item_id"], "decision": "approve"}]
        )
        self.assertEqual(decided["status"], "DENIED")
        self.assertEqual(decided["items"][0]["status"], "STALE")
        self.assertEqual(decided["grants"], [])
        stale_events = [e for e in self.store.list_audit(500) if e["action"] == "approval_item_stale"]
        self.assertTrue(any(e["detail"].get("reason") == "resource_upgraded_to_red" for e in stale_events))

    def test_zone_upgrade_to_red_after_approval_revokes_grant(self):
        created = self.bob.request_access(
            purpose="审批后升级红色区测试",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        req = created["requests"][0]
        decided = self.alice.decide_batch(
            req["request_id"], [{"item_id": req["items"][0]["item_id"], "decision": "approve"}]
        )
        grant_id = decided["grants"][0]["grant_id"]
        self._update_zone_keep_hash("amber-q3-budget", "RED")
        with self.assertRaises(CompanyApprovalRequiredError):
            self.bob.fetch_grant(grant_id)
        self.assertEqual(self.store.get_grant(grant_id)["status"], "REVOKED")
        actions = [e["action"] for e in self.store.list_audit(500)]
        self.assertIn("grant_revoked_red_zone", actions)

    def test_zone_downgrade_to_green_after_approval_revokes_grant(self):
        created = self.bob.request_access(
            purpose="分区变化测试",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        req = created["requests"][0]
        decided = self.alice.decide_batch(
            req["request_id"], [{"item_id": req["items"][0]["item_id"], "decision": "approve"}]
        )
        grant_id = decided["grants"][0]["grant_id"]
        self._update_zone_keep_hash("amber-q3-budget", "GREEN")
        from clearlink.errors import StaleResourceError

        with self.assertRaises(StaleResourceError):
            self.bob.fetch_grant(grant_id)
        self.assertEqual(self.store.get_grant(grant_id)["status"], "REVOKED")

    def test_release_layer_defensively_blocks_red(self):
        res = self.store.get_resource("amber-q3-budget")
        red = dict(res)
        red["zone"] = "RED"
        with self.assertRaises(CompanyApprovalRequiredError):
            release.build_release(red, "summary", None, now_iso=models.iso(self.clock.now))

    def test_audit_sanitizes_free_text_even_when_no_approval_request_created(self):
        secret_purpose = "仅绿色区 sk-demo-1234567890abcdef 联系 zhangwei@example.com"
        created = self.bob.request_access(
            purpose=secret_purpose,
            items=[{"resource_id": "green-team-handbook", "requested_mode": "original"}],
        )
        self.assertEqual(created["requests"], [])
        blob = self.audit_blob()
        self.assertNotIn("sk-demo-1234567890abcdef", blob)
        self.assertNotIn("zhangwei@example.com", blob)
        self.assertIn("REDACTED", blob)

    def test_input_type_validation_hardened(self):
        with self.assertRaises(ValidationError):
            self.alice.list_approvals(123)  # type: ignore[arg-type]
        with self.assertRaises(ValidationError):
            self.bob.search_catalog(zone="")
        with self.assertRaises(ValidationError):
            self.alice.list_approvals("DROP TABLE")

    def test_draft_wiki_owner_only_safe_and_not_published(self):
        from clearlink import wiki as wiki_module

        out = self.alice.draft_wiki("amber-q3-budget")
        self.assertFalse(out["published"])
        draft = out["draft"]
        wiki_module.ensure_wiki_safe(wiki_module.normalize_wiki_payload(draft))
        blob = self.dumps(out)
        for secret in ("zhangwei@example.com", "13800138000", "11010519491231002X", "6222020200112233446", "sk-demo-1234567890abcdef"):
            self.assertNotIn(secret, blob)
        self.assertEqual(self.store.get_resource("amber-q3-budget")["wiki_version"], 1)
        with self.assertRaises(PermissionDeniedError):
            self.bob.draft_wiki("amber-q3-budget")
        with self.assertRaises(ValidationError):
            self.alice.draft_wiki("green-team-handbook")

    def test_other_owner_cannot_approve_or_view(self):
        created = self.bob.request_access(
            purpose="跨机主隔离",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        req = created["requests"][0]
        self.assertEqual(self.dave.list_approvals("PENDING")["count"], 0)
        with self.assertRaises(PermissionDeniedError):
            self.dave.check_request(req["request_id"])
        with self.assertRaises(PermissionDeniedError):
            self.dave.decide_batch(
                req["request_id"], [{"item_id": req["items"][0]["item_id"], "decision": "approve"}]
            )


if __name__ == "__main__":
    unittest.main()
