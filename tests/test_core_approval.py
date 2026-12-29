import _bootstrap  # noqa: F401

import json
import unittest
from datetime import timedelta

from clearlink import models
from clearlink.errors import (
    ApprovalRequiredError,
    CompanyApprovalRequiredError,
    GrantInvalidError,
    InvalidStateError,
    NotFoundError,
    PermissionDeniedError,
    StaleResourceError,
    ValidationError,
)
from helpers import DemoTestCase

RAW_SECRETS = [
    "zhangwei@example.com",
    "13800138000",
    "11010519491231002X",
    "6222020200112233446",
    "sk-demo-1234567890abcdef",
    "lina@vendor-example.com",
    "13900139000",
    "13700137000",
    "zhaomin@example.com",
]


def assert_no_secrets(tc: unittest.TestCase, text: str) -> None:
    for secret in RAW_SECRETS:
        tc.assertNotIn(secret, text, msg=f"泄露敏感值: {secret}")


class CatalogAndZonesTests(DemoTestCase):
    def test_catalog_shows_green_and_amber_wiki_not_red(self):
        result = self.bob.search_catalog()
        ids = {i["resource_id"] for i in result["items"]}
        self.assertIn("green-team-handbook", ids)
        self.assertIn("amber-q3-budget", ids)
        self.assertIn("amber-vendor-risk", ids)
        self.assertIn("amber-hiring-plan", ids)
        self.assertNotIn("red-ma-target", ids)
        green = next(i for i in result["items"] if i["resource_id"] == "green-team-handbook")
        self.assertEqual(green["access"], "free")
        amber = next(i for i in result["items"] if i["resource_id"] == "amber-q3-budget")
        self.assertEqual(amber["access"], "approval_required")
        self.assertIsNotNone(amber["wiki"])
        self.assertIn("abstract", amber["wiki"])
        assert_no_secrets(self, self.dumps(result))

    def test_catalog_search_filters_by_wiki_keywords(self):
        result = self.bob.search_catalog(query="候选人 薪资")
        ids = {i["resource_id"] for i in result["items"]}
        self.assertIn("amber-hiring-plan", ids)
        self.assertNotIn("green-team-handbook", ids)
        empty = self.bob.search_catalog(query="不存在的关键词xyz")
        self.assertEqual(empty["count"], 0)

    def test_catalog_red_zone_is_rejected(self):
        with self.assertRaises(ValidationError):
            self.bob.search_catalog(zone="RED")

    def test_green_resource_direct_read(self):
        out = self.bob.read_resource("green-team-handbook")
        self.assertEqual(out["zone"], "GREEN")
        self.assertIn("团队协作手册", out["content"])
        self.assertIn("resource_read", [e["action"] for e in self.store.list_audit(limit=200)])

    def test_amber_direct_read_requires_approval(self):
        with self.assertRaises(ApprovalRequiredError) as ctx:
            self.bob.read_resource("amber-q3-budget")
        self.assertTrue(ctx.exception.details.get("wiki_published"))

    def test_amber_owner_can_read_own_resource(self):
        out = self.alice.read_resource("amber-q3-budget")
        self.assertIn("sk-demo-1234567890abcdef", out["content"])

    def test_red_zone_always_blocked_even_for_owner(self):
        for svc in (self.bob, self.alice):
            with self.assertRaises(CompanyApprovalRequiredError):
                svc.read_resource("red-ma-target")
            wiki = svc.get_wiki("red-ma-target")
            self.assertEqual(wiki["access"], "company_approval_required")
            self.assertIsNone(wiki["wiki"])
            self.assertNotIn("content", wiki)

    def test_get_wiki_never_leaks_raw_content(self):
        out = self.bob.get_wiki("amber-q3-budget")
        self.assertEqual(out["access"], "approval_required")
        self.assertEqual(out["wiki"]["wiki_version"], 1)
        assert_no_secrets(self, self.dumps(out))
        assert_no_secrets(self, self.dumps(out))
        self.assertNotIn("8.5 折", self.dumps(out))


class BatchApprovalTests(DemoTestCase):
    def _create_batch(self):
        return self.bob.request_access(
            purpose="Q3 项目联合风险评估",
            question="请提供预算科目、供应商风险结论与招聘计划的必要信息",
            items=[
                {"resource_id": "amber-q3-budget", "requested_mode": "redacted", "reason": "需要预算科目用于评估"},
                {"resource_id": "amber-vendor-risk", "requested_mode": "summary", "reason": "先了解风险结论"},
                {"resource_id": "amber-hiring-plan", "requested_mode": "redacted", "reason": "评估招聘预算"},
            ],
        )

    def test_batch_request_preserves_submission_order_independent_of_item_ids(self):
        order = ["amber-vendor-risk", "amber-hiring-plan", "amber-q3-budget"]
        items = [
            {"resource_id": resource_id, "requested_mode": "summary", "reason": f"顺序测试-{idx}"}
            for idx, resource_id in enumerate(order)
        ]
        for round_idx in range(4):
            with self.subTest(round=round_idx):
                created = self.bob.request_access(
                    purpose=f"批量顺序回归测试-{round_idx}",
                    items=[dict(item) for item in items],
                )
                self.assertEqual(len(created["requests"]), 1)
                req = created["requests"][0]
                request_id = req["request_id"]
                self.assertEqual([it["resource_id"] for it in req["items"]], order)

                checked = self.bob.check_request(request_id)
                self.assertEqual([it["resource_id"] for it in checked["items"]], order)

                pending = self.alice.list_approvals("PENDING")
                listed = next(r for r in pending["requests"] if r["request_id"] == request_id)
                self.assertEqual([it["resource_id"] for it in listed["items"]], order)

                decided = self.alice.decide_batch(
                    request_id,
                    [
                        {"item_id": it["item_id"], "decision": "approve", "approved_mode": "summary"}
                        for it in req["items"]
                    ],
                )
                self.assertEqual([it["resource_id"] for it in decided["items"]], order)
                self.assertEqual([g["resource_id"] for g in decided["grants"]], order)

    def test_batch_request_and_owner_approval_end_to_end(self):
        created = self._create_batch()
        self.assertEqual(len(created["requests"]), 1)
        self.assertEqual(created["non_approval_items"], [])
        req = created["requests"][0]
        self.assertEqual(req["status"], "PENDING")
        self.assertEqual(req["owner_id"], "alice")
        self.assertEqual(len(req["items"]), 3)
        request_id = req["request_id"]

        # 请求方不能查看机主待审批列表，也不能审批
        with self.assertRaises(PermissionDeniedError):
            self.bob.list_approvals()
        items = {it["resource_id"]: it for it in req["items"]}
        with self.assertRaises(PermissionDeniedError):
            self.bob.decide_batch(
                request_id,
                [{"item_id": it["item_id"], "decision": "approve"} for it in req["items"]],
            )

        # 机主一次看到整批（Wiki 摘要 + 快照哈希）
        pending = self.alice.list_approvals("PENDING")
        self.assertEqual(pending["count"], 1)
        listed = pending["requests"][0]
        self.assertEqual(listed["request_id"], request_id)
        self.assertTrue(all(it["hash_matches_snapshot"] for it in listed["items"]))
        self.assertTrue(all(it["wiki"] is not None for it in listed["items"]))
        assert_no_secrets(self, self.dumps(pending))

        # 机主一次性审批：预算降为脱敏；供应商给摘要；招聘拒绝
        decisions = [
            {"item_id": items["amber-q3-budget"]["item_id"], "decision": "approve", "approved_mode": "redacted"},
            {"item_id": items["amber-vendor-risk"]["item_id"], "decision": "approve", "approved_mode": "summary"},
            {"item_id": items["amber-hiring-plan"]["item_id"], "decision": "deny", "note": "招聘计划暂不对外"},
        ]
        decided = self.alice.decide_batch(request_id, decisions, note="只给必要部分")
        self.assertEqual(decided["status"], "PARTIAL")
        self.assertEqual(len(decided["grants"]), 2)
        self.assertEqual(decided["decision_note"], "只给必要部分")
        by_res = {it["resource_id"]: it for it in decided["items"]}
        self.assertEqual(by_res["amber-q3-budget"]["status"], "APPROVED")
        self.assertEqual(by_res["amber-vendor-risk"]["status"], "APPROVED")
        self.assertEqual(by_res["amber-hiring-plan"]["status"], "DENIED")
        self.assertIsNone(by_res["amber-hiring-plan"]["grant_id"])

        # 请求方查询状态
        checked = self.bob.check_request(request_id)
        self.assertEqual(checked["status"], "PARTIAL")
        cbi = {it["resource_id"]: it for it in checked["items"]}
        budget_grant = cbi["amber-q3-budget"]["grant_id"]
        vendor_grant = cbi["amber-vendor-risk"]["grant_id"]
        self.assertIsNotNone(budget_grant)
        self.assertIsNotNone(vendor_grant)
        self.assertIsNone(cbi["amber-hiring-plan"]["grant_id"])

        # 被授权人兑换：显式 redacted 按脱敏全文发放；一周内不限次数
        budget_out = self.bob.fetch_grant(budget_grant)
        self.assertEqual(budget_out["mode"], "redacted")
        self.assertEqual(budget_out["effective_mode"], "redacted")
        self.assertEqual(budget_out["uses_left"], models.GRANT_UNLIMITED_USES)
        self.assertTrue(budget_out["unlimited"])
        self.assertFalse(budget_out["one_time"])
        self.assertFalse(budget_out["pin_content_hash"])
        content = budget_out["content"]
        self.assertIn("服务器采购", content)
        self.assertIn("12 万元", content)
        self.assertIn("[REDACTED:EMAIL]", content)
        for secret in RAW_SECRETS:
            self.assertNotIn(secret, content)
        findings = budget_out["manifest"]["dlp_findings"]
        for t in ("email", "phone", "id_card", "bank_card", "api_key"):
            self.assertIn(t, findings)
        self.assertEqual(budget_out["manifest"]["mode"], "redacted")
        self.assertTrue(budget_out["manifest"]["transform"]["redacted"])

        # 二次兑换仍然成功（不限次数）
        again = self.bob.fetch_grant(budget_grant)
        self.assertEqual(again["content"], content)
        self.assertEqual(again["mode"], "redacted")

        # 显式 summary 按 Wiki 受控摘要释放，不泄露原文敏感值
        vendor_out = self.bob.fetch_grant(vendor_grant)
        self.assertEqual(vendor_out["mode"], "summary")
        self.assertEqual(vendor_out["manifest"]["mode"], "summary")
        self.assertEqual(vendor_out["manifest"]["transform"]["source"], "wiki_v1")
        self.assertTrue(vendor_out["manifest"]["transform"]["redacted"])
        self.assertNotIn("lina@vendor-example.com", vendor_out["content"])
        self.assertNotIn("13900139000", vendor_out["content"])

        # 其他用户不能兑换
        created2 = self.bob.request_access(
            purpose="测试越权兑换",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        req2 = created2["requests"][0]
        approved2 = self.alice.decide_batch(
            req2["request_id"],
            [{"item_id": req2["items"][0]["item_id"], "decision": "approve", "approved_mode": "summary"}],
        )
        grant2 = approved2["grants"][0]["grant_id"]
        with self.assertRaises(PermissionDeniedError):
            self.carol.fetch_grant(grant2)
        with self.assertRaises(PermissionDeniedError):
            self.alice.fetch_grant(grant2)

    def test_approval_explicit_mode_and_default_original(self):
        created = self.bob.request_access(
            purpose="预算摘要申请",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        req = created["requests"][0]
        item_id = req["items"][0]["item_id"]
        # 非法 approved_mode 仍然拒绝且不改变状态
        with self.assertRaises(ValidationError):
            self.alice.decide_batch(
                req["request_id"],
                [{"item_id": item_id, "decision": "approve", "approved_mode": "not-a-mode"}],
            )
        still = self.alice.list_approvals("PENDING")
        self.assertEqual(still["count"], 1)
        # 显式 summary 按摘要释放，不泄露原文敏感值
        decided = self.alice.decide_batch(
            req["request_id"],
            [{"item_id": item_id, "decision": "approve", "approved_mode": "summary"}],
        )
        self.assertEqual(decided["items"][0]["approved_mode"], "summary")
        self.assertEqual(decided["items"][0]["effective_mode"], "summary")
        self.assertEqual(decided["grants"][0]["mode"], "summary")
        self.assertEqual(decided["grants"][0]["effective_mode"], "summary")
        out = self.bob.fetch_grant(decided["grants"][0]["grant_id"])
        self.assertEqual(out["mode"], "summary")
        self.assertNotIn("zhangwei@example.com", out["content"])
        assert_no_secrets(self, out["content"])

        # 不传 approved_mode（或传空字符串）默认按原文 original 发放，保持低摩擦兼容
        created2 = self.bob.request_access(
            purpose="默认原文申请",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        req2 = created2["requests"][0]
        decided2 = self.alice.decide_batch(
            req2["request_id"],
            [{"item_id": req2["items"][0]["item_id"], "decision": "approve"}],
        )
        self.assertEqual(decided2["items"][0]["approved_mode"], "original")
        out2 = self.bob.fetch_grant(decided2["grants"][0]["grant_id"])
        self.assertEqual(out2["mode"], "original")
        self.assertIn("zhangwei@example.com", out2["content"])

    def test_must_decide_all_pending_items(self):
        created = self.bob.request_access(
            purpose="批量完整性测试",
            items=[
                {"resource_id": "amber-q3-budget", "requested_mode": "summary"},
                {"resource_id": "amber-vendor-risk", "requested_mode": "summary"},
            ],
        )
        req = created["requests"][0]
        with self.assertRaises(ValidationError):
            self.alice.decide_batch(
                req["request_id"],
                [{"item_id": req["items"][0]["item_id"], "decision": "approve"}],
            )
        with self.assertRaises(ValidationError):
            self.alice.decide_batch(
                req["request_id"],
                [
                    {"item_id": req["items"][0]["item_id"], "decision": "approve"},
                    {"item_id": "itm_unknown", "decision": "deny"},
                ],
            )

    def test_owner_can_approve_original_explicitly(self):
        created = self.bob.request_access(
            purpose="需要原始预算文件核对",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "original", "reason": "核对原文"}],
        )
        req = created["requests"][0]
        decided = self.alice.decide_batch(
            req["request_id"],
            [{"item_id": req["items"][0]["item_id"], "decision": "approve", "approved_mode": "original"}],
        )
        grant_id = decided["grants"][0]["grant_id"]
        out = self.bob.fetch_grant(grant_id)
        self.assertEqual(out["mode"], "original")
        self.assertIn("sk-demo-1234567890abcdef", out["content"])
        self.assertFalse(out["manifest"]["transform"]["redacted"])

    def test_request_with_mixed_free_blocked_red_and_amber(self):
        created = self.bob.request_access(
            purpose="混合资源分区测试",
            items=[
                {"resource_id": "green-team-handbook", "requested_mode": "original"},
                {"resource_id": "red-ma-target", "requested_mode": "original"},
                {"resource_id": "amber-q3-budget", "requested_mode": "summary"},
            ],
        )
        self.assertEqual(len(created["requests"]), 1)
        self.assertEqual(len(created["requests"][0]["items"]), 1)
        non = {n["resource_id"]: n for n in created["non_approval_items"]}
        self.assertEqual(non["green-team-handbook"]["status"], "FREE")
        self.assertEqual(non["red-ma-target"]["status"], "BLOCKED_RED")
        self.assertTrue(non["red-ma-target"]["company_approval_required"])

    def test_only_non_approval_items_creates_no_request(self):
        created = self.carol.request_access(
            purpose="低权限请求",
            items=[
                {"resource_id": "green-team-handbook", "requested_mode": "original"},
                {"resource_id": "amber-q3-budget", "requested_mode": "summary"},
                {"resource_id": "red-ma-target", "requested_mode": "summary"},
            ],
        )
        self.assertEqual(created["requests"], [])
        non = {n["resource_id"]: n for n in created["non_approval_items"]}
        self.assertEqual(non["green-team-handbook"]["status"], "FREE")
        self.assertEqual(non["amber-q3-budget"]["status"], "BLOCKED_CLEARANCE")
        self.assertEqual(non["red-ma-target"]["status"], "BLOCKED_RED")

    def test_owner_requesting_own_amber_is_free(self):
        created = self.alice.request_access(
            purpose="机主自取",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "original"}],
        )
        self.assertEqual(created["requests"], [])
        self.assertEqual(created["non_approval_items"][0]["status"], "OWNER_FREE")

    def test_unknown_resource_or_duplicate_rejected_without_creating_request(self):
        with self.assertRaises(NotFoundError):
            self.bob.request_access(
                purpose="未知资源测试",
                items=[
                    {"resource_id": "amber-q3-budget", "requested_mode": "summary"},
                    {"resource_id": "does-not-exist", "requested_mode": "summary"},
                ],
            )
        self.assertEqual(self.alice.list_approvals("ALL")["count"], 0)
        with self.assertRaises(ValidationError):
            self.bob.request_access(
                purpose="重复资源测试",
                items=[
                    {"resource_id": "amber-q3-budget", "requested_mode": "summary"},
                    {"resource_id": "amber-q3-budget", "requested_mode": "redacted"},
                ],
            )

    def test_purpose_not_allowed_blocks_item(self):
        self.store.upsert_resource(
            "amber-restricted-purpose",
            title="仅限审计用途",
            zone="AMBER",
            owner_id="alice",
            content="内部审计材料",
            allowed_purposes=["audit", "annual-review"],
            wiki={
                "abstract": "这是一份仅允许审计用途申请的测试摘要，不包含敏感信息。",
                "topics": ["审计"],
                "entities": [],
                "highlights": [],
                "suggested_questions": [],
                "generated_by": "test",
                "wiki_version": 1,
                "updated_at": models.iso(self.clock.now),
                "updated_by": "alice",
            },
            wiki_version=1,
        )
        created = self.bob.request_access(
            purpose="市场推广",
            items=[{"resource_id": "amber-restricted-purpose", "requested_mode": "summary"}],
        )
        self.assertEqual(created["requests"], [])
        self.assertEqual(created["non_approval_items"][0]["status"], "DENIED_PURPOSE")
        ok = self.bob.request_access(
            purpose="audit",
            items=[{"resource_id": "amber-restricted-purpose", "requested_mode": "summary"}],
        )
        self.assertEqual(len(ok["requests"]), 1)


class ExpiryAndStalenessTests(DemoTestCase):
    def test_request_expiry(self):
        bob_svc = self.make_service("bob", request_ttl_seconds=60)
        created = bob_svc.request_access(
            purpose="过期测试",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        request_id = created["requests"][0]["request_id"]
        self.clock.advance(61)
        pending = self.alice.list_approvals("PENDING")
        self.assertEqual(pending["count"], 0)
        checked = bob_svc.check_request(request_id)
        self.assertEqual(checked["status"], "EXPIRED")
        self.assertEqual(checked["items"][0]["status"], "EXPIRED")
        with self.assertRaises(InvalidStateError):
            self.alice.decide_batch(
                request_id, [{"item_id": created["requests"][0]["items"][0]["item_id"], "decision": "approve"}]
            )

    def test_grant_expiry(self):
        bob_svc = self.make_service("bob", grant_ttl_seconds=60)
        alice_svc = self.make_service("alice", grant_ttl_seconds=60)
        created = bob_svc.request_access(
            purpose="授权过期测试",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        req = created["requests"][0]
        decided = alice_svc.decide_batch(
            req["request_id"], [{"item_id": req["items"][0]["item_id"], "decision": "approve"}]
        )
        grant_id = decided["grants"][0]["grant_id"]
        self.clock.advance(61)
        with self.assertRaises(GrantInvalidError):
            bob_svc.fetch_grant(grant_id)
        self.assertEqual(self.store.get_grant(grant_id)["status"], "EXPIRED")

    def test_default_grant_ttl_is_one_week_and_unlimited_uses(self):
        created = self.bob.request_access(
            purpose="默认一周授权测试",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        req = created["requests"][0]
        decided = self.alice.decide_batch(
            req["request_id"], [{"item_id": req["items"][0]["item_id"], "decision": "approve"}]
        )
        grant_id = decided["grants"][0]["grant_id"]
        grant = self.store.get_grant(grant_id)
        issued = models.parse_iso(grant["issued_at"])
        expires = models.parse_iso(grant["expires_at"])
        self.assertEqual(int((expires - issued).total_seconds()), 7 * 24 * 3600)
        self.clock.advance(7 * 24 * 3600 - 1)
        out1 = self.bob.fetch_grant(grant_id)
        out2 = self.bob.fetch_grant(grant_id)
        self.assertEqual(out1["mode"], "original")
        self.assertEqual(out2["mode"], "original")
        self.assertEqual(self.store.get_grant(grant_id)["status"], "ACTIVE")
        self.clock.advance(2)
        with self.assertRaises(GrantInvalidError):
            self.bob.fetch_grant(grant_id)
        self.assertEqual(self.store.get_grant(grant_id)["status"], "EXPIRED")

    def test_resource_changed_before_approval_marks_stale(self):
        created = self.bob.request_access(
            purpose="审批前变更测试",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        req = created["requests"][0]
        self.store.upsert_resource(
            "amber-q3-budget",
            title="2026 Q3 项目预算草案（内部）",
            zone="AMBER",
            owner_id="alice",
            content="预算内容已更新为新版本，旧审批快照作废。",
            category="finance",
            wiki=self.store.get_resource("amber-q3-budget")["wiki"],
            wiki_version=1,
        )
        decided = self.alice.decide_batch(
            req["request_id"], [{"item_id": req["items"][0]["item_id"], "decision": "approve"}]
        )
        self.assertEqual(decided["status"], "DENIED")
        self.assertEqual(decided["items"][0]["status"], "STALE")
        self.assertEqual(decided["grants"], [])

    def test_resource_changed_after_approval_grant_remains_valid(self):
        created = self.bob.request_access(
            purpose="授权后变更测试",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        req = created["requests"][0]
        decided = self.alice.decide_batch(
            req["request_id"], [{"item_id": req["items"][0]["item_id"], "decision": "approve"}]
        )
        grant_id = decided["grants"][0]["grant_id"]
        new_content = "预算内容被修改，授权仍应有效并返回最新内容。"
        self.store.upsert_resource(
            "amber-q3-budget",
            title="2026 Q3 项目预算草案（内部）",
            zone="AMBER",
            owner_id="alice",
            content=new_content,
            category="finance",
            wiki=self.store.get_resource("amber-q3-budget")["wiki"],
            wiki_version=1,
        )
        out = self.bob.fetch_grant(grant_id)
        self.assertEqual(out["content"], new_content)
        self.assertEqual(out["mode"], "original")
        self.assertEqual(self.store.get_grant(grant_id)["status"], "ACTIVE")
        out2 = self.bob.fetch_grant(grant_id)
        self.assertEqual(out2["content"], new_content)


class WikiPublishTests(DemoTestCase):
    def test_owner_can_publish_wiki_and_version_increments(self):
        out = self.alice.publish_wiki(
            "amber-q3-budget",
            {
                "abstract": "更新后的预算摘要：仅说明预算科目结构，不包含任何具体联系方式与密钥。",
                "topics": ["预算", "Q3"],
                "entities": ["财务组"],
                "highlights": ["仅含科目结构"],
                "suggested_questions": ["预算科目有哪些？"],
            },
        )
        self.assertEqual(out["wiki_version"], 2)
        self.assertIn("更新后的预算摘要", out["wiki"]["abstract"])
        events = [e for e in self.store.list_audit(limit=200) if e["action"] == "wiki_published"]
        self.assertTrue(any(e["detail"].get("wiki_version") == 2 for e in events))

    def test_member_cannot_publish_wiki(self):
        with self.assertRaises(PermissionDeniedError):
            self.bob.publish_wiki(
                "amber-q3-budget",
                {"abstract": "成员不应该能发布 Wiki 摘要内容。", "topics": [], "highlights": []},
            )

    def test_wiki_with_sensitive_values_rejected(self):
        bad_payloads = [
            {"abstract": "预算联系人邮箱是 zhangwei@example.com，电话 13800138000，请勿外传。"},
            {"abstract": "测试密钥 sk-demo-1234567890abcdef 不应出现在 Wiki 摘要里。"},
            {"abstract": "身份证号 11010519491231002X 不应出现在 Wiki 摘要里。"},
        ]
        for payload in bad_payloads:
            with self.assertRaises(ValidationError) as ctx:
                self.alice.publish_wiki("amber-q3-budget", payload)
            self.assertIn("types", ctx.exception.details)
        self.assertEqual(self.store.get_resource("amber-q3-budget")["wiki_version"], 1)

    def test_amber_without_wiki_cannot_be_requested(self):
        self.store.upsert_resource(
            "amber-no-wiki",
            title="未发布 Wiki 的黄色资源",
            zone="AMBER",
            owner_id="alice",
            content="没有 Wiki 的黄色资源内容",
        )
        created = self.bob.request_access(
            purpose="无 Wiki 测试",
            items=[{"resource_id": "amber-no-wiki", "requested_mode": "summary"}],
        )
        self.assertEqual(created["requests"], [])
        self.assertEqual(created["non_approval_items"][0]["status"], "BLOCKED_WIKI_MISSING")


class AuditTests(DemoTestCase):
    def test_audit_chain_valid_and_tamper_detected(self):
        self.approve_all(
            self.bob.request_access(
                purpose="审计链测试",
                items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
            )["requests"][0]["request_id"]
        )
        chain = self.store.verify_audit_chain()
        self.assertTrue(chain["valid"], chain)
        self.assertGreater(chain["count"], 5)

        # 直接篡改数据库中的一条审计明细，哈希链应检测到
        self.store.conn.execute(
            "UPDATE audit_events SET detail=? WHERE seq=(SELECT MIN(seq) FROM audit_events WHERE action='batch_decided')",
            ('{"tampered":true}',),
        )
        broken = self.store.verify_audit_chain()
        self.assertFalse(broken["valid"])
        self.assertIsNotNone(broken["broken_at"])

    def test_audit_never_contains_raw_secret_values(self):
        created = self._flow()
        blob = self.audit_blob()
        assert_no_secrets(self, blob)
        # audit_tail 仅机主可看
        tail = self.alice.audit_tail(50)
        self.assertTrue(tail["chain"]["valid"])
        with self.assertRaises(PermissionDeniedError):
            self.bob.audit_tail(5)
        self.assertGreater(len(tail["events"]), 0)
        self.assertTrue(created)

    def test_audit_sanitizes_free_text_secret_values(self):
        secret_purpose = "联合评估 sk-demo-1234567890abcdef 联系 zhangwei@example.com"
        created = self.bob.request_access(
            purpose=secret_purpose,
            question="问题里也包含 sk-demo-1234567890abcdef 与 13800138000",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary", "reason": "联系 zhangwei@example.com"}],
        )
        self.assertEqual(len(created["requests"]), 1)
        blob = self.audit_blob()
        self.assertNotIn("sk-demo-1234567890abcdef", blob)
        self.assertNotIn("zhangwei@example.com", blob)
        self.assertNotIn("13800138000", blob)
        # 审批请求自身返回的 purpose 是请求方原文（仅请求方/机主可见），但审计已脱敏
        self.assertIn("REDACTED", blob)

    def _flow(self):
        created = self.bob.request_access(
            purpose="审计测试",
            items=[
                {"resource_id": "amber-q3-budget", "requested_mode": "redacted"},
                {"resource_id": "amber-vendor-risk", "requested_mode": "summary"},
            ],
        )
        req = created["requests"][0]
        by_res = {it["resource_id"]: it for it in req["items"]}
        decided = self.alice.decide_batch(
            req["request_id"],
            [
                {"item_id": by_res["amber-q3-budget"]["item_id"], "decision": "approve", "approved_mode": "redacted"},
                {"item_id": by_res["amber-vendor-risk"]["item_id"], "decision": "approve", "approved_mode": "summary"},
            ],
        )
        self.bob.fetch_grant(decided["grants"][0]["grant_id"])
        return True


if __name__ == "__main__":
    unittest.main()
