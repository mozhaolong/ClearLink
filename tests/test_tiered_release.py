"""T5-1 分级释放 / 单次授权 / 版本锁定 / 通行过期 / 机主治理 / MCP 分页回归测试。"""

import _bootstrap  # noqa: F401

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from clearlink.errors import (
    ApprovalRequiredError,
    GrantInvalidError,
    NotFoundError,
    PermissionDeniedError,
    ValidationError,
)
from clearlink.mcp_server import _handle_message
from clearlink.store import Store
from helpers import DemoTestCase

RAW_SECRETS = [
    "zhangwei@example.com",
    "13800138000",
    "11010519491231002X",
    "6222020200112233446",
    "sk-demo-1234567890abcdef",
    "lina@vendor-example.com",
    "13900139000",
    "secret@example.com",
    "test@example.com",
    "owner-preview@example.com",
]


def _dumps(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True)


class TieredReleaseTests(DemoTestCase):
    def _request_one(self, service=None, resource_id="amber-q3-budget", requested_mode="original"):
        service = service or self.bob
        created = service.request_access(
            purpose="分级释放回归测试",
            items=[{"resource_id": resource_id, "requested_mode": requested_mode, "reason": "测试"}],
        )
        self.assertEqual(len(created["requests"]), 1)
        return created["requests"][0]

    def _approve(self, req, **decision_overrides):
        decision = {"item_id": req["items"][0]["item_id"], "decision": "approve"}
        decision.update(decision_overrides)
        return self.alice.decide_batch(req["request_id"], [decision])

    def test_default_original_and_explicit_tiered_modes(self):
        # 不传 approved_mode 默认发放 original
        req_default = self._request_one(requested_mode="summary")
        decided_default = self._approve(req_default)
        self.assertEqual(decided_default["items"][0]["approved_mode"], "original")
        self.assertEqual(decided_default["items"][0]["effective_mode"], "original")
        grant_info = decided_default["grants"][0]
        self.assertEqual(grant_info["mode"], "original")
        self.assertEqual(grant_info["effective_mode"], "original")
        self.assertFalse(grant_info["one_time"])
        self.assertFalse(grant_info["pin_content_hash"])
        self.assertTrue(grant_info["unlimited"])
        out_default = self.bob.fetch_grant(grant_info["grant_id"])
        self.assertEqual(out_default["mode"], "original")
        self.assertIn("sk-demo-1234567890abcdef", out_default["content"])

        # 空字符串同样视为未传入，默认 original
        req_blank = self._request_one(requested_mode="summary")
        decided_blank = self._approve(req_blank, approved_mode="")
        self.assertEqual(decided_blank["items"][0]["approved_mode"], "original")

        expected_sources = {
            "summary": "wiki_v1",
            "excerpt": "extract",
            "redacted": "full_redacted",
            "original": "original",
        }
        for mode, source in expected_sources.items():
            with self.subTest(mode=mode):
                req = self._request_one(requested_mode="original")
                decided = self._approve(req, approved_mode=mode)
                item = decided["items"][0]
                self.assertEqual(item["approved_mode"], mode)
                self.assertEqual(item["effective_mode"], mode)
                grant = decided["grants"][0]
                self.assertEqual(grant["mode"], mode)
                self.assertEqual(grant["effective_mode"], mode)
                out = self.bob.fetch_grant(grant["grant_id"])
                self.assertEqual(out["mode"], mode)
                self.assertEqual(out["manifest"]["mode"], mode)
                self.assertEqual(out["manifest"]["transform"]["source"], source)
                if mode == "original":
                    self.assertFalse(out["manifest"]["transform"]["redacted"])
                    self.assertIn("zhangwei@example.com", out["content"])
                else:
                    self.assertTrue(out["manifest"]["transform"]["redacted"])
                    for secret in RAW_SECRETS:
                        self.assertNotIn(secret, out["content"])
                    self.assertNotIn("content", out["manifest"])
                if mode == "redacted":
                    self.assertIn("[REDACTED:EMAIL]", out["content"])
                # list_grants 回传有效形态与标记
                listed = self.alice.list_grants(scope="issued", status="ACTIVE")
                entry = next(g for g in listed["grants"] if g["id"] == grant["grant_id"])
                self.assertEqual(entry["mode"], mode)
                self.assertEqual(entry["effective_mode"], mode)
                self.assertFalse(entry["one_time"])
                self.assertFalse(entry["pin_content_hash"])
                self.assertTrue(entry["unlimited"])

        # 截断摘录（excerpt）使用服务配置的上限并脱敏
        bob_excerpt = self.make_service("bob", excerpt_max_chars=100)
        req_excerpt = self._request_one(service=bob_excerpt, requested_mode="original")
        decided_excerpt = self._approve(req_excerpt, approved_mode="excerpt")
        out_excerpt = bob_excerpt.fetch_grant(decided_excerpt["grants"][0]["grant_id"])
        self.assertEqual(out_excerpt["mode"], "excerpt")
        self.assertTrue(out_excerpt["content"].endswith("…（已截断）"))
        self.assertNotIn("zhangwei@example.com", out_excerpt["content"])

        # 审计不泄露原文敏感值
        blob = _dumps(self.store.list_audit(limit=1000))
        for secret in RAW_SECRETS:
            self.assertNotIn(secret, blob)

    def test_one_time_grant_single_redemption(self):
        req = self._request_one(requested_mode="original")
        decided = self._approve(req, one_time=True)
        grant_info = decided["grants"][0]
        self.assertTrue(grant_info["one_time"])
        self.assertFalse(grant_info["unlimited"])
        self.assertEqual(grant_info["uses_left"], 1)
        grant_id = grant_info["grant_id"]
        stored = self.store.get_grant(grant_id)
        self.assertEqual(stored["uses_left"], 1)
        self.assertEqual(stored["status"], "ACTIVE")

        out = self.bob.fetch_grant(grant_id)
        self.assertEqual(out["uses_left"], 0)
        self.assertFalse(out["unlimited"])
        self.assertTrue(out["one_time"])
        self.assertEqual(out["redeem_count"], 1)
        stored_after = self.store.get_grant(grant_id)
        self.assertEqual(stored_after["uses_left"], 0)
        self.assertEqual(stored_after["status"], "USED")

        with self.assertRaises(GrantInvalidError):
            self.bob.fetch_grant(grant_id)
        with self.assertRaises(GrantInvalidError):
            self.bob.fetch_grant(grant_id)

        issued_event = next(
            e for e in self.store.list_audit(500) if e["action"] == "grant_issued"
        )
        self.assertTrue(issued_event["detail"]["one_time"])
        self.assertFalse(issued_event["detail"]["unlimited"])
        redeem_event = next(
            e for e in self.store.list_audit(500) if e["action"] == "grant_redeemed"
        )
        self.assertTrue(redeem_event["detail"]["one_time"])
        self.assertEqual(redeem_event["detail"]["uses_left_after"], 0)
        self.assertNotIn("zhangwei@example.com", _dumps(self.store.list_audit(500)))

    def test_pin_content_hash_revokes_on_content_change_and_unpinned_uses_latest(self):
        req = self._request_one(requested_mode="original")
        decided = self._approve(req, pin_content_hash=True)
        grant_info = decided["grants"][0]
        self.assertTrue(grant_info["pin_content_hash"])
        grant_id = grant_info["grant_id"]
        self.assertEqual(self.store.get_grant(grant_id)["pin_content_hash"], 1)

        # 变更前可正常兑换
        out_before = self.bob.fetch_grant(grant_id)
        self.assertEqual(out_before["mode"], "original")
        self.assertIn("sk-demo-1234567890abcdef", out_before["content"])

        res = self.store.get_resource("amber-q3-budget")
        self.store.upsert_resource(
            res["id"],
            title=res["title"],
            zone=res["zone"],
            owner_id=res["owner_id"],
            content="更新后的预算内容，不再包含旧版本密钥。",
            category=res.get("category", ""),
            wiki=res.get("wiki"),
            wiki_version=res.get("wiki_version"),
            allowed_purposes=res.get("allowed_purposes"),
        )
        with self.assertRaises(GrantInvalidError) as ctx:
            self.bob.fetch_grant(grant_id)
        self.assertIn("锁定审批时版本", ctx.exception.message)
        self.assertIn("资源内容已更新", ctx.exception.message)
        stored = self.store.get_grant(grant_id)
        self.assertEqual(stored["status"], "REVOKED")
        self.assertEqual(stored["revoke_reason"], "content_changed_pinned")
        revoked_events = [
            e for e in self.store.list_audit(500) if e["action"] == "grant_revoked_content_changed"
        ]
        self.assertEqual(len(revoked_events), 1)
        self.assertEqual(revoked_events[0]["detail"]["reason"], "content_changed_pinned")

        # 未锁定版本的授权在内容变更后仍返回最新内容
        req2 = self._request_one(requested_mode="original")
        decided2 = self._approve(req2, pin_content_hash=False)
        grant2 = decided2["grants"][0]["grant_id"]
        self.assertEqual(self.store.get_grant(grant2)["pin_content_hash"], 0)
        latest_content = "第二版预算内容，联系 new-owner@example.com 与最新金额 20 万元。"
        self.store.upsert_resource(
            res["id"],
            title=res["title"],
            zone=res["zone"],
            owner_id=res["owner_id"],
            content=latest_content,
            category=res.get("category", ""),
            wiki=res.get("wiki"),
            wiki_version=res.get("wiki_version"),
            allowed_purposes=res.get("allowed_purposes"),
        )
        out_latest = self.bob.fetch_grant(grant2)
        self.assertEqual(out_latest["content"], latest_content)
        self.assertEqual(out_latest["mode"], "original")
        self.assertEqual(self.store.get_grant(grant2)["status"], "ACTIVE")


class PassthroughExpiryTests(DemoTestCase):
    def test_passthrough_expires_automatically_and_blocks_direct_read(self):
        updated = self.alice.set_access_policy(
            amber_mode="passthrough",
            expires_in_seconds=60,
            reason="临时开放给合作者 zhangwei@example.com",
        )
        self.assertEqual(updated["amber_mode"], "passthrough")
        self.assertIsNotNone(updated["expires_at"])
        self.assertFalse(updated["expired"])
        self.assertTrue(updated["changed"])
        events = [
            e for e in self.store.list_audit(500) if e["action"] == "access_policy_updated"
        ]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["detail"]["expires_at"], updated["expires_at"])
        self.assertNotIn("zhangwei@example.com", _dumps(events))

        # 到期前仍可直读
        self.clock.advance(59)
        out = self.bob.read_resource("amber-q3-budget")
        self.assertEqual(out["access"], "passthrough")
        self.assertIn("zhangwei@example.com", out["content"])

        # 推进 2 秒越过到期时间：自动失效并阻断直读
        self.clock.advance(2)
        policy = self.alice.get_my_access_policy()
        self.assertTrue(policy["expired"])
        self.assertEqual(policy["amber_mode"], "approval")
        with self.assertRaises(ApprovalRequiredError):
            self.bob.read_resource("amber-q3-budget")
        catalog = {i["resource_id"]: i for i in self.bob.search_catalog()["items"]}
        self.assertEqual(catalog["amber-q3-budget"]["access"], "approval_required")
        requested = self.bob.request_access(
            purpose="过期后重新申请",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        self.assertEqual(len(requested["requests"]), 1)
        self.assertEqual(requested["non_approval_items"], [])

    def test_passthrough_expiry_validation_and_clear_on_switch_back(self):
        for bad in (59, 86400 * 7 + 1, 0, -1, True, "abc", 12.5):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    self.alice.set_access_policy(
                        amber_mode="passthrough", expires_in_seconds=bad
                    )
        self.assertIsNone(self.store.get_access_policy("alice"))

        self.alice.set_access_policy(amber_mode="passthrough", expires_in_seconds=60)
        saved = self.alice.get_my_access_policy()
        self.assertIsNotNone(saved["expires_at"])
        self.assertEqual(saved["amber_mode"], "passthrough")
        # 切回非通行模式清空 expires_at
        back = self.alice.set_access_policy(amber_mode="approval")
        self.assertIsNone(back["expires_at"])
        self.assertEqual(back["amber_mode"], "approval")
        raw = self.store.get_access_policy("alice")
        self.assertIsNone(raw["expires_at"])


class OwnerGovernanceTests(DemoTestCase):
    def test_dlp_summary_owner_only_and_no_raw_values(self):
        summary = self.alice.get_resource_dlp_summary("amber-q3-budget")
        self.assertEqual(summary["resource_id"], "amber-q3-budget")
        self.assertEqual(summary["zone"], "AMBER")
        self.assertGreater(summary["total_hits"], 0)
        for kind in ("email", "phone", "id_card", "bank_card", "api_key"):
            self.assertGreaterEqual(summary["counts"].get(kind, 0), 1)
            self.assertIn(kind, summary["hit_types"])
        self.assertTrue(summary["high_risk"])
        dumped = _dumps(summary)
        for secret in RAW_SECRETS:
            self.assertNotIn(secret, dumped)

        with self.assertRaises(PermissionDeniedError):
            self.bob.get_resource_dlp_summary("amber-q3-budget")
        with self.assertRaises(PermissionDeniedError):
            self.carol.get_resource_dlp_summary("amber-q3-budget")
        with self.assertRaises(NotFoundError):
            self.alice.get_resource_dlp_summary("does-not-exist")

        # 即使是资源 owner_id 本人，但角色不是 owner/admin 也不允许
        self.store.upsert_user("eve", "Eve（member）", role="member", clearance="AMBER")
        self.store.upsert_resource(
            "amber-eve-owned",
            title="成员名下资源",
            zone="AMBER",
            owner_id="eve",
            content="成员资源内容 eve@example.com",
        )
        eve = self.make_service("eve")
        with self.assertRaises(PermissionDeniedError):
            eve.get_resource_dlp_summary("amber-eve-owned")

    def test_owner_preview_truncates_highlights_and_audits_metadata_only(self):
        raw_content = (
            "开头联系人 owner-preview@example.com 紧随其后 "
            + "普通说明文字" * 30
            + " 末尾联系人 test@example.com"
        )
        self.store.upsert_resource(
            "amber-preview-long",
            title="长文本预览测试",
            zone="AMBER",
            owner_id="alice",
            content=raw_content,
        )
        preview = self.alice.get_resource_preview_for_owner(
            "amber-preview-long", max_chars=60
        )
        self.assertEqual(preview["resource_id"], "amber-preview-long")
        self.assertTrue(preview["truncated"])
        self.assertEqual(preview["total_chars"], len(raw_content))
        self.assertEqual(preview["content"], raw_content[:60])
        self.assertEqual(len(preview["content"]), 60)
        self.assertEqual(preview["dlp_counts"].get("email"), 2)
        self.assertFalse(preview["high_risk"])
        self.assertTrue(preview["highlights"])
        for hl in preview["highlights"]:
            self.assertEqual(hl["type"], "email")
            self.assertLess(hl["start"], 60)
            self.assertLessEqual(hl["end"], 60)
            self.assertGreater(hl["end"], hl["start"])
            self.assertEqual(set(hl.keys()), {"type", "start", "end"})

        # 不截断时 truncated=False
        full = self.alice.get_resource_preview_for_owner(
            "amber-preview-long", max_chars=len(raw_content) + 10
        )
        self.assertFalse(full["truncated"])
        self.assertEqual(full["content"], raw_content)

        audit_blob = _dumps(self.store.list_audit(500))
        self.assertIn("owner_preview_viewed", audit_blob)
        for secret in ("owner-preview@example.com", "test@example.com"):
            self.assertNotIn(secret, audit_blob)

        with self.assertRaises(PermissionDeniedError):
            self.bob.get_resource_preview_for_owner("amber-preview-long")
        with self.assertRaises(ValidationError):
            self.alice.get_resource_preview_for_owner("amber-preview-long", max_chars=0)
        with self.assertRaises(NotFoundError):
            self.alice.get_resource_preview_for_owner("does-not-exist")

    def test_update_resource_zone_revokes_old_grants_and_audits(self):
        req_created = self.bob.request_access(
            purpose="改分区前授权",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "original"}],
        )
        req = req_created["requests"][0]
        decided = self.alice.decide_batch(
            req["request_id"],
            [{"item_id": req["items"][0]["item_id"], "decision": "approve"}],
        )
        grant_id = decided["grants"][0]["grant_id"]
        self.assertEqual(self.store.get_grant(grant_id)["status"], "ACTIVE")

        with self.assertRaises(PermissionDeniedError):
            self.bob.update_resource_zone("amber-q3-budget", "GREEN")
        with self.assertRaises(PermissionDeniedError):
            self.carol.update_resource_zone("amber-q3-budget", "GREEN")
        with self.assertRaises(ValidationError):
            self.alice.update_resource_zone("amber-q3-budget", "PURPLE")
        with self.assertRaises(NotFoundError):
            self.alice.update_resource_zone("does-not-exist", "GREEN")

        updated = self.alice.update_resource_zone(
            "amber-q3-budget", "GREEN", reason="调整为公开说明 zhangwei@example.com"
        )
        self.assertEqual(updated["zone"], "GREEN")
        self.assertEqual(updated["old_zone"], "AMBER")
        self.assertTrue(updated["changed"])
        self.assertEqual(updated["revoked_grant_ids"], [grant_id])
        self.assertEqual(updated["revoked_count"], 1)
        self.assertEqual(self.store.get_resource("amber-q3-budget")["zone"], "GREEN")
        stored_grant = self.store.get_grant(grant_id)
        self.assertEqual(stored_grant["status"], "REVOKED")
        self.assertEqual(stored_grant["revoke_reason"], "resource_zone_changed")
        with self.assertRaises(GrantInvalidError):
            self.bob.fetch_grant(grant_id)

        zone_events = [
            e for e in self.store.list_audit(500) if e["action"] == "resource_zone_updated"
        ]
        self.assertEqual(len(zone_events), 1)
        detail = zone_events[0]["detail"]
        self.assertEqual(detail["old_zone"], "AMBER")
        self.assertEqual(detail["new_zone"], "GREEN")
        self.assertNotIn("zhangwei@example.com", _dumps(zone_events))
        self.assertIn("REDACTED", detail["reason"])


class McpPaginationAndGuidanceTests(DemoTestCase):
    @staticmethod
    def _call_tool(service, name, arguments):
        response = _handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
            service,
        )
        result = response["result"]
        payload = json.loads(result["content"][0]["text"])
        return result["isError"], payload

    def _request(self, service, resource_id="amber-q3-budget"):
        created = service.request_access(
            purpose="分页测试用途",
            items=[{"resource_id": resource_id, "requested_mode": "summary"}],
        )
        self.assertEqual(len(created["requests"]), 1)
        return created["requests"][0]

    def test_search_catalog_list_approvals_and_list_grants_pagination(self):
        is_error, page1 = self._call_tool(
            self.bob, "clearlink_search_catalog", {"limit": 2, "offset": 0}
        )
        self.assertFalse(is_error)
        self.assertEqual(page1["total"], 4)
        self.assertEqual(page1["returned"], 2)
        self.assertEqual(len(page1["items"]), 2)
        self.assertTrue(page1["has_more"])
        _, page2 = self._call_tool(
            self.bob, "clearlink_search_catalog", {"limit": 2, "offset": 2}
        )
        self.assertEqual(page2["total"], 4)
        self.assertEqual(page2["returned"], 2)
        self.assertFalse(page2["has_more"])
        _, default_page = self._call_tool(self.bob, "clearlink_search_catalog", {})
        self.assertEqual(default_page["total"], 4)
        self.assertEqual(default_page["returned"], 4)
        self.assertFalse(default_page["has_more"])
        self.assertNotIn("does-not-exist", _dumps(page1))

        req1 = self._request(self.bob, "amber-q3-budget")
        req2 = self._request(self.bob, "amber-vendor-risk")
        is_error, approvals1 = self._call_tool(
            self.alice, "clearlink_list_approvals", {"status": "PENDING", "limit": 1, "offset": 0}
        )
        self.assertFalse(is_error)
        self.assertEqual(approvals1["total"], 2)
        self.assertEqual(approvals1["returned"], 1)
        self.assertEqual(len(approvals1["requests"]), 1)
        self.assertTrue(approvals1["has_more"])
        _, approvals2 = self._call_tool(
            self.alice, "clearlink_list_approvals", {"status": "PENDING", "limit": 1, "offset": 1}
        )
        self.assertEqual(approvals2["returned"], 1)
        self.assertFalse(approvals2["has_more"])
        self.assertEqual(
            {approvals1["requests"][0]["request_id"], approvals2["requests"][0]["request_id"]},
            {req1["request_id"], req2["request_id"]},
        )

        for req in (req1, req2):
            self.alice.decide_batch(
                req["request_id"],
                [{"item_id": req["items"][0]["item_id"], "decision": "approve"}],
            )
        _, grants1 = self._call_tool(
            self.alice,
            "clearlink_list_grants",
            {"scope": "issued", "limit": 1, "offset": 0},
        )
        self.assertEqual(grants1["total"], 2)
        self.assertEqual(grants1["returned"], 1)
        self.assertTrue(grants1["has_more"])
        self.assertEqual(grants1["grants"][0]["effective_mode"], "original")
        self.assertFalse(grants1["grants"][0]["one_time"])
        self.assertFalse(grants1["grants"][0]["pin_content_hash"])
        _, grants2 = self._call_tool(
            self.alice,
            "clearlink_list_grants",
            {"scope": "issued", "limit": 1, "offset": 1},
        )
        self.assertEqual(grants2["returned"], 1)
        self.assertFalse(grants2["has_more"])
        _, grants_all = self._call_tool(self.alice, "clearlink_list_grants", {})
        self.assertEqual(grants_all["total"], 2)
        self.assertFalse(grants_all["has_more"])

        # 非法分页参数与错误响应结构：保留 error/code/message 并新增 retryable/hint
        is_error, bad_page = self._call_tool(
            self.bob, "clearlink_search_catalog", {"limit": 0}
        )
        self.assertTrue(is_error)
        self.assertEqual(bad_page["error"]["code"], "VALIDATION_ERROR")
        self.assertIn("message", bad_page["error"])
        self.assertIn("details", bad_page["error"])
        self.assertIs(bad_page["retryable"], False)
        self.assertIn("hint", bad_page)
        self.assertIs(bad_page["error"]["retryable"], False)
        self.assertIn("hint", bad_page["error"])
        is_error2, bad_offset = self._call_tool(
            self.bob, "clearlink_search_catalog", {"offset": -1}
        )
        self.assertTrue(is_error2)
        self.assertEqual(bad_offset["error"]["code"], "VALIDATION_ERROR")

    def test_allowed_purposes_denied_item_includes_self_heal_hint(self):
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
                "updated_at": "2026-12-23T08:00:00Z",
                "updated_by": "alice",
            },
            wiki_version=1,
        )
        is_error, result = self._call_tool(
            self.bob,
            "clearlink_request_access",
            {
                "purpose": "市场推广",
                "items": [
                    {"resource_id": "amber-restricted-purpose", "requested_mode": "summary"}
                ],
            },
        )
        self.assertFalse(is_error)
        self.assertEqual(result["requests"], [])
        denied = result["non_approval_items"][0]
        self.assertEqual(denied["status"], "DENIED_PURPOSE")
        self.assertEqual(denied["allowed_purposes"], ["audit", "annual-review"])
        self.assertEqual(
            denied["hint"], "请从 allowed_purposes 列表中原样选择用途重新申请"
        )

        # 按提示原样选择 allowed_purposes 后可以正常创建审批请求
        is_error_ok, ok = self._call_tool(
            self.bob,
            "clearlink_request_access",
            {
                "purpose": "audit",
                "items": [
                    {"resource_id": "amber-restricted-purpose", "requested_mode": "summary"}
                ],
            },
        )
        self.assertFalse(is_error_ok)
        self.assertEqual(len(ok["requests"]), 1)

    def test_decide_batch_schema_contains_new_approval_fields(self):
        listed = _handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, self.alice
        )
        tools = {t["name"]: t for t in listed["result"]["tools"]}
        props = tools["clearlink_decide_batch"]["inputSchema"]["properties"]["decisions"][
            "items"
        ]["properties"]
        for key in ("approved_mode", "one_time", "pin_content_hash"):
            self.assertIn(key, props)
        self.assertIn("原文", props["approved_mode"]["description"])
        self.assertIn("默认", props["approved_mode"]["description"])
        self.assertEqual(props["one_time"]["type"], "boolean")
        self.assertEqual(props["pin_content_hash"]["type"], "boolean")
        for tool_name in (
            "clearlink_search_catalog",
            "clearlink_list_approvals",
            "clearlink_list_grants",
        ):
            tool_props = tools[tool_name]["inputSchema"]["properties"]
            self.assertIn("limit", tool_props)
            self.assertIn("offset", tool_props)


class LegacySchemaMigrationTests(unittest.TestCase):
    def test_legacy_access_policies_and_grants_columns_are_added_losslessly(self):
        with tempfile.TemporaryDirectory(prefix="clearlink_tiered_migrate_") as tmp:
            db_path = Path(tmp) / "legacy.db"
            conn = sqlite3.connect(str(db_path))
            conn.executescript(
                """
                CREATE TABLE access_policies (
                    owner_id TEXT PRIMARY KEY,
                    amber_mode TEXT NOT NULL DEFAULT 'approval',
                    red_mode TEXT NOT NULL DEFAULT 'company',
                    updated_at TEXT NOT NULL,
                    updated_by TEXT NOT NULL
                );
                INSERT INTO access_policies(owner_id, amber_mode, red_mode, updated_at, updated_by)
                VALUES ('alice', 'passthrough', 'company', '2026-12-23T08:00:00Z', 'alice');
                CREATE TABLE grants (
                    id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    item_id TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    recipient_id TEXT NOT NULL,
                    owner_id TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    uses_left INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    policy_version TEXT NOT NULL DEFAULT 'clearlink-policy-v1',
                    approval_note TEXT NOT NULL DEFAULT ''
                );
                INSERT INTO grants (
                    id, request_id, item_id, resource_id, recipient_id, owner_id,
                    mode, content_hash, issued_at, expires_at, uses_left, status
                ) VALUES (
                    'grt_legacy', 'req_legacy', 'itm_legacy', 'res_legacy', 'bob', 'alice',
                    'original', 'abc123', '2026-12-23T08:00:00Z', '2026-12-30T08:00:00Z', -1, 'ACTIVE'
                );
                """
            )
            conn.commit()
            conn.close()

            store = Store(db_path)
            try:
                grant_columns = {
                    row["name"]
                    for row in store.conn.execute("PRAGMA table_info(grants)").fetchall()
                }
                self.assertIn("pin_content_hash", grant_columns)
                policy_columns = {
                    row["name"]
                    for row in store.conn.execute(
                        "PRAGMA table_info(access_policies)"
                    ).fetchall()
                }
                self.assertIn("expires_at", policy_columns)

                legacy_grant = store.get_grant("grt_legacy")
                self.assertEqual(legacy_grant["pin_content_hash"], 0)
                legacy_policy = store.get_access_policy("alice")
                self.assertEqual(legacy_policy["amber_mode"], "passthrough")
                self.assertIsNone(legacy_policy["expires_at"])

                saved = store.set_access_policy(
                    "alice",
                    amber_mode="passthrough",
                    red_mode="company",
                    expires_at="2026-12-23T09:00:00Z",
                    updated_by="alice",
                    updated_at="2026-12-23T08:00:00Z",
                )
                self.assertEqual(saved["expires_at"], "2026-12-23T09:00:00Z")
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
