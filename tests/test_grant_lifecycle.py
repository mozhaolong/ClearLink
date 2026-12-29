"""授权生命周期（自定义 TTL / 吊销 / 通知 / 旧库迁移 / MCP 新工具）验收测试。"""

import _bootstrap  # noqa: F401

import json
import os
import sqlite3
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

from clearlink import models, notify
from clearlink.errors import (
    ApprovalRequiredError,
    CompanyApprovalRequiredError,
    GrantInvalidError,
    NotFoundError,
    PermissionDeniedError,
    StaleResourceError,
    ValidationError,
)
from clearlink.mcp_server import _handle_message
from clearlink.store import Store
from helpers import DemoTestCase


def _dumps(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True)


class GrantLifecycleTests(DemoTestCase):
    def setUp(self) -> None:
        super().setUp()
        env_patch = mock.patch.dict(
            os.environ,
            {"CLEARLINK_NOTIFY_DESKTOP": "0", "CLEARLINK_NOTIFY_WEBHOOK": ""},
            clear=False,
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)

    # ------------------------------------------------------------ 辅助

    def _request(self, service=None, resources=None):
        service = service or self.bob
        resources = resources or ("amber-q3-budget",)
        created = service.request_access(
            purpose="授权生命周期测试用途",
            items=[
                {"resource_id": rid, "requested_mode": "summary", "reason": "测试"}
                for rid in resources
            ],
        )
        self.assertEqual(len(created["requests"]), 1)
        return created["requests"][0]

    def _approve_decisions(self, req, ttl_by_resource=None, item_ttl=None):
        ttl_by_resource = ttl_by_resource or {}
        decisions = []
        for item in req["items"]:
            entry = {"item_id": item["item_id"], "decision": "approve"}
            if item_ttl is not None:
                entry["grant_ttl_seconds"] = item_ttl
            elif item["resource_id"] in ttl_by_resource:
                entry["grant_ttl_seconds"] = ttl_by_resource[item["resource_id"]]
            decisions.append(entry)
        return decisions

    @staticmethod
    def _mcp_call(service, name, arguments):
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

    # ------------------------------------------------------------ TTL 常量与校验

    def test_grant_ttl_constants_and_normalization(self):
        self.assertEqual(models.DEFAULT_GRANT_TTL_SECONDS, 604800)
        self.assertEqual(models.MIN_GRANT_TTL_SECONDS, 60)
        self.assertEqual(models.MAX_GRANT_TTL_SECONDS, 90 * 24 * 3600)
        self.assertIsInstance(models.GRANT_TTL_OPTIONS, list)
        self.assertIn((604800, "7 天（默认）"), models.GRANT_TTL_OPTIONS)
        for value, label in models.GRANT_TTL_OPTIONS:
            self.assertIsInstance(value, int)
            self.assertIsInstance(label, str)

        self.assertEqual(models.normalize_grant_ttl_seconds(60), 60)
        self.assertEqual(models.normalize_grant_ttl_seconds("3600"), 3600)
        self.assertEqual(
            models.normalize_grant_ttl_seconds(models.MAX_GRANT_TTL_SECONDS),
            models.MAX_GRANT_TTL_SECONDS,
        )
        for bad in (59, models.MAX_GRANT_TTL_SECONDS + 1, "abc", "", None, True, 12.5, 0, -1):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    models.normalize_grant_ttl_seconds(bad)

    # ------------------------------------------------------------ 自定义有效期

    def test_batch_level_custom_ttl_and_audit_fields(self):
        req = self._request(resources=("amber-q3-budget", "amber-vendor-risk"))
        decisions = self._approve_decisions(req)
        decided = self.alice.decide_batch(
            req["request_id"], decisions, grant_ttl_seconds=3600
        )
        expected_expires = models.iso(self.clock.now + timedelta(seconds=3600))
        self.assertEqual(len(decided["grants"]), 2)
        for issued in decided["grants"]:
            self.assertEqual(issued["grant_ttl_seconds"], 3600)
            self.assertEqual(issued["expires_at"], expected_expires)
            stored = self.store.get_grant(issued["grant_id"])
            self.assertEqual(stored["expires_at"], expected_expires)
            self.assertEqual(stored["status"], "ACTIVE")
        issued_events = [
            e for e in self.store.list_audit(200) if e["action"] == "grant_issued"
        ]
        self.assertEqual(len(issued_events), 2)
        for event in issued_events:
            self.assertEqual(event["detail"].get("grant_ttl_seconds"), 3600)

        # 数字字符串同样被接受
        req2 = self._request(resources=("amber-q3-budget",))
        decided2 = self.alice.decide_batch(
            req2["request_id"], self._approve_decisions(req2), grant_ttl_seconds="7200"
        )
        self.assertEqual(decided2["grants"][0]["grant_ttl_seconds"], 7200)
        self.assertEqual(
            decided2["grants"][0]["expires_at"],
            models.iso(self.clock.now + timedelta(seconds=7200)),
        )

    def test_item_level_ttl_overrides_batch_and_invalid_ttl_rejected(self):
        req = self._request(resources=("amber-q3-budget", "amber-vendor-risk"))
        decisions = self._approve_decisions(req)

        # 批次级非法 TTL 拒绝且不产生授权
        with self.assertRaises(ValidationError):
            self.alice.decide_batch(req["request_id"], decisions, grant_ttl_seconds=59)
        self.assertEqual(self.store.get_request(req["request_id"])["status"], "PENDING")
        self.assertEqual(self.store.list_grants(), [])

        # 单项级非法 TTL 原子拒绝整批
        bad_item_decisions = [
            {"item_id": req["items"][0]["item_id"], "decision": "approve", "grant_ttl_seconds": 10},
            {"item_id": req["items"][1]["item_id"], "decision": "approve"},
        ]
        with self.assertRaises(ValidationError):
            self.alice.decide_batch(
                req["request_id"], bad_item_decisions, grant_ttl_seconds=3600
            )
        self.assertEqual(self.store.get_request(req["request_id"])["status"], "PENDING")
        self.assertEqual(self.store.list_grants(), [])

        # 单项 TTL 优先于批次级，未指定的回落批次级（字符串 TTL 也合法）
        item_by_resource = {it["resource_id"]: it for it in req["items"]}
        custom = [
            {
                "item_id": item_by_resource["amber-q3-budget"]["item_id"],
                "decision": "approve",
                "grant_ttl_seconds": "1800",
            },
            {
                "item_id": item_by_resource["amber-vendor-risk"]["item_id"],
                "decision": "approve",
            },
        ]
        decided = self.alice.decide_batch(
            req["request_id"], custom, grant_ttl_seconds=3600
        )
        by_resource = {g["resource_id"]: g for g in decided["grants"]}
        self.assertEqual(by_resource["amber-q3-budget"]["grant_ttl_seconds"], 1800)
        self.assertEqual(by_resource["amber-vendor-risk"]["grant_ttl_seconds"], 3600)
        self.assertEqual(
            by_resource["amber-q3-budget"]["expires_at"],
            models.iso(self.clock.now + timedelta(seconds=1800)),
        )
        self.assertEqual(
            by_resource["amber-vendor-risk"]["expires_at"],
            models.iso(self.clock.now + timedelta(seconds=3600)),
        )

    def test_custom_ttl_expiry_via_lazy_list_and_fetch(self):
        req = self._request()
        decided = self.alice.decide_batch(
            req["request_id"],
            self._approve_decisions(req),
            grant_ttl_seconds=60,
        )
        grant_id = decided["grants"][0]["grant_id"]

        self.clock.advance(59)
        out = self.bob.fetch_grant(grant_id)
        self.assertEqual(out["redeem_count"], 1)

        self.clock.advance(2)
        listed = self.alice.list_grants(status="EXPIRED", scope="issued")
        self.assertEqual(listed["count"], 1)
        expired = listed["grants"][0]
        self.assertEqual(expired["id"], grant_id)
        self.assertEqual(expired["status"], "EXPIRED")
        self.assertTrue(expired["unlimited"])
        self.assertEqual(expired["resource_title"], "2026 Q3 项目预算草案（内部）")
        self.assertEqual(expired["zone"], "AMBER")
        self.assertEqual(expired["recipient_display_name"], "Bob（请求方学生）")
        self.assertEqual(expired["owner_display_name"], "Alice（数据机主）")
        with self.assertRaises(GrantInvalidError):
            self.bob.fetch_grant(grant_id)
        self.assertEqual(self.alice.list_grants(status="ACTIVE", scope="issued")["count"], 0)

    # ------------------------------------------------------------ 吊销

    def test_single_revoke_reason_idempotent_and_fetch_denied(self):
        req = self._request()
        decided = self.alice.decide_batch(req["request_id"], self._approve_decisions(req))
        grant_id = decided["grants"][0]["grant_id"]

        first = self.bob.fetch_grant(grant_id)
        second = self.bob.fetch_grant(grant_id)
        self.assertEqual(first["redeem_count"], 1)
        self.assertEqual(second["redeem_count"], 2)
        stored = self.store.get_grant(grant_id)
        self.assertEqual(stored["redeem_count"], 2)
        self.assertEqual(stored["last_redeemed_at"], models.iso(self.clock.now))

        # 非机主/非 owner 角色不能吊销
        self.store.upsert_user("dave", "Dave（另一机主）", role="owner")
        dave = self.make_service("dave")
        for svc in (self.bob, self.carol, dave):
            with self.subTest(user=svc.user_id):
                with self.assertRaises(PermissionDeniedError):
                    svc.revoke_grant(grant_id, reason="越权")

        revoked = self.alice.revoke_grant(grant_id, reason="项目结束，回收授权")
        self.assertEqual(revoked["status"], "REVOKED")
        self.assertIs(revoked["already_revoked"], False)
        self.assertEqual(revoked["revoked_by"], "alice")
        self.assertIsNotNone(revoked["revoked_at"])
        self.assertEqual(revoked["revoke_reason"], "项目结束，回收授权")
        events = [
            e for e in self.store.list_audit(200)
            if e["action"] == "grant_revoked" and e["target_id"] == grant_id
        ]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["detail"].get("reason"), "项目结束，回收授权")

        with self.assertRaises(GrantInvalidError):
            self.bob.fetch_grant(grant_id)

        again = self.alice.revoke_grant(grant_id, reason="重复调用")
        self.assertEqual(again["status"], "REVOKED")
        self.assertIs(again["already_revoked"], True)
        events_after = [
            e for e in self.store.list_audit(200)
            if e["action"] == "grant_revoked" and e["target_id"] == grant_id
        ]
        self.assertEqual(len(events_after), 1)

        listed = self.alice.list_grants(scope="issued", status="REVOKED")
        self.assertEqual(listed["count"], 1)
        self.assertEqual(listed["grants"][0]["revoke_reason"], "项目结束，回收授权")
        self.assertEqual(listed["grants"][0]["revoked_by"], "alice")

    def test_batch_selected_revoke_atomic_and_scope_listing(self):
        req = self._request(
            resources=("amber-q3-budget", "amber-vendor-risk", "amber-hiring-plan")
        )
        decided = self.alice.decide_batch(req["request_id"], self._approve_decisions(req))
        grant_ids = [g["grant_id"] for g in decided["grants"]]
        self.assertEqual(len(grant_ids), 3)

        self.store.upsert_user("dave", "Dave（另一机主）", role="owner")
        dave = self.make_service("dave")
        with self.assertRaises(PermissionDeniedError):
            self.bob.revoke_grants(grant_ids=[grant_ids[0]])
        with self.assertRaises(PermissionDeniedError):
            dave.revoke_grants(grant_ids=[grant_ids[0]])

        with self.assertRaises(ValidationError):
            self.alice.revoke_grants()
        with self.assertRaises(ValidationError):
            self.alice.revoke_grants(grant_ids=[])
        with self.assertRaises(ValidationError):
            self.alice.revoke_grants(grant_ids=grant_ids, revoke_all_active=True)

        # 原子性：包含不存在 ID 时整批回滚
        with self.assertRaises(NotFoundError):
            self.alice.revoke_grants(grant_ids=[grant_ids[0], "grt_missing"])
        self.assertEqual(self.store.get_grant(grant_ids[0])["status"], "ACTIVE")

        result = self.alice.revoke_grants(
            grant_ids=[grant_ids[0], grant_ids[1]], reason="批量清理"
        )
        self.assertEqual(result["revoked_count"], 2)
        self.assertEqual(result["revoked_ids"], [grant_ids[0], grant_ids[1]])
        self.assertEqual(result["skipped_ids"], [])
        self.assertEqual(result["reason"], "批量清理")
        self.assertEqual(self.store.get_grant(grant_ids[0])["status"], "REVOKED")
        self.assertEqual(self.store.get_grant(grant_ids[1])["status"], "REVOKED")
        self.assertEqual(self.store.get_grant(grant_ids[2])["status"], "ACTIVE")
        for gid in grant_ids[:2]:
            with self.assertRaises(GrantInvalidError):
                self.bob.fetch_grant(gid)

        # 已吊销的跳过，剩余有效继续吊销
        again = self.alice.revoke_grants(
            grant_ids=[grant_ids[1], grant_ids[2]], reason="收尾"
        )
        self.assertEqual(again["revoked_count"], 1)
        self.assertEqual(again["revoked_ids"], [grant_ids[2]])
        self.assertEqual(again["skipped_ids"], [grant_ids[1]])

        batch_events = [
            e for e in self.store.list_audit(300) if e["action"] == "grants_revoked_batch"
        ]
        self.assertEqual(len(batch_events), 2)
        detail = batch_events[-1]["detail"]
        self.assertEqual(detail.get("count"), 1)
        self.assertEqual(detail.get("grant_ids"), [grant_ids[2]])
        self.assertIs(detail.get("revoke_all_active"), False)
        self.assertEqual(detail.get("reason"), "收尾")

        # scope 过滤与友好展示字段
        alice_issued = self.alice.list_grants(scope="issued")
        self.assertEqual(alice_issued["count"], 3)
        self.assertTrue(all(g["owner_id"] == "alice" for g in alice_issued["grants"]))
        self.assertEqual(self.alice.list_grants(scope="received")["count"], 0)
        bob_received = self.bob.list_grants(scope="received")
        self.assertEqual(bob_received["count"], 3)
        self.assertEqual(self.bob.list_grants(scope="issued")["count"], 0)
        for entry in bob_received["grants"]:
            self.assertIn("id", entry)
            self.assertIn("grant_id", entry)
            self.assertEqual(entry["grant_id"], entry["id"])
            self.assertIn("resource_title", entry)
            self.assertEqual(entry["zone"], "AMBER")
            self.assertTrue(entry["unlimited"])
            self.assertEqual(entry["recipient_display_name"], "Bob（请求方学生）")
            self.assertEqual(entry["owner_display_name"], "Alice（数据机主）")
            self.assertIn("redeem_count", entry)
            self.assertIn("last_redeemed_at", entry)
            self.assertIn("revoked_at", entry)
            self.assertIn("revoked_by", entry)
            self.assertIn("revoke_reason", entry)
        with self.assertRaises(ValidationError):
            self.alice.list_grants(scope="invalid")

    def test_amber_grant_revoked_when_resource_upgraded_to_red_manual(self):
        self.alice.set_access_policy(red_mode="manual")
        req = self._request(resources=("amber-q3-budget",))
        decided = self.alice.decide_batch(req["request_id"], self._approve_decisions(req))
        grant_id = decided["grants"][0]["grant_id"]
        self.assertEqual(self.store.get_grant(grant_id)["zone"], "AMBER")

        res = self.store.get_resource("amber-q3-budget")
        self.store.upsert_resource(
            res["id"],
            title=res["title"],
            zone="RED",
            owner_id=res["owner_id"],
            content=res["content"],
            media_type=res["media_type"],
            category=res["category"],
        )
        with self.assertRaises(StaleResourceError):
            self.bob.fetch_grant(grant_id)

        stored = self.store.get_grant(grant_id)
        self.assertEqual(stored["status"], "REVOKED")
        self.assertEqual(stored["revoked_by"], "system")
        self.assertEqual(stored["revoke_reason"], "resource_zone_changed")
        self.assertIsNotNone(stored["revoked_at"])
        events = [
            e
            for e in self.store.list_audit(300)
            if e["action"] == "grant_revoked_zone_changed" and e["target_id"] == grant_id
        ]
        self.assertEqual(len(events), 1)
        detail = events[0]["detail"]
        self.assertEqual(detail.get("resource_id"), "amber-q3-budget")
        self.assertEqual(detail.get("mode"), "original")
        self.assertEqual(detail.get("original_zone"), "AMBER")
        self.assertEqual(detail.get("current_zone"), "RED")
        self.assertEqual(detail.get("reason"), "resource_zone_changed")

    def test_red_manual_grant_revoked_when_resource_downgraded_to_amber(self):
        self.alice.set_access_policy(red_mode="manual")
        self.store.upsert_user("dave", "Dave（RED 协作者）", role="member", clearance="RED")
        dave = self.make_service("dave")
        self.store.upsert_resource(
            "red-zone-binding-test",
            title="红色区分区绑定测试",
            zone="RED",
            owner_id="alice",
            content="红色区原文内容 13800138000",
            media_type="text/plain",
            category="restricted",
        )
        req = self._request(service=dave, resources=("red-zone-binding-test",))
        decided = self.alice.decide_batch(req["request_id"], self._approve_decisions(req))
        grant_id = decided["grants"][0]["grant_id"]
        self.assertEqual(self.store.get_grant(grant_id)["zone"], "RED")

        res = self.store.get_resource("red-zone-binding-test")
        self.store.upsert_resource(
            res["id"],
            title=res["title"],
            zone="AMBER",
            owner_id=res["owner_id"],
            content=res["content"],
            media_type=res["media_type"],
            category=res["category"],
        )
        with self.assertRaises(StaleResourceError):
            dave.fetch_grant(grant_id)

        stored = self.store.get_grant(grant_id)
        self.assertEqual(stored["status"], "REVOKED")
        self.assertEqual(stored["revoked_by"], "system")
        self.assertEqual(stored["revoke_reason"], "resource_zone_changed")
        events = [
            e
            for e in self.store.list_audit(300)
            if e["action"] == "grant_revoked_zone_changed" and e["target_id"] == grant_id
        ]
        self.assertEqual(len(events), 1)
        detail = events[0]["detail"]
        self.assertEqual(detail.get("resource_id"), "red-zone-binding-test")
        self.assertEqual(detail.get("mode"), "original")
        self.assertEqual(detail.get("original_zone"), "RED")
        self.assertEqual(detail.get("current_zone"), "AMBER")
        self.assertEqual(detail.get("reason"), "resource_zone_changed")

    def test_list_grants_falls_back_to_stored_zone_when_resource_deleted(self):
        req = self._request(resources=("amber-q3-budget",))
        decided = self.alice.decide_batch(req["request_id"], self._approve_decisions(req))
        grant_id = decided["grants"][0]["grant_id"]
        self.store.conn.execute(
            "DELETE FROM approval_items WHERE request_id=?", (req["request_id"],)
        )
        self.store.conn.execute(
            "DELETE FROM resources WHERE id=?", ("amber-q3-budget",)
        )
        listed = self.alice.list_grants(scope="issued")
        entry = next(g for g in listed["grants"] if g["id"] == grant_id)
        self.assertEqual(entry["zone"], "AMBER")
        self.assertEqual(entry["resource_title"], "")

    def test_revoke_all_active_skips_expired(self):
        req = self._request(resources=("amber-q3-budget", "amber-vendor-risk"))
        decisions = self._approve_decisions(
            req,
            ttl_by_resource={
                "amber-q3-budget": 60,
                "amber-vendor-risk": 3600,
            },
        )
        decided = self.alice.decide_batch(req["request_id"], decisions)
        by_resource = {g["resource_id"]: g for g in decided["grants"]}
        short_grant = by_resource["amber-q3-budget"]["grant_id"]
        long_grant = by_resource["amber-vendor-risk"]["grant_id"]

        self.clock.advance(61)
        result = self.alice.revoke_grants(revoke_all_active=True, reason="一键清理")
        self.assertEqual(result["revoked_count"], 1)
        self.assertEqual(result["revoked_ids"], [long_grant])
        self.assertEqual(result["skipped_ids"], [])
        self.assertEqual(self.store.get_grant(short_grant)["status"], "EXPIRED")
        self.assertEqual(self.store.get_grant(long_grant)["status"], "REVOKED")

        events = [
            e for e in self.store.list_audit(300) if e["action"] == "grants_revoked_batch"
        ]
        self.assertEqual(len(events), 1)
        detail = events[0]["detail"]
        self.assertEqual(detail.get("count"), 1)
        self.assertEqual(detail.get("grant_ids"), [long_grant])
        self.assertIs(detail.get("revoke_all_active"), True)
        self.assertEqual(detail.get("reason"), "一键清理")

        empty = self.alice.revoke_grants(revoke_all_active=True)
        self.assertEqual(empty["revoked_count"], 0)
        self.assertEqual(empty["revoked_ids"], [])

    # ------------------------------------------------------------ 吊销优先于通行模式（F1 双保险）

    def test_passthrough_then_revoke_all_auto_disables_passthrough_and_blocks_read(self):
        req = self._request(resources=("amber-q3-budget",))
        decided = self.alice.decide_batch(req["request_id"], self._approve_decisions(req))
        self.assertEqual(len(decided["grants"]), 1)
        self.alice.set_access_policy(amber_mode="passthrough")
        self.assertEqual(self.alice.get_my_access_policy()["amber_mode"], "passthrough")
        # 开启通行模式后先确认 Bob 可直接读取原文
        self.assertEqual(self.bob.read_resource("amber-q3-budget")["access"], "passthrough")

        result = self.alice.revoke_grants(revoke_all_active=True, reason="一键收回")
        self.assertEqual(result["revoked_count"], 1)
        self.assertTrue(result["policy_synced"])
        self.assertEqual(result["disabled_passthrough_zones"], ["AMBER"])
        self.assertEqual(result["active_passthrough_zones"], [])
        self.assertEqual(result["warning"], "")
        self.assertEqual(self.alice.get_my_access_policy()["amber_mode"], "approval")

        policy_events = [
            e
            for e in self.store.list_audit(300)
            if e["action"] == "access_policy_updated"
            and e["detail"].get("trigger") == "revoke_grants_auto_disable_passthrough"
        ]
        self.assertEqual(len(policy_events), 1)
        self.assertEqual(policy_events[0]["detail"].get("amber_mode_before"), "passthrough")
        self.assertEqual(policy_events[0]["detail"].get("amber_mode_after"), "approval")

        with self.assertRaises(ApprovalRequiredError):
            self.bob.read_resource("amber-q3-budget")
        catalog = {i["resource_id"]: i for i in self.bob.search_catalog()["items"]}
        self.assertEqual(catalog["amber-q3-budget"]["access"], "approval_required")

    def test_single_revoke_blocks_passthrough_only_for_revoked_resource_and_resave_restores(self):
        req = self._request(resources=("amber-q3-budget", "amber-vendor-risk"))
        decided = self.alice.decide_batch(req["request_id"], self._approve_decisions(req))
        grants_by_resource = {g["resource_id"]: g["grant_id"] for g in decided["grants"]}
        revoked_grant_id = grants_by_resource["amber-q3-budget"]
        self.assertEqual(
            set(grants_by_resource), {"amber-q3-budget", "amber-vendor-risk"}
        )
        self.alice.set_access_policy(amber_mode="passthrough")
        self.assertEqual(self.bob.read_resource("amber-q3-budget")["access"], "passthrough")

        revoked = self.alice.revoke_grant(revoked_grant_id, reason="单条吊销")
        self.assertEqual(revoked["status"], "REVOKED")
        self.assertFalse(revoked["policy_synced"])
        self.assertEqual(revoked["disabled_passthrough_zones"], [])
        self.assertEqual(revoked["active_passthrough_zones"], ["AMBER"])
        self.assertEqual(self.alice.get_my_access_policy()["amber_mode"], "passthrough")

        # 被吊销资源立即阻断通行直读并写审计
        with self.assertRaises(ApprovalRequiredError) as ctx:
            self.bob.read_resource("amber-q3-budget")
        self.assertTrue(ctx.exception.details.get("revoked_blocks_passthrough"))
        self.assertEqual(ctx.exception.details.get("resource_id"), "amber-q3-budget")
        denied_events = [
            e
            for e in self.store.list_audit(500)
            if e["action"] == "resource_read_denied"
            and e["target_id"] == "amber-q3-budget"
            and e["detail"].get("reason") == "revoked_blocks_passthrough"
        ]
        self.assertTrue(denied_events)
        self.assertEqual(denied_events[-1]["detail"].get("zone"), "AMBER")

        catalog = {i["resource_id"]: i for i in self.bob.search_catalog()["items"]}
        self.assertEqual(catalog["amber-q3-budget"]["access"], "approval_required")
        self.assertIs(catalog["amber-q3-budget"].get("revoked_blocks_passthrough"), True)
        self.assertIn("通行模式", catalog["amber-q3-budget"]["message"])
        self.assertEqual(catalog["amber-vendor-risk"]["access"], "passthrough")

        wiki_blocked = self.bob.get_wiki("amber-q3-budget")
        self.assertEqual(wiki_blocked["access"], "approval_required")
        self.assertIs(wiki_blocked.get("revoked_blocks_passthrough"), True)
        self.assertIn("通行模式", wiki_blocked["message"])
        self.assertEqual(self.bob.get_wiki("amber-vendor-risk")["access"], "passthrough")

        # 未吊销资源仍可通过通行模式读取
        self.assertEqual(self.bob.read_resource("amber-vendor-risk")["access"], "passthrough")

        # 被吊销资源可重新提交申请，进入 PENDING 审批队列
        reapplied = self.bob.request_access(
            purpose="被吊销后重新申请用途",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        self.assertEqual(len(reapplied["requests"]), 1)
        self.assertEqual(reapplied["requests"][0]["status"], "PENDING")
        self.assertEqual(reapplied["non_approval_items"], [])

        # 机主后续主动重新保存开启通行模式（时间晚于吊销）→ 资源恢复通行
        self.clock.advance(5)
        saved = self.alice.set_access_policy(amber_mode="passthrough")
        self.assertEqual(saved["amber_mode"], "passthrough")
        self.assertEqual(self.bob.read_resource("amber-q3-budget")["access"], "passthrough")
        catalog_restored = {i["resource_id"]: i for i in self.bob.search_catalog()["items"]}
        self.assertEqual(catalog_restored["amber-q3-budget"]["access"], "passthrough")

    def test_revoke_grants_selected_keeps_passthrough_with_warning_and_can_disable(self):
        req = self._request(resources=("amber-q3-budget", "amber-vendor-risk"))
        decided = self.alice.decide_batch(req["request_id"], self._approve_decisions(req))
        grants_by_resource = {g["resource_id"]: g["grant_id"] for g in decided["grants"]}
        self.alice.set_access_policy(amber_mode="passthrough")

        first = self.alice.revoke_grants(
            grant_ids=[grants_by_resource["amber-q3-budget"]], reason="多选吊销一"
        )
        self.assertFalse(first["policy_synced"])
        self.assertEqual(first["disabled_passthrough_zones"], [])
        self.assertEqual(first["active_passthrough_zones"], ["AMBER"])
        self.assertIn("当前仍开启通行模式", first["warning"])
        self.assertEqual(self.alice.get_my_access_policy()["amber_mode"], "passthrough")
        with self.assertRaises(ApprovalRequiredError):
            self.bob.read_resource("amber-q3-budget")

        second = self.alice.revoke_grants(
            grant_ids=[grants_by_resource["amber-vendor-risk"]],
            reason="多选吊销二并关闭",
            disable_passthrough=True,
        )
        self.assertTrue(second["policy_synced"])
        self.assertEqual(second["disabled_passthrough_zones"], ["AMBER"])
        self.assertEqual(second["active_passthrough_zones"], [])
        self.assertEqual(self.alice.get_my_access_policy()["amber_mode"], "approval")

    def test_red_passthrough_revoke_blocks_read_and_all_revoke_disables_to_company(self):
        self.alice.set_access_policy(red_mode="manual")
        self.store.upsert_user("dave", "Dave（RED 协作者）", role="member", clearance="RED")
        dave = self.make_service("dave")
        created = dave.request_access(
            purpose="红色区通行模式吊销测试",
            items=[{"resource_id": "red-ma-target", "requested_mode": "original"}],
        )
        req = created["requests"][0]
        decided = self.alice.decide_batch(req["request_id"], self._approve_decisions(req))
        grant_id = decided["grants"][0]["grant_id"]

        self.alice.set_access_policy(red_mode="passthrough")
        self.assertEqual(self.store.get_grant(grant_id)["status"], "ACTIVE")
        self.assertEqual(dave.read_resource("red-ma-target")["access"], "passthrough")

        revoked = self.alice.revoke_grant(grant_id, reason="红色区单条吊销")
        self.assertFalse(revoked["policy_synced"])
        self.assertEqual(revoked["active_passthrough_zones"], ["RED"])
        self.assertEqual(self.alice.get_my_access_policy()["red_mode"], "passthrough")

        with self.assertRaises(ApprovalRequiredError) as ctx:
            dave.read_resource("red-ma-target")
        self.assertTrue(ctx.exception.details.get("revoked_blocks_passthrough"))
        self.assertEqual(ctx.exception.details.get("zone"), "RED")

        catalog = {i["resource_id"]: i for i in dave.search_catalog()["items"]}
        self.assertEqual(catalog["red-ma-target"]["access"], "approval_required")
        self.assertIs(catalog["red-ma-target"].get("revoked_blocks_passthrough"), True)
        wiki = dave.get_wiki("red-ma-target")
        self.assertEqual(wiki["access"], "approval_required")
        self.assertIs(wiki.get("revoked_blocks_passthrough"), True)

        # RED 在 passthrough 下被吊销拦截时也进入机主人工审批队列，允许机主显式重审
        created2 = dave.request_access(
            purpose="红色区重新审批测试",
            items=[{"resource_id": "red-ma-target", "requested_mode": "summary"}],
        )
        self.assertEqual(len(created2["requests"]), 1)
        self.assertEqual(created2["non_approval_items"], [])
        req2 = created2["requests"][0]
        self.assertEqual(req2["status"], "PENDING")
        decided2 = self.alice.decide_batch(req2["request_id"], self._approve_decisions(req2))
        self.assertEqual(decided2["status"], "APPROVED")
        new_grant_id = decided2["grants"][0]["grant_id"]

        all_revoked = self.alice.revoke_grants(revoke_all_active=True, reason="红色区一键全部")
        self.assertTrue(all_revoked["policy_synced"])
        self.assertEqual(all_revoked["disabled_passthrough_zones"], ["RED"])
        self.assertEqual(all_revoked["active_passthrough_zones"], [])
        self.assertEqual(self.alice.get_my_access_policy()["red_mode"], "company")
        self.assertEqual(self.store.get_grant(new_grant_id)["status"], "REVOKED")

        policy_events = [
            e
            for e in self.store.list_audit(500)
            if e["action"] == "access_policy_updated"
            and e["detail"].get("trigger") == "revoke_grants_auto_disable_passthrough"
        ]
        self.assertTrue(
            any(
                e["detail"].get("red_mode_before") == "passthrough"
                and e["detail"].get("red_mode_after") == "company"
                for e in policy_events
            )
        )
        with self.assertRaises(CompanyApprovalRequiredError):
            dave.read_resource("red-ma-target")
        catalog_company = {i["resource_id"]: i for i in dave.search_catalog()["items"]}
        self.assertNotIn("red-ma-target", catalog_company)

    def test_mcp_revoke_grant_passthrough_sync_fields(self):
        listed = _handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, self.alice
        )
        tools = {t["name"]: t for t in listed["result"]["tools"]}
        revoke_props = tools["clearlink_revoke_grant"]["inputSchema"]["properties"]
        self.assertIn("disable_passthrough", revoke_props)
        self.assertIn("通行模式", tools["clearlink_revoke_grant"]["description"])

        req = self._request(resources=("amber-q3-budget", "amber-vendor-risk"))
        decided = self.alice.decide_batch(req["request_id"], self._approve_decisions(req))
        gids = [g["grant_id"] for g in decided["grants"]]
        self.alice.set_access_policy(amber_mode="passthrough")

        # 单条吊销默认不关闭通行模式，但返回同步状态字段
        is_error, single = self._mcp_call(
            self.alice,
            "clearlink_revoke_grant",
            {"grant_id": gids[0], "reason": "MCP 单条吊销"},
        )
        self.assertFalse(is_error)
        self.assertFalse(single["policy_synced"])
        self.assertEqual(single["disabled_passthrough_zones"], [])
        self.assertEqual(single["active_passthrough_zones"], ["AMBER"])
        self.assertEqual(self.alice.get_my_access_policy()["amber_mode"], "passthrough")

        # 一键吊销默认自动关闭通行模式并返回同步字段
        is_error, all_revoked = self._mcp_call(
            self.alice,
            "clearlink_revoke_grant",
            {"revoke_all_active": True, "reason": "MCP 一键吊销"},
        )
        self.assertFalse(is_error)
        self.assertEqual(all_revoked["revoked_count"], 1)
        self.assertTrue(all_revoked["policy_synced"])
        self.assertEqual(all_revoked["disabled_passthrough_zones"], ["AMBER"])
        self.assertEqual(all_revoked["active_passthrough_zones"], [])
        self.assertEqual(self.alice.get_my_access_policy()["amber_mode"], "approval")
        with self.assertRaises(ApprovalRequiredError):
            self.bob.read_resource("amber-q3-budget")

    # ------------------------------------------------------------ 通知

    def test_notifications_created_auto_read_and_manual_read(self):
        req = self._request()
        request_id = req["request_id"]

        inbox = self.alice.list_notifications()
        self.assertEqual(inbox["count"], 1)
        self.assertEqual(inbox["unread_count"], 1)
        note = inbox["notifications"][0]
        self.assertEqual(note["recipient_id"], "alice")
        self.assertEqual(note["request_id"], request_id)
        self.assertEqual(note["kind"], "approval_requested")
        self.assertEqual(note["is_read"], 0)
        self.assertIsNone(note["read_at"])
        self.assertTrue(note["title"])
        self.assertIn("1", note["title"])
        self.assertIn("bob", note["summary"])
        self.assertNotIn("8.5 折", _dumps(inbox))
        self.assertNotIn("13800138000", _dumps(inbox))
        self.assertEqual(self.bob.list_notifications()["count"], 0)

        summary = self.alice.get_pending_summary()
        self.assertEqual(summary["pending_count"], 1)
        self.assertEqual(summary["unread_count"], 1)
        self.assertEqual(summary["latest_request_id"], request_id)
        self.assertEqual(len(summary["notifications"]), 1)
        bob_summary = self.bob.get_pending_summary()
        self.assertEqual(bob_summary["pending_count"], 0)
        self.assertEqual(bob_summary["unread_count"], 0)

        # 审批完成后该请求的未读通知自动标为已读
        self.alice.decide_batch(request_id, self._approve_decisions(req))
        self.assertEqual(self.alice.list_notifications(unread_only=True)["count"], 0)
        after = self.alice.list_notifications()
        self.assertEqual(after["unread_count"], 0)
        self.assertEqual(after["notifications"][0]["is_read"], 1)
        self.assertIsNotNone(after["notifications"][0]["read_at"])
        done_summary = self.alice.get_pending_summary()
        self.assertEqual(done_summary["pending_count"], 0)
        self.assertEqual(done_summary["unread_count"], 0)
        self.assertIsNone(done_summary["latest_request_id"])

        # 手动指定通知已读
        req2 = self._request()
        second_note = self.alice.list_notifications(unread_only=True)["notifications"][0]
        marked = self.alice.mark_notifications_read([second_note["id"]])
        self.assertEqual(marked["marked_count"], 1)
        self.assertEqual(marked["unread_count"], 0)
        self.assertEqual(self.store.get_notification(second_note["id"])["is_read"], 1)

        # 空数组不标记任何通知；无参数标记当前用户全部未读
        self.bob.request_access(
            purpose="通知全部标记测试",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        self.assertEqual(self.alice.list_notifications()["unread_count"], 1)
        none_marked = self.alice.mark_notifications_read([])
        self.assertEqual(none_marked["marked_count"], 0)
        self.assertEqual(self.alice.list_notifications()["unread_count"], 1)
        all_marked = self.alice.mark_notifications_read()
        self.assertEqual(all_marked["marked_count"], 1)
        self.assertEqual(all_marked["unread_count"], 0)

    def test_notification_build_and_dispatch_are_safe_metadata_only(self):
        detail = {
            "request_id": "req_notify_x",
            "owner_id": "alice",
            "requester_id": "bob",
            "purpose": "预算评估 联系 13800138000",
            "items": [
                {
                    "resource_title": "预算草案",
                    "content": "原文机密 8.5 折 zhangwei@example.com",
                }
            ],
        }
        built = notify.build_request_notification(detail)
        self.assertEqual(built["recipient_id"], "alice")
        self.assertEqual(built["request_id"], "req_notify_x")
        self.assertEqual(built["kind"], "approval_requested")
        self.assertIn("预算草案", built["summary"])
        dumped = _dumps(built)
        for secret in ("8.5 折", "zhangwei@example.com", "13800138000"):
            self.assertNotIn(secret, dumped)

        # 默认环境不触发桌面通知；非法 webhook 被忽略
        with mock.patch.dict(
            os.environ,
            {"CLEARLINK_NOTIFY_DESKTOP": "0", "CLEARLINK_NOTIFY_WEBHOOK": "ftp://bad"},
            clear=False,
        ):
            noop = notify.dispatch_notification(built)
        self.assertFalse(noop["desktop"]["enabled"])
        self.assertFalse(noop["desktop"]["attempted"])
        self.assertFalse(noop["webhook"]["enabled"])
        self.assertFalse(noop["webhook"]["attempted"])

        captured = {}

        class _Resp:
            status = 204

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def _fake_urlopen(req, timeout=None):
            captured["payload"] = json.loads(req.data.decode("utf-8"))
            captured["timeout"] = timeout
            captured["url"] = req.full_url
            return _Resp()

        with mock.patch("clearlink.notify.urllib.request.urlopen", side_effect=_fake_urlopen):
            delivered = notify.dispatch_notification(
                built,
                desktop_enabled=False,
                webhook_url="http://127.0.0.1:9/hook",
            )
        self.assertEqual(captured["timeout"], 2)
        self.assertEqual(captured["url"], "http://127.0.0.1:9/hook")
        self.assertEqual(captured["payload"]["notification"]["request_id"], "req_notify_x")
        self.assertNotIn("content", captured["payload"]["notification"])
        self.assertNotIn("8.5 折", _dumps(captured["payload"]))
        self.assertTrue(delivered["webhook"]["enabled"])
        self.assertTrue(delivered["webhook"]["attempted"])
        self.assertTrue(delivered["webhook"]["delivered"])
        self.assertEqual(delivered["webhook"]["status"], 204)

        # 网络异常与桌面异常均不抛出
        with mock.patch(
            "clearlink.notify.urllib.request.urlopen",
            side_effect=TimeoutError("timeout"),
        ):
            failed = notify.dispatch_notification(
                built,
                desktop_enabled=False,
                webhook_url="https://127.0.0.1:9/hook",
            )
        self.assertFalse(failed["webhook"]["delivered"])
        self.assertEqual(failed["webhook"]["error"], "TimeoutError")

        with mock.patch("clearlink.notify.sys.platform", "win32"), mock.patch(
            "clearlink.notify.subprocess.Popen", side_effect=OSError("no powershell")
        ):
            desktop_failed = notify.dispatch_notification(
                built, desktop_enabled=True, webhook_url=""
            )
        self.assertTrue(desktop_failed["desktop"]["enabled"])
        self.assertTrue(desktop_failed["desktop"]["attempted"])
        self.assertFalse(desktop_failed["desktop"]["delivered"])
        self.assertEqual(desktop_failed["desktop"]["error"], "OSError")

    # ------------------------------------------------------------ MCP 新工具

    def test_mcp_decide_ttl_notifications_and_revoke_tool(self):
        listed = _handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, self.alice
        )
        tools = {tool["name"]: tool for tool in listed["result"]["tools"]}
        self.assertIn("clearlink_revoke_grant", tools)
        self.assertIn("clearlink_list_notifications", tools)
        decide_schema = tools["clearlink_decide_batch"]["inputSchema"]
        self.assertIn("grant_ttl_seconds", decide_schema["properties"])
        decision_props = decide_schema["properties"]["decisions"]["items"]["properties"]
        self.assertIn("grant_ttl_seconds", decision_props)
        self.assertNotIn("不得升级", decision_props["approved_mode"]["description"])
        self.assertIn("原文", decision_props["approved_mode"]["description"])
        self.assertIn("原文", tools["clearlink_decide_batch"]["description"])
        revoke_props = tools["clearlink_revoke_grant"]["inputSchema"]["properties"]
        for key in ("grant_id", "grant_ids", "revoke_all_active", "reason"):
            self.assertIn(key, revoke_props)
        notify_props = tools["clearlink_list_notifications"]["inputSchema"]["properties"]
        for key in ("unread_only", "limit", "mark_read"):
            self.assertIn(key, notify_props)

        req = self._request()
        is_error, inbox = self._mcp_call(
            self.alice, "clearlink_list_notifications", {"unread_only": True}
        )
        self.assertFalse(is_error)
        self.assertEqual(inbox["count"], 1)
        self.assertEqual(inbox["unread_count"], 1)

        is_error, marked = self._mcp_call(
            self.alice,
            "clearlink_list_notifications",
            {"unread_only": True, "mark_read": True},
        )
        self.assertFalse(is_error)
        self.assertEqual(marked["marked_count"], 1)
        self.assertEqual(marked["unread_count"], 0)
        self.assertEqual(marked["notifications"][0]["is_read"], 1)

        decisions = self._approve_decisions(req)
        is_error, decided = self._mcp_call(
            self.alice,
            "clearlink_decide_batch",
            {
                "request_id": req["request_id"],
                "decisions": decisions,
                "grant_ttl_seconds": 3600,
            },
        )
        self.assertFalse(is_error)
        grant_id = decided["grants"][0]["grant_id"]
        self.assertEqual(decided["grants"][0]["grant_ttl_seconds"], 3600)
        self.assertEqual(
            decided["grants"][0]["expires_at"],
            models.iso(self.clock.now + timedelta(seconds=3600)),
        )

        is_error, revoked = self._mcp_call(
            self.alice,
            "clearlink_revoke_grant",
            {"grant_id": grant_id, "reason": "MCP 单条吊销"},
        )
        self.assertFalse(is_error)
        self.assertEqual(revoked["status"], "REVOKED")
        self.assertEqual(revoked["revoke_reason"], "MCP 单条吊销")
        self.assertEqual(self.store.get_grant(grant_id)["status"], "REVOKED")

        # 批量与一键吊销工具调用
        req2 = self._request(resources=("amber-q3-budget", "amber-vendor-risk"))
        _, decided2 = self._mcp_call(
            self.alice,
            "clearlink_decide_batch",
            {
                "request_id": req2["request_id"],
                "decisions": self._approve_decisions(req2),
            },
        )
        gids = [g["grant_id"] for g in decided2["grants"]]
        is_error, batch = self._mcp_call(
            self.alice,
            "clearlink_revoke_grant",
            {"grant_ids": [gids[0]], "reason": "MCP 批量"},
        )
        self.assertFalse(is_error)
        self.assertEqual(batch["revoked_count"], 1)
        self.assertEqual(batch["revoked_ids"], [gids[0]])
        is_error, all_revoked = self._mcp_call(
            self.alice,
            "clearlink_revoke_grant",
            {"revoke_all_active": True, "reason": "MCP 一键"},
        )
        self.assertFalse(is_error)
        self.assertEqual(all_revoked["revoked_count"], 1)
        self.assertEqual(all_revoked["revoked_ids"], [gids[1]])

        # 非法参数返回结构化错误而非崩溃
        is_error, error_payload = self._mcp_call(
            self.alice, "clearlink_revoke_grant", {}
        )
        self.assertTrue(is_error)
        self.assertEqual(error_payload["error"]["code"], "VALIDATION_ERROR")


class LegacyDatabaseMigrationTests(unittest.TestCase):
    def test_legacy_database_auto_adds_new_grant_columns(self):
        with tempfile.TemporaryDirectory(prefix="clearlink_migrate_") as tmp:
            db_path = Path(tmp) / "legacy.db"
            conn = sqlite3.connect(str(db_path))
            conn.executescript(
                """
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
                columns = {
                    row["name"] for row in store.conn.execute("PRAGMA table_info(grants)").fetchall()
                }
                for name in (
                    "zone",
                    "pin_content_hash",
                    "revoked_at",
                    "revoked_by",
                    "revoke_reason",
                    "redeem_count",
                    "last_redeemed_at",
                ):
                    self.assertIn(name, columns)
                legacy = store.get_grant("grt_legacy")
                self.assertIsNotNone(legacy)
                self.assertEqual(legacy["status"], "ACTIVE")
                self.assertEqual(legacy["zone"], "")
                self.assertEqual(legacy["pin_content_hash"], 0)
                self.assertEqual(legacy["revoke_reason"], "")
                self.assertEqual(legacy["redeem_count"], 0)
                self.assertIsNone(legacy["revoked_at"])
                self.assertIsNone(legacy["last_redeemed_at"])

                updated = store.update_grant(
                    "grt_legacy",
                    revoke_reason="迁移后写入",
                    redeem_count=3,
                    revoked_at="2026-12-24T00:00:00Z",
                    revoked_by="alice",
                    last_redeemed_at="2026-12-24T00:00:00Z",
                )
                self.assertEqual(updated["revoke_reason"], "迁移后写入")
                self.assertEqual(updated["redeem_count"], 3)
                self.assertEqual(updated["revoked_by"], "alice")

                tables = {
                    row["name"]
                    for row in store.conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                self.assertIn("notifications", tables)
                store.upsert_user("alice", "Alice（数据机主）", role="owner")
                note = store.create_notification(
                    {
                        "recipient_id": "alice",
                        "request_id": "req_legacy",
                        "title": "迁移测试通知",
                        "summary": "旧库升级后可正常写入通知",
                        "created_at": "2026-12-24T00:00:00Z",
                    }
                )
                self.assertEqual(note["recipient_id"], "alice")
                self.assertEqual(store.count_unread_notifications("alice"), 1)
                self.assertEqual(
                    store.mark_notifications_read("alice", [note["id"]]), 1
                )
                self.assertEqual(store.count_unread_notifications("alice"), 0)
                self.assertEqual(
                    store.list_notifications("alice", unread_only=False)[0]["id"],
                    note["id"],
                )
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
