"""T49-2 专项回归：RED 强密级校验、SQLite 并发/锚点锁/索引与配置边界。"""

import _bootstrap  # noqa: F401

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from clearlink import config, models, release
from clearlink.errors import (
    ApprovalRequiredError,
    GrantInvalidError,
    InsufficientClearanceError,
    ValidationError,
)
from clearlink.seed import seed_demo
from clearlink.service import ClearLinkService
from clearlink.store import Store
from helpers import DemoTestCase

RED_CONTENT = (
    "# 绝密并发回归文档\n"
    "联系人邮箱：red-secret@example.com\n"
    "报价：88 万元。\n"
)


class RedClearanceHardeningTests(DemoTestCase):
    """RED 在 manual / passthrough 下仅允许机主本人或 clearance=RED 用户触达。"""

    def setUp(self) -> None:
        super().setUp()
        self.store.upsert_user("dave", "Dave（RED 协作者）", role="member", clearance="RED")
        self.dave = self.make_service("dave")
        self.store.upsert_resource(
            "red-secret-doc",
            title="绝密回归文档（RED）",
            zone="RED",
            owner_id="alice",
            content=RED_CONTENT,
            category="restricted",
        )
        self.store.upsert_resource(
            "red-other-doc",
            title="绝密回归文档二（RED）",
            zone="RED",
            owner_id="alice",
            content="另一份红色区绝密内容 99 万元。",
            category="restricted",
        )

    def test_amber_user_blocked_in_red_manual_mode(self) -> None:
        self.alice.set_access_policy(red_mode="manual")
        # 目录搜索不可见
        catalog = {i["resource_id"]: i for i in self.bob.search_catalog()["items"]}
        self.assertNotIn("red-secret-doc", catalog)
        self.assertNotIn("red-other-doc", catalog)
        # 直读 / 查看 Wiki 均被拒绝
        with self.assertRaises(InsufficientClearanceError):
            self.bob.read_resource("red-secret-doc")
        with self.assertRaises(InsufficientClearanceError):
            self.bob.get_wiki("red-secret-doc")
        # 无法提交申请
        requested = self.bob.request_access(
            purpose="AMBER 越权申请红色区",
            items=[{"resource_id": "red-secret-doc", "requested_mode": "original"}],
        )
        self.assertEqual(requested["requests"], [])
        self.assertEqual(requested["non_approval_items"][0]["status"], "BLOCKED_CLEARANCE")
        self.assertEqual(self.store.list_requests(), [])
        # 机主本人仍可按既有逻辑读取
        own = self.alice.read_resource("red-secret-doc")
        self.assertEqual(own["resource_id"], "red-secret-doc")

    def test_amber_user_blocked_in_red_passthrough_mode(self) -> None:
        self.alice.set_access_policy(red_mode="passthrough")
        catalog = {i["resource_id"]: i for i in self.bob.search_catalog()["items"]}
        self.assertNotIn("red-secret-doc", catalog)
        with self.assertRaises(InsufficientClearanceError):
            self.bob.read_resource("red-secret-doc")
        with self.assertRaises(InsufficientClearanceError):
            self.bob.get_wiki("red-secret-doc")
        requested = self.bob.request_access(
            purpose="AMBER 越权申请红色区通行",
            items=[{"resource_id": "red-secret-doc", "requested_mode": "original"}],
        )
        self.assertEqual(requested["requests"], [])
        self.assertEqual(requested["non_approval_items"][0]["status"], "BLOCKED_CLEARANCE")
        # owner 自己在通行模式下仍可直读
        self.assertEqual(self.alice.read_resource("red-secret-doc")["access"], "passthrough")

    def test_red_user_succeeds_in_manual_mode_and_downgrade_revokes_access(self) -> None:
        self.alice.set_access_policy(red_mode="manual")
        catalog = {i["resource_id"]: i for i in self.dave.search_catalog()["items"]}
        self.assertIn("red-secret-doc", catalog)
        self.assertEqual(catalog["red-secret-doc"]["access"], "approval_required")
        with self.assertRaises(ApprovalRequiredError):
            self.dave.read_resource("red-secret-doc")
        created = self.dave.request_access(
            purpose="RED 协作者申请",
            items=[{"resource_id": "red-secret-doc", "requested_mode": "original"}],
        )
        self.assertEqual(len(created["requests"]), 1)
        batch = created["requests"][0]
        decided = self.alice.decide_batch(
            batch["request_id"],
            [{"item_id": batch["items"][0]["item_id"], "decision": "approve"}],
        )
        self.assertEqual(decided["status"], "APPROVED")
        grant_id = decided["grants"][0]["grant_id"]
        self.assertIn("red-secret@example.com", self.dave.fetch_grant(grant_id)["content"])
        # 获批后密级被降为 AMBER 立即失效，且不消耗授权状态
        self.store.upsert_user("dave", "Dave（被降级）", role="member", clearance="AMBER")
        with self.assertRaises(InsufficientClearanceError):
            self.dave.fetch_grant(grant_id)
        self.assertEqual(self.store.get_grant(grant_id)["status"], "ACTIVE")

    def test_red_user_succeeds_in_passthrough_mode(self) -> None:
        self.alice.set_access_policy(red_mode="passthrough")
        catalog = {i["resource_id"]: i for i in self.dave.search_catalog()["items"]}
        self.assertEqual(catalog["red-secret-doc"]["access"], "passthrough")
        out = self.dave.read_resource("red-secret-doc")
        self.assertEqual(out["access"], "passthrough")
        self.assertIn("red-secret@example.com", out["content"])
        self.assertEqual(self.dave.get_wiki("red-secret-doc")["access"], "passthrough")
        requested = self.dave.request_access(
            purpose="RED 通行模式申请",
            items=[{"resource_id": "red-secret-doc", "requested_mode": "summary"}],
        )
        self.assertEqual(requested["requests"], [])
        self.assertEqual(requested["non_approval_items"][0]["status"], "PASSTHROUGH")

    def test_requester_downgraded_before_approval_marks_stale(self) -> None:
        self.alice.set_access_policy(red_mode="manual")
        created = self.dave.request_access(
            purpose="审批前降级",
            items=[{"resource_id": "red-secret-doc", "requested_mode": "original"}],
        )
        batch = created["requests"][0]
        self.store.upsert_user("dave", "Dave（被降级）", role="member", clearance="AMBER")
        decided = self.alice.decide_batch(
            batch["request_id"],
            [{"item_id": batch["items"][0]["item_id"], "decision": "approve"}],
        )
        self.assertEqual(decided["status"], "DENIED")
        self.assertEqual(decided["items"][0]["status"], "STALE")
        self.assertEqual(decided["grants"], [])

    def test_passthrough_reapproval_after_revoke_blocks_downgraded_requester(self) -> None:
        self.alice.set_access_policy(red_mode="manual")
        created = self.dave.request_access(
            purpose="RED 吊销后重审",
            items=[{"resource_id": "red-secret-doc", "requested_mode": "original"}],
        )
        batch = created["requests"][0]
        decided = self.alice.decide_batch(
            batch["request_id"],
            [{"item_id": batch["items"][0]["item_id"], "decision": "approve"}],
        )
        old_grant_id = decided["grants"][0]["grant_id"]
        self.alice.revoke_grant(old_grant_id, reason="手动吊销后走通行重审")
        self.alice.set_access_policy(red_mode="passthrough")

        created2 = self.dave.request_access(
            purpose="RED 通行被吊销后的重新申请",
            items=[{"resource_id": "red-secret-doc", "requested_mode": "original"}],
        )
        self.assertEqual(len(created2["requests"]), 1)
        req2 = created2["requests"][0]
        # 审批前密级降为 AMBER：重审路径也必须置 STALE 且不签发 RED grant
        self.store.upsert_user("dave", "Dave（被降级）", role="member", clearance="AMBER")
        grant_count_before = len(self.store.list_grants())
        decided2 = self.alice.decide_batch(
            req2["request_id"],
            [{"item_id": req2["items"][0]["item_id"], "decision": "approve"}],
        )
        self.assertEqual(decided2["status"], "DENIED")
        self.assertEqual(decided2["items"][0]["status"], "STALE")
        self.assertEqual(decided2["grants"], [])
        self.assertEqual(len(self.store.list_grants()), grant_count_before)
        stale_events = [
            e for e in self.store.list_audit(500) if e["action"] == "approval_item_stale"
        ]
        self.assertTrue(
            any(e["detail"].get("reason") == "insufficient_clearance" for e in stale_events)
        )


class FetchGrantTimeResampleTests(DemoTestCase):
    def test_fetch_grant_resamples_time_after_dlp_precompute(self) -> None:
        bob_svc = self.make_service("bob", grant_ttl_seconds=60)
        alice_svc = self.make_service("alice", grant_ttl_seconds=60)
        created = bob_svc.request_access(
            purpose="DLP 预计算窗口过期回归",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        batch = created["requests"][0]
        decided = alice_svc.decide_batch(
            batch["request_id"],
            [{"item_id": batch["items"][0]["item_id"], "decision": "approve"}],
        )
        grant_id = decided["grants"][0]["grant_id"]
        original_build = release.build_release

        def slow_build(*args, **kwargs):
            result = original_build(*args, **kwargs)
            # 模拟事务外 DLP 预计算耗时越过授权过期时间点
            self.clock.advance(61)
            return result

        with mock.patch("clearlink.service.release.build_release", side_effect=slow_build):
            with self.assertRaises(GrantInvalidError):
                bob_svc.fetch_grant(grant_id)
        self.assertEqual(self.store.get_grant(grant_id)["status"], "EXPIRED")


class StoreConcurrencyHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_conc_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.db_path = self.tmpdir / "clearlink.db"
        env_patch = mock.patch.dict(os.environ, {"CLEARLINK_AUDIT_KEY": ""}, clear=False)
        env_patch.start()
        self.addCleanup(env_patch.stop)

    def test_concurrent_stores_audit_chain_and_anchor_consistency(self) -> None:
        thread_count = 10
        per_thread = 10
        barrier = threading.Barrier(thread_count)
        errors = []

        def worker(tid: int) -> None:
            store = None
            try:
                barrier.wait(timeout=10)
                store = Store(self.db_path)
                for i in range(per_thread):
                    store.append_audit(
                        f"user-{tid}",
                        "concurrent_probe",
                        "system",
                        f"{tid}-{i}",
                        {"tid": tid, "seq": i},
                    )
            except Exception as exc:  # pragma: no cover - 失败时显式报告
                errors.append((tid, repr(exc)))
            finally:
                if store is not None:
                    store.close()

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(thread_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertFalse([t for t in threads if t.is_alive()], "并发写入线程未在超时内结束")
        self.assertEqual(errors, [])

        verify_store = Store(self.db_path)
        self.addCleanup(verify_store.close)
        chain = verify_store.verify_audit_chain()
        self.assertTrue(chain["valid"], chain)
        self.assertEqual(chain["count"], thread_count * per_thread)
        self.assertNotEqual(chain["reason"], "anchor_mismatch")
        leftovers = list(self.tmpdir.glob("*.tmp"))
        self.assertEqual(leftovers, [])

    def test_concurrent_first_init_uses_single_audit_key(self) -> None:
        thread_count = 10
        barrier = threading.Barrier(thread_count)
        keys = []
        errors = []
        lock = threading.Lock()

        def worker(tid: int) -> None:
            store = None
            try:
                barrier.wait(timeout=10)
                store = Store(self.db_path)
                with lock:
                    keys.append(store._audit_key)
            except Exception as exc:  # pragma: no cover
                errors.append((tid, repr(exc)))
            finally:
                if store is not None:
                    store.close()

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(thread_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertEqual(errors, [])
        self.assertEqual(len(keys), thread_count)
        self.assertEqual(len(set(keys)), 1)
        self.assertEqual(len(keys[0]), 64)
        key_path = Path(str(self.db_path) + ".audit_key")
        self.assertTrue(key_path.is_file())
        self.assertEqual(key_path.read_bytes(), keys[0])

    def test_hot_path_indexes_exist_and_are_used(self) -> None:
        store = Store(self.db_path)
        self.addCleanup(store.close)
        index_names = {
            row["name"]
            for row in store.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index'"
            ).fetchall()
        }
        for expected in (
            "idx_grants_status_expires",
            "idx_grants_owner_status",
            "idx_grants_recipient_resource",
            "idx_requests_status_expires",
            "idx_items_resource_status",
        ):
            self.assertIn(expected, index_names)
        grant_plan = " ".join(
            str(row[3])
            for row in store.conn.execute(
                "EXPLAIN QUERY PLAN SELECT * FROM grants WHERE status=? AND expires_at <= ?",
                ("ACTIVE", "2026-12-31T00:00:00Z"),
            ).fetchall()
        )
        self.assertIn("idx_grants_status_expires", grant_plan)
        request_plan = " ".join(
            str(row[3])
            for row in store.conn.execute(
                "EXPLAIN QUERY PLAN SELECT * FROM approval_requests WHERE status=? AND expires_at <= ?",
                ("PENDING", "2026-12-31T00:00:00Z"),
            ).fetchall()
        )
        self.assertIn("idx_requests_status_expires", request_plan)

    def test_schema_reinitializes_after_database_file_recreated(self) -> None:
        first = Store(self.db_path)
        first.upsert_user("alice", "Alice", role="owner", clearance="RED")
        first.close()
        for suffix in ("", "-wal", "-shm"):
            target = Path(str(self.db_path) + suffix)
            try:
                target.unlink()
            except FileNotFoundError:
                pass
        rebuilt = Store(self.db_path)
        self.addCleanup(rebuilt.close)
        self.assertIsNone(rebuilt.get_user("alice"))
        # 能正常写入说明表结构已被重新初始化
        event = rebuilt.append_audit("system", "rebuild_probe", "system", "rebuilt", {})
        self.assertGreaterEqual(event["seq"], 1)

    def test_anchor_refresh_never_overwrites_newer_valid_anchor(self) -> None:
        store = Store(self.db_path)
        self.addCleanup(store.close)
        store.append_audit("system", "anchor_probe", "system", "first", {})
        anchor_path = Path(str(self.db_path) + ".audit_anchor.json")
        newer = {
            "version": 1,
            "count": 9999,
            "head_hash": "f" * 64,
            "hmac": store._anchor_signature(store._audit_key, 9999, "f" * 64),
        }
        anchor_path.write_text(models.canonical_json(newer), encoding="utf-8")
        store.append_audit("system", "anchor_probe", "system", "second", {})
        current = json.loads(anchor_path.read_text(encoding="utf-8"))
        self.assertEqual(current["count"], 9999)
        self.assertEqual(current["head_hash"], "f" * 64)

    def test_tail_deletion_then_new_audit_not_whitewashed(self) -> None:
        store = Store(self.db_path)
        self.addCleanup(store.close)
        for i in range(3):
            store.append_audit("system", "tail_probe", "system", f"e{i}", {"i": i})
        self.assertTrue(store.verify_audit_chain()["valid"])
        store.conn.execute(
            "DELETE FROM audit_events WHERE seq=(SELECT MAX(seq) FROM audit_events)"
        )
        # 删尾后继续正常写入同计数新事件，旧锚点绝不能被覆盖洗白
        store.append_audit("system", "tail_probe", "system", "new-after-delete", {})
        result = store.verify_audit_chain()
        self.assertFalse(result["valid"])
        self.assertEqual(result["reason"], "anchor_mismatch")

    def test_history_tamper_then_multiple_appends_not_whitewashed(self) -> None:
        store = Store(self.db_path)
        self.addCleanup(store.close)
        for i in range(4):
            store.append_audit("system", "history_probe", "system", f"e{i}", {"i": i})
        self.assertTrue(store.verify_audit_chain()["valid"])
        store.conn.execute(
            "DELETE FROM audit_events WHERE seq=(SELECT MAX(seq) FROM audit_events)"
        )
        for i in range(3):
            store.append_audit("system", "history_probe", "system", f"n{i}", {"i": i})
        # 计数已超过旧锚点，但旧锚点位置的历史事件哈希不一致，仍不得覆盖
        result = store.verify_audit_chain()
        self.assertFalse(result["valid"])
        self.assertEqual(result["reason"], "anchor_mismatch")

    def test_corrupt_short_audit_key_repaired_under_lock(self) -> None:
        key_path = Path(str(self.db_path) + ".audit_key")
        key_path.write_bytes(b"short")  # 0~31 字节残缺密钥文件
        store = Store(self.db_path)
        self.addCleanup(store.close)
        self.assertEqual(len(store._audit_key), 64)
        self.assertEqual(key_path.read_bytes(), store._audit_key)
        other = Store(self.db_path)
        self.addCleanup(other.close)
        self.assertEqual(other._audit_key, store._audit_key)
        self.assertEqual(list(self.tmpdir.glob("*.tmp")), [])

    def test_cli_init_demo_reset_cleans_anchor_and_chain_valid(self) -> None:
        store = Store(self.db_path)
        for i in range(36):
            store.append_audit("system", "reset_probe", "system", f"e{i}", {"i": i})
        self.assertEqual(store.verify_audit_chain()["count"], 36)
        store.close()
        stale_tmp = Path(str(self.db_path) + ".audit_anchor.999.1.stale.tmp")
        stale_tmp.write_text("stale", encoding="utf-8")
        script = Path(__file__).resolve().parents[1] / "scripts" / "clearlink.py"
        proc = subprocess.run(
            [
                sys.executable,
                str(script),
                "init-demo",
                "--home",
                str(self.tmpdir),
                "--reset",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertFalse(stale_tmp.exists())
        rebuilt = Store(self.db_path)
        self.addCleanup(rebuilt.close)
        chain = rebuilt.verify_audit_chain()
        self.assertTrue(chain["valid"], chain)
        self.assertGreater(chain["count"], 0)

    def test_fetch_grant_builds_release_outside_write_transaction(self) -> None:
        seed_store = Store(self.db_path)
        try:
            seed_demo(seed_store)
        finally:
            seed_store.close()
        store = Store(self.db_path)
        self.addCleanup(store.close)
        bob = ClearLinkService(store, "bob")
        alice = ClearLinkService(store, "alice")
        created = bob.request_access(
            purpose="写锁瘦身回归",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        batch = created["requests"][0]
        decided = alice.decide_batch(
            batch["request_id"],
            [{"item_id": batch["items"][0]["item_id"], "decision": "approve"}],
        )
        grant_id = decided["grants"][0]["grant_id"]
        original = release.build_release
        depths = []

        def wrapped(*args, **kwargs):
            depths.append(store._tx_depth)
            return original(*args, **kwargs)

        with mock.patch("clearlink.service.release.build_release", side_effect=wrapped):
            out = bob.fetch_grant(grant_id)
        self.assertEqual(out["zone"], "AMBER")
        self.assertTrue(depths)
        self.assertTrue(all(depth == 0 for depth in depths), depths)


class SettingsBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_cfg_test_")
        self.addCleanup(self._tmp.cleanup)
        self.db_path = Path(self._tmp.name) / "clearlink.db"
        self.store = Store(self.db_path)
        self.addCleanup(self.store.close)
        seed_demo(self.store)
        self._saved_env = {
            key: os.environ.get(key)
            for key in (
                "CLEARLINK_REQUEST_TTL_SECONDS",
                "CLEARLINK_GRANT_TTL_SECONDS",
                "CLEARLINK_EXCERPT_MAX_CHARS",
            )
        }
        for key in self._saved_env:
            os.environ.pop(key, None)
        self.addCleanup(self._restore_env)

    def _restore_env(self) -> None:
        for key, value in self._saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def test_env_settings_are_loaded_and_applied_to_service(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "CLEARLINK_REQUEST_TTL_SECONDS": "120",
                "CLEARLINK_GRANT_TTL_SECONDS": "3600",
                "CLEARLINK_EXCERPT_MAX_CHARS": "250",
            },
            clear=False,
        ):
            settings = config.Settings.from_env()
            self.assertEqual(settings.request_ttl_seconds, 120)
            self.assertEqual(settings.grant_ttl_seconds, 3600)
            self.assertEqual(settings.excerpt_max_chars, 250)
            service = ClearLinkService(self.store, "bob")
            self.assertEqual(service.request_ttl_seconds, 120)
            self.assertEqual(service.grant_ttl_seconds, 3600)
            self.assertEqual(service.excerpt_max_chars, 250)

    def test_env_defaults_match_documented_values(self) -> None:
        settings = config.Settings.from_env()
        self.assertEqual(settings.request_ttl_seconds, 86400)
        self.assertEqual(settings.grant_ttl_seconds, 604800)
        self.assertEqual(settings.excerpt_max_chars, 1200)

    def test_env_invalid_values_raise_validation_error(self) -> None:
        bad_cases = [
            ("CLEARLINK_REQUEST_TTL_SECONDS", "0"),
            ("CLEARLINK_REQUEST_TTL_SECONDS", "-1"),
            ("CLEARLINK_REQUEST_TTL_SECONDS", "604801"),
            ("CLEARLINK_REQUEST_TTL_SECONDS", "abc"),
            ("CLEARLINK_GRANT_TTL_SECONDS", "0"),
            ("CLEARLINK_GRANT_TTL_SECONDS", "-5"),
            ("CLEARLINK_GRANT_TTL_SECONDS", "7776001"),
            ("CLEARLINK_EXCERPT_MAX_CHARS", "0"),
            ("CLEARLINK_EXCERPT_MAX_CHARS", "-1"),
            ("CLEARLINK_EXCERPT_MAX_CHARS", "100001"),
        ]
        for key, value in bad_cases:
            with self.subTest(key=key, value=value):
                with mock.patch.dict(os.environ, {key: value}, clear=False):
                    with self.assertRaises((ValidationError, ValueError)):
                        config.Settings.from_env()

    def test_service_explicit_invalid_values_raise_validation_error(self) -> None:
        bad_kwargs = [
            {"request_ttl_seconds": -1},
            {"request_ttl_seconds": 0},
            {"request_ttl_seconds": 59},
            {"request_ttl_seconds": 604801},
            {"grant_ttl_seconds": -1},
            {"grant_ttl_seconds": 0},
            {"grant_ttl_seconds": 59},
            {"grant_ttl_seconds": 7776001},
            {"excerpt_max_chars": -1},
            {"excerpt_max_chars": 0},
            {"excerpt_max_chars": 99},
            {"excerpt_max_chars": 100001},
        ]
        for kwargs in bad_kwargs:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValidationError):
                    ClearLinkService(self.store, "bob", **kwargs)
        # 合法边界值可正常构造
        service = ClearLinkService(
            self.store,
            "bob",
            request_ttl_seconds=60,
            grant_ttl_seconds=60,
            excerpt_max_chars=100,
        )
        self.assertEqual(service.request_ttl_seconds, 60)
        self.assertEqual(service.grant_ttl_seconds, 60)
        self.assertEqual(service.excerpt_max_chars, 100)
        max_service = ClearLinkService(
            self.store,
            "bob",
            request_ttl_seconds=604800,
            grant_ttl_seconds=7776000,
            excerpt_max_chars=100000,
        )
        self.assertEqual(max_service.request_ttl_seconds, 604800)
        self.assertEqual(max_service.grant_ttl_seconds, 7776000)
        self.assertEqual(max_service.excerpt_max_chars, 100000)


if __name__ == "__main__":
    unittest.main()
