"""独立安全审查发现项的回归测试（DLP 合并/分隔符、审计锚点、owner 绑定、Wiki 角色）。"""

import _bootstrap  # noqa: F401

import json
import unittest
from pathlib import Path

from clearlink import dlp, models, release, wiki as wiki_module, wiki_draft
from clearlink.errors import (
    PermissionDeniedError,
    StaleResourceError,
    ValidationError,
)
from clearlink.service import ClearLinkService
from helpers import DemoTestCase

PEM_BODY = "MIIEowIBAAKCAQEA1234567890abcdef"


class DlpRegressionTests(DemoTestCase):
    def test_private_key_with_prefix_is_not_split_or_leaked(self):
        text = (
            "这里是说明。\n"
            "密钥：-----BEGIN RSA PRIVATE KEY-----\n"
            + PEM_BODY
            + "\n-----END RSA PRIVATE KEY-----\n"
            "结束语。"
        )
        findings = dlp.detect(text)
        types = [f.type for f in findings]
        self.assertEqual(types, ["private_key"])
        self.assertEqual(findings[0].start, text.index("密钥："))
        redacted, _ = dlp.redact(text)
        self.assertNotIn(PEM_BODY, redacted)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", redacted)
        self.assertTrue(redacted.endswith("结束语。"))
        self.assertEqual(dlp.detect(redacted), [])

    def test_private_key_prefix_variants_and_wiki_release_blocked(self):
        res = self.store.upsert_resource(
            "amber-private-key-test",
            title="含私钥的测试资源",
            zone="AMBER",
            owner_id="alice",
            content="普通头\n密钥：-----BEGIN RSA PRIVATE KEY-----\n" + PEM_BODY + "\n-----END RSA PRIVATE KEY-----\n普通尾",
            category="test",
        )
        # 草稿不得泄漏私钥正文
        draft = wiki_draft.draft_wiki(res)
        blob = json.dumps(draft, ensure_ascii=False)
        self.assertNotIn(PEM_BODY, blob)
        wiki_module.ensure_wiki_safe(wiki_module.normalize_wiki_payload(draft))
        # 发布含私钥的 Wiki 必须被拒
        with self.assertRaises(ValidationError):
            self.alice.publish_wiki(
                "amber-private-key-test",
                {
                    "abstract": "测试摘要包含密钥：-----BEGIN RSA PRIVATE KEY-----\n" + PEM_BODY + "\n-----END RSA PRIVATE KEY-----",
                },
            )
        # redacted 释放不得包含私钥正文
        out = release.build_release(res, "redacted", None, now_iso="2026-12-23T08:00:00Z")
        self.assertNotIn(PEM_BODY, out["content"])
        self.assertNotIn("BEGIN RSA PRIVATE KEY", out["content"])
        self.assertEqual(dlp.detect(out["content"]), [])

    def test_separator_variants_for_phone_id_bank_email(self):
        phone_variants = [
            "138.0013.8000",
            "(138)0013-8000",
            "+86 (138) 0013-8000",
            "138\t0013\t8000",
        ]
        for variant in phone_variants:
            findings = dlp.detect(f"联系电话 {variant} 请勿外传")
            self.assertIn("phone", [f.type for f in findings], msg=variant)
            redacted, _ = dlp.redact(variant)
            digits = "".join(ch for ch in redacted if ch.isdigit())
            self.assertLess(len(digits), 11, msg=f"{variant} -> {redacted}")
            self.assertNotIn("13800138000", redacted.replace(".", "").replace(" ", "").replace("-", "").replace("(", "").replace(")", "").replace("\t", ""))

        id_variant = "110105 19491231 002X"
        self.assertEqual([f.type for f in dlp.detect(f"身份证 {id_variant} 结束")], ["id_card"])
        redacted_id, _ = dlp.redact(id_variant)
        self.assertNotIn("19491231", redacted_id)

        card_variant = "6222.0202.0011.2233.446"
        self.assertEqual([f.type for f in dlp.detect(f"卡号 {card_variant} 结束")], ["bank_card"])
        redacted_card, _ = dlp.redact(card_variant)
        self.assertNotIn("6222", redacted_card)

        email_text = "请联系 zhangwei@example.com-请勿外传"
        self.assertEqual([f.type for f in dlp.detect(email_text)], ["email"])
        redacted_email, _ = dlp.redact(email_text)
        self.assertNotIn("zhangwei@example.com", redacted_email)

        # 普通金额/日期/版本号不应误报
        self.assertEqual(dlp.detect("预算 12.5 万元，日期 2026-12-23，版本 1.2.3"), [])

    def test_separator_variant_wiki_publish_rejected_and_redacted_release_clean(self):
        bad_values = [
            "138.0013.8000",
            "(138)0013-8000",
            "110105 19491231 002X",
            "6222.0202.0011.2233.446",
            "zhangwei@example.com-请勿外传",
        ]
        for value in bad_values:
            with self.assertRaises(ValidationError, msg=value):
                self.alice.publish_wiki(
                    "amber-q3-budget",
                    {"abstract": f"摘要不应包含敏感值 {value}，这是一段测试文本。"},
                )

        res = self.store.upsert_resource(
            "amber-variants-test",
            title="变体脱敏测试",
            zone="AMBER",
            owner_id="alice",
            content=(
                "电话 138.0013.8000；备用 (138)0013-8000；身份证 110105 19491231 002X；"
                "卡号 6222.0202.0011.2233.446；邮箱 zhangwei@example.com-请勿外传。"
            ),
            category="test",
        )
        out = release.build_release(res, "redacted", None, now_iso="2026-12-23T08:00:00Z")
        for raw in ("13800138000", "11010519491231002X", "6222020200112233446", "zhangwei@example.com"):
            self.assertNotIn(raw, out["content"].replace(".", "").replace(" ", "").replace("-", "").replace("(", "").replace(")", ""))
        self.assertEqual(dlp.detect(out["content"]), [])


class AuditAnchorRegressionTests(DemoTestCase):
    def test_tail_deletion_detected(self):
        chain = self.store.verify_audit_chain()
        self.assertTrue(chain["valid"], chain)
        self.store.conn.execute("DELETE FROM audit_events WHERE seq=(SELECT MAX(seq) FROM audit_events)")
        result = self.store.verify_audit_chain()
        self.assertFalse(result["valid"])
        self.assertEqual(result["reason"], "anchor_mismatch")

    def test_clear_all_detected(self):
        self.store.conn.execute("DELETE FROM audit_events")
        result = self.store.verify_audit_chain()
        self.assertFalse(result["valid"])
        self.assertEqual(result["reason"], "anchor_mismatch")

    def test_missing_or_tampered_anchor_detected(self):
        anchor_path = Path(str(self.db_path) + ".audit_anchor.json")
        self.assertTrue(anchor_path.is_file())
        data = json.loads(anchor_path.read_text(encoding="utf-8"))
        data["hmac"] = "0" * 64
        anchor_path.write_text(json.dumps(data), encoding="utf-8")
        result = self.store.verify_audit_chain()
        self.assertFalse(result["valid"])
        self.assertEqual(result["reason"], "anchor_signature_invalid")

        anchor_path.unlink()
        result2 = self.store.verify_audit_chain()
        self.assertFalse(result2["valid"])
        self.assertEqual(result2["reason"], "anchor_missing")

    def test_anchor_updated_after_new_commit(self):
        self.bob.request_access(
            purpose="锚点追加测试",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        anchor = json.loads(Path(str(self.db_path) + ".audit_anchor.json").read_text(encoding="utf-8"))
        chain = self.store.verify_audit_chain()
        self.assertTrue(chain["valid"])
        self.assertEqual(anchor["count"], chain["count"])


class OwnerAndRoleRegressionTests(DemoTestCase):
    def setUp(self):
        super().setUp()
        self.store.upsert_user("dave", "Dave（新机主）", role="owner", clearance="RED")
        self.dave = self.make_service("dave")

    def _transfer_owner(self, resource_id: str, new_owner: str) -> None:
        res = self.store.get_resource(resource_id)
        self.store.upsert_resource(
            resource_id,
            title=res["title"],
            zone=res["zone"],
            owner_id=new_owner,
            content=res["content"],
            media_type=res["media_type"],
            category=res["category"],
            wiki=res["wiki"],
            wiki_version=res["wiki_version"],
            allowed_purposes=res["allowed_purposes"],
        )

    def test_owner_transfer_before_approval_invalidates_request(self):
        created = self.bob.request_access(
            purpose="归属转移前审批测试",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        req = created["requests"][0]
        self._transfer_owner("amber-q3-budget", "dave")
        decided = self.alice.decide_batch(
            req["request_id"], [{"item_id": req["items"][0]["item_id"], "decision": "approve"}]
        )
        self.assertEqual(decided["status"], "DENIED")
        self.assertEqual(decided["items"][0]["status"], "STALE")
        self.assertEqual(decided["grants"], [])
        stale_events = [e for e in self.store.list_audit(500) if e["action"] == "approval_item_stale"]
        self.assertTrue(any(e["detail"].get("reason") == "resource_owner_changed" for e in stale_events))
        # 新机主也不能审批旧机主的旧请求
        with self.assertRaises(PermissionDeniedError):
            self.dave.decide_batch(
                req["request_id"], [{"item_id": req["items"][0]["item_id"], "decision": "approve"}]
            )

    def test_owner_transfer_after_approval_revokes_grant(self):
        created = self.bob.request_access(
            purpose="归属转移后兑换测试",
            items=[{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
        )
        req = created["requests"][0]
        decided = self.alice.decide_batch(
            req["request_id"], [{"item_id": req["items"][0]["item_id"], "decision": "approve"}]
        )
        grant_id = decided["grants"][0]["grant_id"]
        self._transfer_owner("amber-q3-budget", "dave")
        with self.assertRaises(StaleResourceError):
            self.bob.fetch_grant(grant_id)
        self.assertEqual(self.store.get_grant(grant_id)["status"], "REVOKED")
        self.assertIn("grant_revoked_owner_changed", [e["action"] for e in self.store.list_audit(500)])

    def test_member_owner_cannot_publish_wiki_and_demoted_owner_cannot(self):
        self.store.upsert_user("eve", "Eve（member 机主）", role="member", clearance="AMBER")
        self.store.upsert_resource(
            "amber-eve-res",
            title="成员名下资源",
            zone="AMBER",
            owner_id="eve",
            content="普通内部内容",
        )
        eve = self.make_service("eve")
        with self.assertRaises(PermissionDeniedError):
            eve.publish_wiki("amber-eve-res", {"abstract": "这是成员尝试发布的摘要文本内容。"})

        # 原机主被降级为 member 后不得继续发布 Wiki
        self.store.upsert_user("alice", "Alice（已降级）", role="member", clearance="AMBER")
        alice_member = ClearLinkService(self.store, "alice")
        with self.assertRaises(PermissionDeniedError):
            alice_member.publish_wiki("amber-q3-budget", {"abstract": "被降级的旧机主尝试发布摘要文本。"})


if __name__ == "__main__":
    unittest.main()
