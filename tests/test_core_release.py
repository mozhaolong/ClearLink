import _bootstrap  # noqa: F401

import unittest

from clearlink import dlp, models, release
from helpers import DemoTestCase


class ReleaseModeTests(DemoTestCase):
    def setUp(self):
        super().setUp()
        self.budget = self.store.get_resource("amber-q3-budget")
        self.now = "2026-12-23T08:30:00Z"

    def test_summary_uses_wiki_and_no_raw_secret(self):
        out = release.build_release(self.budget, "summary", {"id": "grt_x", "request_id": "req_x"}, now_iso=self.now)
        content = out["content"]
        self.assertIn("Q3 项目预算草案", content)
        self.assertIn("关键要点", content)
        for secret in ("zhangwei@example.com", "13800138000", "11010519491231002X", "sk-demo-1234567890abcdef"):
            self.assertNotIn(secret, content)
        self.assertEqual(out["manifest"]["transform"]["source"], "wiki_v1")
        self.assertTrue(out["manifest"]["transform"]["redacted"])
        self.assertEqual(out["manifest"]["release_hash"], models.sha256_text(content))
        self.assertTrue(out["manifest"]["no_forward"])
        self.assertEqual(out["manifest"]["source_content_hash"], self.budget["content_hash"])

    def test_summary_fallback_without_wiki_is_redacted(self):
        res = {
            "id": "x",
            "content": "联系方式 hidden@example.com 以及普通描述内容。" + "填充" * 200,
            "content_hash": "h",
            "wiki": None,
            "wiki_version": 0,
        }
        out = release.build_release(res, "summary", None, now_iso=self.now)
        self.assertIn("自动抽取摘要", out["content"])
        self.assertNotIn("hidden@example.com", out["content"])
        self.assertEqual(out["manifest"]["transform"]["source"], "extractive_fallback")

    def test_excerpt_truncates_and_redacts(self):
        out = release.build_release(self.budget, "excerpt", None, now_iso=self.now, excerpt_max_chars=80)
        content = out["content"]
        self.assertIn("[REDACTED:EMAIL]", content)
        self.assertNotIn("zhangwei@example.com", content)
        self.assertTrue(content.endswith("…（已截断）"))
        self.assertEqual(out["manifest"]["transform"]["excerpt_max_chars"], 80)

    def test_redacted_full_masks_all_types(self):
        out = release.build_release(self.budget, "redacted", None, now_iso=self.now)
        content = out["content"]
        for secret in ("zhangwei@example.com", "13800138000", "11010519491231002X", "6222020200112233446", "sk-demo-1234567890abcdef"):
            self.assertNotIn(secret, content)
        for tag in ("[REDACTED:EMAIL]", "[REDACTED:PHONE]", "[REDACTED:ID_CARD]", "[REDACTED:BANK_CARD]", "[REDACTED:API_KEY]"):
            self.assertIn(tag, content)
        findings = out["manifest"]["dlp_findings"]
        for t in ("email", "phone", "id_card", "bank_card", "api_key"):
            self.assertGreaterEqual(findings.get(t, 0), 1)
        self.assertEqual(dlp.detect(content), [])

    def test_original_is_raw_when_owner_approved(self):
        out = release.build_release(self.budget, "original", None, now_iso=self.now)
        self.assertEqual(out["content"], self.budget["content"])
        self.assertFalse(out["manifest"]["transform"]["redacted"])
        self.assertIn("sk-demo-1234567890abcdef", out["content"])

    def test_unknown_mode_raises(self):
        from clearlink.errors import ValidationError

        with self.assertRaises(ValidationError):
            release.build_release(self.budget, "everything", None, now_iso=self.now)


if __name__ == "__main__":
    unittest.main()
