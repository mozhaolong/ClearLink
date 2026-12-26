import _bootstrap  # noqa: F401

import unittest

from clearlink import dlp, wiki
from clearlink.errors import ValidationError


class WikiModuleTests(unittest.TestCase):
    def test_normalize_payload_ok(self):
        payload = {
            "abstract": "这是一份用于测试 Wiki 摘要结构的最小可用概述文本。",
            "topics": ["预算", "采购"],
            "entities": ["财务组"],
            "highlights": ["包含预算科目"],
            "suggested_questions": ["有哪些预算科目？"],
        }
        out = wiki.normalize_wiki_payload(payload)
        self.assertEqual(out["topics"], ["预算", "采购"])
        self.assertEqual(out["generated_by"], "owner-agent")
        wiki.ensure_wiki_safe(out)

    def test_invalid_payload_rejected(self):
        with self.assertRaises(ValidationError):
            wiki.normalize_wiki_payload({"abstract": "太短"})
        with self.assertRaises(ValidationError):
            wiki.normalize_wiki_payload({"abstract": "足够长的摘要文本内容用于测试。", "topics": "not-a-list"})
        with self.assertRaises(ValidationError):
            wiki.normalize_wiki_payload(
                {"abstract": "足够长的摘要文本内容用于测试。", "topics": ["x"] * 13}
            )

    def test_ensure_wiki_safe_blocks_sensitive_values(self):
        bad = {
            "abstract": "联系人邮箱 zhangwei@example.com，请勿外传，这是一段测试摘要。",
            "topics": [],
            "entities": [],
            "highlights": [],
            "suggested_questions": [],
        }
        with self.assertRaises(ValidationError) as ctx:
            wiki.ensure_wiki_safe(bad)
        self.assertIn("email", ctx.exception.details["types"])
        self.assertNotIn("zhangwei@example.com", str(ctx.exception))

    def test_wiki_card_only_after_publish(self):
        resource = {
            "id": "r1",
            "title": "T",
            "zone": "AMBER",
            "owner_id": "alice",
            "content": "raw secret zhangwei@example.com",
            "wiki": None,
            "wiki_version": 0,
        }
        self.assertFalse(wiki.is_published(resource))
        self.assertIsNone(wiki.wiki_card(resource))
        resource["wiki"] = {
            "abstract": "这是已发布的摘要内容，不含敏感值。",
            "topics": ["t"],
            "entities": [],
            "highlights": ["h"],
            "suggested_questions": ["q"],
            "generated_by": "owner-agent",
            "wiki_version": 1,
            "updated_at": "2026-12-23T08:00:00Z",
            "updated_by": "alice",
        }
        resource["wiki_version"] = 1
        self.assertTrue(wiki.is_published(resource))
        card = wiki.wiki_card(resource)
        self.assertEqual(card["wiki_version"], 1)
        self.assertNotIn("updated_by", card)
        self.assertIn("关键要点", wiki.summary_text_from_wiki(resource["wiki"]))


if __name__ == "__main__":
    unittest.main()
