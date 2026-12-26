import _bootstrap  # noqa: F401

import json
import unittest

from clearlink import dlp, wiki
from clearlink.errors import NotFoundError, PermissionDeniedError, ValidationError
from clearlink.wiki_draft import draft_wiki, draft_wiki_for_store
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

AMBER_RESOURCE_IDS = ["amber-q3-budget", "amber-vendor-risk", "amber-hiring-plan"]


def make_resource(**overrides):
    resource = {
        "id": "test-resource",
        "title": "项目说明文档",
        "content": "这是一段用于测试 Wiki 草稿生成器的中文正文内容。",
        "category": "general",
    }
    resource.update(overrides)
    return resource


def make_payload(**overrides):
    payload = {
        "abstract": "这是一份用于边界测试的合法 Wiki 摘要文本。",
        "topics": [],
        "entities": [],
        "highlights": [],
        "suggested_questions": [],
    }
    payload.update(overrides)
    return payload


def assert_draft_valid(tc: unittest.TestCase, draft: dict) -> None:
    tc.assertEqual(draft["generated_by"], "deterministic-drafter")
    tc.assertIsInstance(draft["abstract"], str)
    tc.assertGreaterEqual(len(draft["abstract"].strip()), 10)
    tc.assertLessEqual(len(draft["abstract"]), 400)
    tc.assertLessEqual(len(draft["topics"]), 12)
    tc.assertTrue(all(len(item) <= 60 for item in draft["topics"]))
    tc.assertLessEqual(len(draft["entities"]), 20)
    tc.assertTrue(all(len(item) <= 80 for item in draft["entities"]))
    tc.assertLessEqual(len(draft["highlights"]), 10)
    tc.assertTrue(all(len(item) <= 300 for item in draft["highlights"]))
    tc.assertLessEqual(len(draft["suggested_questions"]), 8)
    tc.assertTrue(all(len(item) <= 200 for item in draft["suggested_questions"]))
    tc.assertLessEqual(len(wiki.wiki_text(draft)), wiki.WIKI_TOTAL_MAX_CHARS)
    tc.assertEqual(wiki.normalize_wiki_payload(draft), draft)
    wiki.ensure_wiki_safe(draft)
    tc.assertEqual(dlp.detect(wiki.wiki_text(draft)), [])


def dump(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True)


def assert_no_secrets(tc: unittest.TestCase, blob: str) -> None:
    for secret in RAW_SECRETS:
        tc.assertNotIn(secret, blob, msg=f"泄露敏感值: {secret}")


class WikiDraftSeedTests(DemoTestCase):
    def test_amber_seed_drafts_are_safe_and_valid(self):
        for resource_id in AMBER_RESOURCE_IDS:
            resource = self.store.get_resource(resource_id)
            self.assertEqual(resource["zone"], "AMBER")
            draft = draft_wiki(resource)
            assert_draft_valid(self, draft)
            assert_no_secrets(self, self.dumps(draft))
            self.assertTrue(draft["topics"])
            # 确定性：同一输入重复生成结果完全一致
            self.assertEqual(draft, draft_wiki(resource))

    def test_draft_for_store_requires_owner_and_existing_resource(self):
        resource = self.store.get_resource("amber-q3-budget")
        draft = draft_wiki_for_store(self.store, "amber-q3-budget", "alice")
        self.assertEqual(draft, draft_wiki(resource))
        assert_no_secrets(self, self.dumps(draft))

        with self.assertRaises(PermissionDeniedError):
            draft_wiki_for_store(self.store, "amber-q3-budget", "bob")
        with self.assertRaises(NotFoundError):
            draft_wiki_for_store(self.store, "no-such-resource", "alice")

    def test_owner_can_publish_draft_and_version_increments(self):
        for resource_id in AMBER_RESOURCE_IDS:
            before = self.store.get_resource(resource_id)
            draft = draft_wiki(before)
            out = self.alice.publish_wiki(resource_id, draft)
            self.assertEqual(out["wiki_version"], before["wiki_version"] + 1)
            self.assertEqual(out["wiki"]["generated_by"], "deterministic-drafter")
            self.assertEqual(out["wiki"]["abstract"], draft["abstract"])
            after = self.store.get_resource(resource_id)
            self.assertEqual(after["wiki_version"], before["wiki_version"] + 1)
            self.assertEqual(after["wiki"]["generated_by"], "deterministic-drafter")

            # 发布后的 Wiki 卡片对请求方可见且不含敏感值
            card = self.bob.get_wiki(resource_id)["wiki"]
            self.assertIsNotNone(card)
            assert_no_secrets(self, self.dumps(card))

        events = [e for e in self.store.list_audit(limit=500) if e["action"] == "wiki_published"]
        version_two = [e for e in events if e["detail"].get("wiki_version") == 2]
        self.assertGreaterEqual(len(version_two), len(AMBER_RESOURCE_IDS))


class WikiDraftEdgeCaseTests(unittest.TestCase):
    def test_empty_and_whitespace_content_produce_legal_draft(self):
        for content in ("", "   ", "\n\t\r\n   \n"):
            draft = draft_wiki(make_resource(content=content))
            assert_draft_valid(self, draft)
            self.assertIn("项目说明文档", draft["abstract"])

    def test_very_short_content_produces_legal_draft(self):
        for content in ("短", "预算", "OK"):
            draft = draft_wiki(make_resource(content=content))
            assert_draft_valid(self, draft)

    def test_content_with_title_blank_long_lines_and_secrets(self):
        title = "2026 项目计划（内部）"
        content = (
            "# 2026 项目计划（内部）\n"
            "Project 2026 项目计划\n"
            "\n"
            "本计划包含服务器采购与人员安排。\n"
            "联系人邮箱 zhangwei@example.com，请勿外传。\n"
            "预算总额为 12 万元，分两期支付。\n"
            "超长行：" + "甲" * 500 + "UNIQUE_LONG_LINE_SHOULD_BE_IGNORED\n"
        )
        draft = draft_wiki(make_resource(title=title, content=content, category="finance"))
        assert_draft_valid(self, draft)
        assert_no_secrets(self, dump(draft))
        self.assertIn("本计划包含服务器采购与人员安排", draft["abstract"])
        self.assertNotIn("Project 2026 项目计划", draft["abstract"])
        self.assertNotIn("UNIQUE_LONG_LINE_SHOULD_BE_IGNORED", dump(draft))

    def test_sensitive_value_inside_sentence_is_redacted_but_context_kept(self):
        content = (
            "项目总结：本季度预算总额为 120 万元，明细可联系 zhangwei@example.com 获取。\n"
            "下一阶段重点是服务器采购。\n"
        )
        draft = draft_wiki(make_resource(title="季度总结", content=content, category="finance"))
        assert_draft_valid(self, draft)
        assert_no_secrets(self, dump(draft))
        self.assertIn("本季度预算总额为 120 万元", draft["abstract"])
        self.assertIn("下一阶段重点是服务器采购", draft["abstract"])

    def test_all_sensitive_content_is_fully_redacted(self):
        content = " ".join(RAW_SECRETS) + "\n" + " ".join(RAW_SECRETS)
        draft = draft_wiki(make_resource(title="凭证汇总", content=content, category="finance"))
        assert_draft_valid(self, draft)
        assert_no_secrets(self, dump(draft))
        self.assertEqual(dlp.detect(wiki.wiki_text(draft)), [])

    def test_private_key_block_is_removed(self):
        content = (
            "内部说明如下：\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEAsecretbody\n"
            "-----END RSA PRIVATE KEY-----\n"
            "后续工作安排已确定，本季度完成交付。\n"
        )
        draft = draft_wiki(make_resource(content=content))
        assert_draft_valid(self, draft)
        blob = dump(draft)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", blob)
        self.assertNotIn("MIIEowIBAAKCAQEAsecretbody", blob)
        self.assertIn("本季度完成交付", draft["abstract"])

    def test_invalid_resources_raise_validation_error(self):
        bad_resources = [
            None,
            [],
            "not-a-dict",
            {},
            {"id": "r1"},
            {"id": "  ", "title": "T", "content": "c", "category": "general"},
            {"id": "r1", "title": None, "content": "c", "category": "general"},
            {"id": "r1", "title": "T", "content": None, "category": "general"},
            {"id": "r1", "title": "T", "content": 123, "category": "general"},
            {"id": "r1", "title": "T", "content": "c", "category": None},
        ]
        for bad in bad_resources:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    draft_wiki(bad)

    def test_allowed_purposes_and_existing_wiki_are_tolerated(self):
        resource = make_resource(
            allowed_purposes=["风险评估", "合规审计"],
            wiki={"abstract": "旧版摘要内容不应被直接复用。"},
        )
        draft = draft_wiki(resource)
        assert_draft_valid(self, draft)
        self.assertTrue(any("用途" in q for q in draft["suggested_questions"]))

    def test_many_long_lines_stay_within_limits(self):
        lines = [f"第{i}项说明：" + "预算与采购安排" * 35 for i in range(20)]
        draft = draft_wiki(make_resource(content="\n".join(lines)))
        assert_draft_valid(self, draft)
        self.assertLessEqual(len(wiki.wiki_text(draft)), wiki.WIKI_TOTAL_MAX_CHARS)

    def test_draft_does_not_mutate_resource(self):
        resource = make_resource(
            content="第一行有效内容说明项目范围。\n第二行有效内容说明预算安排。\n",
            allowed_purposes=["内部评审"],
        )
        snapshot = json.dumps(resource, ensure_ascii=False, sort_keys=True)
        draft_wiki(resource)
        self.assertEqual(json.dumps(resource, ensure_ascii=False, sort_keys=True), snapshot)


class WikiNormalizeBoundaryTests(unittest.TestCase):
    def test_abstract_length_boundaries(self):
        for length in (0, 9):
            with self.assertRaises(ValidationError):
                wiki.normalize_wiki_payload(make_payload(abstract="摘" * length))
        for length in (10, 400, 800):
            out = wiki.normalize_wiki_payload(make_payload(abstract="摘" * length))
            self.assertEqual(len(out["abstract"]), length)
        with self.assertRaises(ValidationError):
            wiki.normalize_wiki_payload(make_payload(abstract="摘" * 801))
        with self.assertRaises(ValidationError):
            wiki.normalize_wiki_payload(make_payload(abstract="   短   "))

    def test_list_count_and_item_length_boundaries(self):
        cases = [
            ("topics", 12, 60),
            ("entities", 20, 80),
            ("highlights", 10, 300),
            ("suggested_questions", 8, 200),
        ]
        for field, max_items, max_len in cases:
            with self.subTest(field=field):
                ok_items = ["字" * max_len] * max_items
                out = wiki.normalize_wiki_payload(make_payload(**{field: ok_items}))
                self.assertEqual(len(out[field]), max_items)
                self.assertEqual(len(out[field][0]), max_len)

                with self.assertRaises(ValidationError):
                    wiki.normalize_wiki_payload(make_payload(**{field: ok_items + ["多一项"]}))
                with self.assertRaises(ValidationError):
                    wiki.normalize_wiki_payload(make_payload(**{field: ["字" * (max_len + 1)]}))
                with self.assertRaises(ValidationError):
                    wiki.normalize_wiki_payload(make_payload(**{field: [123]}))

    def test_blank_list_items_are_ignored(self):
        out = wiki.normalize_wiki_payload(
            make_payload(topics=["  ", "预算", "", "采购"], highlights=["\t", "要点"])
        )
        self.assertEqual(out["topics"], ["预算", "采购"])
        self.assertEqual(out["highlights"], ["要点"])

    def test_generated_by_boundaries_and_default(self):
        self.assertEqual(wiki.normalize_wiki_payload(make_payload())["generated_by"], "owner-agent")
        self.assertEqual(
            wiki.normalize_wiki_payload(make_payload(generated_by="   "))["generated_by"],
            "owner-agent",
        )
        self.assertEqual(len(wiki.normalize_wiki_payload(make_payload(generated_by="g" * 80))["generated_by"]), 80)
        with self.assertRaises(ValidationError):
            wiki.normalize_wiki_payload(make_payload(generated_by="g" * 81))
        with self.assertRaises(ValidationError):
            wiki.normalize_wiki_payload(make_payload(generated_by=123))

    def test_total_text_boundary(self):
        payload = make_payload(
            abstract="摘" * 800,
            generated_by="g" * 80,
            topics=["主" * 60] * 12,
            entities=["实" * 80] * 20,
            highlights=["高" * 300, "高" * 300, "亮" * 164],
        )
        self.assertEqual(len(wiki.wiki_text(payload)), 4000)
        out = wiki.normalize_wiki_payload(payload)
        self.assertEqual(len(wiki.wiki_text(out)), 4000)

        payload["highlights"][2] = "亮" * 165
        self.assertEqual(len(wiki.wiki_text(payload)), 4001)
        with self.assertRaises(ValidationError):
            wiki.normalize_wiki_payload(payload)

    def test_invalid_payload_shapes_rejected(self):
        with self.assertRaises(ValidationError):
            wiki.normalize_wiki_payload(None)
        with self.assertRaises(ValidationError):
            wiki.normalize_wiki_payload(make_payload(abstract=123))
        with self.assertRaises(ValidationError):
            wiki.normalize_wiki_payload(make_payload(topics="not-a-list"))
        with self.assertRaises(ValidationError):
            wiki.normalize_wiki_payload(make_payload(entities={"a": 1}))

    def test_ensure_wiki_safe_blocks_all_seed_secrets_without_leaking_value(self):
        for secret in RAW_SECRETS:
            with self.subTest(secret=secret):
                payload = make_payload(abstract=f"这段摘要包含敏感值 {secret} 必须移除。")
                with self.assertRaises(ValidationError) as ctx:
                    wiki.ensure_wiki_safe(payload)
                self.assertIn("types", ctx.exception.details)
                self.assertNotIn(secret, str(ctx.exception))
                self.assertNotIn(secret, json.dumps(ctx.exception.details, ensure_ascii=False))

    def test_ensure_wiki_safe_scans_unknown_fields(self):
        payload = make_payload(abstract="这是一段完全正常的摘要内容。", notes="zhangwei@example.com")
        with self.assertRaises(ValidationError) as ctx:
            wiki.ensure_wiki_safe(payload)
        self.assertIn("email", ctx.exception.details["types"])
        self.assertNotIn("zhangwei@example.com", str(ctx.exception))

    def test_wiki_helpers_tolerate_malformed_values(self):
        self.assertEqual(wiki.wiki_text(None), "")
        self.assertEqual(wiki.wiki_text({}), "")
        self.assertFalse(wiki.is_published({"wiki": {"abstract": "足够长的摘要"}, "wiki_version": "bad"}))
        self.assertFalse(wiki.is_published({"wiki": {"abstract": "   "}, "wiki_version": 1}))
        card = wiki.wiki_card(
            {
                "wiki": {
                    "abstract": "足够长的摘要内容。",
                    "topics": None,
                    "entities": "not-a-list",
                    "highlights": ["  要点  "],
                    "generated_by": "   ",
                },
                "wiki_version": 1,
            }
        )
        self.assertIsNotNone(card)
        self.assertEqual(card["topics"], [])
        self.assertEqual(card["entities"], [])
        self.assertEqual(card["highlights"], ["要点"])
        self.assertEqual(card["generated_by"], "owner-agent")
        self.assertEqual(wiki.summary_text_from_wiki(None), "")
        self.assertEqual(wiki.summary_text_from_wiki({}), "")
        self.assertIn("关键要点", wiki.summary_text_from_wiki({"abstract": "摘要", "highlights": ["要点"]}))


if __name__ == "__main__":
    unittest.main()
