"""DLP 对抗性与回归测试：密钥、PII、归一化绕过、脱敏幂等与误报控制。"""

import _bootstrap  # noqa: F401

import os
import unittest
from unittest import mock

from clearlink import dlp


def _types(text, types=None):
    return [f.type for f in dlp.detect(text, types)]


class DlpApiKeyAdversarialTests(unittest.TestCase):
    def test_detects_common_key_and_token_formats(self):
        # 使用运行时拼接构造合成测试样本，避免触发代码托管平台的静态 Secret Scanning 误报
        samples = {
            "".join(["sk-", "proj-", "AbCdEf1234567890_xyz-1234"]): "api_key",
            "".join(["oc_sk_", "demo_", "1234567890abcdef"]): "api_key",
            "".join(["ghp_", "1234567890", "abcdefghijklmnopqrstuvwxyz"]): "api_key",
            "".join(["github_pat_", "11ABCDEFG0123456789", "_abcdefghij"]): "api_key",
            "".join(["AKIA", "IOSFODNN7EXAMPLE"]): "api_key",
            "".join(["xoxb", "-123456789012-", "123456789012-", "abcdefghijklmnop"]): "api_key",
            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcdefghijklmnop": "api_key",
            "".join(["sk_", "live_", "1234567890abcdefghijklmnop"]): "api_key",
            "".join(["AIza", "SyD-1234567890abcdefghijklmnopqrstu"]): "api_key",
        }
        for sample, expected in samples.items():
            with self.subTest(sample=sample):
                findings = dlp.detect(f"前文 {sample} 后文")
                self.assertIn(expected, [f.type for f in findings])
                redacted, _ = dlp.redact(f"前文 {sample} 后文")
                self.assertNotIn(sample, redacted)
                self.assertEqual(dlp.detect(redacted), [])

    def test_assignment_variants_are_detected_and_fully_removed(self):
        text = (
            'password=supersecret123 '
            'api_key: "abcd1234efgh" '
            '{"secret_key": "s3cr3t!value"} '
            "数据库密码：Abcd1234! "
            "pass\u200bword=super\u200bsecret123"
        )
        counts = dlp.scan_summary(text)
        self.assertEqual(counts.get("api_key"), 5)
        redacted, _ = dlp.redact(text)
        for raw in (
            "supersecret123",
            "abcd1234efgh",
            "s3cr3t!value",
            "Abcd1234!",
        ):
            self.assertNotIn(raw, redacted)
        self.assertEqual(dlp.detect(redacted), [])
        again, again_findings = dlp.redact(redacted)
        self.assertEqual(again, redacted)
        self.assertEqual(again_findings, [])

    def test_fullwidth_and_zero_width_key_evasion(self):
        full = "ｓｋ－ｄｅｍｏ－１２３４５６７８９０ａｂｃｄｅｆ"
        self.assertEqual(_types(full), ["api_key"])
        red_full, _ = dlp.redact(f"密钥：{full}")
        self.assertIn("[REDACTED:API_KEY]", red_full)
        self.assertNotIn("ｓｋ", red_full)
        self.assertNotIn("１２３４５６７８９０", red_full)
        self.assertEqual(dlp.detect(red_full), [])

        zw = "ghp_\u200b1234567890abcdefghijklmnop"
        self.assertEqual(_types(zw), ["api_key"])
        red_zw, _ = dlp.redact(zw)
        self.assertNotIn("1234567890abcdefghijklmnop", red_zw)
        self.assertEqual(dlp.detect(red_zw), [])

    def test_private_key_complete_and_truncated_blocks(self):
        complete = (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA\n"
            "-----END OPENSSH PRIVATE KEY-----"
        )
        text = "前文\n" + complete + "\n后文"
        self.assertEqual(_types(text), ["private_key"])
        red, _ = dlp.redact(text)
        self.assertNotIn("MIIEowIBAAKCAQEA", red)
        self.assertNotIn("BEGIN OPENSSH", red)
        self.assertIn("后文", red)
        self.assertEqual(dlp.detect(red), [])

        truncated = "前文\r\n-----BEGIN RSA PRIVATE KEY-----\r\nMIIEowIBAAKCAQEA\r\n后文"
        self.assertEqual(_types(truncated), ["private_key"])
        red_trunc, _ = dlp.redact(truncated)
        self.assertNotIn("MIIEowIBAAKCAQEA", red_trunc)
        self.assertNotIn("PRIVATE KEY", red_trunc)
        self.assertIn("后文", red_trunc)
        self.assertEqual(dlp.detect(red_trunc), [])

    def test_presidio_engine_falls_back_to_builtin_when_unavailable(self):
        old = os.environ.get("CLEARLINK_DLP_ENGINE")
        os.environ["CLEARLINK_DLP_ENGINE"] = "presidio"
        try:
            findings = dlp.detect("测试 sk-demo-1234567890abcdef 结束")
        finally:
            if old is None:
                os.environ.pop("CLEARLINK_DLP_ENGINE", None)
            else:
                os.environ["CLEARLINK_DLP_ENGINE"] = old
        self.assertEqual([f.type for f in findings], ["api_key"])


class DlpPiiAdversarialTests(unittest.TestCase):
    def test_cn_id_validation_and_normalization(self):
        self.assertTrue(dlp.validate_cn_id("11010519491231002X"))
        self.assertTrue(dlp.validate_cn_id("11010519491231002x"))
        self.assertTrue(dlp.validate_cn_id("440524188001010014"))
        self.assertFalse(dlp.validate_cn_id("110105194912310021"))  # 校验位错误
        self.assertFalse(dlp.validate_cn_id("99010519491231002X"))  # 非法地区码
        self.assertFalse(dlp.validate_cn_id("11010519490230002X"))  # 非法日期 2 月 30 日
        self.assertFalse(dlp.validate_cn_id(None))

        self.assertEqual(_types("身份证：11010519491231002X，请核验"), ["id_card"])
        self.assertEqual(_types("身份证 440524188001010014"), ["id_card"])
        self.assertEqual(_types("11010519491231002X123"), [])
        zw_id = "110105\u200b19491231002X"
        self.assertEqual(_types(zw_id), ["id_card"])
        red_zw, _ = dlp.redact(f"身份证 {zw_id} 结束")
        self.assertNotIn("19491231002", red_zw)
        self.assertEqual(dlp.detect(red_zw), [])

        full_id = "１１０１０５１９４９１２３１００２Ｘ"
        self.assertEqual(_types(full_id), ["id_card"])
        red_full, _ = dlp.redact(f"身份证 {full_id} 结束")
        self.assertNotIn("１９４９１２３１００２", red_full)
        self.assertEqual(dlp.detect(red_full), [])

    def test_bank_card_luhn_and_format_variants(self):
        self.assertTrue(dlp.luhn_valid("4111111111111111"))
        self.assertTrue(dlp.luhn_valid("4111 1111 1111 1111"))
        self.assertTrue(dlp.luhn_valid("6222020200112233446"))
        self.assertFalse(dlp.luhn_valid("4111111111111112"))
        self.assertFalse(dlp.luhn_valid("1234567890123456"))
        self.assertFalse(dlp.luhn_valid("41111111111111111111"))
        self.assertFalse(dlp.luhn_valid(None))

        for card in (
            "4111 1111 1111 1111",
            "4111-1111-1111-1111",
            "6222 0202 0011 2233 446",
            "４１１１－１１１１－１１１１－１１１１",
            "4111\u200b1111\u200b1111\u200b1111",
        ):
            with self.subTest(card=card):
                text = f"卡号 {card} 请勿外传"
                self.assertEqual(_types(text), ["bank_card"])
                red, _ = dlp.redact(text)
                self.assertIn("[REDACTED:BANK_CARD]", red)
                self.assertEqual(dlp.detect(red), [])

        self.assertEqual(_types("订单号 1234567890123456"), [])
        self.assertEqual(_types("6222 0202 0011 2233 4466"), [])  # 20 位不截断匹配
        self.assertEqual(_types("卡号 4111 1111 1111 111"), [])  # 15 位非卡号
        self.assertEqual(_types("金额 4111111111111111.00 元"), [])
        self.assertEqual(_types("A4111111111111111B"), [])
        self.assertEqual(_types("订单号 1234567890123456"), [])

    def test_phone_variants_and_boundaries(self):
        for phone in (
            "13800138000",
            "138-0013-8000",
            "138 0013 8000",
            "+86 138-0013-8000",
            "+8613800138000",
            "+86-138-0013-8000",
            "0086 138 0013 8000",
            "１３８００１３８０００",
            "138\u200b0013\u200b8000",
            "+86\u00a0138 0013 8000",
        ):
            with self.subTest(phone=phone):
                text = f"联系电话：{phone}，谢谢"
                self.assertEqual(_types(text), ["phone"])
                red, _ = dlp.redact(text)
                self.assertIn("[REDACTED:PHONE]", red)
                self.assertNotIn("138", red)
                self.assertNotIn("１３８", red)
                self.assertEqual(dlp.detect(red), [])

        self.assertEqual(_types("订单号 1380013800012"), [])
        self.assertEqual(_types("213800138000"), [])
        self.assertEqual(_types("＋８６ １３８－００１３－８０００"), ["phone"])

    def test_email_variants_and_boundaries(self):
        for email in (
            "zhangwei@example.com",
            "user.name+tag@sub.example.co.uk",
            "ｚｈａｎｇｗｅｉ＠ｅｘａｍｐｌｅ．ｃｏｍ",
            "zhang\u200bwei@example.com",
        ):
            with self.subTest(email=email):
                text = f"邮箱：{email}，结束"
                self.assertEqual(_types(text), ["email"])
                red, _ = dlp.redact(text)
                self.assertIn("[REDACTED:EMAIL]", red)
                self.assertEqual(dlp.detect(red), [])

        self.assertEqual(_types("联系 zhangwei@example.com."), ["email"])
        red, _ = dlp.redact("联系 zhangwei@example.com.")
        self.assertIn("[REDACTED:EMAIL].", red)
        self.assertNotIn("zhangwei", red)
        self.assertEqual(dlp.detect(red), [])
        self.assertEqual(_types("不是邮箱 foo@bar"), [])
        self.assertEqual(_types("邮箱zhangwei@example.com结束"), ["email"])

    def test_redaction_is_idempotent_without_plaintext_survivors(self):
        text = (
            "邮箱 zhangwei@example.com 手机 +86 138-0013-8000 "
            "身份证 11010519491231002X 卡号 6222 0202 0011 2233 446 "
            "password=supersecret123 Bearer eyJhbGciOiJIUzI1NiJ9.abcdefghijklmnop"
        )
        redacted, findings = dlp.redact(text)
        self.assertTrue(findings)
        for secret in (
            "zhangwei@example.com",
            "138-0013-8000",
            "11010519491231002X",
            "6222 0202 0011 2233 446",
            "supersecret123",
            "eyJhbGciOiJIUzI1NiJ9.abcdefghijklmnop",
        ):
            self.assertNotIn(secret, redacted)
        for tag in (
            "[REDACTED:EMAIL]",
            "[REDACTED:PHONE]",
            "[REDACTED:ID_CARD]",
            "[REDACTED:BANK_CARD]",
            "[REDACTED:API_KEY]",
        ):
            self.assertIn(tag, redacted)
        self.assertEqual(dlp.detect(redacted), [])
        again, again_findings = dlp.redact(redacted)
        self.assertEqual(again, redacted)
        self.assertEqual(again_findings, [])
        self.assertEqual(dlp.redact("普通文本，无敏感信息"), ("普通文本，无敏感信息", []))


class DlpCompatAndFalsePositiveTests(unittest.TestCase):
    def test_plain_text_and_financial_dates_versions_no_false_positive(self):
        samples = [
            "这是一段普通的项目说明，包含预算 12 万元和 3 个岗位，不包含个人敏感信息。",
            "2026-12-23 版本 v1.2.3，预算 1,234,567.89 元，折扣 8.5 折，日期 2026/12/23。",
            "服务器采购 12 万元；外包开发 8 万元；差旅 1.5 万元；违约金底线 15 万元。",
            "订单号 1234567890123456，物流单号 SF1234567890，金额 88.00 元。",
            "版本 2.0.1 发布于 2025-01-02，IP 192.168.1.1，端口 8080。",
            "密码：请设置强密码后再登录；密钥：请联系管理员获取。",
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                self.assertEqual(dlp.detect(sample), [])
                self.assertFalse(dlp.contains_sensitive(sample))

    def test_types_filter_and_summary_helpers(self):
        text = "邮箱 a@b.com 手机 13800138000 密钥 sk-demo-1234567890abcdef"
        self.assertEqual([f.type for f in dlp.detect(text, types=["email"])], ["email"])
        self.assertEqual([f.type for f in dlp.detect(text, types={"phone"})], ["phone"])
        self.assertEqual(
            dlp.scan_summary(text), {"email": 1, "phone": 1, "api_key": 1}
        )
        self.assertEqual(dlp.summary_counts(dlp.detect(text, types=["email"])), {"email": 1})
        self.assertTrue(dlp.contains_sensitive(text))
        self.assertFalse(dlp.contains_sensitive("普通文本"))
        self.assertEqual(dlp.detect(""), [])
        self.assertEqual(dlp.detect(None), [])
        self.assertEqual(dlp.redact(""), ("", []))

    def test_presidio_engine_singleton_cache_and_status(self):
        class FakeEngine:
            def analyze(self, text, language):
                return []

        old_engine = os.environ.get("CLEARLINK_DLP_ENGINE")
        old_lang = os.environ.get("CLEARLINK_PRESIDIO_LANG")
        try:
            with mock.patch.object(dlp, "_create_presidio_engine") as create_mock:
                create_mock.return_value = FakeEngine()
                with mock.patch.dict(
                    os.environ,
                    {
                        "CLEARLINK_DLP_ENGINE": "presidio",
                        "CLEARLINK_PRESIDIO_LANG": "en",
                    },
                    clear=False,
                ):
                    dlp._PRESIDIO_CACHE.clear()
                    dlp.detect("普通文本一")
                    dlp.detect("普通文本二")
                    self.assertEqual(create_mock.call_count, 1)
                    status = dlp.get_dlp_engine_status()
                    self.assertEqual(status["active_engine"], "presidio")
                    self.assertEqual(status["language"], "en")
                    self.assertTrue(status["presidio_loaded"])
                    self.assertFalse(status["degraded"])

                create_mock.return_value = None
                with mock.patch.dict(
                    os.environ,
                    {
                        "CLEARLINK_DLP_ENGINE": "presidio",
                        "CLEARLINK_PRESIDIO_LANG": "zh",
                    },
                    clear=False,
                ):
                    degraded = dlp.get_dlp_engine_status()
                    self.assertEqual(degraded["active_engine"], "builtin")
                    self.assertTrue(degraded["degraded"])
                    self.assertEqual(degraded["language"], "zh")

            with mock.patch.dict(
                os.environ, {"CLEARLINK_DLP_ENGINE": ""}, clear=False
            ):
                builtin_status = dlp.get_dlp_engine_status()
                self.assertEqual(builtin_status["active_engine"], "builtin")
                self.assertFalse(builtin_status["degraded"])
        finally:
            dlp._PRESIDIO_CACHE.clear()
            if old_engine is None:
                os.environ.pop("CLEARLINK_DLP_ENGINE", None)
            else:
                os.environ["CLEARLINK_DLP_ENGINE"] = old_engine
            if old_lang is None:
                os.environ.pop("CLEARLINK_PRESIDIO_LANG", None)
            else:
                os.environ["CLEARLINK_PRESIDIO_LANG"] = old_lang

    def test_finding_repr_and_to_dict_never_leak_raw_value(self):
        secret = "sk-demo-1234567890abcdef"
        findings = dlp.detect(f"密钥 {secret} 结束")
        self.assertTrue(findings)
        finding = findings[0]
        self.assertNotIn(secret, repr(finding))
        self.assertNotIn(secret, str(finding))
        self.assertNotIn(secret, repr(finding.to_dict()))
        self.assertEqual(set(finding.to_dict()), {"type", "start", "end"})
        self.assertEqual(
            finding.to_dict(),
            {"type": "api_key", "start": finding.start, "end": finding.end},
        )


if __name__ == "__main__":
    unittest.main()
