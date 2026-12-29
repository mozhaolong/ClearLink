import _bootstrap  # noqa: F401

import unittest

from clearlink import dlp


class DlpDetectionTests(unittest.TestCase):
    def test_valid_cn_id(self):
        self.assertTrue(dlp.validate_cn_id("11010519491231002X"))
        self.assertFalse(dlp.validate_cn_id("110105194912310021"))
        self.assertFalse(dlp.validate_cn_id("123456789012345678"))

    def test_detects_builtin_types(self):
        text = (
            "邮箱 zhangwei@example.com，手机 13800138000，身份证 11010519491231002X，"
            "银行卡 6222020200112233446，密钥 sk-demo-1234567890abcdef。"
        )
        findings = dlp.detect(text)
        types = {f.type for f in findings}
        self.assertEqual(types, {"email", "phone", "id_card", "bank_card", "api_key"})
        counts = dlp.summary_counts(findings)
        self.assertEqual(counts["email"], 1)
        self.assertEqual(counts["phone"], 1)
        self.assertEqual(counts["id_card"], 1)
        self.assertEqual(counts["bank_card"], 1)
        self.assertEqual(counts["api_key"], 1)

    def test_invalid_bank_card_not_detected(self):
        # 不满足 Luhn 的 16 位数字
        self.assertEqual(dlp.detect("订单号 1234567890123456"), [])

    def test_valid_visa_card_detected(self):
        findings = dlp.detect("卡号 4111 1111 1111 1111 请勿外传")
        self.assertEqual([f.type for f in findings], ["bank_card"])

    def test_private_key_block_detected_and_redacted(self):
        key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        findings = dlp.detect("前文\n" + key + "\n后文")
        self.assertEqual([f.type for f in findings], ["private_key"])
        redacted, _ = dlp.redact("前文\n" + key + "\n后文")
        self.assertNotIn("BEGIN RSA PRIVATE KEY", redacted)
        self.assertIn("[REDACTED:PRIVATE_KEY]", redacted)

    def test_bearer_and_api_key_assignment(self):
        text = "Authorization: Bearer abcdefghijklmnop password=supersecret123"
        types = [f.type for f in dlp.detect(text)]
        self.assertIn("api_key", types)
        self.assertEqual(types.count("api_key"), 2)

    def test_redact_removes_all_and_is_stable(self):
        text = "联系 zhangwei@example.com / 13800138000 / 11010519491231002X / 6222020200112233446 / sk-demo-1234567890abcdef"
        redacted, findings = dlp.redact(text)
        self.assertTrue(findings)
        for raw in ("zhangwei@example.com", "13800138000", "11010519491231002X", "6222020200112233446", "sk-demo-1234567890abcdef"):
            self.assertNotIn(raw, redacted)
        self.assertEqual(dlp.detect(redacted), [])
        self.assertIn("[REDACTED:EMAIL]", redacted)
        self.assertIn("[REDACTED:PHONE]", redacted)
        self.assertIn("[REDACTED:ID_CARD]", redacted)
        self.assertIn("[REDACTED:BANK_CARD]", redacted)
        self.assertIn("[REDACTED:API_KEY]", redacted)
        # 幂等：再脱敏一次不变
        again, again_findings = dlp.redact(redacted)
        self.assertEqual(again, redacted)
        self.assertEqual(again_findings, [])

    def test_fullwidth_and_zero_width_evasion(self):
        text_full = "手机：１３８００１３８０００"
        self.assertIn("phone", [f.type for f in dlp.detect(text_full)])
        redacted_full, _ = dlp.redact(text_full)
        self.assertNotIn("１３８００１３８０００", redacted_full)

        text_zw = "邮箱：zhang\u200bwei@example.com 结束"
        findings = dlp.detect(text_zw)
        self.assertEqual([f.type for f in findings], ["email"])
        redacted_zw, _ = dlp.redact(text_zw)
        self.assertNotIn("example.com", redacted_zw)
        self.assertIn("[REDACTED:EMAIL]", redacted_zw)

    def test_finding_to_dict_has_no_raw_value(self):
        findings = dlp.detect("sk-demo-1234567890abcdef")
        self.assertTrue(findings)
        for item in findings[0].to_dict().values():
            self.assertNotIn("sk-demo-1234567890abcdef", str(item))

    def test_no_false_positive_on_plain_text(self):
        text = "这是一段普通的项目说明，包含预算 12 万元和 3 个岗位，不包含个人敏感信息。"
        self.assertEqual(dlp.detect(text), [])

    def test_builtin_ipv4_detection_and_redaction(self):
        findings = dlp.detect("服务器地址 8.8.8.8 与 203.0.113.10 请记录")
        self.assertEqual([f.type for f in findings], ["ipv4", "ipv4"])
        redacted, _ = dlp.redact("主机 8.8.8.8 请勿外传")
        self.assertIn("[REDACTED:IPV4]", redacted)
        self.assertNotIn("8.8.8.8", redacted)
        self.assertEqual(dlp.detect(redacted), [])

    def test_ipv4_at_sentence_period_is_detected_and_redacted(self):
        text = "Connect to server at 8.8.8.8."
        findings = dlp.detect(text)
        self.assertEqual([f.type for f in findings], ["ipv4"])
        redacted, _ = dlp.redact(text)
        self.assertIn("[REDACTED:IPV4]", redacted)
        self.assertNotIn("8.8.8.8", redacted)
        self.assertTrue(redacted.endswith("."))
        self.assertEqual(dlp.detect(redacted), [])
        # 更长的点分串/域名样貌仍不误报
        self.assertEqual(dlp.detect("8.8.8.8.9"), [])
        self.assertEqual(dlp.detect("8.8.8.8.example"), [])

    def test_ipv4_ignores_local_placeholder_and_version_context(self):
        for sample in (
            "127.0.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "192.168.1.1",
            "10.0.0.5",
            "169.254.1.1",
            "v1.2.3.4",
            "version 1.2.3.4",
            "版本号 2.3.4.5",
            "999.1.1.1",
            "1.2.3",
            "8.8.8.8.9",
        ):
            with self.subTest(sample=sample):
                self.assertEqual(dlp.detect(sample), [])

    def test_credential_placeholders_not_reported_as_secrets(self):
        placeholders = (
            "api_key = YOUR_API_KEY",
            "password: CHANGE_ME",
            'token="REPLACE_ME"',
            "secret=EXAMPLE_TOKEN",
            'api_key: "sk-xxxxxxxx"',
            "password=xxxxxxxx",
            "token=YOUR_TOKEN_HERE",
            "api_key=placeholder",
            "password=changeme",
            "secret=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
        )
        for sample in placeholders:
            with self.subTest(sample=sample):
                self.assertEqual(dlp.detect(sample), [])

        real_samples = (
            'api_key = "prod9f8e7d6c5b4a3210"',
            "password: supersecret123",
            "token=abcd1234efgh",
            "sk-proj-AbCdEf1234567890_xyz-1234",
        )
        for sample in real_samples:
            with self.subTest(sample=sample):
                self.assertEqual(
                    [finding.type for finding in dlp.detect(sample)],
                    ["api_key"],
                )


if __name__ == "__main__":
    unittest.main()
