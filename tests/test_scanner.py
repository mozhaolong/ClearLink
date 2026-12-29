"""项目三色体检引擎 scanner.py 回归测试。"""

from __future__ import annotations

import _bootstrap  # noqa: F401

import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from clearlink import doc_parser, wiki, zones
from clearlink.scanner import scan_project

PHONE = "13800138000"
FAKE_KEY = "sk-live-abcdefghijklmnop123456"


def _make_zip(path: Path, parts: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in parts.items():
            if isinstance(content, str):
                content = content.encode("utf-8")
            zf.writestr(name, content)
    return path


def _build_mixed_project(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    # 强红：绝不能读正文
    (root / ".env").write_text(f"API_KEY={FAKE_KEY}\n", encoding="utf-8")
    # 公开纯净 README
    (root / "README.md").write_text("# 公开说明\n\n这是一个开源项目的使用说明。\n", encoding="utf-8")
    (root / "docs").mkdir(exist_ok=True)
    (root / "docs" / "notes.txt").write_text("普通内部笔记，不含任何敏感信息。\n", encoding="utf-8")
    (root / "docs" / "合同草案.md").write_text("合同草稿正文，仅描述合作框架。\n", encoding="utf-8")
    # 示例环境文件不应被强红锁定（非真实凭据）
    (root / ".env.example").write_text("API_KEY=your_api_key_here\n", encoding="utf-8")

    # 含手机号的 docx
    docx_path = root / "noise" / "leak.docx"
    _make_zip(
        docx_path,
        {
            "word/document.xml": (
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                "<w:body><w:p><w:r><w:t>联系手机 "
                + PHONE
                + "</w:t></w:r></w:p></w:body></w:document>"
            ),
            "docProps/core.xml": (
                '<cp:coreProperties '
                'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                'xmlns:dc="http://purl.org/dc/elements/1.1/">'
                "<dc:creator>Alice</dc:creator></cp:coreProperties>"
            ),
        },
    )

    # 含隐藏工作表与外部链接的 xlsx
    xlsx_path = root / "data" / "table.xlsx"
    _make_zip(
        xlsx_path,
        {
            "xl/sharedStrings.xml": (
                '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                "<si><t>常规统计表</t></si></sst>"
            ),
            "xl/worksheets/sheet1.xml": (
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                '<sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>'
            ),
            "xl/workbook.xml": (
                '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets>'
                '<sheet name="Main" sheetId="1" state="visible"/>'
                '<sheet name="SecretHidden" sheetId="2" state="hidden"/>'
                "</sheets></workbook>"
            ),
            "xl/externalLinks/externalLink1.xml": "<externalLink/>",
        },
    )

    # 二进制图片：Fail-Closed AMBER
    (root / "assets").mkdir(exist_ok=True)
    (root / "assets" / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00")

    # 自动忽略目录
    (root / "node_modules" / "pkg").mkdir(parents=True, exist_ok=True)
    (root / "node_modules" / "pkg" / "index.js").write_text(
        "const phone = '13912345678';\n", encoding="utf-8"
    )
    (root / ".git").mkdir(exist_ok=True)
    (root / ".git" / "config").write_text("[core]\n", encoding="utf-8")


def _by_path(result: dict) -> dict:
    return {item["path"]: item for item in result["files"]}


class ScannerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_scanner_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.project = self.tmpdir / "project"
        _build_mixed_project(self.project)
        self.report = self.tmpdir / "reports" / "triage.html"

    def test_mixed_project_classification_and_never_read(self) -> None:
        original = doc_parser.extract_document
        called: list = []

        def spy(path, *args, **kwargs):
            called.append(Path(path).as_posix())
            return original(path, *args, **kwargs)

        xss_owner = '<img src=x onerror=alert(1)>'
        with mock.patch("clearlink.doc_parser.extract_document", side_effect=spy):
            result = scan_project(
                self.project,
                owner_id="alice",
                owner_display_name=xss_owner,
                report_path=self.report,
            )

        files = _by_path(result)
        # .env 强红且零读正文
        env = files[".env"]
        self.assertEqual(env["zone"], "RED")
        self.assertEqual(env["status"], "never_read")
        self.assertIn("strong_red_path", env["reasons"])
        self.assertFalse(any(p.endswith("/.env") or p.endswith("/project/.env") for p in called))
        self.assertNotIn(str(self.project / ".env").replace("\\", "/"), called)

        # 忽略目录不出现
        self.assertNotIn("node_modules/pkg/index.js", files)
        self.assertNotIn(".git/config", files)

        # docx 含手机号 -> AMBER，DLP 命中 phone
        docx = files["noise/leak.docx"]
        self.assertEqual(docx["format"], "docx")
        self.assertEqual(docx["status"], "scanned")
        self.assertEqual(docx["zone"], "AMBER")
        self.assertGreaterEqual(docx["dlp"].get("phone", 0), 1)
        self.assertIn("hidden_content_leak", " ".join(docx["reasons"]))

        # xlsx 隐藏工作表 + 外部链接 -> AMBER
        xlsx = files["data/table.xlsx"]
        self.assertEqual(xlsx["format"], "xlsx")
        self.assertEqual(xlsx["zone"], "AMBER")
        risky_kinds = {item["kind"] for item in xlsx["hidden_risks"]}
        self.assertIn("hidden_sheets", risky_kinds)
        self.assertIn("external_links", risky_kinds)

        # README 纯净 -> GREEN；普通纯净文本 -> GREEN
        self.assertEqual(files["README.md"]["zone"], "GREEN")
        self.assertEqual(files["docs/notes.txt"]["zone"], "GREEN")
        # 高敏关键词文件名 -> AMBER
        self.assertEqual(files["docs/合同草案.md"]["zone"], "AMBER")
        # 示例环境文件不按强红处理
        self.assertNotEqual(files[".env.example"]["status"], "never_read")
        # 二进制 png -> unsupported AMBER
        self.assertEqual(files["assets/logo.png"]["zone"], "AMBER")
        self.assertEqual(files["assets/logo.png"]["status"], "unsupported")

        counts = result["counts"]
        self.assertEqual(counts["total"], len(result["files"]))
        self.assertEqual(counts["GREEN"] + counts["AMBER"] + counts["RED"], counts["total"])
        self.assertGreaterEqual(counts["RED"], 1)
        self.assertGreaterEqual(result["hidden_risk_files"], 2)
        self.assertIn("phone", result["dlp_type_counts"])
        self.assertGreaterEqual(result["format_counts"].get("docx", 0), 1)

        # 返回结构 JSON 不包含真实敏感原文
        serialized = json.dumps(result, ensure_ascii=False)
        self.assertNotIn(PHONE, serialized)
        self.assertNotIn(FAKE_KEY, serialized)
        self.assertNotIn("abcdefghijklmnop", serialized)

        # HTML 报告合法、含概览与引导，且不含明文敏感值；动态文本已转义
        html_text = self.report.read_text(encoding="utf-8")
        self.assertIn("<!DOCTYPE html>", html_text)
        self.assertIn("ClearLink 项目三色体检报告", html_text)
        self.assertIn("GREEN", html_text)
        self.assertIn("AMBER", html_text)
        self.assertIn("RED", html_text)
        self.assertIn("clearlink up", html_text)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html_text)
        self.assertNotIn("<img src=x", html_text)
        self.assertNotIn(PHONE, html_text)
        self.assertNotIn(FAKE_KEY, html_text)
        self.assertNotIn("abcdefghijklmnop", html_text)

    def test_write_config_generates_loadable_zones_and_wiki_drafts(self) -> None:
        result = scan_project(
            self.project,
            owner_id="alice",
            owner_display_name="Alice",
            write_config=True,
        )
        self.assertTrue(result["config"]["written"])
        zones_path = self.project / ".clearlink" / "zones.yaml"
        self.assertTrue(zones_path.is_file())
        self.assertIn("version: 1", zones_path.read_text(encoding="utf-8"))

        # 真实调用 zones.load_zones(..., dry_run=True) 必须零错误解析
        db_path = self.tmpdir / "db" / "clearlink.db"
        summary = zones.load_zones(self.project, db_path, dry_run=True)
        self.assertTrue(summary["dry_run"])
        self.assertGreaterEqual(summary["counts"]["total"], 1)
        self.assertFalse(db_path.exists())

        # 黄色区已扫描文本生成了脱敏 Wiki 草稿
        self.assertTrue(result["wiki_drafts"])
        wiki_dir = self.project / ".clearlink" / "wiki"
        self.assertTrue(wiki_dir.is_dir())
        self.assertGreaterEqual(result["wiki_draft_count"], 1)
        for rel in result["wiki_drafts"]:
            wiki_file = self.project / rel
            self.assertTrue(wiki_file.is_file(), rel)
            raw = wiki_file.read_text(encoding="utf-8")
            self.assertNotIn(PHONE, raw)
            payload = json.loads(raw)
            normalized = wiki.normalize_wiki_payload(payload)
            wiki.ensure_wiki_safe(normalized)

        # 已存在 zones.yaml 时默认不覆盖
        marker = "# custom-marker\n" + zones_path.read_text(encoding="utf-8")
        zones_path.write_text(marker, encoding="utf-8")
        result2 = scan_project(
            self.project,
            owner_id="alice",
            owner_display_name="Alice",
            write_config=True,
        )
        self.assertFalse(result2["config"]["written"])
        self.assertTrue(result2["config"]["skipped_existing"])
        self.assertIn("custom-marker", zones_path.read_text(encoding="utf-8"))

        # overwrite_config=True 时覆盖并仍可被 load_zones 解析
        result3 = scan_project(
            self.project,
            owner_id="alice",
            owner_display_name="Alice",
            write_config=True,
            overwrite_config=True,
        )
        self.assertTrue(result3["config"]["written"])
        self.assertNotIn("custom-marker", zones_path.read_text(encoding="utf-8"))
        summary_again = zones.load_zones(self.project, db_path, dry_run=True)
        self.assertTrue(summary_again["dry_run"])

    def test_write_config_points_match_scanner_zones(self) -> None:
        result = scan_project(
            self.project,
            owner_id="alice",
            owner_display_name="Alice",
            write_config=True,
        )
        config = zones.normalize_config(
            zones.load_config(self.project / ".clearlink" / "zones.yaml")
        )
        files = _by_path(result)
        for rel in (".env", "README.md", "docs/notes.txt", "docs/合同草案.md", ".env.example"):
            resolved = zones.resolve_zone(rel, config)
            self.assertEqual(resolved["zone"], files[rel]["zone"], rel)

    def test_missing_project_raises(self) -> None:
        with self.assertRaises(ValueError):
            scan_project(self.tmpdir / "does-not-exist")

    def test_hidden_content_excluded_from_wiki_and_report_detects_without_leaking(self) -> None:
        project = self.tmpdir / "hidden_project"
        docs = project / "docs"
        docs.mkdir(parents=True)

        hidden_value = "隐藏项目 内部预留"
        very_hidden_value = "极密隐藏内容"
        comment_key = "sk-live-abcdefghijklmnop123456"
        comment_text = f"批注内嵌合成密钥 {comment_key}"
        all_hidden_value = "全隐藏项目内容"

        # 含 hidden + veryHidden 工作表的真实 xlsx：隐藏文本含手机号，需被 DLP 扫到但绝不进 Wiki
        workbook_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            "<sheets>"
            '<sheet name="Visible" sheetId="1" r:id="rId1" state="visible"/>'
            '<sheet name="HiddenOne" sheetId="2" r:id="rId2" state="hidden"/>'
            '<sheet name="VeryHiddenOne" sheetId="3" r:id="rId3" state="veryHidden"/>'
            "</sheets></workbook>"
        )
        rels_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
            '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet3.xml"/>'
            "</Relationships>"
        )
        shared_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="4" uniqueCount="4">'
            "<si><t>常规统计表</t></si>"
            f"<si><t>{hidden_value} 联系手机 {PHONE}</t></si>"
            f"<si><t>{very_hidden_value}</t></si>"
            "</sst>"
        )

        def _sheet(idx: int) -> str:
            return (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                f'<row r="1"><c r="A1" t="s"><v>{idx}</v></c></row>'
                "</sheetData></worksheet>"
            )

        _make_zip(
            docs / "hidden.xlsx",
            {
                "xl/workbook.xml": workbook_xml,
                "xl/_rels/workbook.xml.rels": rels_xml,
                "xl/sharedStrings.xml": shared_xml,
                "xl/worksheets/sheet1.xml": _sheet(0),
                "xl/worksheets/sheet2.xml": _sheet(1),
                "xl/worksheets/sheet3.xml": _sheet(2),
            },
        )

        # 含批注（合成密钥）的 docx：批注文本必须进入隐藏文本供 DLP 扫红，不能出现在 Wiki/报告
        _make_zip(
            docs / "commented.docx",
            {
                "word/document.xml": (
                    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                    "<w:body><w:p><w:r><w:t>对外可公开的项目周报正文</w:t></w:r></w:p>"
                    '<w:p><w:ins w:id="1" w:author="Alice"><w:r><w:t>修订隐藏内容</w:t></w:r></w:ins></w:p>'
                    "</w:body></w:document>"
                ),
                "word/comments.xml": (
                    '<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                    f'<w:comment w:id="0" w:author="Reviewer"><w:p><w:r><w:t>{comment_text}</w:t></w:r></w:p></w:comment>'
                    "</w:comments>"
                ),
            },
        )

        # 全隐藏工作表 xlsx：可见正文为空，Wiki 必须生成安全占位摘要
        _make_zip(
            docs / "all_hidden.xlsx",
            {
                "xl/workbook.xml": (
                    '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                    'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
                    '<sheet name="HiddenOnly" sheetId="1" r:id="rId1" state="hidden"/>'
                    "</sheets></workbook>"
                ),
                "xl/_rels/workbook.xml.rels": (
                    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
                    "</Relationships>"
                ),
                "xl/worksheets/sheet1.xml": (
                    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                    f'<row r="1"><c r="A1" t="inlineStr"><is><t>{all_hidden_value}</t></is></c></row>'
                    "</sheetData></worksheet>"
                ),
            },
        )

        report = self.tmpdir / "reports" / "hidden.html"
        result = scan_project(
            project,
            owner_id="alice",
            owner_display_name="Alice",
            write_config=True,
            report_path=report,
        )
        files = _by_path(result)

        hidden_xlsx = files["docs/hidden.xlsx"]
        self.assertEqual(hidden_xlsx["zone"], "AMBER")
        self.assertGreaterEqual(hidden_xlsx["dlp"].get("phone", 0), 1)
        xlsx_risks = {item["kind"]: item["count"] for item in hidden_xlsx["hidden_risks"]}
        self.assertEqual(xlsx_risks.get("hidden_sheets"), 2)

        commented = files["docs/commented.docx"]
        self.assertEqual(commented["zone"], "RED")
        self.assertGreaterEqual(commented["dlp"].get("api_key", 0), 1)
        docx_risks = {item["kind"]: item["count"] for item in commented["hidden_risks"]}
        self.assertGreaterEqual(docx_risks.get("comments", 0), 1)
        self.assertGreaterEqual(docx_risks.get("revisions", 0), 1)

        all_hidden = files["docs/all_hidden.xlsx"]
        self.assertEqual(all_hidden["zone"], "AMBER")
        all_hidden_risks = {item["kind"]: item["count"] for item in all_hidden["hidden_risks"]}
        self.assertGreaterEqual(all_hidden_risks.get("hidden_sheets", 0), 1)

        # Wiki 草稿严格仅用可见正文：隐藏工作表文字、批注、修订均不得出现
        forbidden_wiki_fragments = (
            hidden_value,
            very_hidden_value,
            all_hidden_value,
            "修订隐藏内容",
            "批注内嵌",
            comment_key,
            PHONE,
        )
        wiki_dir = project / ".clearlink" / "wiki"
        wiki_files = sorted(wiki_dir.glob("*.wiki.json"))
        self.assertTrue(wiki_files)
        for wiki_file in wiki_files:
            raw = wiki_file.read_text(encoding="utf-8")
            for fragment in forbidden_wiki_fragments:
                self.assertNotIn(fragment, raw, f"{wiki_file.name} 泄露: {fragment}")
            payload = json.loads(raw)
            wiki.ensure_wiki_safe(wiki.normalize_wiki_payload(payload))

        hidden_wiki = project / hidden_xlsx["wiki_draft"]
        hidden_payload = json.loads(hidden_wiki.read_text(encoding="utf-8"))
        self.assertIn("常规统计表", hidden_payload["abstract"])
        self.assertNotIn(hidden_value, hidden_payload["abstract"])
        for highlight in hidden_payload.get("highlights", []):
            self.assertNotIn(hidden_value, highlight)

        placeholder_wiki = project / all_hidden["wiki_draft"]
        placeholder_payload = json.loads(placeholder_wiki.read_text(encoding="utf-8"))
        self.assertIn("仅检测到隐藏内容", placeholder_payload["abstract"])
        self.assertIn("请机主人工核对", placeholder_payload["abstract"])
        self.assertNotIn(all_hidden_value, placeholder_payload["abstract"])
        self.assertNotIn(all_hidden_value, " ".join(placeholder_payload.get("highlights", [])))
        # 渲染阶段保持隐藏风险标记
        self.assertIn("hidden_content_leak", " ".join(all_hidden["reasons"]))

        # 报告检出风险但不泄密
        report_text = report.read_text(encoding="utf-8")
        self.assertIn("hidden.xlsx", report_text)
        self.assertIn("commented.docx", report_text)
        self.assertIn("hidden_sheets", result["hidden_risk_counts"])
        self.assertIn("comments", result["hidden_risk_counts"])
        self.assertIn("api_key", report_text)
        for fragment in (
            hidden_value,
            very_hidden_value,
            all_hidden_value,
            comment_text,
            comment_key,
            PHONE,
        ):
            self.assertNotIn(fragment, report_text)
            self.assertNotIn(fragment, json.dumps(result, ensure_ascii=False))

    def test_untrusted_xlsx_mapping_and_docx_move_revisions_never_enter_wiki(self) -> None:
        project = self.tmpdir / "untrusted_project"
        docs = project / "docs"
        docs.mkdir(parents=True)

        xlsx_hidden = "未映射隐藏表格内容"
        xlsx_phone = "13800138000"
        move_from_text = "迁出修订隐藏内容 内部备注"
        move_to_text = "迁入修订隐藏内容 内部备注"
        del_text = "孤立删除隐藏文本"
        move_phone = "13600136000"

        # 缺失 workbook.xml.rels 的 xlsx：即使 workbook 声明 visible，也无法确认映射，Fail-Closed 归入隐藏
        _make_zip(
            docs / "unmapped.xlsx",
            {
                "xl/workbook.xml": (
                    '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                    'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
                    '<sheet name="Visible" sheetId="1" r:id="rId1" state="visible"/>'
                    "</sheets></workbook>"
                ),
                "xl/worksheets/sheet1.xml": (
                    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                    f'<row r="1"><c r="A1" t="inlineStr"><is><t>{xlsx_hidden} 联系手机 {xlsx_phone}</t></is></c></row>'
                    "</sheetData></worksheet>"
                ),
            },
        )

        # 含 moveFrom/moveTo 与孤立 delText 的 docx：修订文本全部归入隐藏，AMBER Wiki 仅保留可见正文
        _make_zip(
            docs / "moved.docx",
            {
                "word/document.xml": (
                    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                    "<w:body>"
                    "<w:p><w:r><w:t>对外可公开的修订周报正文</w:t></w:r></w:p>"
                    f'<w:p><w:moveFrom w:id="3" w:author="Alice"><w:r><w:t>{move_from_text} 联系手机 {move_phone}</w:t></w:r></w:moveFrom></w:p>'
                    f'<w:p><w:moveTo w:id="4" w:author="Bob"><w:r><w:t>{move_to_text}</w:t></w:r></w:moveTo></w:p>'
                    f"<w:p><w:r><w:delText>{del_text}</w:delText></w:r></w:p>"
                    "</w:body></w:document>"
                ),
            },
        )

        report = self.tmpdir / "reports" / "untrusted.html"
        result = scan_project(
            project,
            owner_id="alice",
            owner_display_name="Alice",
            write_config=True,
            report_path=report,
        )
        files = _by_path(result)

        unmapped = files["docs/unmapped.xlsx"]
        self.assertEqual(unmapped["zone"], "AMBER")
        self.assertGreaterEqual(unmapped["dlp"].get("phone", 0), 1)
        unmapped_risks = {item["kind"]: item["count"] for item in unmapped["hidden_risks"]}
        self.assertGreaterEqual(unmapped_risks.get("hidden_sheets", 0), 1)

        moved = files["docs/moved.docx"]
        self.assertEqual(moved["zone"], "AMBER")
        self.assertGreaterEqual(moved["dlp"].get("phone", 0), 1)
        moved_risks = {item["kind"]: item["count"] for item in moved["hidden_risks"]}
        self.assertEqual(moved_risks.get("revisions"), 2)

        forbidden_fragments = (
            xlsx_hidden,
            xlsx_phone,
            move_from_text,
            move_to_text,
            del_text,
            move_phone,
        )
        wiki_dir = project / ".clearlink" / "wiki"
        wiki_files = sorted(wiki_dir.glob("*.wiki.json"))
        self.assertTrue(wiki_files)
        for wiki_file in wiki_files:
            raw = wiki_file.read_text(encoding="utf-8")
            payload = json.loads(raw)
            payload_text = json.dumps(payload, ensure_ascii=False)
            for fragment in forbidden_fragments:
                self.assertNotIn(fragment, raw, f"{wiki_file.name} 泄露: {fragment}")
                self.assertNotIn(fragment, payload_text)

        moved_payload = json.loads((project / moved["wiki_draft"]).read_text(encoding="utf-8"))
        self.assertIn("对外可公开的修订周报正文", moved_payload["abstract"])
        self.assertNotIn(move_from_text, moved_payload["abstract"])
        self.assertNotIn(move_to_text, moved_payload["abstract"])
        self.assertNotIn(del_text, moved_payload["abstract"])

        unmapped_payload = json.loads((project / unmapped["wiki_draft"]).read_text(encoding="utf-8"))
        self.assertIn("仅检测到隐藏内容", unmapped_payload["abstract"])
        self.assertNotIn(xlsx_hidden, json.dumps(unmapped_payload, ensure_ascii=False))

        report_text = report.read_text(encoding="utf-8")
        self.assertIn("unmapped.xlsx", report_text)
        self.assertIn("moved.docx", report_text)
        for fragment in forbidden_fragments:
            self.assertNotIn(fragment, report_text)
            self.assertNotIn(fragment, json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()
