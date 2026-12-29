"""零依赖 OOXML/文本/PDF 文档解析与隐藏泄漏体检回归测试。"""

from __future__ import annotations

import _bootstrap  # noqa: F401

import builtins
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from clearlink.doc_parser import extract_document

CORE_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<cp:coreProperties '
    'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
    'xmlns:dc="http://purl.org/dc/elements/1.1/">'
    "<dc:creator>Alice Author</dc:creator>"
    "<cp:lastModifiedBy>Bob Editor</cp:lastModifiedBy>"
    "</cp:coreProperties>"
)

DOCX_DOCUMENT_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
    "<w:body>"
    "<w:p><w:r><w:t>项目周报正文第一段</w:t></w:r></w:p>"
    "<w:p><w:r><w:t>联系人手机 13800138000</w:t></w:r></w:p>"
    '<w:p><w:ins w:id="1" w:author="Alice"><w:r><w:t>新增追踪段落</w:t></w:r></w:ins></w:p>'
    '<w:p><w:del w:id="2" w:author="Bob"><w:r><w:delText>已删除旧内容</w:delText></w:r></w:del></w:p>'
    "</w:body></w:document>"
)

DOCX_COMMENTS_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
    '<w:comment w:id="0" w:author="Reviewer"><w:p><w:r><w:t>第一条批注</w:t></w:r></w:p></w:comment>'
    '<w:comment w:id="1" w:author="Reviewer"><w:p><w:r><w:t>第二条批注</w:t></w:r></w:p></w:comment>'
    "</w:comments>"
)

XLSX_SHARED_STRINGS_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="3" uniqueCount="3">'
    "<si><t>标题文本</t></si>"
    "<si><t>隐藏工作表内容</t></si>"
    "<si><t>可见单元格内容</t></si>"
    "</sst>"
)

XLSX_SHEET1_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
    '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>2</v></c></row>'
    "</sheetData></worksheet>"
)

XLSX_WORKBOOK_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
    'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
    '<sheet name="Visible" sheetId="1" r:id="rId1" state="visible"/>'
    '<sheet name="HiddenOne" sheetId="2" r:id="rId2" state="hidden"/>'
    '<sheet name="VeryHiddenOne" sheetId="3" r:id="rId3" state="veryHidden"/>'
    "</sheets></workbook>"
)

XLSX_WORKBOOK_RELS_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
    '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
    '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet3.xml"/>'
    "</Relationships>"
)

XLSX_COMMENTS_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
    "<authors><author>Reviewer</author></authors><commentList>"
    '<comment ref="A1"><text><t>表格批注内容</t></text></comment>'
    "</commentList></comments>"
)

PPTX_SLIDE1_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
    'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
    "<p:cSld><p:spTree><p:sp><p:txBody>"
    "<a:p><a:r><a:t>季度汇报幻灯片正文</a:t></a:r></a:p>"
    "<a:p><a:r><a:t>第二段要点</a:t></a:r></a:p>"
    "</p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
)

PPTX_NOTES1_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
    'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
    "<p:cSld><p:spTree><p:sp><p:txBody>"
    "<a:p><a:r><a:t>演讲者备注：联系人手机 13912345678</a:t></a:r></a:p>"
    "</p:txBody></p:sp></p:spTree></p:cSld></p:notes>"
)

PPTX_COMMENT1_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<p:cmLst xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
    '<p:cm><p:text>幻灯片批注</p:text></p:cm>'
    "</p:cmLst>"
)


def _make_zip(path: Path, parts: dict) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in parts.items():
            if isinstance(content, str):
                content = content.encode("utf-8")
            zf.writestr(name, content)
    return path


def _risks_by_kind(result: dict) -> dict:
    return {item["kind"]: item["count"] for item in result["hidden_risks"]}


class DocParserTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_doc_parser_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)

    def test_docx_text_comments_revisions_author(self) -> None:
        path = _make_zip(
            self.tmpdir / "report.docx",
            {
                "word/document.xml": DOCX_DOCUMENT_XML,
                "word/comments.xml": DOCX_COMMENTS_XML,
                "docProps/core.xml": CORE_XML,
            },
        )
        result = extract_document(path)
        self.assertEqual(result["format"], "docx")
        self.assertEqual(result["status"], "scanned")
        self.assertEqual(result["encoding"], "ooxml")
        self.assertIn("项目周报正文第一段", result["text"])
        self.assertIn("联系人手机 13800138000", result["text"])
        self.assertEqual(result["text"], result["visible_text"])
        # 修订与批注文本不得混入可见正文，必须归入隐藏文本集合
        self.assertNotIn("新增追踪段落", result["visible_text"])
        self.assertNotIn("已删除旧内容", result["visible_text"])
        self.assertNotIn("第一条批注", result["visible_text"])
        self.assertIn("新增追踪段落", result["hidden_text"])
        self.assertIn("已删除旧内容", result["hidden_text"])
        self.assertIn("第一条批注", result["hidden_text"])
        self.assertIn("第二条批注", result["hidden_text"])
        risks = _risks_by_kind(result)
        self.assertEqual(risks.get("comments"), 2)
        self.assertEqual(risks.get("revisions"), 2)
        self.assertEqual(risks.get("author_metadata"), 2)
        self.assertEqual(result["metadata"].get("author"), "Alice Author")
        self.assertEqual(result["metadata"].get("last_modified_by"), "Bob Editor")

    def test_xlsx_shared_strings_hidden_sheet_external_links(self) -> None:
        path = _make_zip(
            self.tmpdir / "data.xlsx",
            {
                "xl/sharedStrings.xml": XLSX_SHARED_STRINGS_XML,
                "xl/worksheets/sheet1.xml": XLSX_SHEET1_XML,
                "xl/workbook.xml": XLSX_WORKBOOK_XML,
                "xl/_rels/workbook.xml.rels": XLSX_WORKBOOK_RELS_XML,
                "xl/externalLinks/externalLink1.xml": "<externalLink/>",
                "xl/comments1.xml": XLSX_COMMENTS_XML,
                "docProps/core.xml": CORE_XML,
            },
        )
        result = extract_document(path)
        self.assertEqual(result["format"], "xlsx")
        self.assertEqual(result["status"], "scanned")
        self.assertIn("标题文本", result["text"])
        self.assertIn("可见单元格内容", result["text"])
        self.assertIn("表格批注内容", result["hidden_text"])
        self.assertNotIn("表格批注内容", result["visible_text"])
        self.assertNotIn("隐藏工作表内容", result["text"])
        risks = _risks_by_kind(result)
        self.assertEqual(risks.get("hidden_sheets"), 2)
        self.assertEqual(risks.get("external_links"), 1)
        self.assertEqual(risks.get("comments"), 1)
        self.assertEqual(risks.get("author_metadata"), 2)

    def test_xlsx_hidden_and_very_hidden_sheet_text_isolated_from_visible(self) -> None:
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
            '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="3" uniqueCount="3">'
            "<si><t>常规统计表</t></si>"
            "<si><t>隐藏项目 内部预留</t></si>"
            "<si><t>极密隐藏内容</t></si>"
            "</sst>"
        )

        def _sheet(idx: int) -> str:
            return (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                f'<row r="1"><c r="A1" t="s"><v>{idx}</v></c></row>'
                "</sheetData></worksheet>"
            )

        path = _make_zip(
            self.tmpdir / "hidden.xlsx",
            {
                "xl/workbook.xml": workbook_xml,
                "xl/_rels/workbook.xml.rels": rels_xml,
                "xl/sharedStrings.xml": shared_xml,
                "xl/worksheets/sheet1.xml": _sheet(0),
                "xl/worksheets/sheet2.xml": _sheet(1),
                "xl/worksheets/sheet3.xml": _sheet(2),
            },
        )
        result = extract_document(path)
        self.assertEqual(result["status"], "scanned")
        self.assertIn("常规统计表", result["visible_text"])
        self.assertNotIn("隐藏项目 内部预留", result["visible_text"])
        self.assertNotIn("极密隐藏内容", result["visible_text"])
        self.assertNotIn("隐藏项目 内部预留", result["text"])
        self.assertIn("隐藏项目 内部预留", result["hidden_text"])
        self.assertIn("极密隐藏内容", result["hidden_text"])
        risks = _risks_by_kind(result)
        self.assertEqual(risks.get("hidden_sheets"), 2)

    def test_xlsx_untrusted_sheet_mapping_fail_closed(self) -> None:
        def _sheet_xml(text: str) -> str:
            return (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                f'<row r="1"><c r="A1" t="inlineStr"><is><t>{text}</t></is></c></row>'
                "</sheetData></worksheet>"
            )

        workbook_visible_rid1 = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
            '<sheet name="Visible" sheetId="1" r:id="rId1" state="visible"/>'
            "</sheets></workbook>"
        )
        rels_sheet1 = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            "</Relationships>"
        )

        scenarios = {
            "missing_rels": {
                "parts": {
                    "xl/workbook.xml": workbook_visible_rid1,
                    "xl/worksheets/sheet1.xml": _sheet_xml("缺失关系隐藏表内容"),
                },
                "hidden_fragment": "缺失关系隐藏表内容",
                "min_hidden_sheets": 1,
            },
            "abnormal_r_id": {
                "parts": {
                    "xl/workbook.xml": workbook_visible_rid1,
                    "xl/_rels/workbook.xml.rels": (
                        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                        '<Relationship Id="rIdOther" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
                        "</Relationships>"
                    ),
                    "xl/worksheets/sheet1.xml": _sheet_xml("异常关系ID隐藏表内容"),
                },
                "hidden_fragment": "异常关系ID隐藏表内容",
                "min_hidden_sheets": 1,
            },
            "target_mismatch": {
                "parts": {
                    "xl/workbook.xml": workbook_visible_rid1,
                    "xl/_rels/workbook.xml.rels": (
                        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/other.xml"/>'
                        "</Relationships>"
                    ),
                    "xl/worksheets/sheet1.xml": _sheet_xml("目标不匹配隐藏表内容"),
                },
                "hidden_fragment": "目标不匹配隐藏表内容",
                "min_hidden_sheets": 1,
            },
            "duplicate_rel_id": {
                "parts": {
                    "xl/workbook.xml": (
                        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
                        '<sheet name="Visible" sheetId="1" r:id="rId1" state="visible"/>'
                        "</sheets></workbook>"
                    ),
                    "xl/_rels/workbook.xml.rels": (
                        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
                        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
                        "</Relationships>"
                    ),
                    "xl/worksheets/sheet1.xml": _sheet_xml("重复关系隐藏表内容一"),
                    "xl/worksheets/sheet2.xml": _sheet_xml("重复关系隐藏表内容二"),
                },
                "hidden_fragment": "重复关系隐藏表内容",
                "min_hidden_sheets": 2,
            },
        }

        for name, scenario in scenarios.items():
            with self.subTest(scenario=name):
                path = _make_zip(self.tmpdir / f"untrusted_{name}.xlsx", scenario["parts"])
                result = extract_document(path)
                self.assertEqual(result["status"], "scanned")
                self.assertEqual(result["visible_text"], "")
                self.assertEqual(result["text"], "")
                self.assertIn(scenario["hidden_fragment"], result["hidden_text"])
                self.assertNotIn(scenario["hidden_fragment"], result["visible_text"])
                risks = _risks_by_kind(result)
                self.assertGreaterEqual(risks.get("hidden_sheets", 0), scenario["min_hidden_sheets"])

    def test_xlsx_rels_normalization_and_case_insensitive_mapping(self) -> None:
        workbook = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
            '<sheet name="Visible" sheetId="1" r:ID="rid1" state="visible"/>'
            "</sheets></workbook>"
        )
        rels = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<relationship id="RID1" type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" target="/xl/Worksheets/./Sheet1.XML"/>'
            "</Relationships>"
        )
        sheet = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            '<row r="1"><c r="A1" t="inlineStr"><is><t>规范化可见内容</t></is></c></row>'
            "</sheetData></worksheet>"
        )
        path = _make_zip(
            self.tmpdir / "normalized.xlsx",
            {
                "xl/workbook.xml": workbook,
                "xl/_rels/workbook.xml.rels": rels,
                "xl/worksheets/sheet1.xml": sheet,
            },
        )
        result = extract_document(path)
        self.assertEqual(result["status"], "scanned")
        self.assertIn("规范化可见内容", result["visible_text"])
        self.assertEqual(result["text"], result["visible_text"])
        self.assertEqual(result["hidden_text"], "")
        risks = _risks_by_kind(result)
        self.assertNotIn("hidden_sheets", risks)

    def test_xlsx_workbook_sheets_ignores_extlst_fake_sheet_nodes(self) -> None:
        workbook = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            "<sheets>"
            '<sheet name="Real" sheetId="1" r:id="rId1" state="visible"/>'
            "</sheets>"
            "<extLst><ext uri=\"{fake}\">"
            '<sheet name="FakeExt" sheetId="2" r:id="rId2" state="hidden"/>'
            "</ext></extLst></workbook>"
        )
        rels = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
            "</Relationships>"
        )

        def _sheet(text: str) -> str:
            return (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                f'<row r="1"><c r="A1" t="inlineStr"><is><t>{text}</t></is></c></row>'
                "</sheetData></worksheet>"
            )

        path = _make_zip(
            self.tmpdir / "extlst.xlsx",
            {
                "xl/workbook.xml": workbook,
                "xl/_rels/workbook.xml.rels": rels,
                "xl/worksheets/sheet1.xml": _sheet("真实可见表内容"),
                "xl/worksheets/sheet2.xml": _sheet("扩展区伪表内容"),
            },
        )
        result = extract_document(path)
        self.assertIn("真实可见表内容", result["visible_text"])
        self.assertNotIn("扩展区伪表内容", result["visible_text"])
        self.assertIn("扩展区伪表内容", result["hidden_text"])
        risks = _risks_by_kind(result)
        self.assertEqual(risks.get("hidden_sheets"), 1)

    def test_docx_move_revisions_and_deltext_always_hidden(self) -> None:
        document_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body>"
            "<w:p><w:r><w:t>对外可见周报正文</w:t></w:r></w:p>"
            '<w:p><w:moveFrom w:id="3" w:author="Alice"><w:r><w:t>迁出修订隐藏内容 联系手机 13600136000</w:t></w:r></w:moveFrom></w:p>'
            '<w:p><w:moveTo w:id="4" w:author="Bob"><w:r><w:t>迁入修订隐藏内容 内部备注</w:t></w:r></w:moveTo></w:p>'
            "<w:p><w:r><w:delText>孤立删除隐藏文本</w:delText></w:r></w:p>"
            "</w:body></w:document>"
        )
        path = _make_zip(
            self.tmpdir / "move_revisions.docx",
            {"word/document.xml": document_xml},
        )
        result = extract_document(path)
        self.assertEqual(result["status"], "scanned")
        self.assertIn("对外可见周报正文", result["visible_text"])
        self.assertEqual(result["text"], result["visible_text"])
        hidden_fragments = ("迁出修订隐藏内容", "迁入修订隐藏内容", "孤立删除隐藏文本")
        for fragment in hidden_fragments:
            self.assertNotIn(fragment, result["visible_text"])
            self.assertIn(fragment, result["hidden_text"])
        self.assertIn("13600136000", result["hidden_text"])
        self.assertNotIn("13600136000", result["visible_text"])
        risks = _risks_by_kind(result)
        self.assertEqual(risks.get("revisions"), 2)

    def test_pptx_slide_notes_comments(self) -> None:
        path = _make_zip(
            self.tmpdir / "deck.pptx",
            {
                "ppt/slides/slide1.xml": PPTX_SLIDE1_XML,
                "ppt/notesSlides/notesSlide1.xml": PPTX_NOTES1_XML,
                "ppt/comments/comment1.xml": PPTX_COMMENT1_XML,
                "docProps/core.xml": CORE_XML,
            },
        )
        result = extract_document(path)
        self.assertEqual(result["format"], "pptx")
        self.assertEqual(result["status"], "scanned")
        self.assertIn("季度汇报幻灯片正文", result["text"])
        self.assertEqual(result["text"], result["visible_text"])
        # 演讲者备注与批注必须归入隐藏文本以便 DLP 扫描，不得混入对外可见正文
        self.assertNotIn("13912345678", result["text"])
        self.assertIn("13912345678", result["hidden_text"])
        self.assertIn("幻灯片批注", result["hidden_text"])
        risks = _risks_by_kind(result)
        self.assertEqual(risks.get("speaker_notes"), 1)
        self.assertEqual(risks.get("comments"), 1)
        self.assertEqual(risks.get("author_metadata"), 2)

    def test_gb18030_text(self) -> None:
        path = self.tmpdir / "legacy.txt"
        path.write_bytes("中文编码测试：蔚蓝海洋数据\n".encode("gb18030"))
        result = extract_document(path)
        self.assertEqual(result["format"], "text")
        self.assertEqual(result["status"], "scanned")
        self.assertEqual(result["encoding"], "gb18030")
        self.assertIn("蔚蓝海洋数据", result["text"])

    def test_utf8_bom_text_and_nul_binary(self) -> None:
        utf8 = self.tmpdir / "note.md"
        utf8.write_bytes("\ufeff# 标题\n正文".encode("utf-8"))
        result = extract_document(utf8)
        self.assertEqual(result["status"], "scanned")
        self.assertEqual(result["encoding"], "utf-8")
        self.assertIn("# 标题", result["text"])

        nul = self.tmpdir / "fake.txt"
        nul.write_bytes(b"abc\x00def")
        result = extract_document(nul)
        self.assertEqual(result["status"], "unsupported")

    def test_oversize_file(self) -> None:
        path = self.tmpdir / "big.txt"
        path.write_text("A" * 500, encoding="utf-8")
        result = extract_document(path, max_bytes=100)
        self.assertEqual(result["status"], "oversize")
        self.assertEqual(result["text"], "")

        docx = _make_zip(
            self.tmpdir / "big.docx",
            {"word/document.xml": DOCX_DOCUMENT_XML},
        )
        result = extract_document(docx, max_bytes=10)
        self.assertEqual(result["status"], "oversize")

    def test_zip_bomb_expansion_blocked(self) -> None:
        # 高压缩比的巨大 XML 成员，解压后远超 max_xml_bytes
        bomb_xml = "<w:document>" + ("A" * 200000) + "</w:document>"
        path = _make_zip(
            self.tmpdir / "bomb.docx",
            {"word/document.xml": bomb_xml},
        )
        self.assertLess(path.stat().st_size, 50000)
        result = extract_document(path, max_xml_bytes=1024)
        self.assertEqual(result["status"], "oversize")
        self.assertEqual(result["text"], "")
        self.assertIn("ZIP", result["warning"])

    def test_malicious_doctype_entity_rejected(self) -> None:
        evil_xml = (
            '<?xml version="1.0"?>'
            '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body><w:p><w:r><w:t>&xxe;</w:t></w:r></w:p></w:body></w:document>"
        )
        path = _make_zip(
            self.tmpdir / "evil.docx",
            {"word/document.xml": evil_xml},
        )
        result = extract_document(path)
        self.assertEqual(result["status"], "scanned")
        self.assertEqual(result["text"], "")
        self.assertIn("DOCTYPE", result["warning"])
        risks = _risks_by_kind(result)
        self.assertGreaterEqual(risks.get("unsafe_xml", 0), 1)

    def test_pdf_without_pypdf_degrades_to_metadata_only(self) -> None:
        pdf_path = self.tmpdir / "sample.pdf"
        pdf_path.write_bytes(b"%PDF-1.4\n% minimal placeholder\n")
        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            if name in ("pypdf", "PyPDF2") or name.startswith(("pypdf.", "PyPDF2.")):
                raise ImportError("simulated missing pypdf")
            return real_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", side_effect=fake_import):
            result = extract_document(pdf_path)
        self.assertEqual(result["format"], "pdf")
        self.assertEqual(result["status"], "metadata_only")
        self.assertEqual(result["encoding"], "pdf")
        self.assertIn("pypdf", result["warning"])

    def test_binary_and_error_paths(self) -> None:
        png = self.tmpdir / "logo.png"
        png.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
        result = extract_document(png)
        self.assertEqual(result["format"], "binary")
        self.assertEqual(result["status"], "unsupported")
        self.assertEqual(result["text"], "")

        missing = self.tmpdir / "missing.docx"
        result = extract_document(missing)
        self.assertEqual(result["status"], "error")

        result = extract_document(self.tmpdir)
        self.assertEqual(result["status"], "error")

        broken = self.tmpdir / "broken.xlsx"
        broken.write_bytes(b"not a zip file")
        result = extract_document(broken)
        self.assertEqual(result["status"], "error")


if __name__ == "__main__":
    unittest.main()
