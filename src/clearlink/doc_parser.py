"""零第三方依赖的办公文档正文抽取与隐藏泄漏体检。

安全底线：
- OOXML 压缩包按累计解压字节数严格限制，超限立即中止并标记 ``oversize``，防 ZIP 炸弹；
- XML 解析仅使用标准库 ``xml.etree.ElementTree``，出现 ``<!DOCTYPE`` / ``<!ENTITY`` 声明直接拒绝；
- 拒绝符号链接/Windows 重解析点与不可读路径，所有异常收敛为 ``status="error"`` 而不向外抛出；
- 返回的 ``text`` 仅用于内存中的 DLP/草稿生成，绝不落盘、打印或写入日志。

支持格式：纯文本类（UTF-8 / GB18030）、DOCX、XLSX、PPTX、PDF（可选 pypdf 降级）、
其他二进制（仅纳管元数据，不读取正文）。
"""

from __future__ import annotations

import os
import posixpath
import re
import stat
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# 纯文本类扩展名（小写，不含点）
TEXT_EXTENSIONS = {
    "md", "markdown", "txt", "py", "js", "jsx", "ts", "tsx", "json",
    "yaml", "yml", "toml", "csv", "tsv", "ini", "cfg", "conf",
    "sql", "html", "htm", "xml", "sh", "ps1", "bat", "cmd",
    "css", "scss", "java", "c", "h", "cpp", "hpp", "go", "rs",
    "rb", "php", "vue", "svg",
}
# 无扩展名但通常为纯文本的常见文件名（小写）
TEXT_BASENAMES = {
    "license", "licence", "readme", "makefile", "dockerfile",
    "changelog", "authors", "notice", "copying", ".gitignore",
    ".dockerignore", ".editorconfig",
}
OOXML_EXTENSIONS = {"docx": "docx", "xlsx": "xlsx", "pptx": "pptx"}
PDF_EXTENSIONS = {"pdf"}
BINARY_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "bmp", "webp", "ico", "tif", "tiff",
    "zip", "gz", "tar", "rar", "7z", "bz2", "xz",
    "exe", "dll", "so", "dylib", "bin", "class", "jar", "o", "a",
    "mp3", "mp4", "avi", "mov", "mkv", "wav", "flac",
    "woff", "woff2", "ttf", "otf", "eot", "psd", "pdf",
}
# 允许的“其他未知扩展名”一律按二进制不读正文，Fail-Closed

_W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_A_NS = "{http://schemas.openxmlformats.org/drawingml/2006/main}"
_S_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_CP_NS = "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}"
_DC_NS = "{http://purl.org/dc/elements/1.1/}"

_DANGEROUS_XML_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)

# Word 修订元素集合：其内部文本一律归入隐藏文本并计入 revisions 风险
_W_REVISION_TAGS = frozenset(
    {
        _W_NS + "ins",
        _W_NS + "del",
        _W_NS + "moveFrom",
        _W_NS + "moveTo",
    }
)

_SHEET_XML_RE = re.compile(r"^xl/worksheets/sheet[^/]*\.xml$", re.IGNORECASE)
_XLSX_COMMENTS_RE = re.compile(r"^xl/(?:worksheets/)?comments[^/]*\.xml$")
_PPT_SLIDE_RE = re.compile(r"^ppt/slides/slide(\d+)\.xml$")
_PPT_NOTES_RE = re.compile(r"^ppt/notesSlides/notesSlide(\d+)\.xml$")
_PPT_COMMENTS_RE = re.compile(r"^ppt/comments/.*\.xml$")

_CHUNK_SIZE = 64 * 1024


class _ZipBudgetExceeded(Exception):
    """解压累计字节数超过上限（内部使用）。"""


def _base_result(path: Path, fmt: str, status: str, encoding: str, size: int) -> Dict[str, Any]:
    return {
        "path": str(path),
        "format": fmt,
        "status": status,
        "encoding": encoding,
        "size": int(size),
        "text": "",
        "visible_text": "",
        "hidden_text": "",
        "hidden_risks": [],
        "metadata": {},
        "warning": "",
    }


def _is_reparse_or_symlink(path: Path) -> bool:
    """判断路径是否为符号链接、Windows junction 或其他重解析点。"""
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    if attrs & reparse_flag:
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if isjunction is not None:
        try:
            if isjunction(str(path)):
                return True
        except (OSError, ValueError):
            pass
    return False


def _detect_format(path: Path) -> str:
    """按扩展名推断格式族（不读取文件内容）。"""
    suffix = path.suffix.lower().lstrip(".")
    if suffix in OOXML_EXTENSIONS:
        return OOXML_EXTENSIONS[suffix]
    if suffix in PDF_EXTENSIONS:
        return "pdf"
    if suffix in TEXT_EXTENSIONS:
        return "text"
    if not suffix and path.name.lower() in TEXT_BASENAMES:
        return "text"
    return "binary"


def _add_risk(risks: List[Dict[str, Any]], kind: str, label: str, count: int) -> None:
    if count > 0:
        risks.append({"kind": kind, "label": label, "count": int(count)})


# ---------------------------------------------------------------- 安全 XML / ZIP


class _ZipReader:
    """按累计解压预算读取 OOXML 成员，防止 ZIP 炸弹。"""

    def __init__(self, zf: zipfile.ZipFile, max_xml_bytes: int) -> None:
        self.zf = zf
        self.max_xml_bytes = max(1, int(max_xml_bytes))
        self.total_read = 0
        # 先检查声明解压总大小，拦截明显膨胀的恶意包
        declared = 0
        for info in zf.infolist():
            if info.is_dir():
                continue
            declared += max(0, int(info.file_size or 0))
            if declared > self.max_xml_bytes:
                raise _ZipBudgetExceeded()

    def names(self) -> List[str]:
        return [info.filename for info in self.zf.infolist() if not info.is_dir()]

    def read(self, name: str) -> bytes:
        try:
            info = self.zf.getinfo(name)
        except KeyError:
            return b""
        if info.is_dir():
            return b""
        remaining = self.max_xml_bytes - self.total_read
        if remaining <= 0:
            raise _ZipBudgetExceeded()
        chunks: List[bytes] = []
        with self.zf.open(info, "r") as fp:
            while True:
                # 多读 1 字节用于检测是否超限，避免无限读取
                chunk = fp.read(min(_CHUNK_SIZE, remaining + 1))
                if not chunk:
                    break
                if len(chunk) > remaining:
                    raise _ZipBudgetExceeded()
                remaining -= len(chunk)
                self.total_read += len(chunk)
                chunks.append(chunk)
        return b"".join(chunks)


def _parse_xml(data: bytes, part: str, warnings: List[str], risks: List[Dict[str, Any]]) -> Optional[ET.Element]:
    """安全解析 XML：拒绝 DTD/实体声明，解析失败降级为安全警告。"""
    if not data:
        return None
    if _DANGEROUS_XML_RE.search(data):
        warnings.append(f"检测到不安全的 XML 声明（<!DOCTYPE/<!ENTITY），已拒绝解析: {part}")
        _add_risk(risks, "unsafe_xml", "不安全的 XML 声明（DTD/实体）", 1)
        return None
    try:
        return ET.fromstring(data)
    except ET.ParseError:
        warnings.append(f"XML 解析失败，已跳过: {part}")
        _add_risk(risks, "unsafe_xml", "XML 解析失败/异常", 1)
        return None


def _parse_core_metadata(
    reader: _ZipReader,
    metadata: Dict[str, Any],
    risks: List[Dict[str, Any]],
    warnings: List[str],
) -> None:
    """读取 docProps/core.xml 的作者/最后修改人，并计入隐藏泄漏风险。"""
    if "docProps/core.xml" not in reader.names():
        return
    data = reader.read("docProps/core.xml")
    root = _parse_xml(data, "docProps/core.xml", warnings, risks)
    if root is None:
        return
    author = (root.findtext(_DC_NS + "creator") or "").strip()
    last_modified_by = (root.findtext(_CP_NS + "lastModifiedBy") or "").strip()
    metadata["author"] = author
    metadata["last_modified_by"] = last_modified_by
    count = int(bool(author)) + int(bool(last_modified_by))
    _add_risk(risks, "author_metadata", "作者/最后修改人元数据", count)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _count_elements(root: ET.Element, local: str) -> int:
    return sum(1 for el in root.iter() if _local_name(el.tag) == local)


def _attr_ci(element: ET.Element, name: str) -> str:
    """大小写不敏感地读取唯一属性值（按本地名匹配，多个候选时返回空串 Fail-Closed）。"""
    target = name.lower()
    matches = [
        str(value or "")
        for key, value in element.attrib.items()
        if _local_name(key).lower() == target
    ]
    return matches[0] if len(matches) == 1 else ""


def _relationship_id(element: ET.Element) -> str:
    """读取元素上的唯一 r:id 关系标识（关系属性名大小写不敏感）。"""
    matches = [
        str(value or "")
        for key, value in element.attrib.items()
        if _local_name(key).lower() == "id" and "relationships" in key.lower()
    ]
    return matches[0] if len(matches) == 1 else ""


def _normalize_zip_target(base_dir: str, target: str) -> str:
    """将 OOXML 关系 Target 规范化为压缩包内路径，越界路径返回空串。"""
    raw = (target or "").replace("\\", "/").strip()
    if not raw:
        return ""
    if raw.startswith("/"):
        normalized = posixpath.normpath(raw.lstrip("/"))
    else:
        normalized = posixpath.normpath(posixpath.join(base_dir, raw))
    if normalized in (".", "..") or normalized.startswith("../"):
        return ""
    return normalized


def _natural_sheet_key(name: str) -> Tuple[str, int, str]:
    """工作表文件名自然排序键，避免 sheet10 排在 sheet2 之前。"""
    match = re.search(r"(\d+)(?=\.xml$)", name, re.IGNORECASE)
    return (re.sub(r"\d+", "", name), int(match.group(1)) if match else -1, name)


# ---------------------------------------------------------------- 纯文本


def _parse_text(path: Path, max_bytes: int) -> Dict[str, Any]:
    size = 0
    try:
        size = int(path.stat().st_size)
    except OSError:
        return _base_result(path, "text", "error", "utf-8", 0) | {"warning": "无法读取文件大小"}
    if size > max_bytes:
        return _base_result(path, "text", "oversize", "utf-8", size) | {
            "warning": f"文件超过大小上限 {max_bytes} 字节，未读取正文"
        }
    try:
        data = path.read_bytes()
    except OSError:
        return _base_result(path, "text", "error", "utf-8", size) | {"warning": "无法读取文件"}
    if len(data) > max_bytes:
        return _base_result(path, "text", "oversize", "utf-8", len(data)) | {
            "warning": f"文件超过大小上限 {max_bytes} 字节，未读取正文"
        }
    if b"\x00" in data:
        return _base_result(path, "text", "unsupported", "binary", len(data)) | {
            "warning": "文本扩展名文件包含 NUL 字节，判为二进制不支持"
        }
    encoding = "utf-8"
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text = data.decode("gb18030")
            encoding = "gb18030"
        except UnicodeDecodeError:
            return _base_result(path, "text", "unsupported", "binary", len(data)) | {
                "warning": "UTF-8/GB18030 均无法解码，拒绝按文本处理"
            }
    result = _base_result(path, "text", "scanned", encoding, len(data))
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    result["text"] = normalized
    result["visible_text"] = normalized
    return result


# ---------------------------------------------------------------- DOCX


def _parse_docx(path: Path, max_xml_bytes: int, size: int) -> Dict[str, Any]:
    result = _base_result(path, "docx", "scanned", "ooxml", size)
    risks: List[Dict[str, Any]] = result["hidden_risks"]
    warnings: List[str] = []
    metadata: Dict[str, Any] = result["metadata"]
    try:
        with zipfile.ZipFile(path, "r") as zf:
            reader = _ZipReader(zf, max_xml_bytes)
            names = set(reader.names())

            text_lines: List[str] = []
            hidden_lines: List[str] = []
            revisions = 0
            if "word/document.xml" in names:
                root = _parse_xml(
                    reader.read("word/document.xml"), "word/document.xml", warnings, risks
                )
                if root is not None:
                    parent_map = {
                        child: parent for parent in root.iter() for child in parent
                    }

                    def in_revision(node: ET.Element) -> bool:
                        current: Optional[ET.Element] = node
                        while current is not None:
                            if current.tag in _W_REVISION_TAGS:
                                return True
                            current = parent_map.get(current)
                        return False

                    for paragraph in root.iter(_W_NS + "p"):
                        visible_parts: List[str] = []
                        hidden_parts: List[str] = []
                        for node in paragraph.iter():
                            if node.tag == _W_NS + "delText":
                                # 删除文本无论父级结构如何一律强制归入隐藏文本
                                hidden_parts.append(node.text or "")
                            elif node.tag == _W_NS + "t":
                                target = hidden_parts if in_revision(node) else visible_parts
                                target.append(node.text or "")
                            elif node.tag == _W_NS + "tab":
                                target = hidden_parts if in_revision(node) else visible_parts
                                target.append("\t")
                            elif node.tag == _W_NS + "br":
                                target = hidden_parts if in_revision(node) else visible_parts
                                target.append("\n")
                        visible_line = "".join(visible_parts).strip()
                        if visible_line:
                            text_lines.append(visible_line)
                        hidden_line = "".join(hidden_parts).strip()
                        if hidden_line:
                            hidden_lines.append(hidden_line)
                    for el in root.iter():
                        if el.tag in _W_REVISION_TAGS:
                            revisions += 1
            else:
                warnings.append("缺少 word/document.xml")

            if revisions:
                _add_risk(
                    risks,
                    "revisions",
                    "修订追踪痕迹（w:ins/w:del/w:moveFrom/w:moveTo）",
                    revisions,
                )

            if "word/comments.xml" in names:
                root = _parse_xml(
                    reader.read("word/comments.xml"), "word/comments.xml", warnings, risks
                )
                if root is not None:
                    for comment in root.iter():
                        if _local_name(comment.tag) != "comment":
                            continue
                        comment_lines: List[str] = []
                        for paragraph in comment.iter(_W_NS + "p"):
                            parts: List[str] = []
                            for node in paragraph.iter():
                                if node.tag in (_W_NS + "t", _W_NS + "delText"):
                                    parts.append(node.text or "")
                                elif node.tag == _W_NS + "tab":
                                    parts.append("\t")
                                elif node.tag == _W_NS + "br":
                                    parts.append("\n")
                            line = "".join(parts).strip()
                            if line:
                                comment_lines.append(line)
                        if not comment_lines:
                            fallback = "".join(
                                (node.text or "")
                                for node in comment.iter()
                                if _local_name(node.tag) in ("t", "delText")
                            ).strip()
                            if fallback:
                                comment_lines.append(fallback)
                        hidden_lines.extend(comment_lines)
                    count = _count_elements(root, "comment")
                    _add_risk(risks, "comments", "文档批注", count)

            _parse_core_metadata(reader, metadata, risks, warnings)
            visible_text = "\n".join(text_lines)
            result["visible_text"] = visible_text
            result["hidden_text"] = "\n".join(hidden_lines)
            result["text"] = visible_text
    except _ZipBudgetExceeded:
        return _base_result(path, "docx", "oversize", "ooxml", size) | {
            "warning": f"OOXML 解压内容超过上限 {max_xml_bytes} 字节，已中止（疑似 ZIP 炸弹）"
        }
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError):
        return _base_result(path, "docx", "error", "ooxml", size) | {
            "warning": "OOXML 压缩包损坏、加密或无法读取"
        }
    result["warning"] = "；".join(warnings)
    return result


# ---------------------------------------------------------------- XLSX


def _xlsx_shared_strings(root: ET.Element) -> List[str]:
    out: List[str] = []
    for si in root.iter(_S_NS + "si"):
        out.append("".join((t.text or "") for t in si.iter(_S_NS + "t")))
    return out


def _xlsx_sheet_text(root: ET.Element, shared: List[str]) -> List[str]:
    lines: List[str] = []
    for row in root.iter(_S_NS + "row"):
        cells: List[str] = []
        for cell in row.findall(_S_NS + "c"):
            cell_type = cell.get("t", "")
            value = ""
            if cell_type == "s":
                v = cell.find(_S_NS + "v")
                raw = (v.text or "").strip() if v is not None else ""
                if raw.isdigit():
                    idx = int(raw)
                    if 0 <= idx < len(shared):
                        value = shared[idx]
            elif cell_type == "inlineStr":
                is_node = cell.find(_S_NS + "is")
                if is_node is not None:
                    value = "".join((t.text or "") for t in is_node.iter(_S_NS + "t"))
            else:
                v = cell.find(_S_NS + "v")
                if v is not None and v.text:
                    value = v.text
            value = value.strip()
            if value:
                cells.append(value)
        if cells:
            lines.append("\t".join(cells))
    return lines


def _xlsx_workbook_sheets(root: ET.Element) -> List[Dict[str, str]]:
    """仅解析 workbook.xml 中唯一直接 <sheets> 节点的直接子 <sheet>，避免扩展区伪节点干扰。"""
    sheets_nodes = [
        node for node in list(root) if _local_name(node.tag).lower() == "sheets"
    ]
    if len(sheets_nodes) != 1:
        return []
    sheets: List[Dict[str, str]] = []
    for sheet in list(sheets_nodes[0]):
        if _local_name(sheet.tag).lower() != "sheet":
            continue
        sheets.append(
            {
                "name": _attr_ci(sheet, "name"),
                "state": (_attr_ci(sheet, "state") or "visible").strip().lower(),
                "r_id": _relationship_id(sheet),
            }
        )
    return sheets


def _xlsx_workbook_rels(root: ET.Element) -> Dict[str, str]:
    """解析 xl/_rels/workbook.xml.rels，仅保留唯一且可规范化的内部关系映射。"""
    rels: Dict[str, str] = {}
    seen_ids: set = set()
    ambiguous_ids: set = set()
    for rel in list(root):
        if _local_name(rel.tag).lower() != "relationship":
            continue
        rel_id = _attr_ci(rel, "Id")
        if not rel_id:
            continue
        if rel_id in seen_ids:
            ambiguous_ids.add(rel_id)
            rels.pop(rel_id, None)
            continue
        seen_ids.add(rel_id)
        if _attr_ci(rel, "TargetMode").strip().lower() == "external":
            continue
        target = _normalize_zip_target("xl", _attr_ci(rel, "Target"))
        if target:
            rels[rel_id] = target
    for rel_id in ambiguous_ids:
        rels.pop(rel_id, None)
    return rels


def _lookup_xlsx_rel_target(rels: Dict[str, str], rel_id: str) -> str:
    """按 r:id 查找唯一关系目标（关系 ID 匹配大小写不敏感，多候选视为异常）。"""
    if not rel_id:
        return ""
    lowered = rel_id.lower()
    matches = [target for key, target in rels.items() if key.lower() == lowered]
    if len(matches) == 1:
        return matches[0]
    return ""


def _match_xlsx_sheet_file(target: str, sheet_files: List[str]) -> str:
    """将规范化目标路径唯一匹配到压缩包内工作表文件，无法唯一匹配返回空串。"""
    if not target:
        return ""
    exact = [name for name in sheet_files if name == target]
    if len(exact) == 1:
        return exact[0]
    lowered = target.lower()
    folded = [name for name in sheet_files if name.lower() == lowered]
    if len(folded) == 1:
        return folded[0]
    return ""


def _xlsx_comment_lines(root: ET.Element) -> List[str]:
    """从批注 XML 中抽取纯文本行（仅用于隐藏文本集合与 DLP 扫描）。"""
    lines: List[str] = []
    for comment in root.iter():
        if _local_name(comment.tag) != "comment":
            continue
        parts = [
            node.text or ""
            for node in comment.iter()
            if _local_name(node.tag) == "t"
        ]
        line = "".join(parts).strip()
        if line:
            lines.append(line)
    if not lines:
        fallback = "".join(
            (node.text or "")
            for node in root.iter()
            if _local_name(node.tag) == "t"
        ).strip()
        if fallback:
            lines.append(fallback)
    return lines


def _parse_xlsx(path: Path, max_xml_bytes: int, size: int) -> Dict[str, Any]:
    result = _base_result(path, "xlsx", "scanned", "ooxml", size)
    risks: List[Dict[str, Any]] = result["hidden_risks"]
    warnings: List[str] = []
    metadata: Dict[str, Any] = result["metadata"]
    try:
        with zipfile.ZipFile(path, "r") as zf:
            reader = _ZipReader(zf, max_xml_bytes)
            names = sorted(reader.names())
            name_set = set(names)
            sheet_files = sorted(
                {n for n in names if _SHEET_XML_RE.match(n)}, key=_natural_sheet_key
            )

            shared: List[str] = []
            if "xl/sharedStrings.xml" in name_set:
                root = _parse_xml(
                    reader.read("xl/sharedStrings.xml"), "xl/sharedStrings.xml", warnings, risks
                )
                if root is not None:
                    shared = _xlsx_shared_strings(root)

            # 解析 workbook 与关系表，明确区分可见工作表与隐藏/veryHidden 工作表
            workbook_sheets: List[Dict[str, str]] = []
            if "xl/workbook.xml" in name_set:
                root = _parse_xml(
                    reader.read("xl/workbook.xml"), "xl/workbook.xml", warnings, risks
                )
                if root is not None:
                    workbook_sheets = _xlsx_workbook_sheets(root)
            rels: Dict[str, str] = {}
            if "xl/_rels/workbook.xml.rels" in name_set:
                rels_root = _parse_xml(
                    reader.read("xl/_rels/workbook.xml.rels"),
                    "xl/_rels/workbook.xml.rels",
                    warnings,
                    risks,
                )
                if rels_root is not None:
                    rels = _xlsx_workbook_rels(rels_root)

            hidden_sheets = sum(
                1
                for sheet in workbook_sheets
                if sheet["state"] in ("hidden", "veryhidden")
            )
            # 仅信任经 rels 规范化且唯一匹配 r:id 的工作表映射：
            # 不按 sheetId 猜测、不按剩余文件顺序回退；任何无法唯一确认归属的工作表文件 Fail-Closed 归入隐藏文本
            claims: Dict[str, List[Dict[str, str]]] = {}
            for sheet in workbook_sheets:
                rel_target = _lookup_xlsx_rel_target(rels, sheet["r_id"])
                sheet_path = _match_xlsx_sheet_file(rel_target, sheet_files)
                if sheet_path:
                    claims.setdefault(sheet_path, []).append(sheet)
            visible_paths: set = set()
            untrusted_paths: List[str] = []
            for name in sheet_files:
                owners = claims.get(name, [])
                if len(owners) == 1:
                    if owners[0]["state"] in ("hidden", "veryhidden"):
                        continue
                    visible_paths.add(name)
                else:
                    # 缺失 rels / 关系 ID 异常 / 目标不匹配 / 多表争抢同一文件：一律按隐藏处理
                    untrusted_paths.append(name)
            if untrusted_paths:
                hidden_sheets += len(untrusted_paths)
                warnings.append("检测到无法唯一确认归属的 XLSX 工作表文件，已按隐藏内容处理")
            _add_risk(risks, "hidden_sheets", "隐藏工作表", hidden_sheets)

            visible_lines: List[str] = []
            hidden_lines: List[str] = []
            for name in sheet_files:
                root = _parse_xml(reader.read(name), name, warnings, risks)
                if root is None:
                    continue
                lines = _xlsx_sheet_text(root, shared)
                if not lines:
                    continue
                if name in visible_paths:
                    visible_lines.extend(lines)
                else:
                    hidden_lines.extend(lines)

            external_links = [n for n in names if n.startswith("xl/externalLinks/")]
            _add_risk(risks, "external_links", "外部链接", len(external_links))

            comment_files = [n for n in names if _XLSX_COMMENTS_RE.match(n)]
            comment_count = 0
            for name in comment_files:
                root = _parse_xml(reader.read(name), name, warnings, risks)
                if root is not None:
                    comment_count += _count_elements(root, "comment")
                    hidden_lines.extend(_xlsx_comment_lines(root))
            if comment_files and comment_count == 0:
                comment_count = len(comment_files)
            _add_risk(risks, "comments", "批注", comment_count)

            visible_text = "\n".join(visible_lines)
            result["visible_text"] = visible_text
            result["hidden_text"] = "\n".join(hidden_lines)
            result["text"] = visible_text

            _parse_core_metadata(reader, metadata, risks, warnings)
    except _ZipBudgetExceeded:
        return _base_result(path, "xlsx", "oversize", "ooxml", size) | {
            "warning": f"OOXML 解压内容超过上限 {max_xml_bytes} 字节，已中止（疑似 ZIP 炸弹）"
        }
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError):
        return _base_result(path, "xlsx", "error", "ooxml", size) | {
            "warning": "OOXML 压缩包损坏、加密或无法读取"
        }
    result["warning"] = "；".join(warnings)
    return result


# ---------------------------------------------------------------- PPTX


def _pptx_paragraph_text(root: ET.Element) -> List[str]:
    lines: List[str] = []
    for paragraph in root.iter(_A_NS + "p"):
        parts = [(t.text or "") for t in paragraph.iter(_A_NS + "t")]
        line = "".join(parts).strip()
        if line:
            lines.append(line)
    return lines


def _pptx_sorted(names: List[str], pattern: "re.Pattern[str]") -> List[str]:
    matched: List[Tuple[int, str]] = []
    for name in names:
        m = pattern.match(name)
        if m:
            try:
                order = int(m.group(1))
            except (IndexError, ValueError):
                order = 0
            matched.append((order, name))
    matched.sort(key=lambda item: (item[0], item[1]))
    return [name for _, name in matched]


def _pptx_comment_lines(root: ET.Element) -> List[str]:
    """从幻灯片批注 XML 中抽取文本行（归入隐藏文本集合）。"""
    lines: List[str] = []
    for node in root.iter():
        if _local_name(node.tag) not in ("cm", "comment"):
            continue
        parts = [
            child.text or ""
            for child in node.iter()
            if _local_name(child.tag) in ("t", "text")
        ]
        line = "".join(parts).strip()
        if line:
            lines.append(line)
    if not lines:
        fallback = "".join(
            (child.text or "")
            for child in root.iter()
            if _local_name(child.tag) in ("t", "text")
        ).strip()
        if fallback:
            lines.append(fallback)
    return lines


def _parse_pptx(path: Path, max_xml_bytes: int, size: int) -> Dict[str, Any]:
    result = _base_result(path, "pptx", "scanned", "ooxml", size)
    risks: List[Dict[str, Any]] = result["hidden_risks"]
    warnings: List[str] = []
    metadata: Dict[str, Any] = result["metadata"]
    try:
        with zipfile.ZipFile(path, "r") as zf:
            reader = _ZipReader(zf, max_xml_bytes)
            names = reader.names()

            slide_lines: List[str] = []
            for name in _pptx_sorted(names, _PPT_SLIDE_RE):
                root = _parse_xml(reader.read(name), name, warnings, risks)
                if root is not None:
                    slide_lines.extend(_pptx_paragraph_text(root))

            # 演讲者备注：计入隐藏泄漏，归入隐藏文本供 DLP 扫描，不进入对外 Wiki 草稿
            hidden_lines: List[str] = []
            notes_with_text = 0
            for name in _pptx_sorted(names, _PPT_NOTES_RE):
                root = _parse_xml(reader.read(name), name, warnings, risks)
                if root is not None:
                    lines = _pptx_paragraph_text(root)
                    if lines:
                        notes_with_text += 1
                        hidden_lines.extend(lines)
            _add_risk(risks, "speaker_notes", "演讲者备注", notes_with_text)

            visible_text = "\n".join(slide_lines)

            comment_files = [n for n in names if _PPT_COMMENTS_RE.match(n)]
            comment_count = 0
            for name in comment_files:
                root = _parse_xml(reader.read(name), name, warnings, risks)
                if root is not None:
                    cm_count = _count_elements(root, "cm")
                    comment_count += cm_count if cm_count else _count_elements(root, "comment")
                    hidden_lines.extend(_pptx_comment_lines(root))
            if comment_files and comment_count == 0:
                comment_count = len(comment_files)
            _add_risk(risks, "comments", "批注", comment_count)

            result["visible_text"] = visible_text
            result["hidden_text"] = "\n".join(hidden_lines)
            result["text"] = visible_text

            _parse_core_metadata(reader, metadata, risks, warnings)
    except _ZipBudgetExceeded:
        return _base_result(path, "pptx", "oversize", "ooxml", size) | {
            "warning": f"OOXML 解压内容超过上限 {max_xml_bytes} 字节，已中止（疑似 ZIP 炸弹）"
        }
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError):
        return _base_result(path, "pptx", "error", "ooxml", size) | {
            "warning": "OOXML 压缩包损坏、加密或无法读取"
        }
    result["warning"] = "；".join(warnings)
    return result


# ---------------------------------------------------------------- PDF


def _parse_pdf(path: Path, max_bytes: int, size: int) -> Dict[str, Any]:
    if size > max_bytes:
        return _base_result(path, "pdf", "oversize", "pdf", size) | {
            "warning": f"文件超过大小上限 {max_bytes} 字节，未读取正文"
        }
    reader_cls: Any = None
    try:
        import pypdf  # type: ignore

        reader_cls = pypdf.PdfReader
    except Exception:
        try:
            import PyPDF2  # type: ignore

            reader_cls = PyPDF2.PdfReader
        except Exception:
            reader_cls = None
    if reader_cls is None:
        return _base_result(path, "pdf", "metadata_only", "pdf", size) | {
            "warning": "未安装可选 pypdf，仅纳管元数据"
        }
    try:
        reader = reader_cls(str(path))
        pages = list(reader.pages)
        texts: List[str] = []
        for page in pages[:500]:
            try:
                extracted = page.extract_text() or ""
            except Exception:
                extracted = ""
            if extracted.strip():
                texts.append(extracted)
        result = _base_result(path, "pdf", "scanned", "pdf", size)
        extracted_text = "\n".join(texts)
        result["text"] = extracted_text
        result["visible_text"] = extracted_text
        result["metadata"] = {"pages": len(pages)}
        return result
    except Exception:
        return _base_result(path, "pdf", "error", "pdf", size) | {
            "warning": "PDF 解析失败（损坏或加密）"
        }


# ---------------------------------------------------------------- 公开入口


def extract_document(
    path: Path,
    max_bytes: int = 5 * 1024 * 1024,
    max_xml_bytes: int = 10 * 1024 * 1024,
) -> Dict[str, Any]:
    """抽取单个文件正文并体检隐藏泄漏，永不向外抛出未捕获异常。

    返回结构包含 path/format/status/encoding/size/text/visible_text/hidden_text/
    hidden_risks/metadata/warning。``visible_text``（与 ``text`` 一致）仅包含
    可见正文，供 Wiki 草稿使用；``hidden_text`` 汇集隐藏工作表、批注、修订与
    演讲者备注等文本，仅供 DLP 扫描。两者均禁止落盘或回显。
    """
    try:
        file_path = Path(path)
    except (TypeError, ValueError):
        return _base_result(Path(str(path)), "binary", "error", "binary", 0) | {
            "warning": "非法路径"
        }
    fmt = _detect_format(file_path)
    default_encoding = {
        "text": "utf-8",
        "docx": "ooxml",
        "xlsx": "ooxml",
        "pptx": "ooxml",
        "pdf": "pdf",
        "binary": "binary",
    }.get(fmt, "binary")
    try:
        if _is_reparse_or_symlink(file_path):
            return _base_result(file_path, fmt, "error", default_encoding, 0) | {
                "warning": "拒绝符号链接/重解析点，防止越界读取"
            }
        try:
            st = file_path.stat()
        except OSError:
            return _base_result(file_path, fmt, "error", default_encoding, 0) | {
                "warning": "文件不存在或无法读取"
            }
        if not stat.S_ISREG(st.st_mode):
            return _base_result(file_path, fmt, "error", default_encoding, 0) | {
                "warning": "不是普通文件"
            }
        size = int(st.st_size)
        if size > max_bytes:
            return _base_result(file_path, fmt, "oversize", default_encoding, size) | {
                "warning": f"文件超过大小上限 {max_bytes} 字节，未读取正文"
            }
        if fmt == "text":
            return _parse_text(file_path, max_bytes)
        if fmt == "docx":
            return _parse_docx(file_path, max_xml_bytes, size)
        if fmt == "xlsx":
            return _parse_xlsx(file_path, max_xml_bytes, size)
        if fmt == "pptx":
            return _parse_pptx(file_path, max_xml_bytes, size)
        if fmt == "pdf":
            return _parse_pdf(file_path, max_bytes, size)
        return _base_result(file_path, "binary", "unsupported", "binary", size) | {
            "warning": "不支持的二进制/未知格式，仅纳管元数据，未读取正文"
        }
    except Exception:
        # 统一收敛，避免调用方因单个坏文件崩溃，也不泄露任何正文内容
        return _base_result(file_path, fmt, "error", default_encoding, 0) | {
            "warning": "解析过程发生异常，已安全降级"
        }


__all__ = ["extract_document"]
