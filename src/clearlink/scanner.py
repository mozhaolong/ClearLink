"""只读项目三色体检引擎与可分享 HTML 报告。

设计要点：
- 只读扫描项目目录，绝不移动、重命名或改写任何业务文件；
- 强红路径（凭据/私钥/薪资/身份证/机密等）直接判定 RED，且**绝不调用文档解析器读取正文**；
- 其余文件经 ``doc_parser.extract_document`` 抽取正文后，将可见正文与隐藏正文
  （隐藏工作表/批注/修订/演讲者备注）一并仅在内存中交给 ``dlp`` 扫描；
  返回值、终端摘要与 HTML 报告只包含路径、大小、格式、状态、分区建议、
  DLP 命中类型/数量与隐藏风险类型/数量，绝不出现任何原始敏感值或正文片段；
  对外 AMBER Wiki 草稿严格只使用可见正文，隐藏正文绝不进入 Wiki；
- 可选生成 ``.clearlink/zones.yaml``（可被 ``zones.load_zones(..., dry_run=True)`` 解析）与
  AMBER 文件 Wiki 摘要草稿 ``.clearlink/wiki/<safe-id>.wiki.json``；
- 生成的 HTML 报告零外部资源、内联 CSS、支持深浅色，全部动态文本做 ``html.escape``。
"""

from __future__ import annotations

import html
import json
import os
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import dlp, doc_parser, models, zones, wiki_draft

IGNORED_DIR_NAMES = {
    ".git",
    ".clearlink",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "var",
    ".worktrees",
    ".agent-runs",
}

# 强红路径关键词（任意层级命中即 RED，不读正文）
STRONG_RED_KEYWORDS = (
    "secret",
    "credential",
    "password",
    "薪资",
    "身份证",
    "银行卡",
    "机密",
    "绝密",
)
STRONG_RED_SUFFIXES = (".pem", ".key", ".p12", ".pfx")

# 保守起见：命中这些关键词的文件名（即便正文纯净）也不建议直接 GREEN
SENSITIVE_FILENAME_KEYWORDS = ("合同", "报价", "客户", "未发表", "draft")

# 公开类路径（仅用于理由标注，真正判 GREEN 仍要求扫描纯净）
PUBLIC_PATH_PREFIXES = ("docs/public/", "examples/")
PUBLIC_BASENAME_PREFIXES = ("readme", "license", "licence")

DLP_RED_TYPES = ("private_key", "api_key")
DLP_PII_TYPES = ("id_card", "bank_card", "phone", "email", "ipv4")

# 仅检测到隐藏内容（无可对外摘要的可见正文）时的安全占位摘要
HIDDEN_ONLY_WIKI_PLACEHOLDER = "仅检测到隐藏内容，未抽取正文摘要，请机主人工核对后再发布"

# 写入 zones.yaml 的忽略项（与扫描器忽略目录保持一致）
CONFIG_IGNORE_PATTERNS = [
    ".git/**",
    "**/.git/**",
    ".clearlink/**",
    "**/.clearlink/**",
    "node_modules/**",
    "**/node_modules/**",
    "__pycache__/**",
    "**/__pycache__/**",
    ".venv/**",
    "**/.venv/**",
    "venv/**",
    "**/venv/**",
    "var/**",
    "**/var/**",
    ".worktrees/**",
    "**/.worktrees/**",
    ".agent-runs/**",
    "**/.agent-runs/**",
]

# 强红规则（必须位于 zones.yaml 的 rules 最前面，自上而下首次命中生效）
STRONG_RED_PATTERNS = [
    "**/.env",
    "**/.env.*",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/id_rsa",
    "**/id_rsa.*",
    "**/*secret*",
    "**/*credential*",
    "**/*password*",
    "**/*薪资*",
    "**/*身份证*",
    "**/*银行卡*",
    "**/*机密*",
    "**/*绝密*",
]


# ---------------------------------------------------------------- 路径与规则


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


def _is_strong_red_path(rel_path: str) -> bool:
    """判断相对路径是否命中强红名称/路径规则（命中后绝不读正文）。"""
    lower = rel_path.replace("\\", "/").lower()
    name = lower.rsplit("/", 1)[-1]
    if name == ".env":
        return True
    if name.startswith(".env.") and name != ".env.example":
        return True
    if name.endswith(STRONG_RED_SUFFIXES):
        return True
    if name == "id_rsa" or name.startswith("id_rsa."):
        return True
    return any(keyword in lower for keyword in STRONG_RED_KEYWORDS)


def _has_sensitive_filename(rel_path: str) -> bool:
    lower = rel_path.replace("\\", "/").lower()
    return any(keyword in lower for keyword in SENSITIVE_FILENAME_KEYWORDS)


def _is_public_path(rel_path: str) -> bool:
    lower = rel_path.replace("\\", "/").lower()
    name = lower.rsplit("/", 1)[-1]
    if lower.startswith(PUBLIC_PATH_PREFIXES):
        return True
    return any(name.startswith(prefix) for prefix in PUBLIC_BASENAME_PREFIXES)


def _infer_format_for_never_read(rel_path: str) -> str:
    """仅根据文件名推断格式，不读取任何内容。"""
    path = Path(rel_path)
    suffix = path.suffix.lower().lstrip(".")
    if suffix in ("docx", "xlsx", "pptx"):
        return suffix
    if suffix == "pdf":
        return "pdf"
    if suffix in doc_parser.TEXT_EXTENSIONS:
        return "text"
    if not suffix and path.name.lower() in doc_parser.TEXT_BASENAMES:
        return "text"
    if path.name.lower().startswith(".env"):
        return "text"
    return "binary"


def _discover_files(project_root: Path, warnings: List[str]) -> Tuple[List[Tuple[Path, str]], int]:
    """确定性发现项目文件：剪枝忽略目录与符号链接/重解析点，返回 (文件列表, 忽略数量)。"""
    discovered: List[Tuple[Path, str]] = []
    ignored = 0
    root_resolved = project_root.resolve()
    for dirpath, dirnames, filenames in os.walk(project_root, followlinks=False):
        current = Path(dirpath)
        kept: List[str] = []
        for name in sorted(dirnames):
            child = current / name
            try:
                rel_dir = child.relative_to(project_root).as_posix()
            except ValueError:
                rel_dir = name
            if name.lower() in IGNORED_DIR_NAMES:
                ignored += 1
                continue
            if _is_reparse_or_symlink(child):
                warnings.append(f"跳过符号链接/重解析点目录: {rel_dir}")
                ignored += 1
                continue
            try:
                resolved_child = child.resolve()
                resolved_child.relative_to(root_resolved)
            except (OSError, ValueError):
                warnings.append(f"跳过越界或无法解析的目录: {rel_dir}")
                ignored += 1
                continue
            kept.append(name)
        dirnames[:] = kept
        for filename in sorted(filenames):
            abs_path = current / filename
            try:
                rel_path = abs_path.relative_to(project_root).as_posix()
            except ValueError:
                continue
            if _is_reparse_or_symlink(abs_path):
                warnings.append(f"跳过符号链接/重解析点文件: {rel_path}")
                ignored += 1
                continue
            try:
                resolved_file = abs_path.resolve()
                resolved_file.relative_to(root_resolved)
            except (OSError, ValueError):
                warnings.append(f"跳过越界或无法解析的文件: {rel_path}")
                ignored += 1
                continue
            try:
                if not abs_path.is_file():
                    continue
            except OSError:
                continue
            discovered.append((abs_path, rel_path))
    discovered.sort(key=lambda item: item[1])
    return discovered, ignored


# ---------------------------------------------------------------- 三色判定


def _classify_record(
    parsed: Dict[str, Any],
    rel_path: str,
    dlp_counts: Dict[str, int],
) -> Tuple[str, List[str]]:
    """根据解析结果、DLP 命中与文件名返回 (zone, reasons)。"""
    reasons: List[str] = []
    zone = models.ZONE_GREEN
    hidden_risks = parsed.get("hidden_risks") or []
    status = parsed.get("status") or "error"

    red_types = sorted(t for t in DLP_RED_TYPES if dlp_counts.get(t))
    other_types = sorted(t for t in dlp_counts if t not in DLP_RED_TYPES)
    if red_types:
        zone = models.ZONE_RED
        reasons.append("dlp_high_risk:" + ",".join(red_types))
    if other_types:
        if zone != models.ZONE_RED:
            zone = models.ZONE_AMBER
        reasons.append("dlp_sensitive:" + ",".join(other_types))

    if hidden_risks:
        if zone != models.ZONE_RED:
            zone = models.ZONE_AMBER
        kinds = ",".join(sorted({str(item.get("kind")) for item in hidden_risks}))
        reasons.append("hidden_content_leak:" + kinds)

    if status in ("metadata_only", "unsupported", "oversize", "error"):
        if zone != models.ZONE_RED:
            zone = models.ZONE_AMBER
        reasons.append("fail_closed_status:" + status)

    if _has_sensitive_filename(rel_path):
        if zone != models.ZONE_RED:
            zone = models.ZONE_AMBER
        reasons.append("sensitive_filename_keyword")

    if zone == models.ZONE_GREEN:
        if _is_public_path(rel_path):
            reasons.append("clean_public_path")
        else:
            reasons.append("clean_scanned")

    return zone, reasons


def _title_from_rel(rel_path: str) -> str:
    name = Path(rel_path).name
    stem = name.rsplit(".", 1)[0] if "." in name and not name.startswith(".") else name
    return (stem or name or rel_path)[:200]


def _yaml_quote(value: Any) -> str:
    """生成 YAML 子集可解析的双引号字符串（复用 JSON 字符串语法）。"""
    return json.dumps(str(value), ensure_ascii=False)


def _build_zones_yaml(
    project_root: Path,
    owner_id: str,
    owner_display_name: str,
    files: List[Dict[str, Any]],
) -> str:
    """根据扫描结果生成合法的 version: 1 zones.yaml 文本。"""
    lines: List[str] = []
    lines.append("version: 1")
    lines.append(f"project: {_yaml_quote(project_root.name or 'project')}")
    lines.append("owner:")
    lines.append(f"  id: {_yaml_quote(owner_id)}")
    lines.append(f"  display_name: {_yaml_quote(owner_display_name)}")
    lines.append("  role: owner")
    lines.append('  org: "未指定"')
    lines.append("  clearance: AMBER")
    lines.append("defaults:")
    lines.append('  unmatched_zone: "UNCLASSIFIED"')
    lines.append('  wiki_dir: ".clearlink/wiki"')
    lines.append("ignore:")
    for pattern in CONFIG_IGNORE_PATTERNS:
        lines.append(f"  - {_yaml_quote(pattern)}")
    lines.append("rules:")
    for pattern in STRONG_RED_PATTERNS:
        lines.append(f"  - pattern: {_yaml_quote(pattern)}")
        lines.append("    zone: RED")
        lines.append('    category: "secret"')
        lines.append(f"    reason: {_yaml_quote('强红路径：凭据/私钥/高敏文件，禁止读取正文')}")
        lines.append("    confidence: high")
    # 兜底规则：未显式覆盖的文件统一判 AMBER（Fail-Closed）
    lines.append('  - pattern: "**/*"')
    lines.append("    zone: AMBER")
    lines.append('    category: "internal-doc"')
    lines.append(f"    reason: {_yaml_quote('扫描器默认保守分区，待机主复核')}")
    lines.append("    confidence: medium")

    overrides: List[Dict[str, str]] = []
    for record in files:
        rel_path = record["path"]
        zone = record["zone"]
        base_name = rel_path.rsplit("/", 1)[-1].lower()
        needs_override = zone != models.ZONE_AMBER or base_name == ".env.example"
        if not needs_override:
            continue
        if zone == models.ZONE_RED:
            category = "secret"
            reason = "扫描器判定 RED：" + "；".join(record.get("reasons") or ["strong_red"])
            confidence = "high"
        elif zone == models.ZONE_GREEN:
            category = "public-doc"
            reason = "扫描器判定 GREEN：" + "；".join(record.get("reasons") or ["clean"])
            confidence = "medium"
        else:
            category = "internal-doc"
            reason = "示例环境文件按 AMBER 保守处理（非强红凭据）"
            confidence = "medium"
        overrides.append(
            {
                "path": rel_path,
                "zone": zone,
                "category": category,
                "reason": reason,
                "confidence": confidence,
            }
        )
    lines.append("overrides:")
    if overrides:
        for item in overrides:
            lines.append(f"  - path: {_yaml_quote(item['path'])}")
            lines.append(f"    zone: {item['zone']}")
            lines.append(f"    category: {_yaml_quote(item['category'])}")
            lines.append(f"    reason: {_yaml_quote(item['reason'])}")
            lines.append(f"    confidence: {item['confidence']}")
    return "\n".join(lines) + "\n"


def _wiki_filename(rel_path: str, used_names: set) -> str:
    """生成不冲突且符合 zones.make_wiki_safe_id 约定的 Wiki 文件名。"""
    safe_id = zones.make_wiki_safe_id(rel_path)
    has_non_ascii = any(ord(ch) > 127 for ch in rel_path)
    if has_non_ascii or safe_id == "item" or safe_id in used_names:
        candidate = zones.make_wiki_safe_id_with_hash(rel_path)
    else:
        candidate = safe_id
    if candidate in used_names:
        candidate = zones.make_wiki_safe_id_with_hash(rel_path)
    used_names.add(candidate)
    return f"{candidate}.wiki.json"


def _generate_wiki_payload(resource: Dict[str, Any]) -> Dict[str, Any]:
    generator = getattr(wiki_draft, "generate_wiki_draft", None)
    if callable(generator):
        return generator(resource)
    return wiki_draft.draft_wiki(resource)


# ---------------------------------------------------------------- HTML 报告


_REPORT_CSS = """
:root {
  --bg: #f4f6fb; --card: #ffffff; --text: #172033; --muted: #5b6b82;
  --border: #dde4ee; --green: #0f8a4b; --amber: #b45309; --red: #c81e1e;
  --accent: #2457d6; --table-head: #eef2f9;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0e1420; --card: #161f2e; --text: #e7edf7; --muted: #9aa8bd;
    --border: #2a364a; --green: #34d399; --amber: #fbbf24; --red: #f87171;
    --accent: #7aa2ff; --table-head: #1c2739;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0; padding: 28px 18px 48px; background: var(--bg); color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei",
    "PingFang SC", "Noto Sans SC", sans-serif; line-height: 1.55;
}
.wrap { max-width: 1180px; margin: 0 auto; }
h1 { font-size: 26px; margin: 0 0 6px; letter-spacing: .3px; }
h2 { font-size: 18px; margin: 30px 0 12px; }
.sub { color: var(--muted); font-size: 13px; margin: 0 0 20px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; }
.card {
  background: var(--card); border: 1px solid var(--border); border-radius: 12px;
  padding: 14px 16px; box-shadow: 0 1px 2px rgba(0,0,0,.04);
}
.card .label { font-size: 12px; color: var(--muted); margin-bottom: 4px; }
.card .value { font-size: 24px; font-weight: 700; }
.value.green { color: var(--green); } .value.amber { color: var(--amber); }
.value.red { color: var(--red); }
.pills { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
.pill {
  display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px;
  background: var(--table-head); border: 1px solid var(--border);
}
.zone { font-weight: 700; padding: 2px 8px; border-radius: 999px; font-size: 12px; }
.zone-GREEN { color: var(--green); background: rgba(15,138,75,.12); }
.zone-AMBER { color: var(--amber); background: rgba(180,83,9,.14); }
.zone-RED { color: var(--red); background: rgba(200,30,30,.12); }
.table-wrap { overflow-x: auto; background: var(--card); border: 1px solid var(--border); border-radius: 12px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 9px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { background: var(--table-head); font-weight: 600; white-space: nowrap; }
tr:last-child td { border-bottom: none; }
code, .mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; }
.next {
  margin-top: 26px; padding: 16px 18px; border-radius: 12px; border: 1px dashed var(--accent);
  background: var(--card);
}
.next code { background: var(--table-head); padding: 2px 6px; border-radius: 6px; }
.note { color: var(--muted); font-size: 12px; margin-top: 10px; }
.empty { color: var(--muted); padding: 12px; }
"""


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _fmt_size(size: Any) -> str:
    try:
        n = int(size)
    except (TypeError, ValueError):
        return "-"
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.2f} MB"


def _format_dlp_counts(counts: Dict[str, int]) -> str:
    if not counts:
        return "—"
    parts = [f"{_esc(k)} × {int(v)}" for k, v in sorted(counts.items())]
    return "、".join(parts)


def _format_hidden_risks(risks: List[Dict[str, Any]]) -> str:
    if not risks:
        return "—"
    parts = [
        f"{_esc(item.get('label') or item.get('kind'))} × {int(item.get('count') or 0)}"
        for item in risks
    ]
    return "、".join(parts)


def _render_report(summary: Dict[str, Any]) -> str:
    """渲染独立可分享 HTML 体检报告（零外部资源、全动态文本转义）。"""
    files = summary.get("files") or []
    counts = summary.get("counts") or {}
    format_counts = summary.get("format_counts") or {}
    dlp_type_counts = summary.get("dlp_type_counts") or {}
    hidden_risk_counts = summary.get("hidden_risk_counts") or {}
    hidden_risk_files = int(summary.get("hidden_risk_files") or 0)
    high_risk_files = int(summary.get("high_risk_files") or 0)
    owner = summary.get("owner") or {}
    project_root = summary.get("project_root") or ""

    # 概览卡片
    card_items = [
        ("扫描文件总数", str(int(counts.get("total") or 0)), ""),
        ("GREEN 绿色区", str(int(counts.get(models.ZONE_GREEN) or 0)), "green"),
        ("AMBER 黄色区", str(int(counts.get(models.ZONE_AMBER) or 0)), "amber"),
        ("RED 红色区", str(int(counts.get(models.ZONE_RED) or 0)), "red"),
        ("隐藏内容泄漏告警", str(hidden_risk_files), "amber" if hidden_risk_files else ""),
    ]
    cards_html = "".join(
        f'<div class="card"><div class="label">{_esc(label)}</div>'
        f'<div class="value {cls}">{_esc(value)}</div></div>'
        for label, value, cls in card_items
    )

    format_pills = "".join(
        f'<span class="pill">{_esc(fmt)} × {int(num)}</span>'
        for fmt, num in sorted(format_counts.items())
    ) or '<span class="pill">无</span>'
    dlp_pills = "".join(
        f'<span class="pill">{_esc(kind)} × {int(num)}</span>'
        for kind, num in sorted(dlp_type_counts.items())
    ) or '<span class="pill">无 DLP 命中</span>'
    hidden_pills = "".join(
        f'<span class="pill">{_esc(kind)} × {int(num)}</span>'
        for kind, num in sorted(hidden_risk_counts.items())
    ) or '<span class="pill">无隐藏风险</span>'

    # 高风险与隐藏泄漏明细
    alert_rows: List[str] = []
    for record in files:
        dlp_counts = record.get("dlp") or {}
        risks = record.get("hidden_risks") or []
        if record.get("zone") != models.ZONE_RED and not risks and not dlp_counts:
            continue
        alert_rows.append(
            "<tr>"
            f"<td class=\"mono\">{_esc(record.get('path'))}</td>"
            f"<td><span class=\"zone zone-{_esc(record.get('zone'))}\">{_esc(record.get('zone'))}</span></td>"
            f"<td>{_esc(record.get('format'))}</td>"
            f"<td>{_esc(_fmt_size(record.get('size')))}</td>"
            f"<td>{_esc(record.get('status'))}</td>"
            f"<td>{_format_dlp_counts(dlp_counts)}</td>"
            f"<td>{_format_hidden_risks(risks)}</td>"
            "</tr>"
        )
    if alert_rows:
        alerts_html = (
            '<div class="table-wrap"><table><thead><tr>'
            "<th>路径</th><th>建议分区</th><th>格式</th><th>大小</th><th>扫描状态</th>"
            "<th>DLP 命中（类型 × 数量）</th><th>隐藏风险（类型 × 数量）</th>"
            "</tr></thead><tbody>" + "".join(alert_rows) + "</tbody></table></div>"
        )
    else:
        alerts_html = '<div class="table-wrap"><div class="empty">未发现高风险或隐藏泄漏文件。</div></div>'

    # 完整文件分级清单
    file_rows: List[str] = []
    for record in files:
        reasons = "；".join(str(r) for r in (record.get("reasons") or []))
        file_rows.append(
            "<tr>"
            f"<td class=\"mono\">{_esc(record.get('path'))}</td>"
            f"<td><span class=\"zone zone-{_esc(record.get('zone'))}\">{_esc(record.get('zone'))}</span></td>"
            f"<td>{_esc(record.get('format'))}</td>"
            f"<td>{_esc(record.get('status'))}</td>"
            f"<td>{_esc(_fmt_size(record.get('size')))}</td>"
            f"<td>{_format_dlp_counts(record.get('dlp') or {})}</td>"
            f"<td>{_format_hidden_risks(record.get('hidden_risks') or [])}</td>"
            f"<td>{_esc(reasons)}</td>"
            "</tr>"
        )
    if file_rows:
        files_html = (
            '<div class="table-wrap"><table><thead><tr>'
            "<th>路径</th><th>建议分区</th><th>格式</th><th>扫描状态</th><th>大小</th>"
            "<th>DLP 命中</th><th>隐藏风险</th><th>判定理由</th>"
            "</tr></thead><tbody>" + "".join(file_rows) + "</tbody></table></div>"
        )
    else:
        files_html = '<div class="table-wrap"><div class="empty">项目中没有可扫描的文件。</div></div>'

    warnings = summary.get("warnings") or []
    warnings_html = ""
    if warnings:
        items = "".join(f"<li>{_esc(w)}</li>" for w in warnings)
        warnings_html = f'<h2>扫描告警</h2><div class="table-wrap"><ul style="margin:10px 0;padding-left:28px;">{items}</ul></div>'

    cfg = summary.get("config") or {}
    cfg_line = ""
    if cfg.get("written"):
        cfg_line = (
            f'<p class="note">已生成分区配置：<code>{_esc(cfg.get("path"))}</code>'
            f'（Wiki 草稿 {int(summary.get("wiki_draft_count") or 0)} 份）</p>'
        )
    elif cfg.get("skipped_existing"):
        cfg_line = (
            f'<p class="note">检测到已有 <code>{_esc(cfg.get("path"))}</code>，'
            "默认未覆盖（如需覆盖请使用 overwrite_config=True）。</p>"
        )

    generated_at = summary.get("generated_at") or ""
    owner_text = f"{owner.get('display_name', '')}（{owner.get('id', '')}）"
    return (
        "<!DOCTYPE html>\n"
        '<html lang="zh-CN"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<title>ClearLink 项目三色体检报告</title>"
        f"<style>{_REPORT_CSS}</style></head><body><div class=\"wrap\">"
        "<h1>ClearLink 项目三色体检报告</h1>"
        f'<p class="sub">项目：<code>{_esc(project_root)}</code> · 机主：{_esc(owner_text)} · '
        f"生成时间：{_esc(generated_at)}</p>"
        f'<div class="cards">{cards_html}</div>'
        '<h2>格式分布与覆盖</h2>'
        f'<div class="card"><div class="label">已扫描格式（格式覆盖率以文件数计）</div>'
        f'<div class="pills">{format_pills}</div></div>'
        '<h2>DLP 敏感命中类型分布</h2>'
        f'<div class="card"><div class="label">仅统计类型与数量，不回显任何原文敏感值</div>'
        f'<div class="pills">{dlp_pills}</div></div>'
        '<h2>隐藏内容泄漏告警分布</h2>'
        f'<div class="card"><div class="label">命中隐藏风险文件数：{hidden_risk_files} · '
        f"高危密钥文件数：{high_risk_files}</div>"
        f'<div class="pills">{hidden_pills}</div></div>'
        "<h2>高风险与隐藏泄漏明细</h2>"
        f"{alerts_html}"
        "<h2>完整文件分级清单</h2>"
        f"{files_html}"
        f"{warnings_html}"
        '<div class="next"><strong>下一步：</strong>'
        "在项目目录运行 <code>clearlink up</code> 启动协作（或先复核本报告与 "
        "<code>.clearlink/zones.yaml</code> 中的分区建议）。"
        f"{cfg_line}"
        '<p class="note">本报告为只读扫描产物，不包含任何原始敏感值或正文片段；'
        "所有动态内容均已转义，可安全分享给团队成员评审。</p>"
        "</div>"
        "</div></body></html>\n"
    )


# ---------------------------------------------------------------- 公开入口


def scan_project(
    project_root: Path,
    *,
    owner_id: str = "alice",
    owner_display_name: str = "Alice",
    write_config: bool = False,
    overwrite_config: bool = False,
    report_path: Optional[Path] = None,
    max_bytes: int = 5 * 1024 * 1024,
) -> Dict[str, Any]:
    """只读扫描项目目录并给出 GREEN/AMBER/RED 三色建议（不泄露任何敏感原文）。"""
    root_path = Path(project_root)
    if not root_path.exists() or not root_path.is_dir():
        raise ValueError(f"项目目录不存在: {project_root}")
    root_path = root_path.resolve()

    warnings: List[str] = []
    discovered, ignored_count = _discover_files(root_path, warnings)

    files: List[Dict[str, Any]] = []
    transient_text: Dict[str, str] = {}
    transient_hidden: set = set()
    counts: Dict[str, int] = {
        "total": 0,
        models.ZONE_GREEN: 0,
        models.ZONE_AMBER: 0,
        models.ZONE_RED: 0,
    }
    format_counts: Dict[str, int] = {}
    dlp_type_counts: Dict[str, int] = {}
    hidden_risk_counts: Dict[str, int] = {}
    hidden_risk_files = 0
    high_risk_files = 0

    for abs_path, rel_path in discovered:
        try:
            file_size = int(abs_path.stat().st_size)
        except OSError:
            file_size = 0

        # 强红路径：绝不调用 doc_parser 读取正文
        if _is_strong_red_path(rel_path):
            fmt = _infer_format_for_never_read(rel_path)
            record: Dict[str, Any] = {
                "path": rel_path,
                "size": file_size,
                "format": fmt,
                "status": "never_read",
                "zone": models.ZONE_RED,
                "reasons": ["strong_red_path"],
                "dlp": {},
                "hidden_risks": [],
                "warning": "强红路径：已锁定 RED，未读取正文",
            }
            files.append(record)
            counts["total"] += 1
            counts[models.ZONE_RED] += 1
            format_counts[fmt] = format_counts.get(fmt, 0) + 1
            high_risk_files += 1
            continue

        parsed = doc_parser.extract_document(abs_path, max_bytes=max_bytes)
        visible_text = parsed.get("visible_text")
        if not isinstance(visible_text, str):
            visible_text = parsed.get("text") or ""
        hidden_text = parsed.get("hidden_text")
        if not isinstance(hidden_text, str):
            hidden_text = ""
        # 安全分类与 DLP 同时扫描可见正文与隐藏正文，隐藏内容含密钥/PII 同样升级风险
        dlp_counts: Dict[str, int] = {}
        for chunk in (visible_text, hidden_text):
            if not chunk:
                continue
            for kind, num in dlp.scan_summary(chunk).items():
                dlp_counts[kind] = dlp_counts.get(kind, 0) + int(num)
        zone, reasons = _classify_record(parsed, rel_path, dlp_counts)
        hidden_risks = list(parsed.get("hidden_risks") or [])
        fmt = str(parsed.get("format") or "binary")
        status = str(parsed.get("status") or "error")

        record = {
            "path": rel_path,
            "size": int(parsed.get("size") or file_size),
            "format": fmt,
            "status": status,
            "zone": zone,
            "reasons": reasons,
            "dlp": dict(dlp_counts),
            "hidden_risks": hidden_risks,
            "warning": str(parsed.get("warning") or ""),
        }
        files.append(record)

        counts["total"] += 1
        counts[zone] += 1
        format_counts[fmt] = format_counts.get(fmt, 0) + 1
        for kind, num in dlp_counts.items():
            dlp_type_counts[kind] = dlp_type_counts.get(kind, 0) + int(num)
        if hidden_risks:
            hidden_risk_files += 1
            for item in hidden_risks:
                kind = str(item.get("kind") or "unknown")
                hidden_risk_counts[kind] = hidden_risk_counts.get(kind, 0) + int(item.get("count") or 0)
        if zone == models.ZONE_RED or any(k in DLP_RED_TYPES for k in dlp_counts):
            high_risk_files += 1
        if zone == models.ZONE_AMBER and status == "scanned":
            # Wiki 草稿只允许使用可见正文；隐藏正文仅记录是否存在，供占位摘要判定
            transient_text[rel_path] = visible_text
            if hidden_text.strip():
                transient_hidden.add(rel_path)

    summary: Dict[str, Any] = {
        "project_root": str(root_path),
        "generated_at": models.iso(models.utcnow()),
        "owner": {"id": owner_id, "display_name": owner_display_name},
        "counts": counts,
        "format_counts": format_counts,
        "dlp_type_counts": dlp_type_counts,
        "hidden_risk_counts": hidden_risk_counts,
        "hidden_risk_files": hidden_risk_files,
        "high_risk_files": high_risk_files,
        "files": files,
        "warnings": warnings,
        "ignored_count": ignored_count,
        "config": {"written": False, "path": ".clearlink/zones.yaml", "skipped_existing": False},
        "wiki_drafts": [],
        "wiki_draft_count": 0,
        "report_path": None,
    }

    if write_config:
        clearlink_dir = root_path / ".clearlink"
        wiki_dir = clearlink_dir / "wiki"
        zones_path = clearlink_dir / "zones.yaml"
        clearlink_dir.mkdir(parents=True, exist_ok=True)

        # 1) 为 AMBER 已扫描文本/文档生成脱敏 Wiki 草稿
        used_names: set = set()
        for record in files:
            if record["zone"] != models.ZONE_AMBER or record["status"] != "scanned":
                continue
            if record["format"] not in ("text", "docx", "xlsx", "pptx", "pdf"):
                continue
            rel_path = record["path"]
            content = transient_text.get(rel_path, "")
            has_hidden_content = rel_path in transient_hidden
            if not content.strip() and not has_hidden_content:
                continue
            if not content.strip():
                # 可见正文为空但存在隐藏内容：生成安全占位摘要，绝不回写隐藏正文
                content = HIDDEN_ONLY_WIKI_PLACEHOLDER
            try:
                filename = _wiki_filename(rel_path, used_names)
                wiki_path = wiki_dir / filename
                rel_wiki = f".clearlink/wiki/{filename}"
                if wiki_path.exists() and not overwrite_config:
                    record["wiki_draft"] = rel_wiki
                    summary["wiki_drafts"].append(rel_wiki)
                    continue
                resource = {
                    "id": zones.make_resource_id(owner_id, rel_path),
                    "title": _title_from_rel(rel_path),
                    "content": content,
                    "category": "general",
                }
                payload = _generate_wiki_payload(resource)
                wiki_dir.mkdir(parents=True, exist_ok=True)
                wiki_path.write_text(
                    json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                )
                record["wiki_draft"] = rel_wiki
                summary["wiki_drafts"].append(rel_wiki)
            except Exception:
                warnings.append(f"Wiki 草稿生成跳过: {rel_path}")
        summary["wiki_draft_count"] = len(summary["wiki_drafts"])

        # 2) 生成 zones.yaml（默认不覆盖已有文件）
        if zones_path.exists() and not overwrite_config:
            summary["config"] = {
                "written": False,
                "path": ".clearlink/zones.yaml",
                "skipped_existing": True,
            }
        else:
            try:
                yaml_text = _build_zones_yaml(
                    root_path, owner_id, owner_display_name, files
                )
                zones_path.write_text(yaml_text, encoding="utf-8", newline="\n")
                summary["config"] = {
                    "written": True,
                    "path": ".clearlink/zones.yaml",
                    "skipped_existing": False,
                }
            except Exception:
                summary["config"] = {
                    "written": False,
                    "path": ".clearlink/zones.yaml",
                    "skipped_existing": False,
                    "warning": "生成 zones.yaml 失败",
                }
                warnings.append("生成 zones.yaml 失败")

    if report_path is not None:
        try:
            target = Path(report_path)
            if target.parent and not target.parent.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(_render_report(summary), encoding="utf-8", newline="\n")
            summary["report_path"] = str(target)
        except OSError:
            warnings.append("HTML 报告写入失败")

    # 确保不把任何正文/原始敏感值留在返回结构中（transient_text 仅存在于局部）
    transient_text.clear()
    transient_hidden.clear()
    return summary


__all__ = ["scan_project", "IGNORED_DIR_NAMES"]
