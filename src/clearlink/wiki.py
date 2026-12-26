"""Wiki 摘要：结构校验、安全 lint、卡片与文本构造。

Wiki 是黄色区（AMBER）的「先看摘要、再批量申请」基础：
- 只允许机主发布；
- 发布前必须通过 DLP 检查，禁止包含 API key / 证件号 / 手机号 / 邮箱 / 银行卡等敏感值；
- 版本递增，审批条目记录申请时的 wiki_version 快照。
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from . import dlp as dlp_module
from .errors import ValidationError
from .models import clean_str, clean_str_list

WIKI_TOTAL_MAX_CHARS = 4000
_CANONICAL_TEXT_KEYS = (
    "abstract",
    "generated_by",
    "topics",
    "entities",
    "highlights",
    "suggested_questions",
)
_METADATA_KEYS = ("wiki_version", "updated_at", "updated_by")


def _as_list(value: Any, field: str, max_items: int, max_len: int) -> List[str]:
    return clean_str_list(value, field, max_items=max_items, max_len=max_len)


def _safe_str_list(value: Any) -> List[str]:
    """容错读取字符串列表：忽略空白与非字符串项，不修改原字段。"""
    if not isinstance(value, (list, tuple)):
        return []
    return [item.strip() for item in value if isinstance(item, str) and item.strip()]


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _flatten_text(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple)):
        out: List[str] = []
        for item in value:
            out.extend(_flatten_text(item))
        return out
    if isinstance(value, dict):
        out = []
        for key in sorted(value, key=lambda k: str(k)):
            out.extend(_flatten_text(value[key]))
        return out
    return []


def _scan_text(wiki: Any) -> str:
    """收集用于 DLP 检查的文本：规范字段 + 额外未知字段（排除版本/审计元数据）。"""
    if not isinstance(wiki, dict):
        return ""
    parts: List[str] = []
    base = wiki_text(wiki)
    if base:
        parts.append(base)
    for key in sorted(wiki, key=lambda k: str(k)):
        if key in _CANONICAL_TEXT_KEYS or key in _METADATA_KEYS:
            continue
        parts.extend(_flatten_text(wiki[key]))
    return "\n".join(parts)


def normalize_wiki_payload(payload: Any) -> Dict[str, Any]:
    """校验并规范化机主提交的 Wiki 结构（未含版本/时间字段）。"""
    if not isinstance(payload, dict):
        raise ValidationError("Wiki 必须是 JSON 对象")
    abstract = clean_str(payload.get("abstract"), "abstract", required=True, min_len=10, max_len=800)
    topics = _as_list(payload.get("topics"), "topics", 12, 60)
    entities = _as_list(payload.get("entities"), "entities", 20, 80)
    highlights = _as_list(payload.get("highlights"), "highlights", 10, 300)
    questions = _as_list(payload.get("suggested_questions"), "suggested_questions", 8, 200)
    generated_by = clean_str(
        payload.get("generated_by"), "generated_by", max_len=80, default="owner-agent"
    ) or "owner-agent"
    wiki = {
        "abstract": abstract,
        "topics": topics,
        "entities": entities,
        "highlights": highlights,
        "suggested_questions": questions,
        "generated_by": generated_by,
    }
    text = wiki_text(wiki)
    if len(text) > WIKI_TOTAL_MAX_CHARS:
        raise ValidationError(f"Wiki 摘要总长度不能超过 {WIKI_TOTAL_MAX_CHARS} 字符")
    return wiki


def wiki_text(wiki: Dict[str, Any]) -> str:
    parts: List[str] = []
    if not isinstance(wiki, dict) or not wiki:
        return ""
    for key in ("abstract", "generated_by"):
        value = wiki.get(key)
        if isinstance(value, str) and value:
            parts.append(value)
    for key in ("topics", "entities", "highlights", "suggested_questions"):
        value = wiki.get(key)
        if isinstance(value, (list, tuple)):
            for item in value:
                text = str(item)
                if text.strip():
                    parts.append(text)
    return "\n".join(parts)


def find_sensitive(wiki: Dict[str, Any]) -> List[Any]:
    return dlp_module.detect(_scan_text(wiki))


def ensure_wiki_safe(wiki: Dict[str, Any]) -> None:
    findings = find_sensitive(wiki)
    if findings:
        types = sorted({f.type for f in findings})
        # 只返回类型，不返回值
        raise ValidationError(
            "Wiki 摘要包含疑似敏感信息，请移除具体敏感值后再发布：" + ", ".join(types),
            details={"types": types},
        )


def finalize_wiki(wiki: Dict[str, Any], version: int, updated_by: str, updated_at: str) -> Dict[str, Any]:
    generated_by = wiki.get("generated_by", "owner-agent")
    if not isinstance(generated_by, str) or not generated_by.strip():
        generated_by = "owner-agent"
    out = {
        "abstract": wiki["abstract"],
        "topics": _safe_str_list(wiki.get("topics")),
        "entities": _safe_str_list(wiki.get("entities")),
        "highlights": _safe_str_list(wiki.get("highlights")),
        "suggested_questions": _safe_str_list(wiki.get("suggested_questions")),
        "generated_by": generated_by,
        "wiki_version": int(version),
        "updated_at": updated_at,
        "updated_by": updated_by,
    }
    ensure_wiki_safe(out)
    return out


def is_published(resource: Dict[str, Any]) -> bool:
    if not isinstance(resource, dict):
        return False
    wiki = resource.get("wiki")
    if not isinstance(wiki, dict):
        return False
    abstract = wiki.get("abstract")
    if not isinstance(abstract, str) or not abstract.strip():
        return False
    return _safe_int(resource.get("wiki_version") or 0) >= 1


def wiki_card(resource: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """返回可公开给请求方 Agent 的 Wiki 卡片（不含版本内部字段 updated_by）。"""
    if not isinstance(resource, dict) or not is_published(resource):
        return None
    wiki = resource["wiki"]
    abstract = wiki.get("abstract", "")
    generated_by = wiki.get("generated_by", "owner-agent")
    updated_at = wiki.get("updated_at", "")
    return {
        "abstract": abstract if isinstance(abstract, str) else "",
        "topics": _safe_str_list(wiki.get("topics")),
        "entities": _safe_str_list(wiki.get("entities")),
        "highlights": _safe_str_list(wiki.get("highlights")),
        "suggested_questions": _safe_str_list(wiki.get("suggested_questions")),
        "generated_by": (
            generated_by.strip()
            if isinstance(generated_by, str) and generated_by.strip()
            else "owner-agent"
        ),
        "wiki_version": _safe_int(resource.get("wiki_version")),
        "updated_at": updated_at if isinstance(updated_at, str) else "",
    }


def summary_text_from_wiki(wiki: Dict[str, Any]) -> str:
    """从 Wiki 生成受控摘要文本（不含原文正文）。"""
    if not isinstance(wiki, dict) or not wiki:
        return ""
    abstract = wiki.get("abstract", "")
    abstract = abstract.strip() if isinstance(abstract, str) else ""
    lines: List[str] = [abstract] if abstract else []
    highlights = _safe_str_list(wiki.get("highlights"))
    if highlights:
        if lines:
            lines.append("")
        lines.append("关键要点：")
        lines.extend(f"- {item}" for item in highlights)
    return "\n".join(lines).strip()
