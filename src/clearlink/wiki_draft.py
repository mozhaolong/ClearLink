"""确定性、无网络的 Wiki 摘要草稿生成器。

设计目标：
- 仅使用 Python 标准库，不调用外部 LLM、网络或第三方依赖；
- 从资源正文/标题/分类提取文本前一律经过 ``clearlink.dlp.redact`` 脱敏；
- 输出结构与 ``wiki.normalize_wiki_payload`` / ``wiki.ensure_wiki_safe`` 兼容，
  可直接作为 ``ClearLinkService.publish_wiki`` 的 payload；
- 对空内容、极短内容、全敏感内容均给出合法摘要（除非 resource 本身非法）。
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from . import dlp as dlp_module
from . import wiki as wiki_module
from .errors import NotFoundError, PermissionDeniedError, ValidationError

GENERATED_BY = "deterministic-drafter"

ABSTRACT_MAX_CHARS = 400
MAX_SOURCE_LINE_CHARS = 300

# 内部数量上限取得比规范更保守，保证总文本长度远低于 4000 字符上限。
_TOPICS_MAX_ITEMS = 8
_TOPICS_MAX_LEN = 60
_ENTITIES_MAX_ITEMS = 8
_ENTITIES_MAX_LEN = 80
_HIGHLIGHTS_MAX_ITEMS = 5
_HIGHLIGHTS_MAX_LEN = 300
_QUESTIONS_MAX_ITEMS = 4
_QUESTIONS_MAX_LEN = 200

_CATEGORY_LABELS = {
    "finance": "财务",
    "risk": "风险",
    "hr": "人力资源",
    "handbook": "手册",
    "mna": "并购",
    "general": "通用",
    "legal": "法务",
    "tech": "技术",
    "engineering": "工程",
    "ops": "运维",
    "product": "产品",
    "sales": "销售",
    "marketing": "市场",
    "research": "研究",
}

_TITLE_STOPWORDS = {
    "内部",
    "草稿",
    "绝密",
    "机密",
    "秘密",
    "公开",
    "公开版",
    "副本",
    "最终版",
    "最新版",
}

_LABEL_STOPWORDS = {
    "编制",
    "备注",
    "说明",
    "提醒",
    "审批提醒",
    "内部备注",
    "总结",
    "概述",
}

# 含敏感信息且带这些关键词的行通常只用于承载联系方式/凭证，不进入摘要。
_SENSITIVE_LINE_KEYWORDS = (
    "邮箱",
    "邮件",
    "电话",
    "手机",
    "联系方式",
    "联系人",
    "对接人",
    "身份证",
    "银行卡",
    "账户",
    "账号",
    "收款",
    "密钥",
    "密码",
    "口令",
    "token",
    "secret",
    "api key",
    "apikey",
    "password",
)

_PLACEHOLDER_RE = re.compile(r"\[REDACTED(?::[A-Z_]+)?\]")

_ENTITY_RE = re.compile(
    r"[\u4e00-\u9fffA-Za-z0-9·&]{0,24}(?:"
    r"股份有限公司|有限责任公司|有限公司|公司|大学|学院|研究院|研究所|"
    r"委员会|项目组|财务组|法务组|招聘组|采购组|实验室|银行|中心|部门|团队"
    r")"
)


def _redact(text: str) -> Tuple[str, List[str]]:
    """多轮 DLP 脱敏，返回 (脱敏后文本, 命中类型列表)。

    正常情况下 ``dlp.redact`` 一次即可保证输出不再命中；这里保留多轮与兜底，
    防止极端重叠命中绕过。
    """
    if not isinstance(text, str) or not text:
        return "", []
    current = text
    hit_types: List[str] = []
    for _ in range(3):
        current, findings = dlp_module.redact(current)
        for finding in findings:
            if finding.type not in hit_types:
                hit_types.append(finding.type)
        if not findings:
            break
    else:
        remaining = dlp_module.detect(current)
        if remaining:
            pieces: List[str] = []
            cursor = 0
            for finding in remaining:
                pieces.append(current[cursor : finding.start])
                pieces.append(f"[REDACTED:{finding.type.upper()}]")
                cursor = finding.end
            pieces.append(current[cursor:])
            cleaned = "".join(pieces)
            if dlp_module.detect(cleaned):
                cleaned = "[REDACTED]"
            current = cleaned
    return current, hit_types


def _truncate(text: str, limit: int) -> str:
    """按字符数截断文本，尽量在标点处收尾并保证结果不超过 limit。"""
    value = (text or "").strip()
    if limit <= 0:
        return ""
    if len(value) <= limit:
        return value
    if limit == 1:
        return "…"
    cut = value[: limit - 1]
    min_index = max(len(cut) // 2, 0)
    for idx in range(len(cut) - 1, min_index - 1, -1):
        if cut[idx] in "。！？!?；;，,、 ":
            candidate = cut[: idx + 1].strip()
            if candidate:
                return candidate if len(candidate) <= limit else candidate[: limit - 1] + "…"
    return cut.rstrip() + "…"


def _compact_text(text: str) -> str:
    return re.sub(
        r"[\s#*_`~（）()【】\[\]{}<>《》、,，.。:：;；!！?？\-—_/|\\\"'“”‘’]+",
        "",
        text or "",
    ).lower()


def _is_pure_title_line(line: str, compact_title: str) -> bool:
    """判断是否为空行、Markdown 标题行、与文档标题重复的纯标题行。"""
    stripped = (line or "").strip()
    if not stripped:
        return True
    if re.match(r"^#{1,6}(?:\s+|$)", stripped):
        return True
    body = re.sub(r"^(?:[-*+•]|\d+[.、)])\s*", "", stripped).strip()
    body = body.strip("#*_ ").strip()
    if not body:
        return True
    compact = _compact_text(body)
    if compact_title and compact:
        if compact == compact_title:
            return True
        # 例如正文首行比资源标题多出项目名前缀
        if compact_title in compact and len(compact) <= len(compact_title) + 12:
            return True
        # 例如正文首行只写了资源标题的一部分
        if compact in compact_title and len(compact) >= 4 and len(compact) * 2 >= len(compact_title):
            return True
    # 单独成行的短标签（以冒号结尾且无句子标点）视为标题行
    if len(body) <= 20 and body.endswith(("：", ":")) and not re.search(r"[，,。；;！？!?]", body):
        return True
    return False


def _is_mostly_redacted(line: str) -> bool:
    visible = _PLACEHOLDER_RE.sub("", line)
    visible = re.sub(r"[\s，,。；;：:、.!！?？\[\]（）()【】\"'“”‘’/|\\\-—_]+", "", visible)
    return len(visible) < 4


def _has_contact_keyword(line: str) -> bool:
    lowered = (line or "").lower()
    return any(keyword in lowered for keyword in _SENSITIVE_LINE_KEYWORDS)


def _title_core(title: str) -> str:
    """提取去除括号补充语与常见修饰词后的标题核心，用于识别纯标题行。"""
    without_brackets = re.sub(r"[（(【\[].*?[）)】\]]", " ", title or "")
    parts = re.split(r"[\s\-—_/|]+", without_brackets)
    kept = [
        part
        for part in parts
        if part and part.lower() not in _TITLE_STOPWORDS and not _PLACEHOLDER_RE.search(part)
    ]
    core = _compact_text("".join(kept))
    return core or _compact_text(title)


def _extract_informative_lines(content: str, safe_title: str) -> Tuple[List[str], List[str]]:
    """从正文中提取经过脱敏的有效行，并返回命中的敏感类型。"""
    normalized = content.replace("\r\n", "\n").replace("\r", "\n")
    redacted_content, hit_types = _redact(normalized)
    compact_title = _title_core(safe_title)
    lines: List[str] = []
    seen = set()
    for raw_line in redacted_content.split("\n"):
        stripped = raw_line.strip()
        if not stripped:
            continue
        if len(stripped) > MAX_SOURCE_LINE_CHARS:
            continue
        if _is_pure_title_line(stripped, compact_title):
            continue
        line = re.sub(r"^#{1,6}\s*", "", stripped).strip()
        line, types = _redact(line)
        for item in types:
            if item not in hit_types:
                hit_types.append(item)
        line = re.sub(r"^(?:[-*+•]|\d+[.、)])\s+", "", line).strip()
        line = re.sub(r"[ \t\u3000]+", " ", line)
        if not line:
            continue
        had_redaction = bool(types) or bool(_PLACEHOLDER_RE.search(line))
        if had_redaction and (_is_mostly_redacted(line) or _has_contact_keyword(line)):
            continue
        if line in seen:
            continue
        seen.add(line)
        lines.append(line)
    return lines, hit_types


def _build_abstract(
    lines: List[str], safe_title: str, safe_category: str, hit_types: List[str]
) -> str:
    joined = re.sub(r"\s+", " ", " ".join(lines)).strip()
    if len(joined) >= 10:
        abstract = _truncate(joined, ABSTRACT_MAX_CHARS)
    elif joined:
        template = (
            f"《{safe_title}》摘要草稿：{joined}（类别：{safe_category}）。"
            "内容由确定性规则提取，请机主核对后发布。"
        )
        abstract = _truncate(template, ABSTRACT_MAX_CHARS)
    elif hit_types:
        template = (
            f"《{safe_title}》原文主要为敏感信息或有效正文不足（类别：{safe_category}）。"
            "已通过 DLP 脱敏处理，请机主核对后补充摘要。"
        )
        abstract = _truncate(template, ABSTRACT_MAX_CHARS)
    else:
        template = (
            f"《{safe_title}》暂无可提取的正文内容（类别：{safe_category}）。"
            "这是由确定性规则生成的占位摘要，请机主发布前核对补充。"
        )
        abstract = _truncate(template, ABSTRACT_MAX_CHARS)
    abstract = abstract.strip()
    if len(abstract) < 10:
        abstract = (abstract + "（请机主核对补充）").strip()
    # 兜底再脱敏一次，确保任何路径都不会写出敏感值
    return _redact(abstract)[0].strip()


def _split_title(title: str) -> List[str]:
    parts = re.split(r"[\s（）()【】\[\]{}<>《》、,，:：;；/|\\\-—_]+", title or "")
    out: List[str] = []
    for part in parts:
        value = part.strip(" .·*#_")
        if len(value) < 2:
            continue
        if value.isdigit():
            continue
        if all(ch.isdigit() or ch in ".-_/" for ch in value):
            continue
        if value.lower() in _TITLE_STOPWORDS:
            continue
        if _PLACEHOLDER_RE.search(value):
            continue
        out.append(value)
    return out


def _build_topics(
    lines: List[str], safe_title: str, safe_category: str, raw_category: str
) -> List[str]:
    candidates: List[str] = []
    mapped = _CATEGORY_LABELS.get((raw_category or "").strip().lower(), "")
    if mapped:
        candidates.append(mapped)
    elif safe_category and safe_category != "未分类":
        candidates.append(safe_category)
    for part in _split_title(safe_title):
        candidates.append(part)
    for line in lines:
        match = re.match(r"^([^：:]{2,20})[：:]", line)
        if not match:
            continue
        label = match.group(1).strip()
        if label in _LABEL_STOPWORDS:
            continue
        if _PLACEHOLDER_RE.search(label):
            continue
        if re.fullmatch(r"[\d\s.\-/%]+", label):
            continue
        candidates.append(label)

    out: List[str] = []
    seen = set()
    for candidate in candidates:
        text = _redact(candidate)[0]
        text = re.sub(r"\s+", " ", text).strip()
        if len(text) < 2:
            continue
        text = _truncate(text, _TOPICS_MAX_LEN)
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(text)
        if len(out) >= _TOPICS_MAX_ITEMS:
            break
    if not out:
        out = ["通用资料"]
    return out


def _build_entities(lines: List[str], safe_title: str) -> List[str]:
    texts = [safe_title] + list(lines)
    out: List[str] = []
    seen = set()
    for text in texts:
        tokens = re.split(
            r"[，,。；;：:、\s/|（）()\[\]【】{}<>《》\"'“”‘’!！?？]+", text or ""
        )
        for token in tokens:
            candidate = token.strip("·-—_")
            if len(candidate) < 3 or len(candidate) > 40:
                continue
            if _PLACEHOLDER_RE.search(candidate):
                continue
            match = _ENTITY_RE.search(candidate)
            if not match:
                continue
            entity = _redact(match.group(0))[0].strip()
            if not entity or _PLACEHOLDER_RE.search(entity):
                continue
            entity = _truncate(entity, _ENTITIES_MAX_LEN)
            key = entity.lower()
            if key in seen:
                continue
            seen.add(key)
            out.append(entity)
            if len(out) >= _ENTITIES_MAX_ITEMS:
                return out
    return out


def _build_highlights(lines: List[str], hit_types: List[str]) -> List[str]:
    out: List[str] = []
    seen = set()
    for line in lines:
        item = _truncate(re.sub(r"\s+", " ", line).strip(), _HIGHLIGHTS_MAX_LEN)
        if len(item) < 2:
            continue
        key = item.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
        if len(out) >= _HIGHLIGHTS_MAX_ITEMS:
            break
    if not out:
        if hit_types:
            out = ["原文包含敏感信息，已由确定性规则脱敏；请机主核对后发布。"]
        else:
            out = ["原文内容为空或有效信息不足，请机主补充可公开要点。"]
    return out


def _build_questions(safe_title: str, topics: List[str], has_purposes: bool) -> List[str]:
    candidates: List[str] = [f"《{safe_title}》主要包含哪些内容？"]
    if topics:
        if len(topics) >= 2:
            candidates.append(f"关于{topics[0]}与{topics[1]}有哪些关键要点？")
        else:
            candidates.append(f"关于{topics[0]}有哪些关键要点？")
    if has_purposes:
        candidates.append("该资源允许用于哪些申请用途？")
    candidates.append("如需获取完整内容或更多细节，应如何提交审批申请？")
    candidates.append("该资源是否提供脱敏版本或受控摘要？")

    out: List[str] = []
    seen = set()
    for candidate in candidates:
        question = _redact(candidate)[0]
        question = re.sub(r"\s+", " ", question).strip()
        if not question:
            continue
        question = _truncate(question, _QUESTIONS_MAX_LEN)
        key = question.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(question)
        if len(out) >= _QUESTIONS_MAX_ITEMS:
            break
    return out


def _fit_total_length(payload: Dict[str, Any]) -> Dict[str, Any]:
    """确保 ``wiki.wiki_text(payload)`` 不超过规范总长度上限。"""
    limit = wiki_module.WIKI_TOTAL_MAX_CHARS
    while len(wiki_module.wiki_text(payload)) > limit:
        removed = False
        for key in ("suggested_questions", "highlights", "entities", "topics"):
            items = payload.get(key)
            if items:
                items.pop()
                removed = True
                break
        if not removed:
            break
    return payload


def draft_wiki(resource: Dict[str, Any]) -> Dict[str, Any]:
    """基于资源内容确定性生成安全的 Wiki 草稿 payload。

    输入 resource 至少包含 ``id/title/content/category``，可选 ``allowed_purposes``
    （其余字段如 ``wiki/zone/owner_id`` 会被忽略）。输出为可直接传给
    ``ClearLinkService.publish_wiki`` 的规范化 payload。
    """
    if not isinstance(resource, dict):
        raise ValidationError("resource 必须是字典对象")
    resource_id = resource.get("id")
    if not isinstance(resource_id, str) or not resource_id.strip():
        raise ValidationError("resource.id 不能为空")
    title = resource.get("title")
    content = resource.get("content")
    category = resource.get("category")
    if not isinstance(title, str):
        raise ValidationError("resource.title 必须是字符串")
    if not isinstance(content, str):
        raise ValidationError("resource.content 必须是字符串")
    if not isinstance(category, str):
        raise ValidationError("resource.category 必须是字符串")

    redacted_title, title_types = _redact(title)
    redacted_category, category_types = _redact(category)
    safe_title = _truncate(redacted_title.strip() or "未命名资料", 60)
    safe_category = _truncate(redacted_category.strip() or "未分类", 30)
    lines, hit_types = _extract_informative_lines(content, safe_title)
    for item in title_types + category_types:
        if item not in hit_types:
            hit_types.append(item)

    purposes = resource.get("allowed_purposes")
    has_purposes = isinstance(purposes, (list, tuple)) and any(
        isinstance(item, str) and item.strip() for item in purposes
    )
    topics = _build_topics(lines, safe_title, safe_category, category)

    payload: Dict[str, Any] = {
        "abstract": _build_abstract(lines, safe_title, safe_category, hit_types),
        "topics": topics,
        "entities": _build_entities(lines, safe_title),
        "highlights": _build_highlights(lines, hit_types),
        "suggested_questions": _build_questions(safe_title, topics, has_purposes),
        "generated_by": GENERATED_BY,
    }
    payload = _fit_total_length(payload)
    normalized = wiki_module.normalize_wiki_payload(payload)
    wiki_module.ensure_wiki_safe(normalized)
    return normalized


def draft_wiki_for_store(store: Any, resource_id: str, actor_id: str) -> Dict[str, Any]:
    """从 Store 读取资源并生成 Wiki 草稿（只读，不修改 store/service）。

    仅资源机主可生成草稿，避免其他成员在发布前读取未公开摘要。
    """
    if not isinstance(resource_id, str) or not resource_id.strip():
        raise ValidationError("resource_id 不能为空")
    if not isinstance(actor_id, str) or not actor_id.strip():
        raise PermissionDeniedError("只有资源机主可以生成 Wiki 草稿")
    resource: Optional[Dict[str, Any]] = store.get_resource(resource_id.strip())
    if resource is None:
        raise NotFoundError(f"资源不存在: {resource_id}")
    if resource.get("owner_id") != actor_id.strip():
        raise PermissionDeniedError("只有资源机主可以生成 Wiki 草稿")
    return draft_wiki(resource)


__all__ = ["GENERATED_BY", "draft_wiki", "draft_wiki_for_store"]
