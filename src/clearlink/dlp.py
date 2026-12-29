"""内置 DLP 检测与脱敏（零第三方依赖），可选 Presidio 适配。

安全约定：
- 审计/日志只使用 `summary_counts()` 或 `Finding.to_dict()`（不含原文值）。
- `redact()` 输出不可逆占位符，本地不保存映射表。
- 异常信息与 Finding 的字符串表示均不得包含原文敏感值。
"""

from __future__ import annotations

import ipaddress
import os
import re
import threading
import unicodedata
from dataclasses import dataclass
from datetime import date
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

_TYPE_PRIORITY = {
    "private_key": 100,
    "api_key": 90,
    "id_card": 80,
    "bank_card": 70,
    "phone": 60,
    "ssn_us": 55,
    "email": 50,
    "ipv4": 30,
    "person": 20,
    "location": 20,
    "organization": 20,
}

# 常见零宽/不可见格式字符（另会跳过 Unicode Cf 类别字符）
_ZERO_WIDTH = {
    "\u200b",
    "\u200c",
    "\u200d",
    "\u2060",
    "\ufeff",
    "\u00ad",
    "\u034f",
    "\u061c",
    "\u180e",
    "\ufe0e",
    "\ufe0f",
}
# 常见 Unicode 空白（归一化为普通空格）
_SPACE_CODEPOINTS = {
    0x00A0,
    0x1680,
    0x202F,
    0x205F,
    0x3000,
    *range(0x2000, 0x200B),
}
# 常见连字符/破折号变体（归一化为 '-'）
_DASH_CODEPOINTS = {0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212}
# 常见弯引号（归一化为直引号）
_QUOTE_MAP = {
    "\u2018": "'",
    "\u2019": "'",
    "\u201a": "'",
    "\u201b": "'",
    "\u201c": '"',
    "\u201d": '"',
    "\u201e": '"',
    "\u201f": '"',
}

# 私钥/PGP 私钥块
_PEM_HEADER_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----", re.IGNORECASE
)
_PEM_END_RE = re.compile(
    r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----", re.IGNORECASE
)
_PEM_BETWEEN_RE = re.compile(r"[A-Za-z0-9+/=\s:,\-]*")
_PEM_BODY_LINE_RE = re.compile(r"^[ \t]*[A-Za-z0-9+/=]{8,}[ \t]*$")
_PEM_FIELD_LINE_RE = re.compile(r"^[ \t]*[A-Za-z][A-Za-z0-9-]*:[^\r\n]*$")

# 赋值型凭据关键字（长关键字放前面，避免只匹配到后缀）
_API_ASSIGN_KEYWORDS = (
    r"aws[_-]?secret[_-]?access[_-]?key"
    r"|secret[_-]?access[_-]?key"
    r"|access[_-]?token"
    r"|refresh[_-]?token"
    r"|auth[_-]?token"
    r"|id[_-]?token"
    r"|client[_-]?secret"
    r"|secret[_-]?key"
    r"|api[_-]?key"
    r"|apikey"
    r"|password"
    r"|passwd"
    r"|pwd"
    r"|token"
    r"|secret"
    r"|密码|口令|密钥"
)

_RAW_PATTERNS: Sequence[Tuple[str, "re.Pattern[str]"]] = (
    # 多种真实 API key / Token 形态
    ("api_key", re.compile(r"(?<![A-Za-z0-9_-])oc_sk_[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])")),
    ("api_key", re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])")),
    (
        "api_key",
        re.compile(
            r"(?<![A-Za-z0-9_-])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}(?![A-Za-z0-9_-])"
        ),
    ),
    (
        "api_key",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}(?![A-Za-z0-9_])"
        ),
    ),
    (
        "api_key",
        re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_])"),
    ),
    (
        "api_key",
        re.compile(r"(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])"),
    ),
    (
        "api_key",
        re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"),
    ),
    ("api_key", re.compile(r"(?<![A-Za-z0-9_])xox[a-z]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])")),
    (
        "api_key",
        re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
    ),
    (
        "api_key",
        re.compile(
            r"(?i)(?<![A-Za-z0-9_])Bearer\s+[\"']?[A-Za-z0-9._~+/=-]{10,}[\"']?"
        ),
    ),
    (
        "api_key",
        re.compile(
            r"(?i)(?<![A-Za-z])(?P<keyq>[\"']?)(?:"
            + _API_ASSIGN_KEYWORDS
            + r")(?P=keyq)\s*[:=：]\s*(?:"
            r"\"(?=[^\"\r\n]*[!-~])[^\"\r\n]{6,160}\""
            r"|'(?=[^'\r\n]*[!-~])[^'\r\n]{6,160}'"
            r"|[A-Za-z0-9._~+/=!@#$%^&*?@-]{6,}"
            r")"
        ),
    ),
    # 中国大陆 18 位身份证：支持空格/连字符分组，校验时去除分隔符
    (
        "id_card",
        re.compile(
            r"(?<![0-9A-Za-z])[1-9](?:[ \t-]?[0-9]){5}[ \t-]?(?:18|19|20)[0-9]{2}[ \t-]?"
            r"(?:0[1-9]|1[0-2])[ \t-]?(?:0[1-9]|[12][0-9]|3[01])[ \t-]?[0-9]{3}[ \t-]?[0-9Xx](?![0-9A-Za-z])"
        ),
    ),
    # 中国大陆手机号：支持 +86/86/0086、空格/连字符/点/括号/Tab 分隔与全角/零宽归一化
    (
        "phone",
        re.compile(
            r"(?<![0-9A-Za-z])(?:(?:\+?86|0086)[\s().-]{0,6})?1[\s().-]{0,3}[3-9]"
            r"(?:[\s().-]{0,3}[0-9]){9}(?![0-9A-Za-z])(?!(?:[\s().-]*[0-9]))"
        ),
    ),
    (
        "email",
        re.compile(
            r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}(?![A-Za-z0-9])"
        ),
    ),
    # 16~19 位银行卡：支持空格/连字符/点分组，具体长度与 Luhn 在 _collect 中校验
    (
        "bank_card",
        re.compile(r"(?<![0-9A-Za-z])[0-9](?:[ .\t-]{0,3}[0-9]){15,18}(?![0-9A-Za-z])(?!(?:[ .\t-]*[0-9]))"),
    ),
    # 内置 IPv4：四段 0~255，本地/占位/版本号上下文在 _collect 中过滤；
    # 尾部允许英文句号（句末标点），但拒绝 8.8.8.8.9 / 8.8.8.8.example 这类更长分段
    (
        "ipv4",
        re.compile(
            r"(?<![0-9A-Za-z.])\d{1,3}(?:\.\d{1,3}){3}"
            r"(?![0-9A-Za-z]|\.[0-9A-Za-z])"
        ),
    ),
)

# 明显本地/占位 IPv4 网段：不视为需要脱敏的“真实可路由 IP”
_LOCAL_IPV4_NETWORKS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("255.255.255.255/32"),
)

# 文档示例占位符（大小写不敏感）：用于过滤凭据规则误报
_PLACEHOLDER_EXACT_RE = re.compile(
    r"^(?:"
    r"(?:your|my)[_-]?(?:api[_-]?key|token|password|passwd|secret|key|credential)(?:[_-]?here)?"
    r"|(?:api[_-]?key|token|password|passwd|secret|key|credential)(?:[_-]?here)?"
    r"|(?:change|replace|update)[_-]?me(?:[_-].*)?"
    r"|(?:example|sample|dummy|fake|placeholder|todo)"
    r"(?:[_-]?(?:api[_-]?key|token|password|passwd|secret|key|value))?"
    r"|x{3,}|\*{3,}|\.{3,}|-{3,}"
    r")$",
    re.IGNORECASE,
)

# Presidio 可选适配：进程级单例缓存（不在每次 detect 时重新实例化）
_PRESIDIO_LOCK = threading.Lock()
_PRESIDIO_CACHE: Dict[str, Optional[Any]] = {}

_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK = "10X98765432"
_VALID_ID_PROVINCES = {
    "11", "12", "13", "14", "15",
    "21", "22", "23",
    "31", "32", "33", "34", "35", "36", "37",
    "41", "42", "43", "44", "45", "46",
    "50", "51", "52", "53", "54",
    "61", "62", "63", "64", "65",
    "71", "81", "82",
}

_PRESIDIO_TYPE_MAP = {
    "EMAIL_ADDRESS": "email",
    "PHONE_NUMBER": "phone",
    "CREDIT_CARD": "bank_card",
    "US_SSN": "ssn_us",
    "IP_ADDRESS": "ipv4",
    "PERSON": "person",
    "LOCATION": "location",
    "ORGANIZATION": "organization",
}


@dataclass(frozen=True)
class Finding:
    type: str
    start: int
    end: int
    raw: str = ""  # 仅内部脱敏使用；repr 隐藏，to_dict 不输出

    def __repr__(self) -> str:  # pragma: no cover - 防御性
        return f"Finding(type={self.type!r}, start={self.start}, end={self.end})"

    def to_dict(self) -> Dict[str, object]:
        return {"type": self.type, "start": self.start, "end": self.end}


def normalize_text(text: str) -> Tuple[str, List[int]]:
    """规范化全角 ASCII、去零宽/不可见字符，并返回规范化位置到原文位置的映射。"""
    chars: List[str] = []
    index_map: List[int] = []
    source = text if isinstance(text, str) else ""
    for idx, ch in enumerate(source):
        code = ord(ch)
        if code < 0x80:
            chars.append(ch)
            index_map.append(idx)
            continue
        if ch in _ZERO_WIDTH or unicodedata.category(ch) == "Cf":
            continue
        if 0xFF01 <= code <= 0xFF5E:
            ch = chr(code - 0xFEE0)
        elif code in _SPACE_CODEPOINTS:
            ch = " "
        elif code in _DASH_CODEPOINTS:
            ch = "-"
        elif ch in _QUOTE_MAP:
            ch = _QUOTE_MAP[ch]
        chars.append(ch)
        index_map.append(idx)
    return "".join(chars), index_map


def _orig_range(index_map: List[int], start: int, end: int) -> Tuple[int, int]:
    if not index_map or start >= len(index_map) or end <= start:
        raise ValueError("empty range")
    end_idx = min(end - 1, len(index_map) - 1)
    return index_map[start], index_map[end_idx] + 1


def validate_cn_id(value: str) -> bool:
    if not isinstance(value, str):
        return False
    if not re.fullmatch(r"[1-9][0-9]{16}[0-9Xx]", value or ""):
        return False
    # 省级行政区划码粗校验（完整县级码表不在零依赖范围内）
    if value[:2] not in _VALID_ID_PROVINCES:
        return False
    try:
        year, month, day = int(value[6:10]), int(value[10:12]), int(value[12:14])
        date(year, month, day)
    except ValueError:
        return False
    total = sum(int(value[i]) * _ID_WEIGHTS[i] for i in range(17))
    expected = _ID_CHECK[total % 11]
    return value[17].upper() == expected


def luhn_valid(digits: str) -> bool:
    if not isinstance(digits, str):
        return False
    cleaned = re.sub(r"[ .\t-]", "", digits)
    if not re.fullmatch(r"[0-9]{12,19}", cleaned):
        return False
    total = 0
    parity = len(cleaned) % 2
    for idx, ch in enumerate(cleaned):
        n = int(ch)
        if idx % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _valid_bank_card_span(span: str) -> bool:
    """校验银行卡候选文本的格式，避免把多个普通数字拼成卡号。"""
    if re.fullmatch(r"\d+", span):
        return True
    if not re.fullmatch(r"\d+(?:[ .\t-]+\d+){2,}", span):
        return False
    groups = re.split(r"[ .\t-]+", span)
    return all(3 <= len(group) <= 6 for group in groups)


def _preceded_by_digit(text: str, start: int) -> bool:
    """向前跳过空格/连字符后判断是否紧邻数字（避免从长数字中截取卡号）。"""
    idx = start - 1
    while idx >= 0 and text[idx] in " .\t-":
        idx -= 1
    return idx >= 0 and text[idx].isdigit()


def _touches_decimal(text: str, start: int, end: int) -> bool:
    """若候选卡号紧邻小数点/千分位（如金额），视为非卡号。"""
    if end < len(text) and text[end] in ".," and end + 1 < len(text) and text[end + 1].isdigit():
        return True
    if start >= 2 and text[start - 1] in ".," and text[start - 2].isdigit():
        return True
    return False


def _consume_pem_body(norm: str, pos: int) -> int:
    """消费未闭合私钥块的剩余主体行，遇到普通正文即停止。"""
    nl = norm.find("\n", pos)
    line_end = len(norm) if nl == -1 else nl
    tail = norm[pos:line_end].strip()
    if tail:
        if re.fullmatch(r"[A-Za-z0-9+/=]{8,}", tail):
            end = len(norm) if nl == -1 else nl + 1
        else:
            return pos
    else:
        end = len(norm) if nl == -1 else nl + 1
    while end < len(norm):
        nl = norm.find("\n", end)
        line_end = len(norm) if nl == -1 else nl
        raw_line = norm[end:line_end].rstrip("\r")
        if not raw_line.strip():
            # 空行仅在后续仍是 PEM 主体/字段行时吞掉，否则视为正文边界
            next_cursor = len(norm) if nl == -1 else nl + 1
            if next_cursor >= len(norm):
                break
            next_nl = norm.find("\n", next_cursor)
            next_end = len(norm) if next_nl == -1 else next_nl
            next_line = norm[next_cursor:next_end].rstrip("\r")
            if _PEM_BODY_LINE_RE.fullmatch(next_line) or _PEM_FIELD_LINE_RE.fullmatch(next_line):
                end = next_cursor
                continue
            break
        if _PEM_BODY_LINE_RE.fullmatch(raw_line) or _PEM_FIELD_LINE_RE.fullmatch(raw_line):
            end = len(norm) if nl == -1 else nl + 1
            continue
        break
    return end


def _private_key_spans(norm: str) -> List[Tuple[int, int]]:
    """返回私钥块区间；完整块匹配到 END，截断块尽量吞掉后续 base64 主体。"""
    spans: List[Tuple[int, int]] = []
    cursor = 0
    while cursor < len(norm):
        header = _PEM_HEADER_RE.search(norm, cursor)
        if header is None:
            break
        end_match = _PEM_END_RE.search(norm, header.end())
        if end_match is not None:
            between = norm[header.end() : end_match.start()]
            if not _PEM_BETWEEN_RE.fullmatch(between):
                end_match = None
        if end_match is not None:
            end = end_match.end()
        else:
            end = _consume_pem_body(norm, header.end())
        end = max(end, header.end())
        spans.append((header.start(), end))
        cursor = max(end, header.end())
    return spans


def _presidio_language() -> str:
    """读取可选的 Presidio 语言配置；未设置时返回 auto（中英自动选择）。"""
    raw = os.environ.get("CLEARLINK_PRESIDIO_LANG", "")
    return raw.strip().lower() or "auto"


def _create_presidio_engine(language: str) -> Any:
    """构造 Presidio AnalyzerEngine（独立函数便于测试替换与缓存观测）。"""
    from presidio_analyzer import AnalyzerEngine  # type: ignore

    if language in ("", "auto"):
        return AnalyzerEngine()
    try:
        return AnalyzerEngine(supported_languages=[language])
    except TypeError:
        return AnalyzerEngine()


def _get_presidio_engine() -> Optional[Any]:
    """进程级单例获取 AnalyzerEngine；不可用或未启用时返回 None 并降级内置规则。"""
    if os.environ.get("CLEARLINK_DLP_ENGINE", "").strip().lower() != "presidio":
        return None
    language = _presidio_language()
    with _PRESIDIO_LOCK:
        if language not in _PRESIDIO_CACHE:
            try:
                _PRESIDIO_CACHE[language] = _create_presidio_engine(language)
            except Exception:
                _PRESIDIO_CACHE[language] = None
        return _PRESIDIO_CACHE[language]


def get_dlp_engine_status() -> Dict[str, Any]:
    """返回当前 DLP 引擎状态，供调用方观测是否发生 Presidio 降级。"""
    requested = os.environ.get("CLEARLINK_DLP_ENGINE", "").strip().lower() or "builtin"
    language = _presidio_language()
    engine = _get_presidio_engine() if requested == "presidio" else None
    loaded = engine is not None
    return {
        "requested_engine": requested,
        "active_engine": "presidio" if loaded else "builtin",
        "presidio_requested": requested == "presidio",
        "presidio_loaded": loaded,
        "language": language,
        "degraded": requested == "presidio" and not loaded,
    }


def _presidio_findings(text: str) -> List[Finding]:
    if os.environ.get("CLEARLINK_DLP_ENGINE", "").strip().lower() != "presidio":
        return []
    engine = _get_presidio_engine()
    if engine is None:
        return []
    language = _presidio_language()
    if language == "auto":
        # 默认自动支持中英：含中日韩统一表意文字时优先 zh，失败再回退 en
        candidates = ["zh", "en"] if re.search(r"[\u4e00-\u9fff]", text) else ["en"]
    else:
        candidates = [language]
        if language != "en":
            candidates.append("en")
    results = None
    for candidate in candidates:
        try:
            results = engine.analyze(text=text, language=candidate)
            break
        except Exception:
            continue
    if results is None:
        return []
    findings: List[Finding] = []
    for result in results:
        mapped = _PRESIDIO_TYPE_MAP.get(getattr(result, "entity_type", ""))
        if not mapped:
            continue
        start, end = int(result.start), int(result.end)
        if 0 <= start < end <= len(text):
            findings.append(Finding(mapped, start, end))
    return findings


def _validate_ipv4_candidate(norm: str, start: int, end: int, matched: str) -> bool:
    """校验 IPv4 候选：四段 0~255，过滤本地/占位地址与版本号上下文。"""
    parts = matched.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit() or len(part) > 3:
            return False
        if len(part) > 1 and part.startswith("0"):
            return False
        if int(part) > 255:
            return False
    try:
        address = ipaddress.IPv4Address(matched)
    except ValueError:
        return False
    for network in _LOCAL_IPV4_NETWORKS:
        if address in network:
            return False
    prefix = norm[max(0, start - 16) : start].lower()
    if re.search(r"(?:version|ver\.?|版本(?:号)?)\s*[:=]?\s*$", prefix):
        return False
    return True


def _extract_credential_value(matched: str) -> Optional[str]:
    """从凭据赋值/认证头命中中提取候选值，用于占位符误报过滤。"""
    lowered = matched.lower()
    if lowered.startswith("bearer "):
        return matched[7:].strip().strip("\"'")
    sep = re.search(r"[:=：]", matched)
    if sep is None:
        return None
    value = matched[sep.end() :].strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1]
    return value.strip()


def _looks_like_placeholder(value: str) -> bool:
    """判断凭据候选值是否为常见文档示例占位符（大小写不敏感）。"""
    if not isinstance(value, str):
        return True
    text = value.strip().strip("\"'").strip()
    if not text:
        return True
    lower = text.lower()
    if _PLACEHOLDER_EXACT_RE.match(lower):
        return True
    if re.fullmatch(r"<[^>]{1,80}>", text):
        return True
    if re.fullmatch(r"\$\{[^}]{1,80}\}|\$[A-Z_][A-Z0-9_]{2,}", text):
        return True
    compact = re.sub(r"[\s._\-*/]", "", lower)
    if len(compact) >= 6 and len(set(compact)) == 1:
        return True
    if compact and set(compact) <= {"x", "*", ".", "-", "_"}:
        return True
    # sk-xxxx / sk_live_xxxx 这类前缀 + 全占位后缀
    prefix_match = re.match(r"^(?:sk|pk|rk|api|key|tok|token|secret)[-_](.+)$", lower)
    if prefix_match:
        suffix = re.sub(r"[\s._\-*/]", "", prefix_match.group(1))
        if suffix and (
            len(set(suffix)) == 1 and (len(suffix) >= 4 or suffix[0] in "x*.")
        ):
            return True
    return False


def _collect(text: str, types: Optional[Iterable[str]] = None) -> List[Finding]:
    norm, index_map = normalize_text(text)
    if not norm:
        return []
    wanted: Optional[Set[str]]
    if not types:
        wanted = None
    elif isinstance(types, str):
        wanted = {types}
    else:
        wanted = set(types) or None

    candidates: List[Finding] = []

    def add_span(ftype: str, start: int, end: int) -> None:
        if wanted is not None and ftype not in wanted:
            return
        start_orig, end_orig = _orig_range(index_map, start, end)
        candidates.append(Finding(ftype, start_orig, end_orig, raw=text[start_orig:end_orig]))

    if wanted is None or "private_key" in wanted:
        for start, end in _private_key_spans(norm):
            add_span("private_key", start, end)

    for ftype, pattern in _RAW_PATTERNS:
        if wanted is not None and ftype not in wanted:
            continue
        pos = 0
        while pos <= len(norm):
            match = pattern.search(norm, pos)
            if match is None:
                break
            matched = match.group(0)
            valid = True
            if ftype == "id_card":
                valid = validate_cn_id(re.sub(r"[ \t-]", "", matched))
            elif ftype == "bank_card":
                if _touches_decimal(norm, match.start(), match.end()):
                    valid = False
                digits = re.sub(r"\D", "", matched)
                valid = (
                    16 <= len(digits) <= 19
                    and luhn_valid(digits)
                    and _valid_bank_card_span(matched)
                    and not _preceded_by_digit(norm, match.start())
                    and not _touches_decimal(norm, match.start(), match.end())
                )
            elif ftype == "api_key":
                candidate_value = _extract_credential_value(matched)
                if candidate_value is not None:
                    if _looks_like_placeholder(candidate_value):
                        valid = False
                elif _looks_like_placeholder(matched):
                    valid = False
            elif ftype == "ipv4":
                valid = _validate_ipv4_candidate(
                    norm, match.start(), match.end(), matched
                )
            if valid:
                add_span(ftype, match.start(), match.end())
                pos = match.end()
            else:
                # 候选非法时仅前进一个字符，避免较长非法候选遮蔽内部合法命中
                pos = match.start() + 1

    for finding in _presidio_findings(text):
        if wanted is not None and finding.type not in wanted:
            continue
        candidates.append(finding)

    # 重叠合并：重叠候选合并为区间并集（类型取最高优先级），避免前缀赋值把整个私钥块切碎/丢弃
    candidates.sort(key=lambda f: (f.start, -_TYPE_PRIORITY.get(f.type, 10), -(f.end - f.start)))
    merged: List[Finding] = []
    for cand in candidates:
        if merged and cand.start < merged[-1].end:
            prev = merged[-1]
            best_type = (
                prev.type
                if _TYPE_PRIORITY.get(prev.type, 10) >= _TYPE_PRIORITY.get(cand.type, 10)
                else cand.type
            )
            new_end = max(prev.end, cand.end)
            merged[-1] = Finding(best_type, prev.start, new_end)
        else:
            merged.append(cand)
    merged.sort(key=lambda f: (f.start, f.end))
    return merged


def detect(text: str, types: Optional[Iterable[str]] = None) -> List[Finding]:
    """检测文本中的敏感信息，返回不重叠的 Finding（不包含明文值输出）。"""
    if not isinstance(text, str) or not text:
        return []
    return _collect(text, types)


def redact(text: str, types: Optional[Iterable[str]] = None) -> Tuple[str, List[Finding]]:
    """不可逆脱敏，返回 (清洗后文本, 命中的 findings)。"""
    if not isinstance(text, str) or not text:
        return "", []
    findings = _collect(text, types)
    if not findings:
        return text, []
    pieces: List[str] = []
    cursor = 0
    for finding in findings:
        if finding.start < cursor:
            continue
        pieces.append(text[cursor : finding.start])
        pieces.append(f"[REDACTED:{finding.type.upper()}]")
        cursor = finding.end
    pieces.append(text[cursor:])
    return "".join(pieces), findings


def summary_counts(findings: Iterable[Finding]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for finding in findings:
        counts[finding.type] = counts.get(finding.type, 0) + 1
    return counts


def scan_summary(text: str) -> Dict[str, int]:
    return summary_counts(detect(text))


def contains_sensitive(text: str) -> bool:
    return bool(detect(text))


def fullwidth_to_halfwidth(value: str) -> str:
    """用于测试/调试的简单规范化转换。"""
    return unicodedata.normalize("NFKC", value or "")
