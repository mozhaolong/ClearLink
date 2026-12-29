"""虚拟分区映射加载器：按 `.clearlink/zones.yaml`（或 `.json`）索引原文件入库。

设计要点：
- 零第三方依赖：内置纯标准库 YAML 子集解析器，不依赖 PyYAML；
- 不移动、不修改项目中的任何原始文件，只做只读扫描并写入 SQLite 数据库；
- 匹配优先级：内置/配置 ignore → overrides 精确路径 → rules 自上而下首条命中 → 默认分区；
- 黄色区 Wiki 必须通过结构与 DLP 敏感值校验；敏感值只报类型、不打印原文。

本模块仅使用 Python 标准库，所有写入复用 Store 的统一接口与审计哈希链。
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from . import dlp, models, wiki as wiki_module
from .errors import ValidationError
from .store import Store

ZONE_IGNORED = "IGNORED"
ZONE_UNCLASSIFIED = "UNCLASSIFIED"
DEFAULT_UNMATCHED_ZONE = ZONE_UNCLASSIFIED
DEFAULT_WIKI_DIR = ".clearlink/wiki"
DEFAULT_MANIFEST_REL = ".clearlink/zones.yaml"
DEFAULT_MANIFEST_JSON_REL = ".clearlink/zones.json"
# 内置强制忽略项：任意层级的 Git / ClearLink 元数据目录都不参与分区
BUILTIN_IGNORES: Tuple[str, ...] = (
    ".git/**",
    ".clearlink/**",
    "**/.git/**",
    "**/.clearlink/**",
)
FORCED_IGNORE_DIR_NAMES = (".git", ".clearlink")
DEFAULT_ALLOWED_PURPOSES_MAX_ITEMS = 20
DEFAULT_ALLOWED_PURPOSES_MAX_LEN = 200
RESOURCE_ID_MAX_LEN = 64
DEFAULT_MAX_TEXT_BYTES = 5 * 1024 * 1024  # 单个文本文件读取上限（5 MiB）
MAX_TEXT_BYTES_ENV = "CLEARLINK_MAX_TEXT_BYTES"
PRUNE_ARCHIVED_PREFIX = "[已删除] "

_INTEGER_RE = re.compile(r"^[+-]?\d+$")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


# ---------------------------------------------------------------- 路径与 Glob


def normalize_rel_path(value: Any) -> str:
    """把相对路径规范化为 POSIX 格式，并拒绝绝对路径与 .. 穿越。"""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("路径必须是非空字符串")
    raw = value.strip().replace("\\", "/")
    if raw.startswith("/") or _DRIVE_PREFIX_RE.match(raw):
        raise ValidationError(f"禁止使用绝对路径: {value}")
    parts: List[str] = []
    for part in raw.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise ValidationError(f"路径禁止包含 .. 穿越: {value}")
        parts.append(part)
    if not parts:
        raise ValidationError(f"路径不能为空或仅包含当前目录: {value}")
    return "/".join(parts)


def normalize_glob_pattern(pattern: Any, field: str = "pattern") -> str:
    """规范化 Glob 模式（统一 POSIX 分隔符，拒绝绝对路径与 ..）。"""
    if not isinstance(pattern, str) or not pattern.strip():
        raise ValidationError(f"{field} 必须是非空字符串")
    raw = pattern.strip().replace("\\", "/")
    if raw.startswith("/") or _DRIVE_PREFIX_RE.match(raw):
        raise ValidationError(f"{field} 禁止使用绝对路径: {pattern}")
    while raw.startswith("./"):
        raw = raw[2:]
    parts = raw.split("/")
    if ".." in parts:
        raise ValidationError(f"{field} 禁止包含 .. 穿越: {pattern}")
    # 折叠重复斜杠，但保留尾部通配结构
    cleaned = "/".join(part for part in parts if part != "")
    if not cleaned:
        raise ValidationError(f"{field} 不能为空: {pattern}")
    return cleaned


@lru_cache(maxsize=256)
def _compile_glob(pattern: str) -> "re.Pattern[str]":
    """把支持 ** / * / ? 的 Glob 编译为正则（仅内部缓存用）。"""
    out: List[str] = []
    i = 0
    length = len(pattern)
    while i < length:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < length and pattern[i + 1] == "*":
                j = i
                while j < length and pattern[j] == "*":
                    j += 1
                if j < length and pattern[j] == "/":
                    # `**/` 匹配零个或多个目录层级
                    out.append("(?:[^/]+/)*")
                    j += 1
                else:
                    out.append(".*")
                i = j
            else:
                out.append("[^/]*")
                i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def _match_normalized(rel_path: str, pattern: str) -> bool:
    return bool(_compile_glob(pattern).match(rel_path))


def match_glob(rel_path: Any, pattern: Any) -> bool:
    """按 POSIX 风格 Glob 匹配相对路径，支持 `**` 递归目录与 `*`/`?`。"""
    normalized_path = normalize_rel_path(rel_path)
    normalized_pattern = normalize_glob_pattern(pattern, "pattern")
    return _match_normalized(normalized_path, normalized_pattern)


# ---------------------------------------------------------------- YAML 子集解析


def _strip_comment(line: str, lineno: int) -> str:
    """去掉行内注释（不误伤引号内的 #），并检查引号是否闭合。"""
    out: List[str] = []
    quote: Optional[str] = None
    i = 0
    length = len(line)
    while i < length:
        ch = line[i]
        if quote == '"':
            out.append(ch)
            if ch == "\\" and i + 1 < length:
                out.append(line[i + 1])
                i += 2
                continue
            if ch == '"':
                quote = None
            i += 1
            continue
        if quote == "'":
            out.append(ch)
            if ch == "'":
                if i + 1 < length and line[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                quote = None
            i += 1
            continue
        if ch in ('"', "'") and (i == 0 or line[i - 1] in " \t:,-"):
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
        i += 1
    if quote is not None:
        raise ValidationError(f"YAML 字符串引号未闭合（第 {lineno} 行）")
    return "".join(out).rstrip()


def _parse_scalar(text: str, lineno: int) -> Any:
    """解析 YAML 标量：引号字符串、整数、布尔、null/~ 或普通字符串。"""
    value = text.strip()
    if not value:
        return None
    if value.startswith('"'):
        try:
            parsed = json.loads(value)
        except ValueError as exc:
            raise ValidationError(f"YAML 双引号字符串非法（第 {lineno} 行）") from exc
        if not isinstance(parsed, str):
            raise ValidationError(f"YAML 双引号值必须是字符串（第 {lineno} 行）")
        return parsed
    if value.startswith("'"):
        if len(value) < 2 or not value.endswith("'"):
            raise ValidationError(f"YAML 单引号字符串未闭合（第 {lineno} 行）")
        return value[1:-1].replace("''", "'")
    lowered = value.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered in ("null", "~"):
        return None
    if _INTEGER_RE.match(value):
        try:
            return int(value)
        except ValueError as exc:  # pragma: no cover - 正则已保证可转整数
            raise ValidationError(f"YAML 整数非法（第 {lineno} 行）") from exc
    return value


def _split_mapping_entry(content: str, lineno: int) -> Optional[Tuple[str, str]]:
    """把一行拆成 (key, rest)；非映射行返回 None。"""
    quote: Optional[str] = None
    i = 0
    length = len(content)
    while i < length:
        ch = content[i]
        if quote == '"':
            if ch == "\\" and i + 1 < length:
                i += 2
                continue
            if ch == '"':
                quote = None
            i += 1
            continue
        if quote == "'":
            if ch == "'":
                if i + 1 < length and content[i + 1] == "'":
                    i += 2
                    continue
                quote = None
            i += 1
            continue
        if ch in ('"', "'") and (i == 0 or content[i - 1] in " \t:,-"):
            quote = ch
            i += 1
            continue
        if ch == ":" and (i + 1 == length or content[i + 1] in " \t"):
            key_raw = content[:i].strip()
            rest = content[i + 1 :].strip()
            if not key_raw:
                raise ValidationError(f"YAML 映射缺少键名（第 {lineno} 行）")
            if key_raw.startswith('"') or key_raw.startswith("'"):
                key_val = _parse_scalar(key_raw, lineno)
                if not isinstance(key_val, str) or not key_val.strip():
                    raise ValidationError(f"YAML 映射键非法（第 {lineno} 行）")
                key = key_val.strip()
            else:
                key = key_raw.strip()
            return key, rest
        i += 1
    return None


def _is_seq_line(content: str) -> bool:
    return content == "-" or content.startswith("- ")


def _parse_yaml_tokens(
    tokens: List[Tuple[int, str, int]],
) -> Dict[str, Any]:
    """按缩进递归解析 YAML 令牌列表，语法/缩进非法时抛 ValidationError。"""

    def parse_node(i: int, indent: int) -> Tuple[Any, int]:
        ind, content, lineno = tokens[i]
        if ind != indent:
            raise ValidationError(f"YAML 缩进非法（第 {lineno} 行）")
        if _is_seq_line(content):
            return parse_seq(i, indent)
        return parse_map(i, indent)

    def parse_map(i: int, indent: int) -> Tuple[Dict[str, Any], int]:
        result: Dict[str, Any] = {}
        while i < len(tokens):
            ind, content, lineno = tokens[i]
            if ind < indent:
                break
            if ind > indent:
                raise ValidationError(f"YAML 缩进非法（第 {lineno} 行）")
            if _is_seq_line(content):
                raise ValidationError(f"YAML 语法非法：缩进层级混用列表与映射（第 {lineno} 行）")
            pair = _split_mapping_entry(content, lineno)
            if pair is None:
                raise ValidationError(f"YAML 语法非法：缺少键值分隔冒号（第 {lineno} 行）")
            key, rest = pair
            i += 1
            if rest != "":
                result[key] = _parse_scalar(rest, lineno)
                continue
            if i < len(tokens) and tokens[i][0] > indent:
                value, i = parse_node(i, tokens[i][0])
                result[key] = value
            elif i < len(tokens) and tokens[i][0] == indent and _is_seq_line(tokens[i][1]):
                # 兼容与键同缩进的无缩进列表写法
                value, i = parse_seq(i, indent)
                result[key] = value
            else:
                result[key] = None
        return result, i

    def parse_seq(i: int, indent: int) -> Tuple[List[Any], int]:
        items: List[Any] = []
        while i < len(tokens):
            ind, content, lineno = tokens[i]
            if ind < indent:
                break
            if ind > indent:
                raise ValidationError(f"YAML 缩进非法（第 {lineno} 行）")
            if not _is_seq_line(content):
                break
            rest = content[1:].strip()
            if not rest:
                i += 1
                if i < len(tokens) and tokens[i][0] > indent:
                    value, i = parse_node(i, tokens[i][0])
                else:
                    value = None
                items.append(value)
                continue
            pair = _split_mapping_entry(rest, lineno)
            if pair is not None:
                key, valstr = pair
                item_map: Dict[str, Any] = {}
                i += 1
                if valstr != "":
                    item_map[key] = _parse_scalar(valstr, lineno)
                else:
                    if i < len(tokens) and tokens[i][0] > indent:
                        value, i = parse_node(i, tokens[i][0])
                        item_map[key] = value
                    else:
                        item_map[key] = None
                if i < len(tokens) and tokens[i][0] > indent:
                    more, i = parse_map(i, tokens[i][0])
                    item_map.update(more)
                items.append(item_map)
            else:
                items.append(_parse_scalar(rest, lineno))
                i += 1
        return items, i

    if not tokens:
        raise ValidationError("YAML 内容为空")
    root_indent = tokens[0][0]
    value, next_i = parse_node(0, root_indent)
    if next_i != len(tokens):
        lineno = tokens[next_i][2]
        raise ValidationError(f"YAML 存在无法归属的缩进或内容（第 {lineno} 行）")
    if not isinstance(value, dict):
        raise ValidationError("YAML 顶层必须是映射对象")
    return value


def parse_simple_yaml(text: str) -> Dict[str, Any]:
    """解析受支持的 YAML 子集；内容以 `{` 开头时按 JSON 解析。

    支持：# 注释（不误伤引号内 #）、空行、缩进映射、字符串列表、对象列表、
    双引号/单引号字符串、整数、布尔值、null/~。
    """
    if not isinstance(text, str):
        raise ValidationError("YAML 内容必须是字符串")
    cleaned = text.lstrip("\ufeff")
    stripped = cleaned.strip()
    if not stripped:
        raise ValidationError("YAML 内容为空")
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
        except ValueError as exc:
            raise ValidationError("清单内容以 { 开头但不是合法 JSON") from exc
        if not isinstance(data, dict):
            raise ValidationError("清单顶层必须是 JSON 对象")
        return data

    tokens: List[Tuple[int, str, int]] = []
    for lineno, raw_line in enumerate(cleaned.replace("\r\n", "\n").replace("\r", "\n").split("\n"), 1):
        prefix_len = 0
        while prefix_len < len(raw_line) and raw_line[prefix_len] in " \t":
            prefix_len += 1
        prefix = raw_line[:prefix_len]
        if "\t" in prefix:
            raise ValidationError(f"YAML 缩进禁止使用 Tab（第 {lineno} 行）")
        body = raw_line[prefix_len:]
        if not body.strip():
            continue
        if body.lstrip().startswith("#"):
            continue
        content = _strip_comment(body, lineno)
        if not content:
            continue
        tokens.append((len(prefix), content, lineno))
    return _parse_yaml_tokens(tokens)


def load_config(path: str | Path) -> Dict[str, Any]:
    """读取 `.clearlink/zones.yaml` 或 `.json` 清单文件并返回原始 dict。"""
    manifest_path = Path(path)
    if not manifest_path.is_file():
        raise ValidationError(f"分区清单不存在: {manifest_path.name}")
    try:
        raw_text = manifest_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ValidationError(f"无法读取分区清单: {manifest_path.name}（{exc.__class__.__name__}）") from exc
    if manifest_path.suffix.lower() == ".json":
        try:
            data = json.loads(raw_text)
        except ValueError as exc:
            raise ValidationError(f"分区清单不是合法 JSON: {manifest_path.name}") from exc
        if not isinstance(data, dict):
            raise ValidationError(f"分区清单顶层必须是 JSON 对象: {manifest_path.name}")
        return data
    return parse_simple_yaml(raw_text)


# ---------------------------------------------------------------- 配置规范化


def _normalize_unmatched_zone(value: Any) -> str:
    """defaults.unmatched_zone 只允许 UNCLASSIFIED（大小写不敏感），强制 Fail-Closed。"""
    if not isinstance(value, str) or value.strip().upper() != ZONE_UNCLASSIFIED:
        raise ValidationError(
            f"defaults.unmatched_zone 仅允许 UNCLASSIFIED（Fail-Closed），收到: {value!r}"
        )
    return ZONE_UNCLASSIFIED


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
    # Python 3.12+ 提供 os.path.isjunction；旧版本通过上面的 lstat 属性兜底
    isjunction = getattr(os.path, "isjunction", None)
    if isjunction is not None:
        try:
            if isjunction(str(path)):
                return True
        except (OSError, ValueError):
            pass
    return False


def _clean_optional_str(value: Any, field: str, max_len: int = 200) -> Optional[str]:
    if value is None:
        return None
    text = models.clean_str(value, field, max_len=max_len, default="")
    return text or None


def _clean_purposes(value: Any, field: str) -> Optional[List[str]]:
    if value is None:
        return None
    cleaned = models.clean_str_list(
        value,
        field,
        max_items=DEFAULT_ALLOWED_PURPOSES_MAX_ITEMS,
        max_len=DEFAULT_ALLOWED_PURPOSES_MAX_LEN,
    )
    return cleaned or None


def _normalize_owner(raw: Any) -> Dict[str, str]:
    if not isinstance(raw, dict):
        raise ValidationError("清单缺少 owner 对象")
    user_id = models.normalize_user_id(raw.get("id"))
    display_name = models.clean_str(raw.get("display_name"), "owner.display_name", required=True, max_len=80)
    role = models.normalize_role(raw.get("role") or models.ROLE_OWNER)
    org = models.clean_str(raw.get("org"), "owner.org", max_len=80, default="demo-team") or "demo-team"
    clearance = models.normalize_zone(raw.get("clearance") or models.ZONE_AMBER)
    return {
        "id": user_id,
        "display_name": display_name,
        "role": role,
        "org": org,
        "clearance": clearance,
    }


def normalize_config(raw: Any) -> Dict[str, Any]:
    """校验并规范化分区清单配置（供 load_zones 使用）。"""
    if not isinstance(raw, dict):
        raise ValidationError("分区清单顶层必须是映射对象")

    version_raw = raw.get("version", 1)
    if isinstance(version_raw, str) and _INTEGER_RE.match(version_raw.strip()):
        version_raw = int(version_raw.strip())
    if isinstance(version_raw, bool) or not isinstance(version_raw, int) or version_raw != 1:
        raise ValidationError(f"不支持的分区清单版本: {version_raw!r}（当前仅支持 version: 1）")

    project = models.clean_str(raw.get("project"), "project", max_len=200, default="") or ""

    owner_raw = raw.get("owner")
    owner = _normalize_owner(owner_raw) if owner_raw is not None else None

    defaults_raw = raw.get("defaults")
    if defaults_raw is None:
        defaults_raw = {}
    if not isinstance(defaults_raw, dict):
        raise ValidationError("defaults 必须是对象")
    if "unmatched_zone" in defaults_raw:
        unmatched_raw = defaults_raw.get("unmatched_zone")
    else:
        unmatched_raw = DEFAULT_UNMATCHED_ZONE
    unmatched_zone = _normalize_unmatched_zone(unmatched_raw)
    wiki_dir_raw = defaults_raw.get("wiki_dir", DEFAULT_WIKI_DIR)
    if wiki_dir_raw is None or (isinstance(wiki_dir_raw, str) and not wiki_dir_raw.strip()):
        wiki_dir_raw = DEFAULT_WIKI_DIR
    wiki_dir = normalize_rel_path(wiki_dir_raw)

    ignore_raw = raw.get("ignore", [])
    if ignore_raw is None:
        ignore_raw = []
    if not isinstance(ignore_raw, list):
        raise ValidationError("ignore 必须是字符串数组")
    ignore_patterns: List[str] = []
    seen_ignore: set = set()
    for pattern in list(BUILTIN_IGNORES) + ignore_raw:
        normalized = normalize_glob_pattern(pattern, "ignore")
        if normalized not in seen_ignore:
            seen_ignore.add(normalized)
            ignore_patterns.append(normalized)

    rules_raw = raw.get("rules", [])
    if rules_raw is None:
        rules_raw = []
    if not isinstance(rules_raw, list):
        raise ValidationError("rules 必须是数组")
    rules: List[Dict[str, Any]] = []
    for idx, item in enumerate(rules_raw):
        label = f"rules[{idx}]"
        if not isinstance(item, dict):
            raise ValidationError(f"{label} 必须是对象")
        pattern = normalize_glob_pattern(item.get("pattern"), f"{label}.pattern")
        zone = models.normalize_zone(item.get("zone"))
        rule: Dict[str, Any] = {
            "pattern": pattern,
            "zone": zone,
            "category": _clean_optional_str(item.get("category"), f"{label}.category", 80),
            "reason": _clean_optional_str(item.get("reason"), f"{label}.reason", 300),
            "confidence": _clean_optional_str(item.get("confidence"), f"{label}.confidence", 40),
            "allowed_purposes": _clean_purposes(item.get("allowed_purposes"), f"{label}.allowed_purposes"),
            "title": _clean_optional_str(item.get("title"), f"{label}.title", 200),
            "media_type": _clean_optional_str(item.get("media_type"), f"{label}.media_type", 80),
            "wiki": None,
        }
        if item.get("wiki") is not None:
            raise ValidationError(f"{label}.wiki 仅允许在 overrides 中为黄色区显式指定")
        rules.append(rule)

    overrides_raw = raw.get("overrides", [])
    if overrides_raw is None:
        overrides_raw = []
    if not isinstance(overrides_raw, list):
        raise ValidationError("overrides 必须是数组")
    overrides: List[Dict[str, Any]] = []
    for idx, item in enumerate(overrides_raw):
        label = f"overrides[{idx}]"
        if not isinstance(item, dict):
            raise ValidationError(f"{label} 必须是对象")
        path = normalize_rel_path(item.get("path"))
        zone = models.normalize_zone(item.get("zone"))
        override: Dict[str, Any] = {
            "path": path,
            "zone": zone,
            "title": _clean_optional_str(item.get("title"), f"{label}.title", 200),
            "category": _clean_optional_str(item.get("category"), f"{label}.category", 80),
            "media_type": _clean_optional_str(item.get("media_type"), f"{label}.media_type", 80),
            "wiki": None,
            "allowed_purposes": _clean_purposes(item.get("allowed_purposes"), f"{label}.allowed_purposes"),
            "reason": _clean_optional_str(item.get("reason"), f"{label}.reason", 300),
            "confidence": _clean_optional_str(item.get("confidence"), f"{label}.confidence", 40),
            "id": None,
        }
        if item.get("id") is not None:
            explicit_id = models.clean_str(item.get("id"), f"{label}.id", required=True, max_len=100)
            override["id"] = models.normalize_user_id(explicit_id)
        if item.get("wiki") is not None:
            wiki_rel = normalize_rel_path(item.get("wiki"))
            if zone != models.ZONE_AMBER:
                raise ValidationError(f"{label}.wiki 仅允许用于黄色区（AMBER）资源")
            override["wiki"] = wiki_rel
        overrides.append(override)

    return {
        "version": 1,
        "project": project,
        "owner": owner,
        "defaults": {"unmatched_zone": unmatched_zone, "wiki_dir": wiki_dir},
        "ignore": ignore_patterns,
        "rules": rules,
        "overrides": overrides,
    }


# ---------------------------------------------------------------- 分区匹配


def resolve_zone(rel_path: Any, config: Any) -> Dict[str, Any]:
    """计算相对路径所属虚拟分区，按 ignore → overrides → rules → default 顺序。"""
    if not isinstance(config, dict):
        raise ValidationError("分区配置必须是映射对象")
    normalized_path = normalize_rel_path(rel_path)

    defaults_raw = config.get("defaults")
    if defaults_raw is None:
        defaults_raw = {}
    if not isinstance(defaults_raw, dict):
        raise ValidationError("defaults 必须是对象")

    # 1) ignore：任意层级 .git / .clearlink 无条件优先忽略（不区分大小写）
    path_parts_lower = [part.lower() for part in normalized_path.split("/")]
    if ".git" in path_parts_lower:
        return {
            "zone": ZONE_IGNORED,
            "source": "ignore",
            "pattern": "**/.git/**",
            "path": normalized_path,
        }
    if ".clearlink" in path_parts_lower:
        return {
            "zone": ZONE_IGNORED,
            "source": "ignore",
            "pattern": "**/.clearlink/**",
            "path": normalized_path,
        }

    # 内置强制忽略 + 配置忽略，任一命中即忽略
    ignore_raw = config.get("ignore", [])
    if ignore_raw is None:
        ignore_raw = []
    if not isinstance(ignore_raw, list):
        raise ValidationError("ignore 必须是字符串数组")
    ignore_patterns: List[str] = []
    seen_patterns: set = set()
    for pattern in list(BUILTIN_IGNORES) + ignore_raw:
        normalized_pattern = normalize_glob_pattern(pattern, "ignore")
        if normalized_pattern in seen_patterns:
            continue
        seen_patterns.add(normalized_pattern)
        ignore_patterns.append(normalized_pattern)
    for pattern in ignore_patterns:
        if _match_normalized(normalized_path, pattern):
            return {
                "zone": ZONE_IGNORED,
                "source": "ignore",
                "pattern": pattern,
                "path": normalized_path,
            }

    # 2) overrides：精确相对路径匹配
    overrides = config.get("overrides", [])
    if overrides is None:
        overrides = []
    if not isinstance(overrides, list):
        raise ValidationError("overrides 必须是数组")
    for raw_override in overrides:
        if not isinstance(raw_override, dict):
            raise ValidationError("overrides 条目必须是对象")
        override_path = normalize_rel_path(raw_override.get("path"))
        if override_path != normalized_path:
            continue
        zone = models.normalize_zone(raw_override.get("zone"))
        result: Dict[str, Any] = {
            "zone": zone,
            "source": "override",
            "path": override_path,
        }
        for key in (
            "id",
            "title",
            "category",
            "media_type",
            "wiki",
            "allowed_purposes",
            "reason",
            "confidence",
        ):
            if raw_override.get(key) is not None:
                result[key] = raw_override[key]
        return result

    # 3) rules：自上而下首次命中
    rules = config.get("rules", [])
    if rules is None:
        rules = []
    if not isinstance(rules, list):
        raise ValidationError("rules 必须是数组")
    for raw_rule in rules:
        if not isinstance(raw_rule, dict):
            raise ValidationError("rules 条目必须是对象")
        pattern = normalize_glob_pattern(raw_rule.get("pattern"), "rules.pattern")
        if not _match_normalized(normalized_path, pattern):
            continue
        zone = models.normalize_zone(raw_rule.get("zone"))
        result = {
            "zone": zone,
            "source": "rule",
            "pattern": pattern,
            "path": normalized_path,
        }
        for key in (
            "title",
            "category",
            "media_type",
            "allowed_purposes",
            "reason",
            "confidence",
        ):
            if raw_rule.get(key) is not None:
                result[key] = raw_rule[key]
        return result

    # 4) 默认分区：Fail-Closed（严格只允许 UNCLASSIFIED，不入库不公开）
    if "unmatched_zone" in defaults_raw:
        unmatched_raw = defaults_raw.get("unmatched_zone")
    else:
        unmatched_raw = DEFAULT_UNMATCHED_ZONE
    unmatched_zone = _normalize_unmatched_zone(unmatched_raw)
    return {
        "zone": unmatched_zone,
        "source": "default",
        "path": normalized_path,
    }


# ---------------------------------------------------------------- 索引入库辅助


def _resolve_manifest_file(project_root: Path, manifest_path: Optional[str | Path]) -> Path:
    if manifest_path is not None:
        candidate = Path(manifest_path)
        if not candidate.is_absolute():
            candidate = project_root / candidate
        if not candidate.is_file():
            raise ValidationError(f"分区清单不存在: {candidate.name}")
        return candidate.resolve()
    yaml_candidate = project_root / DEFAULT_MANIFEST_REL
    if yaml_candidate.is_file():
        return yaml_candidate.resolve()
    json_candidate = project_root / DEFAULT_MANIFEST_JSON_REL
    if json_candidate.is_file():
        return json_candidate.resolve()
    raise ValidationError("未找到分区清单: .clearlink/zones.yaml 或 .clearlink/zones.json")


def _reset_db_files(db_path: Path) -> None:
    for suffix in (
        "",
        "-wal",
        "-shm",
        "-journal",
        ".audit_key",
        ".audit_anchor.json",
        ".audit_anchor.json.tmp",
    ):
        target = Path(str(db_path) + suffix)
        try:
            target.unlink(missing_ok=True)
        except OSError as exc:
            raise ValidationError(f"无法删除旧数据库文件 {target.name}: {exc.__class__.__name__}") from exc


def _sanitize_id_part(value: str, max_len: int) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-._").lower()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip("-._")
    return cleaned


def make_resource_id(owner_id: str, rel_path: str) -> str:
    """基于 `<owner_id>:<rel_path>` 生成稳定、可读且无空白的短资源 ID（≤64 字符）。"""
    normalized_path = normalize_rel_path(rel_path)
    digest = models.sha256_text(f"{owner_id}:{normalized_path}")[:12]
    owner_slug = _sanitize_id_part(owner_id, 16) or "owner"
    path_no_suffix = normalized_path.rsplit(".", 1)[0] if "." in normalized_path.rsplit("/", 1)[-1] else normalized_path
    path_slug = _sanitize_id_part(path_no_suffix, 24) or "file"
    suffix = "-" + digest
    max_prefix = RESOURCE_ID_MAX_LEN - len(suffix)
    prefix = f"{owner_slug}-{path_slug}"
    if len(prefix) > max_prefix:
        owner_budget = min(len(owner_slug), max(4, max_prefix // 3))
        owner_trim = owner_slug[:owner_budget].rstrip("-._") or "owner"
        remaining = max_prefix - len(owner_trim) - 1
        if remaining > 0:
            path_trim = path_slug[:remaining].rstrip("-._")
            prefix = f"{owner_trim}-{path_trim}" if path_trim else owner_trim
        else:
            prefix = owner_trim[:max_prefix].rstrip("-._")
    prefix = prefix.rstrip("-._")
    resource_id = f"{prefix}{suffix}" if prefix else digest
    return resource_id[:RESOURCE_ID_MAX_LEN]


def make_wiki_safe_id(rel_path: str) -> str:
    """按 zones-schema 第 6 节生成 `<safe-id>`：小写、非 [a-z0-9] 折叠为 -、去首尾 -、≤64。"""
    normalized = normalize_rel_path(rel_path).lower()
    collapsed = re.sub(r"[^a-z0-9]+", "-", normalized).strip("-")
    safe_id = collapsed[:64].strip("-")
    return safe_id or "item"


def make_wiki_safe_id_with_hash(rel_path: str) -> str:
    """生成带 8 位 sha256(rel_path) 后缀的防冲突 `<safe-id>-<sha8>`（总长 ≤64）。"""
    normalized = normalize_rel_path(rel_path)
    safe_id = make_wiki_safe_id(normalized)
    sha8 = models.sha256_text(normalized)[:8]
    max_prefix = 64 - 1 - len(sha8)
    prefix = safe_id[:max_prefix].rstrip("-") or "item"
    return f"{prefix}-{sha8}"


def _read_json_file(path: Path, label: str) -> Dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ValidationError(f"无法读取{label}: {path.name}（{exc.__class__.__name__}）") from exc
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise ValidationError(f"{label} 不是合法 JSON: {path.name}") from exc
    if not isinstance(data, dict):
        raise ValidationError(f"{label} 顶层必须是 JSON 对象: {path.name}")
    return data


def _safe_project_file(project_root: Path, rel_value: Any, field: str) -> Tuple[Path, str]:
    """校验相对路径位于项目目录内、非符号链接/重解析点且为真实文件。"""
    rel = normalize_rel_path(rel_value)
    logical = project_root / rel
    if _is_reparse_or_symlink(logical):
        raise ValidationError(f"{field}文件是符号链接/重解析点，拒绝导入: {rel}")
    if not logical.exists():
        raise ValidationError(f"找不到{field}文件: {rel}")
    try:
        candidate = logical.resolve()
    except OSError as exc:
        raise ValidationError(f"无法解析{field}文件路径: {rel}") from exc
    try:
        candidate.relative_to(project_root.resolve())
    except ValueError as exc:
        raise ValidationError(f"{field} 越出项目目录范围: {rel_value}") from exc
    if candidate != logical:
        raise ValidationError(f"{field}路径存在符号链接/重解析点，拒绝导入: {rel}")
    if not candidate.is_file():
        raise ValidationError(f"找不到{field}文件: {rel}")
    return candidate, rel


def _discover_wiki(
    project_root: Path,
    normalized_config: Dict[str, Any],
    rel_path: str,
    resource_id: str,
    override: Dict[str, Any],
) -> Tuple[Optional[Path], Optional[str]]:
    """为 AMBER 资源定位 Wiki 文件：显式 override.wiki 优先，否则按 `<safe-id>` 约定发现。"""
    if override.get("wiki"):
        wiki_abs, wiki_rel = _safe_project_file(project_root, override["wiki"], "Wiki")
        return wiki_abs, wiki_rel
    wiki_dir = normalized_config["defaults"]["wiki_dir"]
    safe_id = make_wiki_safe_id(rel_path)
    hashed_id = make_wiki_safe_id_with_hash(rel_path)
    rel_compact = rel_path[:-1] if rel_path.endswith("/") else rel_path
    last_dot = rel_compact.rfind(".")
    last_slash = rel_compact.rfind("/")
    rel_no_ext = rel_compact[:last_dot] if last_dot > last_slash else rel_compact
    candidates: List[str] = [
        f"{wiki_dir}/{hashed_id}.wiki.json",
        f"{wiki_dir}/{safe_id}.wiki.json",
        f"{wiki_dir}/{resource_id}.wiki.json",
        f"{wiki_dir}/{rel_no_ext}.wiki.json",
    ]
    seen: set = set()
    root_resolved = project_root.resolve()
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        logical = project_root / candidate
        if _is_reparse_or_symlink(logical):
            raise ValidationError(f"Wiki 文件是符号链接/重解析点，拒绝导入: {candidate}")
        if not logical.exists():
            continue
        try:
            resolved = logical.resolve()
        except OSError as exc:
            raise ValidationError(f"无法解析 Wiki 文件路径: {candidate}") from exc
        try:
            resolved.relative_to(root_resolved)
        except ValueError as exc:
            raise ValidationError(f"Wiki 文件越出项目目录范围: {candidate}") from exc
        if resolved != logical:
            raise ValidationError(f"Wiki 文件路径存在符号链接/重解析点，拒绝导入: {candidate}")
        if resolved.is_file():
            return resolved, candidate
    return None, None


def _discover_project_files(project_root: Path, warnings: List[str]) -> List[Tuple[Path, str]]:
    """确定性遍历项目文件：剪枝任意层级 .git/.clearlink 与符号链接/重解析点目录。"""
    discovered: List[Tuple[Path, str]] = []
    root_resolved = project_root.resolve()
    for dirpath, dirnames, filenames in os.walk(project_root, followlinks=False):
        current = Path(dirpath)
        kept_dirs: List[str] = []
        for name in sorted(dirnames):
            child = current / name
            try:
                rel_dir = child.relative_to(project_root).as_posix()
            except ValueError:
                rel_dir = name
            if name.lower() in FORCED_IGNORE_DIR_NAMES:
                continue
            if _is_reparse_or_symlink(child):
                warnings.append(f"跳过符号链接/重解析点以防绕过分区规则: {rel_dir}")
                continue
            try:
                resolved_child = child.resolve()
            except OSError:
                warnings.append(f"跳过无法解析的目录: {rel_dir}")
                continue
            try:
                resolved_child.relative_to(root_resolved)
            except ValueError:
                warnings.append(f"跳过越出项目根目录的目录: {rel_dir}")
                continue
            kept_dirs.append(name)
        dirnames[:] = kept_dirs
        for filename in sorted(filenames):
            abs_path = current / filename
            try:
                rel_path = abs_path.relative_to(project_root).as_posix()
            except ValueError:
                continue
            discovered.append((abs_path, rel_path))
    discovered.sort(key=lambda item: item[1])
    return discovered


def _validate_explicit_overrides(project_root: Path, normalized_config: Dict[str, Any]) -> None:
    """显式写入 overrides 的路径如指向符号链接/重解析点或越出项目根，直接拒绝导入。"""
    root_resolved = project_root.resolve()
    for override in normalized_config.get("overrides", []):
        if not isinstance(override, dict):
            continue
        rel_raw = override.get("path")
        if not isinstance(rel_raw, str) or not rel_raw.strip():
            continue
        rel = normalize_rel_path(rel_raw)
        logical = project_root / rel
        if _is_reparse_or_symlink(logical):
            raise ValidationError(f"overrides 指定的路径是符号链接/重解析点，拒绝导入: {rel}")
        if not logical.exists():
            continue
        try:
            resolved = logical.resolve()
        except OSError as exc:
            raise ValidationError(f"无法解析 overrides 指定的路径: {rel}") from exc
        try:
            resolved.relative_to(root_resolved)
        except ValueError as exc:
            raise ValidationError(f"overrides 指定的路径越出项目根目录: {rel}") from exc
        if resolved != logical:
            raise ValidationError(f"overrides 指定的路径存在符号链接/重解析点，拒绝导入: {rel}")


def _max_text_bytes() -> int:
    """读取文本文件大小上限（环境变量 CLEARLINK_MAX_TEXT_BYTES，默认 5 MiB）。"""
    raw = os.environ.get(MAX_TEXT_BYTES_ENV, "").strip()
    if not raw:
        return DEFAULT_MAX_TEXT_BYTES
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_MAX_TEXT_BYTES
    if value <= 0:
        return DEFAULT_MAX_TEXT_BYTES
    return value


def _read_text_content(
    abs_path: Path,
    rel_path: str,
    warnings: List[str],
    skipped_details: List[Dict[str, Any]],
    max_bytes: int,
) -> Optional[Tuple[str, str]]:
    """安全读取文本：读取前按 stat 大小拦截，UTF-8 失败回退 GB18030。

    返回 (normalized_text, encoding)；空文件、二进制、超限或无法解码时记录
    skipped_details 与 warnings 并返回 None。
    """
    try:
        file_size = int(abs_path.stat().st_size)
    except OSError:
        warnings.append(f"跳过无法读取的文件: {rel_path}")
        skipped_details.append({"path": rel_path, "reason": "unreadable"})
        return None
    if file_size > max_bytes:
        warnings.append(
            f"跳过超大文件（超过大小上限 {max_bytes} 字节）: {rel_path}"
        )
        skipped_details.append(
            {"path": rel_path, "reason": "oversize", "size": file_size}
        )
        return None
    try:
        data = abs_path.read_bytes()
    except OSError:
        warnings.append(f"跳过无法读取的文件: {rel_path}")
        skipped_details.append({"path": rel_path, "reason": "unreadable"})
        return None
    if len(data) > max_bytes:
        warnings.append(
            f"跳过超大文件（超过大小上限 {max_bytes} 字节）: {rel_path}"
        )
        skipped_details.append(
            {"path": rel_path, "reason": "oversize", "size": len(data)}
        )
        return None
    if not data:
        warnings.append(f"跳过空文件: {rel_path}")
        skipped_details.append({"path": rel_path, "reason": "empty"})
        return None
    if b"\x00" in data:
        warnings.append(f"跳过疑似二进制文件: {rel_path}")
        skipped_details.append(
            {"path": rel_path, "reason": "binary", "size": len(data)}
        )
        return None
    encoding = "utf-8"
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text = data.decode("gb18030")
        except UnicodeDecodeError:
            warnings.append(
                f"跳过非 UTF-8 文本文件（UTF-8/GB18030 均无法解码）: {rel_path}"
            )
            skipped_details.append({"path": rel_path, "reason": "encoding_error"})
            return None
        encoding = "gb18030"
        warnings.append(
            f"文本文件非 UTF-8，已按 GB18030 回退解码: {rel_path}"
        )
    normalized = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not normalized:
        warnings.append(f"跳过空白文件: {rel_path}")
        skipped_details.append({"path": rel_path, "reason": "empty"})
        return None
    return normalized + "\n", encoding


def _default_title(rel_path: str) -> str:
    name = Path(rel_path).name
    stem = name.rsplit(".", 1)[0] if "." in name else name
    return (stem or name or rel_path)[:200]


def _media_type_for(rel_path: str, explicit: Optional[str]) -> str:
    if explicit:
        return explicit
    lower = rel_path.lower()
    if lower.endswith(".md") or lower.endswith(".markdown"):
        return "text/markdown"
    if lower.endswith(".json"):
        return "application/json"
    return "text/plain"


def _plan_entries(
    project_root: Path,
    normalized_config: Dict[str, Any],
    owner: Dict[str, str],
    ts: str,
) -> Tuple[
    List[Dict[str, Any]],
    Dict[str, int],
    List[str],
    Dict[str, int],
    List[Dict[str, Any]],
]:
    """只读扫描项目并生成完整入库规划（不写数据库、不改原文件）。"""
    counts: Dict[str, int] = {
        models.ZONE_GREEN: 0,
        models.ZONE_AMBER: 0,
        models.ZONE_RED: 0,
        "total": 0,
        "wiki": 0,
        "ignored": 0,
        "unclassified": 0,
        "skipped": 0,
    }
    warnings: List[str] = []
    skipped_details: List[Dict[str, Any]] = []
    max_bytes = _max_text_bytes()
    planned: List[Dict[str, Any]] = []
    zone_counts: Dict[str, int] = {
        models.ZONE_GREEN: 0,
        models.ZONE_AMBER: 0,
        models.ZONE_RED: 0,
    }
    used_ids: Dict[str, str] = {}
    resolved_root = project_root.resolve()
    override_paths = {
        override.get("path")
        for override in normalized_config.get("overrides", [])
        if isinstance(override, dict) and isinstance(override.get("path"), str)
    }
    _validate_explicit_overrides(project_root, normalized_config)

    for abs_path, rel_path in _discover_project_files(project_root, warnings):
        # 读取前先阻断符号链接/重解析点与非项目根内文件，防止把 RED 目标伪装成 GREEN
        if _is_reparse_or_symlink(abs_path):
            if rel_path in override_paths:
                raise ValidationError(f"overrides 指定的路径是符号链接/重解析点，拒绝导入: {rel_path}")
            warnings.append(f"跳过符号链接/重解析点以防绕过分区规则: {rel_path}")
            counts["skipped"] += 1
            skipped_details.append({"path": rel_path, "reason": "symlink"})
            continue
        try:
            resolved_file = abs_path.resolve()
        except OSError:
            warnings.append(f"跳过无法解析的文件: {rel_path}")
            counts["skipped"] += 1
            skipped_details.append({"path": rel_path, "reason": "unreadable"})
            continue
        try:
            resolved_file.relative_to(resolved_root)
        except ValueError:
            if rel_path in override_paths:
                raise ValidationError(f"overrides 指定的路径越出项目根目录: {rel_path}")
            warnings.append(f"跳过越出项目根目录的文件: {rel_path}")
            counts["skipped"] += 1
            skipped_details.append({"path": rel_path, "reason": "outside_root"})
            continue
        if resolved_file != abs_path:
            if rel_path in override_paths:
                raise ValidationError(f"overrides 指定的路径存在符号链接/重解析点，拒绝导入: {rel_path}")
            warnings.append(f"跳过符号链接/重解析点以防绕过分区规则: {rel_path}")
            counts["skipped"] += 1
            skipped_details.append({"path": rel_path, "reason": "symlink"})
            continue
        if not abs_path.is_file():
            continue
        match = resolve_zone(rel_path, normalized_config)
        zone = match["zone"]
        if zone == ZONE_IGNORED:
            counts["ignored"] += 1
            continue
        if zone == ZONE_UNCLASSIFIED:
            counts["unclassified"] += 1
            continue
        if zone not in models.ZONES:
            # 未知分区按 Fail-Closed 处理，不入库
            counts["unclassified"] += 1
            continue

        read_result = _read_text_content(
            abs_path, rel_path, warnings, skipped_details, max_bytes
        )
        if read_result is None:
            counts["skipped"] += 1
            continue
        content, content_encoding = read_result

        source = match.get("source", "rule")
        override = match if source == "override" else {}
        explicit_id = match.get("id") if source == "override" else None
        if explicit_id:
            resource_id = models.normalize_user_id(explicit_id)
        else:
            resource_id = make_resource_id(owner["id"], rel_path)
        if resource_id in used_ids:
            raise ValidationError(f"资源 ID 冲突: {resource_id}（{used_ids[resource_id]} 与 {rel_path}）")
        used_ids[resource_id] = rel_path

        title = (
            match.get("title")
            or _default_title(rel_path)
        )
        title = models.clean_str(title, "title", required=True, max_len=200)
        category = models.clean_str(match.get("category"), "category", max_len=80, default="general") or "general"
        media_type = _media_type_for(rel_path, match.get("media_type"))
        allowed_purposes = _clean_purposes(match.get("allowed_purposes"), "allowed_purposes")

        wiki_obj: Optional[Dict[str, Any]] = None
        wiki_version = 0
        wiki_file: Optional[str] = None
        if zone == models.ZONE_AMBER:
            wiki_abs, wiki_rel = _discover_wiki(project_root, normalized_config, rel_path, resource_id, override)
            if wiki_abs is not None and wiki_rel is not None:
                wiki_raw = _read_json_file(wiki_abs, "Wiki")
                wiki_payload = wiki_module.normalize_wiki_payload(wiki_raw)
                # 敏感值校验失败会抛 ValidationError（仅含类型，不含原文），中止整个导入
                wiki_module.ensure_wiki_safe(wiki_payload)
                wiki_obj = wiki_module.finalize_wiki(wiki_payload, 1, owner["id"], ts)
                wiki_version = 1
                wiki_file = wiki_rel
            else:
                if override.get("wiki"):
                    # 显式指定但前面未找到会在此处触发更明确错误
                    raise ValidationError(f"找不到 override 指定的 Wiki 文件: {override['wiki']}")
                warnings.append(
                    f"黄色区资源 {resource_id}（{rel_path}）暂未提供 Wiki，已按 wiki_version=0 先行入库，请机主后续补发 Wiki"
                )
        elif override.get("wiki"):
            raise ValidationError(f"Wiki 仅允许用于黄色区（AMBER）资源: {rel_path}")

        dlp_counts: Dict[str, int] = {}
        if zone == models.ZONE_GREEN:
            dlp_counts = dlp.scan_summary(content)
            if dlp_counts:
                warnings.append(
                    f"绿色区资源 {resource_id}（{rel_path}）命中疑似敏感类型 {sorted(dlp_counts)}，建议脱敏或移入黄色区"
                )

        planned.append(
            {
                "id": resource_id,
                "title": title,
                "zone": zone,
                "owner_id": owner["id"],
                "content": content,
                "media_type": media_type,
                "category": category,
                "wiki": wiki_obj,
                "wiki_version": wiki_version,
                "allowed_purposes": allowed_purposes,
                "file": rel_path,
                "wiki_file": wiki_file,
                "encoding": content_encoding,
                "source": source,
                "reason": match.get("reason") or "",
                "confidence": match.get("confidence") or "",
                "dlp_counts": dlp_counts,
            }
        )
        counts[zone] += 1
        counts["total"] += 1
        if wiki_obj is not None:
            counts["wiki"] += 1
        zone_counts[zone] += 1

    return planned, counts, warnings, zone_counts, skipped_details


# ---------------------------------------------------------------- 项目索引入库


def _project_provenance_hash(project_root: Path) -> str:
    """计算规范化项目根目录的稳定 provenance 哈希（用于增量对账隔离不同项目）。"""
    canonical = os.path.normcase(str(project_root.resolve())).replace("\\", "/")
    return models.sha256_text(canonical)


def _load_owner_resource_provenance(
    conn: sqlite3.Connection, owner_id: str
) -> Dict[str, Optional[str]]:
    """读取某 owner 每个资源最近一次 zones 导入的 provenance 项目哈希。

    provenance 来自最近一条 `resource_seeded` 审计事件的 detail.project_root_hash；
    没有该字段的演示/手建/其他来源资源返回 None，对账时绝不视为可 prune。
    """
    result: Dict[str, Optional[str]] = {}
    try:
        rows = conn.execute(
            """SELECT r.id AS id,
                      (SELECT a.detail FROM audit_events a
                        WHERE a.action = 'resource_seeded' AND a.target_id = r.id
                        ORDER BY a.seq DESC LIMIT 1) AS detail
               FROM resources r WHERE r.owner_id = ?""",
            (owner_id,),
        ).fetchall()
    except sqlite3.Error:
        return result
    for row in rows:
        try:
            resource_id = str(row[0])
            raw_detail = row[1]
        except (IndexError, TypeError):
            continue
        provenance: Optional[str] = None
        if isinstance(raw_detail, str) and raw_detail:
            try:
                detail = json.loads(raw_detail)
            except (TypeError, ValueError):
                detail = None
            if isinstance(detail, dict):
                value = detail.get("project_root_hash")
                if isinstance(value, str) and value:
                    provenance = value
        result[resource_id] = provenance
    return result


def _read_existing_owner_provenance(
    db_file: Path, owner_id: str
) -> Dict[str, Optional[str]]:
    """只读查询数据库中某 owner 的资源 provenance（用于 dry-run 对账）。"""
    if not db_file.is_file():
        return {}
    conn: Optional[sqlite3.Connection] = None
    try:
        try:
            uri = db_file.resolve().as_uri() + "?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        except sqlite3.Error:
            conn = sqlite3.connect(str(db_file), timeout=5.0)
        return _load_owner_resource_provenance(conn, owner_id)
    except sqlite3.Error:
        return {}
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass


def load_zones(
    project_root: str | Path,
    db_path: str | Path,
    *,
    manifest_path: Optional[str | Path] = None,
    reset: bool = False,
    dry_run: bool = False,
    now: Optional[Any] = None,
    overwrite_wiki: bool = False,
    prune: bool = False,
) -> Dict[str, Any]:
    """按 `.clearlink/zones.yaml`/`.json` 建立虚拟分区索引并写入网关数据库。

    - 绝不移动或修改项目中的任何原始文件；
    - dry_run=True 只做完整校验与规划统计，不写数据库、不删除旧库；
    - 任一 Wiki 含敏感值会抛 ValidationError 并中止整个导入（不写入半成品）；
    - overwrite_wiki=False 时保留数据库中已发布的高版本（>1）Wiki，避免重导入覆盖；
    - prune=True 时将本次扫描缺失的同 owner 旧资源 Fail-Closed 归档为 RED 并清空正文。
    """
    root_path = Path(project_root).resolve()
    if not root_path.is_dir():
        raise ValidationError(f"项目目录不存在: {root_path}")
    db_file = Path(db_path).resolve()
    manifest_file = _resolve_manifest_file(root_path, manifest_path)
    try:
        raw_config = load_config(manifest_file)
        normalized_config = normalize_config(raw_config)
    except ValidationError:
        raise
    if normalized_config["owner"] is None:
        raise ValidationError("分区清单缺少 owner 对象")
    owner = normalized_config["owner"]
    ts = models.iso(now or models.utcnow())
    provenance_hash = _project_provenance_hash(root_path)

    planned, counts, warnings, zone_counts, skipped_details = _plan_entries(
        root_path, normalized_config, owner, ts
    )
    scanned_ids = {item["id"] for item in planned}

    summary_resources: List[Dict[str, Any]] = []
    for item in planned:
        summary_resources.append(
            {
                "id": item["id"],
                "title": item["title"],
                "zone": item["zone"],
                "owner_id": item["owner_id"],
                "category": item["category"],
                "file": item["file"],
                "encoding": item.get("encoding", "utf-8"),
                "wiki_version": item["wiki_version"],
                "wiki_file": item["wiki_file"],
                "allowed_purposes": item["allowed_purposes"],
                "dlp_counts": item["dlp_counts"],
                "source": item["source"],
                "reason": item["reason"],
            }
        )

    existing_provenance = (
        {}
        if reset
        else _read_existing_owner_provenance(db_file, owner["id"])
    )
    stale_ids = sorted(
        rid
        for rid, provenance in existing_provenance.items()
        if provenance == provenance_hash and rid not in scanned_ids
    )

    summary: Dict[str, Any] = {
        "root": str(root_path),
        "db_path": str(db_file),
        "manifest": str(manifest_file),
        "project": normalized_config["project"],
        "dry_run": bool(dry_run),
        "prune": bool(prune),
        "overwrite_wiki": bool(overwrite_wiki),
        "users": [
            {
                "id": owner["id"],
                "display_name": owner["display_name"],
                "role": owner["role"],
                "org": owner["org"],
                "clearance": owner["clearance"],
                "zones": dict(zone_counts),
            }
        ],
        "resources": summary_resources,
        "counts": counts,
        "warnings": warnings,
        "skipped_details": skipped_details,
        "stale_resource_ids": stale_ids,
        "pruned_resource_ids": [],
    }
    if dry_run:
        return summary

    if reset:
        _reset_db_files(db_file)
    db_file.parent.mkdir(parents=True, exist_ok=True)

    store = Store(db_file)
    try:
        existing_resources = {
            res["id"]: res
            for res in store.list_resources()
            if res["owner_id"] == owner["id"]
        }
        latest_provenance = (
            {} if reset else _load_owner_resource_provenance(store.conn, owner["id"])
        )
        effective_stale_ids = sorted(
            rid
            for rid, provenance in latest_provenance.items()
            if provenance == provenance_hash and rid not in scanned_ids
        )
        summary["stale_resource_ids"] = effective_stale_ids
        summary_by_id = {entry["id"]: entry for entry in summary_resources}
        pruned_ids: List[str] = []
        with store.transaction():
            store.upsert_user(
                owner["id"],
                owner["display_name"],
                role=owner["role"],
                org=owner["org"],
                clearance=owner["clearance"],
                created_at=ts,
            )
            store.append_audit(
                "system",
                "user_seeded",
                "user",
                owner["id"],
                {
                    "role": owner["role"],
                    "clearance": owner["clearance"],
                    "source": "zones_import",
                },
                ts=ts,
            )
            for item in planned:
                existing = existing_resources.get(item["id"])
                effective_wiki = item["wiki"]
                effective_version = item["wiki_version"]
                wiki_preserved = False
                if (
                    existing is not None
                    and int(existing.get("wiki_version") or 0) > 1
                    and not overwrite_wiki
                ):
                    effective_wiki = existing.get("wiki")
                    effective_version = int(existing.get("wiki_version") or 0)
                    wiki_preserved = True
                    entry = summary_by_id.get(item["id"])
                    if entry is not None:
                        entry["wiki_version"] = effective_version
                        entry["wiki_preserved"] = True
                    if effective_wiki is not None and item["wiki"] is None:
                        counts["wiki"] = int(counts.get("wiki") or 0) + 1
                    preserve_warning = (
                        f"资源 {item['id']}（{item['file']}）已存在高版本 Wiki v{effective_version}，"
                        "本次导入保留既有版本（如需覆盖请传 overwrite_wiki=True / --overwrite-wiki）"
                    )
                    if preserve_warning not in warnings:
                        warnings.append(preserve_warning)
                stored = store.upsert_resource(
                    item["id"],
                    title=item["title"],
                    zone=item["zone"],
                    owner_id=item["owner_id"],
                    content=item["content"],
                    media_type=item["media_type"],
                    category=item["category"],
                    wiki=effective_wiki,
                    wiki_version=effective_version,
                    allowed_purposes=item["allowed_purposes"],
                    created_at=ts,
                    updated_at=ts,
                )
                store.append_audit(
                    owner["id"],
                    "resource_seeded",
                    "resource",
                    stored["id"],
                    {
                        "zone": stored["zone"],
                        "content_hash": stored["content_hash"],
                        "source": "zones_import",
                        "file": item["file"],
                        "project_root_hash": provenance_hash,
                    },
                    ts=ts,
                )
                if effective_wiki is not None and not wiki_preserved:
                    store.append_audit(
                        owner["id"],
                        "wiki_published",
                        "resource",
                        stored["id"],
                        {
                            "wiki_version": effective_version,
                            "topics": len(effective_wiki["topics"]),
                            "highlights": len(effective_wiki["highlights"]),
                            "text_length": len(wiki_module.wiki_text(effective_wiki)),
                            "source": "zones_import",
                        },
                        ts=ts,
                    )
            if prune and effective_stale_ids:
                for resource_id in effective_stale_ids:
                    existing = existing_resources.get(resource_id)
                    if existing is None:
                        continue
                    old_title = str(existing.get("title") or "")
                    if (
                        existing.get("zone") == models.ZONE_RED
                        and existing.get("content") == ""
                        and old_title.startswith(PRUNE_ARCHIVED_PREFIX)
                    ):
                        continue
                    archived_title = (PRUNE_ARCHIVED_PREFIX + old_title)[:200]
                    store.upsert_resource(
                        resource_id,
                        title=archived_title,
                        zone=models.ZONE_RED,
                        owner_id=existing["owner_id"],
                        content="",
                        media_type=existing.get("media_type") or "text/plain",
                        category=existing.get("category") or "general",
                        wiki=None,
                        wiki_version=0,
                        allowed_purposes=None,
                        created_at=existing.get("created_at"),
                        updated_at=ts,
                    )
                    store.append_audit(
                        owner["id"],
                        "zone_resource_pruned",
                        "resource",
                        resource_id,
                        {
                            "owner_id": existing["owner_id"],
                            "reason": "missing_from_project_scan",
                            "previous_zone": existing.get("zone") or "",
                            "source": "zones_import",
                            "project_root_hash": provenance_hash,
                        },
                        ts=ts,
                    )
                    pruned_ids.append(resource_id)
        summary["pruned_resource_ids"] = pruned_ids
    finally:
        store.close()
    return summary


__all__ = [
    "ZONE_IGNORED",
    "ZONE_UNCLASSIFIED",
    "BUILTIN_IGNORES",
    "DEFAULT_MANIFEST_REL",
    "DEFAULT_MANIFEST_JSON_REL",
    "parse_simple_yaml",
    "load_config",
    "normalize_config",
    "normalize_rel_path",
    "match_glob",
    "resolve_zone",
    "make_resource_id",
    "make_wiki_safe_id",
    "make_wiki_safe_id_with_hash",
    "load_zones",
]
