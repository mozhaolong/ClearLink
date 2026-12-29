"""ClearLink 命令行入口：初始化演示数据、端到端 demo、OpenCode 配置输出。

约束：
- 仅使用 Python 标准库；
- 输出只包含中文说明与安全元数据，不打印原文敏感值/密钥；
- `serve-ui` / `mcp` 对可选模块做延迟 import，缺失时友好报错，不影响 `--help` 与其他命令。
"""

from __future__ import annotations

import argparse
import hashlib
import html
import importlib
import inspect
import ipaddress
import json
import math
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote, urlencode

from . import config, dlp, models
from .errors import (
    ApprovalRequiredError,
    ClearLinkError,
    PermissionDeniedError,
    ValidationError,
)
from .seed import seed_demo
from .service import ClearLinkService
from .store import Store, cleanup_audit_anchor_files

__all__ = ["main"]

# 输出安全保护只检查高置信度类型（避免可选 Presidio 把“Alice”等名称误判为人名）。
_GUARD_TYPES = ("api_key", "private_key", "id_card", "phone", "email", "bank_card")


class _DemoCheckError(Exception):
    """demo 步骤断言失败（消息不包含敏感原文）。"""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise _DemoCheckError(message)


# ---------------------------------------------------------------- 基础工具


def _configure_stdio() -> None:
    """Windows 下把控制台输出统一为 UTF-8，避免中文乱码或编码异常。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError, OSError):
            pass


def _add_common_path_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--home",
        metavar="PATH",
        default=None,
        help="运行数据目录（默认：项目 var/ 或环境变量 CLEARLINK_HOME）",
    )
    parser.add_argument(
        "--db",
        metavar="PATH",
        default=None,
        help="SQLite 数据库路径（默认：<home>/clearlink.db，可用 CLEARLINK_DB_PATH 覆盖）",
    )


def _effective_home_text(args: argparse.Namespace) -> str:
    """统一解析生效 home：显式 --home > CLEARLINK_HOME > .clearlink/runtime.json > var。

    显式 --home 保留原有语义（相对路径由 config.resolve_home 相对仓库根目录解析）；
    未显式传入时先加载仓库 .env（确保其中 CLEARLINK_HOME 生效），再委托
    connect.resolve_effective_home 自动发现项目运行配置。
    """
    config.load_dotenv()
    home_arg = getattr(args, "home", None)
    if home_arg is not None and str(home_arg).strip():
        return str(home_arg).strip()
    from . import connect

    effective = connect.resolve_effective_home(None)
    if not effective.is_absolute():
        # 与 config.resolve_home 的默认行为保持一致：相对路径以仓库根目录为基准
        effective = config.PROJECT_ROOT / effective
    return str(effective)


def _effective_home_default_path() -> Path:
    """未显式提供 --home 时的生效 home 绝对路径（不主动创建目录）。"""
    config.load_dotenv()
    from . import connect

    effective = connect.resolve_effective_home(None)
    if not effective.is_absolute():
        effective = config.PROJECT_ROOT / effective
    return effective


def _resolve_home_path(args: argparse.Namespace) -> Path:
    """解析并确保生效 home 目录存在（用于 quickstart 等需要落盘文件的命令）。"""
    text = _effective_home_text(args)
    path = Path(text).expanduser()
    if not path.is_absolute():
        path = config.PROJECT_ROOT / path
    path.mkdir(parents=True, exist_ok=True)
    return path


def _resolve_db(args: argparse.Namespace) -> Path:
    """解析数据库路径，100% 兼容既有显式 --db / --home 语义。

    关键兼容点：若用户显式传入 --db 且未显式传入 --home，直接沿用旧行为
    config.get_db_path(None, args.db)，绝不读取/解析 .clearlink/runtime.json
    （既不改变相对 --db 的基准目录，也不因损坏的 runtime.json 让显式 --db 失败）。
    """
    explicit_home = getattr(args, "home", None)
    explicit_db = getattr(args, "db", None)
    has_explicit_home = explicit_home is not None and str(explicit_home).strip()
    if explicit_db is not None and not has_explicit_home:
        return config.get_db_path(None, explicit_db).resolve()
    return config.get_db_path(_effective_home_text(args), explicit_db).resolve()


def _validate_port_arg(value: Any, label: str, *, allow_zero: bool = True) -> int:
    """校验端口参数范围（默认允许 0 表示随机空闲端口）。"""
    if isinstance(value, bool):
        raise ValidationError(f"{label} 必须是整数")
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValidationError(f"{label} 必须是整数") from None
    minimum = 0 if allow_zero else 1
    if port < minimum or port > 65535:
        raise ValidationError(f"{label} 必须在 {minimum}~65535 之间")
    return port


def _coerce_exit_code(result: Any) -> int:
    if isinstance(result, bool):
        return 0
    if isinstance(result, int):
        return result
    return 0


def _emit_json(payload: Any) -> None:
    """向 stdout 输出缩进 JSON（UTF-8；输出前同样净化外部文本中的转义/控制字符）。"""
    safe_payload = _sanitize_json_value(payload)
    sys.stdout.write(json.dumps(safe_payload, ensure_ascii=False, indent=2) + "\n")
    sys.stdout.flush()


_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"  # ANSI CSI 序列
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"  # ANSI OSC 序列（BEL 或 ST 终止）
    r"|\x9b[0-?]*[ -/]*[@-~]"  # 8 位 C1 CSI 序列
)


def _sanitize_terminal_text(value: Any) -> str:
    """剥离/替换 ANSI CSI/OSC 转义序列与全部 C0/C1 控制字符，防止终端注入。"""
    text = "" if value is None else str(value)
    text = _ANSI_ESCAPE_RE.sub("", text)
    safe_chars: List[str] = []
    for ch in text:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F:
            safe_chars.append(" ")
        else:
            safe_chars.append(ch)
    return "".join(safe_chars)


def _emit_error(message: Any) -> None:
    """统一向 stderr 输出经过终端净化的错误文本，防 ANSI/OSC/C0-C1 注入。"""
    sys.stderr.write(_sanitize_terminal_text(message) + "\n")
    sys.stderr.flush()


def _format_value(value: Any, default: str = "-") -> str:
    text = _sanitize_terminal_text("" if value is None else value)
    return text if text else default


def _is_reparse_or_symlink_path(path: Path) -> bool:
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


def _reject_symlink_path_components(target: Path) -> None:
    """拒绝符号链接/重解析点目标，以及从根到目标之间的每一级已存在祖先目录。"""
    for candidate in (target, *target.parents):
        if _is_reparse_or_symlink_path(candidate):
            raise ValidationError(
                f"拒绝写入符号链接/重解析点路径：{target.name}"
                f"（命中 {candidate.name or candidate}）"
            )


def _atomic_write_utf8_file(path: Path, text: str, *, mode: Optional[int] = None) -> None:
    """以原子方式写入 UTF-8（无 BOM）文本文件，拒绝符号链接目标与任意祖先目录。

    实现：先在同目录创建临时文件并 fsync，再以 os.replace 原子替换目标；
    任一步失败都会清理临时文件，不会留下半截输出、穿过链接目录或静默截断目标。
    """
    target = Path(path)
    try:
        _reject_symlink_path_components(target)
    except ClearLinkError:
        raise
    except OSError as exc:
        raise ClearLinkError(f"无法校验目标路径：{type(exc).__name__}") from None
    parent = target.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
        _reject_symlink_path_components(target)
    except ClearLinkError:
        raise
    except OSError as exc:
        raise ClearLinkError(f"无法创建输出目录：{type(exc).__name__}") from None
    fd = -1
    tmp_path: Optional[Path] = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp-out-", suffix=".tmp", dir=str(parent))
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(str(text).encode("utf-8"))
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        if mode is not None:
            try:
                os.chmod(tmp_path, mode)
            except OSError:
                pass
        _reject_symlink_path_components(target)
        os.replace(tmp_path, target)
        tmp_path = None
    except ClearLinkError:
        raise
    except (OSError, TypeError, ValueError) as exc:
        raise ClearLinkError(f"无法写入文件（{target.name}）：{type(exc).__name__}") from None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _sanitize_json_value(value: Any) -> Any:
    """递归净化 JSON 载荷中的字符串键值，避免终端控制字符随 --json 输出。"""
    if isinstance(value, str):
        return _sanitize_terminal_text(value)
    if isinstance(value, list):
        return [_sanitize_json_value(item) for item in value]
    if isinstance(value, tuple):
        return [_sanitize_json_value(item) for item in value]
    if isinstance(value, dict):
        return {
            (_sanitize_terminal_text(key) if isinstance(key, str) else key): _sanitize_json_value(item)
            for key, item in value.items()
        }
    return value


def _help_handler(parser: argparse.ArgumentParser) -> Callable[[argparse.Namespace], int]:
    """未选择嵌套子命令时打印对应帮助并返回 0。"""

    def _handler(_args: argparse.Namespace) -> int:
        parser.print_help()
        return 0

    return _handler


# ---------------------------------------------------------------- init-demo


def _cmd_init_demo(args: argparse.Namespace) -> int:
    db_path = _resolve_db(args)
    if args.reset:
        for suffix in ("", "-wal", "-shm", "-journal"):
            target = Path(str(db_path) + suffix)
            try:
                target.unlink(missing_ok=True)
            except OSError as exc:
                _emit_error(f"[ERROR] 无法删除旧数据库文件 {target}：{exc}")
                return 1
        try:
            cleanup_audit_anchor_files(db_path)
        except OSError as exc:
            _emit_error(f"[ERROR] 无法清理旧审计锚点文件：{exc}")
            return 1
        reset_note = "已按 --reset 清理旧数据库"
    else:
        reset_note = "未指定 --reset，保留已有数据"

    store = Store(db_path)
    try:
        result = seed_demo(store)
        users = store.list_users()
        resources = store.list_resources()
    finally:
        store.close()

    zone_counts: Dict[str, int] = {"GREEN": 0, "AMBER": 0, "RED": 0}
    for res in resources:
        zone_counts[res["zone"]] = zone_counts.get(res["zone"], 0) + 1

    seeded = bool(result.get("seeded"))
    lines: List[str] = [
        "=" * 60,
        "[DONE] ClearLink 演示数据初始化完成" if seeded else "[OK] ClearLink 演示数据已存在（未重复写入）",
        f"  说明：{result.get('message', '')}（{reset_note}）",
        f"  数据库路径：{db_path}",
        f"  用户（{len(users)}）：",
    ]
    for user in users:
        lines.append(
            f"    - {user['id']}：{user['display_name']}｜role={user['role']}｜clearance={user['clearance']}"
        )
    lines.append(f"  资源（{len(resources)}）：")
    for res in resources:
        wiki_note = f"wiki_v{int(res.get('wiki_version') or 0)}" if int(res.get("wiki_version") or 0) > 0 else "no-wiki"
        lines.append(f"    - [{res['zone']}] {res['id']}｜{res['title']}｜{wiki_note}")
    lines.append(
        "  分区统计：GREEN=%d，AMBER=%d，RED=%d"
        % (
            zone_counts.get("GREEN", 0),
            zone_counts.get("AMBER", 0),
            zone_counts.get("RED", 0),
        )
    )
    lines.append("  下一步：python scripts/clearlink.py demo  # 运行端到端演示")
    lines.append("=" * 60)
    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()
    return 0


# ---------------------------------------------------------------- demo 输出保护


def _collect_raw_sensitive_values(store: Store) -> List[str]:
    """从数据库中的资源原文动态提取敏感值（只用于输出保护，不打印）。"""
    values: set = set()
    for res in store.list_resources():
        content = res.get("content") or ""
        if not isinstance(content, str) or not content:
            continue
        for finding in dlp.detect(content):
            raw = content[finding.start : finding.end]
            if raw:
                values.add(raw)
    return sorted(values)


def _output_is_unsafe(text: str, forbidden: Sequence[str]) -> bool:
    for value in forbidden:
        if value and value in text:
            return True
    try:
        findings = dlp.detect(text, types=_GUARD_TYPES)
    except Exception:  # pragma: no cover - 防御性：检测异常不影响基本字符串保护
        findings = []
    return bool(findings)


def _emit_demo(lines: List[str], forbidden: Sequence[str], error: Optional[str]) -> int:
    body = "\n".join(lines)
    if error is not None:
        safe_error = error
        if _output_is_unsafe(safe_error, forbidden):
            safe_error = "演示过程中发生错误（错误详情含疑似敏感内容，已隐藏）"
        combined = (body + "\n" if body else "") + f"[ERROR] {safe_error}"
        if _output_is_unsafe(combined, forbidden):
            sys.stderr.write("[ERROR] 演示输出包含疑似敏感值，已中止输出（未打印未脱敏内容）\n")
            return 1
        sys.stdout.write(combined + "\n")
        sys.stdout.flush()
        return 1
    if _output_is_unsafe(body, forbidden):
        sys.stderr.write("[ERROR] 演示输出包含疑似敏感值，已中止输出（未打印未脱敏内容）\n")
        return 1
    sys.stdout.write(body + "\n")
    sys.stdout.flush()
    return 0


# ---------------------------------------------------------------- demo


def _cmd_demo(args: argparse.Namespace) -> int:
    db_path = _resolve_db(args)
    db_preexisting = db_path.exists()
    lines: List[str] = []
    forbidden: List[str] = []
    error: Optional[str] = None

    store = Store(db_path)
    try:
        seeded_result = seed_demo(store)
        forbidden = _collect_raw_sensitive_values(store)
        if seeded_result.get("seeded") and not db_preexisting:
            lines.append(f"[初始化] 数据库不存在，已自动写入演示数据：{db_path}")
        elif seeded_result.get("seeded"):
            lines.append(f"[初始化] 数据库尚未 seed，已自动写入演示数据：{db_path}")
        else:
            lines.append(f"[初始化] 复用已有演示数据：{db_path}")
        lines.append("=" * 60)
        lines.append("ClearLink 端到端演示：三区分类 + Wiki 摘要 + 批量审批 + 受控释放 + 审计链")
        lines.append("说明：演示数据均为虚构数据；demo 只读写本地 SQLite 数据库，不访问网络。")
        lines.append("=" * 60)

        bob = ClearLinkService(store, "bob")
        alice = ClearLinkService(store, "alice")

        # ---------------------------------------------------------- 步骤 1
        catalog = bob.search_catalog()
        catalog_items = list(catalog.get("items") or [])
        catalog_ids = {item["resource_id"] for item in catalog_items}
        green_items = [item for item in catalog_items if item.get("zone") == "GREEN"]
        amber_items = [item for item in catalog_items if item.get("zone") == "AMBER"]
        _require(int(catalog.get("count", 0)) == len(catalog_items), "目录条数与 items 数量不一致")
        _require("green-team-handbook" in catalog_ids, "目录缺少绿色区示例资源")
        _require(
            {"amber-q3-budget", "amber-vendor-risk", "amber-hiring-plan"}.issubset(catalog_ids),
            "目录缺少黄色区示例资源",
        )
        _require("red-ma-target" not in catalog_ids, "红色区资源不应出现在普通目录")
        _require(all(item.get("access") == "free" for item in green_items), "绿色区应标记为可直接读取")
        _require(
            all(item.get("access") == "approval_required" for item in amber_items),
            "黄色区应标记为需机主审批",
        )
        _require(
            all(isinstance(item.get("wiki"), dict) and item["wiki"].get("abstract") for item in amber_items),
            "黄色区目录项应携带 Wiki 摘要",
        )
        lines.append("【步骤 1】Bob 调用 search_catalog：Wiki 先把关，不暴露原文")
        lines.append(
            f"  目录共 {len(catalog_items)} 项（绿色区 {len(green_items)} / 黄色区 {len(amber_items)}；红色区不进入普通目录）："
        )
        for item in green_items:
            lines.append(f"  [GREEN] {item['resource_id']}｜{item['title']}｜access={item['access']}（可直接读取）")
        for item in amber_items:
            wiki_card = item["wiki"]
            abstract = str(wiki_card.get("abstract", "")).strip().replace("\n", " ")
            topics = "、".join(str(t) for t in (wiki_card.get("topics") or []))
            lines.append(f"  [AMBER] {item['resource_id']}｜{item['title']}｜access={item['access']}")
            lines.append(f"          Wiki 摘要：{abstract}")
            if topics:
                lines.append(f"          Wiki 主题：{topics}")
        lines.append("  说明：黄色区只展示机主发布的 Wiki 摘要，不返回原文正文——Wiki 先把关，不暴露原文。")
        lines.append("")

        # ---------------------------------------------------------- 步骤 2
        green_out = bob.read_resource("green-team-handbook")
        _require(green_out.get("zone") == "GREEN", "绿色区读取结果 zone 应为 GREEN")
        _require("团队协作手册" in (green_out.get("content") or ""), "绿色区内容缺少预期标题")
        green_snippet = (green_out.get("content") or "").replace("\n", " ").strip()
        if len(green_snippet) > 90:
            green_snippet = green_snippet[:90] + "…"
        lines.append("【步骤 2】Bob 直接读取绿色区资源（无需审批）")
        lines.append(f"  read_resource(\"green-team-handbook\") -> zone={green_out['zone']}，读取成功")
        lines.append(f"  内容片段：{green_snippet}")
        lines.append("")

        # ---------------------------------------------------------- 步骤 3
        denied: Optional[ApprovalRequiredError] = None
        try:
            bob.read_resource("amber-q3-budget")
        except ApprovalRequiredError as exc:
            denied = exc
        else:
            raise _DemoCheckError("黄色区资源直接读取本应被拒绝，但竟然成功了")
        _require(denied is not None and denied.code == "APPROVAL_REQUIRED", "黄色区拒绝错误码应为 APPROVAL_REQUIRED")
        lines.append("【步骤 3】Bob 尝试直接读取黄色区预算 -> 被阻断（ApprovalRequiredError）")
        lines.append(f"  错误码：{denied.code}")
        lines.append(f"  说明：{denied.message}")
        lines.append("  正确流程：先读 Wiki 摘要，再通过 request_access 一次性批量申请；机主审批后按原文发放 grant（默认 7 天内有效、不限次数）。")
        lines.append("")

        # ---------------------------------------------------------- 步骤 4
        amber_targets = [
            ("amber-q3-budget", "redacted", "需要预算科目用于评估"),
            ("amber-vendor-risk", "summary", "先了解供应商风险结论"),
            ("amber-hiring-plan", "redacted", "评估招聘预算"),
        ]
        wiki_versions: Dict[str, int] = {}
        for rid, _, _ in amber_targets:
            wiki_out = bob.get_wiki(rid)
            _require(wiki_out.get("access") == "approval_required", f"黄色区 Wiki 访问语义异常: {rid}")
            wiki_card_out = wiki_out.get("wiki")
            _require(
                isinstance(wiki_card_out, dict) and int(wiki_card_out.get("wiki_version") or 0) >= 1,
                f"黄色区 Wiki 摘要未发布: {rid}",
            )
            _require("content" not in wiki_out, f"get_wiki 不应返回原文正文: {rid}")
            wiki_versions[rid] = int(wiki_card_out["wiki_version"])
        requested = bob.request_access(
            purpose="Q3 项目联合风险评估",
            question="请提供预算科目、供应商风险结论与招聘计划的关键信息",
            items=[
                {"resource_id": rid, "requested_mode": mode, "reason": reason}
                for rid, mode, reason in amber_targets
            ],
        )
        req_list = list(requested.get("requests") or [])
        _require(len(req_list) == 1, "三个黄色区资源应合并为 1 个批量审批请求")
        _require(list(requested.get("non_approval_items") or []) == [], "本次申请不应出现非审批项")
        pending_req = req_list[0]
        request_id = pending_req["request_id"]
        _require(pending_req.get("status") == "PENDING", "新建请求状态应为 PENDING")
        _require(pending_req.get("owner_id") == "alice", "请求应对应机主 alice")
        req_items = list(pending_req.get("items") or [])
        _require(len(req_items) == 3, "批量请求应包含 3 个条目")
        lines.append("【步骤 4】Bob 阅读 Wiki 后一次性批量申请 3 个黄色区资源")
        lines.append(
            "  已阅读 Wiki：" + "、".join(f"{rid}(wiki_v{wiki_versions[rid]})" for rid, _, _ in amber_targets)
        )
        lines.append(
            f"  request_access 返回 {len(req_list)} 个批次：request_id={request_id}，"
            f"owner_id={pending_req['owner_id']}，status={pending_req['status']}，条目数={len(req_items)}"
        )
        for item in req_items:
            lines.append(f"    - {item['resource_title']}：requested_mode={item['requested_mode']}（待机主审批）")
        lines.append("  说明：同一机主的多个黄色区资源合并为 1 个批次，机主一次 decide_batch 即可整批审批。")
        lines.append("")

        # ---------------------------------------------------------- 步骤 5
        list_denied: Optional[PermissionDeniedError] = None
        try:
            bob.list_approvals("PENDING")
        except PermissionDeniedError as exc:
            list_denied = exc
        else:
            raise _DemoCheckError("普通成员调用 list_approvals 本应被拒绝")
        _require(
            list_denied is not None and list_denied.code == "PERMISSION_DENIED",
            "权限拒绝错误码应为 PERMISSION_DENIED",
        )
        lines.append("【步骤 5】Bob 尝试调用 list_approvals -> 被拒绝（权限隔离）")
        lines.append(f"  错误码：{list_denied.code}")
        lines.append(f"  说明：{list_denied.message}")
        lines.append("  结论：普通成员无法查看机主审批列表，也不能替机主做审批决定。")
        lines.append("")

        # ---------------------------------------------------------- 步骤 6
        pending = alice.list_approvals("PENDING")
        _require(int(pending.get("count", 0)) >= 1, "机主待审批列表应至少包含 1 个请求")
        listed_req = next(
            (r for r in (pending.get("requests") or []) if r.get("request_id") == request_id), None
        )
        _require(listed_req is not None, "机主待审批列表中找不到刚创建的请求")
        listed_items = list(listed_req.get("items") or [])
        _require(len(listed_items) == 3, "机主待审批条目数应为 3")
        _require(
            all(it.get("hash_matches_snapshot") is True for it in listed_items),
            "审批条目内容哈希应与申请时快照一致",
        )
        _require(
            all(isinstance(it.get("wiki"), dict) for it in listed_items),
            "待审批条目应携带 Wiki 摘要快照",
        )
        listed_by_res = {it["resource_id"]: it for it in listed_items}
        decisions = [
            {
                "item_id": listed_by_res["amber-q3-budget"]["item_id"],
                "decision": "approve",
                "note": "批准，按原文发放",
            },
            {
                "item_id": listed_by_res["amber-vendor-risk"]["item_id"],
                "decision": "approve",
                "note": "批准，按原文发放",
            },
            {
                "item_id": listed_by_res["amber-hiring-plan"]["item_id"],
                "decision": "deny",
                "note": "招聘计划暂不对外",
            },
        ]
        decided = alice.decide_batch(
            request_id,
            decisions,
            note="批准后统一按原文发放；招聘拒绝",
        )
        _require(decided.get("status") == "PARTIAL", "混合决定后请求状态应为 PARTIAL")
        grants = list(decided.get("grants") or [])
        _require(len(grants) == 2, "应发放 2 个 grant（批准后按原文发放，不限次数）")
        decided_by_res = {it["resource_id"]: it for it in (decided.get("items") or [])}
        _require(decided_by_res["amber-q3-budget"]["status"] == "APPROVED", "预算条目应为 APPROVED")
        _require(decided_by_res["amber-vendor-risk"]["status"] == "APPROVED", "供应商条目应为 APPROVED")
        _require(decided_by_res["amber-hiring-plan"]["status"] == "DENIED", "招聘计划条目应为 DENIED")
        grants_by_res = {g["resource_id"]: g for g in grants}
        _require(
            "amber-q3-budget" in grants_by_res and "amber-vendor-risk" in grants_by_res,
            "grant 发放对象不完整",
        )
        for grant_info in grants:
            _require(grant_info.get("mode") == "original", "批准后的 grant 应为 original 形态")
            _require(grant_info.get("uses_left") == models.GRANT_UNLIMITED_USES, "grant 应为不限次数")
            _require(grant_info.get("unlimited") is True, "grant 应标记 unlimited=true")
        lines.append("【步骤 6】Alice（机主）查看待审批批次并一次 decide_batch")
        lines.append(f"  list_approvals(\"PENDING\") 找到 request_id={request_id}（共 {len(listed_items)} 项）：")
        for item in listed_items:
            wiki_card = item.get("wiki") or {}
            abstract_short = str(wiki_card.get("abstract", "")).strip().replace("\n", " ")
            if len(abstract_short) > 50:
                abstract_short = abstract_short[:50] + "…"
            lines.append(
                f"    - {item['resource_title']}｜requested={item['requested_mode']}｜"
                f"wiki_v{wiki_card.get('wiki_version', '?')}｜hash_matches_snapshot={item['hash_matches_snapshot']}"
            )
            lines.append(f"      Wiki 摘要：{abstract_short}")
        lines.append("  一次 decide_batch 决定：预算 approve；供应商 approve；招聘 deny")
        lines.append(f"  结果：status={decided['status']}，发放 {len(grants)} 个 grant（批准后按原文 original 发放）")
        budget_grant_info = grants_by_res["amber-q3-budget"]
        vendor_grant_info = grants_by_res["amber-vendor-risk"]
        lines.append(
            f"    - amber-q3-budget -> grant_id={budget_grant_info['grant_id']}"
            f"（mode={budget_grant_info['mode']}，uses_left={budget_grant_info['uses_left']}，一周内不限次数）"
        )
        lines.append(
            f"    - amber-vendor-risk -> grant_id={vendor_grant_info['grant_id']}"
            f"（mode={vendor_grant_info['mode']}，uses_left={vendor_grant_info['uses_left']}，一周内不限次数）"
        )
        lines.append("    - amber-hiring-plan -> DENIED（不发放 grant）")
        lines.append("")

        # ---------------------------------------------------------- 步骤 7
        checked = bob.check_request(request_id)
        _require(checked.get("status") == "PARTIAL", "check_request 应返回 PARTIAL")
        checked_items = {it["resource_id"]: it for it in (checked.get("items") or [])}
        budget_grant_id = checked_items["amber-q3-budget"].get("grant_id")
        vendor_grant_id = checked_items["amber-vendor-risk"].get("grant_id")
        hiring_grant_id = checked_items["amber-hiring-plan"].get("grant_id")
        _require(bool(budget_grant_id) and bool(vendor_grant_id), "预算与供应商条目应有 grant_id")
        _require(hiring_grant_id is None, "被拒绝的招聘计划不应有 grant_id")

        budget_out = bob.fetch_grant(budget_grant_id)
        _require(budget_out.get("mode") == "original", "预算 grant 释放形态应为 original（原文）")
        _require(budget_out.get("uses_left") == models.GRANT_UNLIMITED_USES, "授权应不限次数")
        _require(budget_out.get("unlimited") is True, "授权应标记 unlimited=true")
        budget_content = budget_out.get("content") or ""
        budget_res = store.get_resource("amber-q3-budget")
        _require(budget_res is not None and budget_content == budget_res["content"], "预算 grant 应返回原文内容")
        budget_findings = (budget_out.get("manifest") or {}).get("dlp_findings") or {}
        for ftype in ("email", "phone", "id_card", "bank_card", "api_key"):
            _require(int(budget_findings.get(ftype, 0)) >= 1, f"原文明细缺少 DLP 检测类型 {ftype}")

        # 再次兑换仍成功（不限次数）；输出中不打印原文敏感值
        budget_out2 = bob.fetch_grant(budget_grant_id)
        _require(budget_out2.get("content") == budget_content, "二次兑换内容应一致")
        _require(budget_out2.get("uses_left") == models.GRANT_UNLIMITED_USES, "二次兑换后授权仍应不限次数")

        vendor_out = bob.fetch_grant(vendor_grant_id)
        _require(vendor_out.get("mode") == "original", "供应商 grant 释放形态应为 original（原文）")
        _require(vendor_out.get("uses_left") == models.GRANT_UNLIMITED_USES, "供应商授权应不限次数")
        vendor_content = vendor_out.get("content") or ""
        vendor_res = store.get_resource("amber-vendor-risk")
        _require(vendor_res is not None and vendor_content == vendor_res["content"], "供应商 grant 应返回原文内容")
        _require(
            ((vendor_out.get("manifest") or {}).get("transform") or {}).get("source") == "original",
            "供应商原文来源应为 original",
        )

        lines.append("【步骤 7】Bob 查询结果并兑换 grant（一周内不限次数，资源内容修改后仍有效）")
        lines.append(f"  check_request(request_id) -> status={checked['status']}")
        lines.append(f"    - amber-q3-budget：grant_id={budget_grant_id}（可兑换）")
        lines.append(f"    - amber-vendor-risk：grant_id={vendor_grant_id}（可兑换）")
        lines.append("    - amber-hiring-plan：grant_id=None（已被拒绝，无授权）")
        lines.append(
            "  ① 兑换预算 grant（mode=original）：返回原文内容（演示输出不打印原文敏感值），"
            f"共 {len(budget_content)} 字符，release_hash={str((budget_out.get('manifest') or {}).get('release_hash', ''))[:12]}…"
        )
        lines.append(f"    DLP 检测命中类型（仅统计，不含原文）：{json.dumps(budget_findings, ensure_ascii=False, sort_keys=True)}")
        lines.append("  ② 再次兑换同一 budget grant：成功（uses_left=-1 表示不限次数，默认一周内有效）")
        lines.append(
            "  ③ 兑换供应商 grant（mode=original）：返回原文内容（演示输出不打印原文敏感值），"
            f"共 {len(vendor_content)} 字符"
        )
        lines.append("  ④ 招聘计划没有 grant（grant_id=None），无法兑换。")
        lines.append("")

        # ---------------------------------------------------------- 步骤 8
        red_requested = bob.request_access(
            purpose="并购意向评估",
            items=[{"resource_id": "red-ma-target", "requested_mode": "summary", "reason": "了解并购意向"}],
        )
        _require(list(red_requested.get("requests") or []) == [], "红色区资源不应创建本地审批请求")
        red_non = list(red_requested.get("non_approval_items") or [])
        _require(len(red_non) == 1, "红色区申请应返回 1 个非审批项")
        red_item = red_non[0]
        _require(red_item.get("status") == "BLOCKED_RED", "红色区状态应为 BLOCKED_RED")
        _require(red_item.get("company_approval_required") is True, "红色区应标记 company_approval_required=true")
        lines.append("【步骤 8】Bob 申请红色区资源 -> BLOCKED_RED（必须走公司系统审批）")
        lines.append(f"  资源：{red_item['resource_id']}｜{red_item['resource_title']}")
        lines.append(
            f"  结果：status={red_item['status']}，"
            f"company_approval_required={str(red_item['company_approval_required']).lower()}"
        )
        lines.append("  本地未创建任何审批请求；说明：红色区必须走公司系统审批，本地网关不创建审批单、不释放内容。")
        lines.append("")

        # ---------------------------------------------------------- 步骤 9
        tail = alice.audit_tail(200)
        chain = tail.get("chain") or {}
        _require(chain.get("valid") is True, "审计哈希链校验未通过")
        _require(int(chain.get("count", 0)) > 0, "审计链事件数应大于 0")
        events = list(tail.get("events") or [])
        action_counts: Dict[str, int] = {}
        for event in events:
            action = str(event.get("action", ""))
            action_counts[action] = action_counts.get(action, 0) + 1
        expected_min: List[Tuple[str, int]] = [
            ("resource_read", 1),
            ("resource_read_denied", 1),
            ("wiki_viewed", 3),
            ("access_requested", 1),
            ("batch_decided", 1),
            ("grant_issued", 2),
            ("grant_redeemed", 2),
            ("company_approval_required", 1),
        ]
        for action, minimum in expected_min:
            _require(action_counts.get(action, 0) >= minimum, f"审计事件 {action} 数量不足（期望至少 {minimum}）")
        full_chain = store.verify_audit_chain()
        _require(full_chain.get("valid") is True, "数据库全量审计链校验未通过")
        _require(int(full_chain.get("count", 0)) == int(chain.get("count", -1)), "审计链计数不一致")
        lines.append("【步骤 9】审计哈希链校验（audit_tail）")
        lines.append(f"  链校验结果：{json.dumps(chain, ensure_ascii=False)}")
        lines.append("  关键事件数量：" + "，".join(f"{action}={action_counts.get(action, 0)}" for action, _ in expected_min))
        lines.append("  说明：所有步骤均留有审计事件，审计明细不含原文或敏感值；哈希链完整可校验。")
        lines.append("")
        lines.append("[OK] ClearLink 端到端演示完成")
    except _DemoCheckError as exc:
        error = f"演示断言失败：{exc}"
    except ClearLinkError as exc:
        error = f"服务调用异常（{exc.code}）：{exc.message}"
    except Exception as exc:  # pragma: no cover - 防御性兜底
        error = f"演示执行异常（{type(exc).__name__}）：{exc}"
    finally:
        store.close()
    return _emit_demo(lines, forbidden, error)


# ---------------------------------------------------------------- OpenCode 配置


def _cmd_print_opencode_config(args: argparse.Namespace) -> int:
    user = str(args.user or "").strip()
    if not user:
        print("[ERROR] --user 不能为空", file=sys.stderr)
        return 1
    db_path = _resolve_db(args)
    script_path = (config.PROJECT_ROOT / "scripts" / "run_mcp.py").resolve()
    payload = {
        "$schema": "https://opencode.ai/config.json",
        "mcp": {
            "clearlink": {
                "type": "local",
                "command": [
                    "python",
                    str(script_path),
                    "--user",
                    user,
                    "--db",
                    str(db_path),
                ],
                "enabled": True,
            }
        },
    }
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    sys.stdout.flush()
    return 0


# ---------------------------------------------------------------- 可选模块（延迟 import）


def _import_optional(module_name: str, feature: str) -> Tuple[Optional[Any], Optional[str]]:
    try:
        return importlib.import_module(module_name), None
    except ModuleNotFoundError as exc:
        missing = getattr(exc, "name", "") or ""
        if missing == module_name or module_name.startswith(missing + "."):
            return None, (
                f"{feature}不可用：未找到模块 {module_name}（该模块可能尚未合入或安装；"
                "init-demo / demo / print-opencode-config 不受影响）"
            )
        return None, f"{feature}加载失败：缺少依赖模块 {missing}"
    except Exception as exc:  # pragma: no cover - 防御性
        return None, f"{feature}加载失败：{type(exc).__name__}: {exc}"


def _invoke_entry(
    module: Any,
    names: Sequence[str],
    kwargs: Dict[str, Any],
    argv: List[str],
) -> Tuple[bool, Any]:
    """按候选入口名调用可选模块；自动适配 `main(argv)` 或关键字参数形式。"""
    for name in names:
        entry = getattr(module, name, None)
        if not callable(entry):
            continue
        try:
            sig = inspect.signature(entry)
        except (TypeError, ValueError):
            return True, entry()
        params = sig.parameters
        if "argv" in params:
            return True, entry(argv)
        if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
            return True, entry(**kwargs)
        filtered = {key: value for key, value in kwargs.items() if key in params}
        return True, entry(**filtered)
    return False, None


def _cmd_serve_ui(args: argparse.Namespace) -> int:
    db_path = _resolve_db(args)
    module, err = _import_optional("clearlink.web", "机主审批台（serve-ui）")
    if err or module is None:
        print(f"[ERROR] {err}", file=sys.stderr)
        return 1
    effective_home = _effective_home_text(args)
    public_url = getattr(args, "public_url", None)
    argv = [
        "--host",
        str(args.host),
        "--port",
        str(int(args.port)),
        "--db",
        str(db_path),
        "--home",
        effective_home,
    ]
    if public_url is not None and str(public_url).strip():
        argv.extend(["--public-url", str(public_url).strip()])
    found, result = _invoke_entry(
        module,
        ("serve_ui", "run_server", "main"),
        {
            "host": str(args.host),
            "port": int(args.port),
            "db_path": str(db_path),
            "home": effective_home,
            "default_user": str(getattr(args, "user", "alice") or "alice"),
            "public_url": public_url,
        },
        argv,
    )
    if not found:
        print("[ERROR] clearlink.web 未提供可调用入口（期望 serve_ui / run_server / main）", file=sys.stderr)
        return 1
    return _coerce_exit_code(result)


def _cmd_mcp(args: argparse.Namespace) -> int:
    profile = (getattr(args, "profile", None) or "").strip()
    token_file = (getattr(args, "token_file", None) or "").strip()
    remote_url = (getattr(args, "remote", None) or "").strip()
    effective_home = _effective_home_text(args)
    if profile or token_file or remote_url:
        # 远程 MCP stdio↔HTTPS 透明代理模式（不依赖本地数据库）
        from . import remote_client

        allow_override: Optional[bool] = (
            True if bool(getattr(args, "allow_insecure_http", False)) else None
        )
        ca_bundle = getattr(args, "ca_bundle", None)
        if profile:
            client = remote_client.make_client_from_profile(
                profile,
                home=effective_home,
                allow_insecure_http=allow_override,
                ca_bundle=ca_bundle,
            )
        elif token_file:
            client = remote_client.make_client_from_profile(
                token_file,
                home=effective_home,
                allow_insecure_http=allow_override,
                ca_bundle=ca_bundle,
            )
        else:
            token = (os.environ.get("CLEARLINK_REMOTE_TOKEN") or "").strip()
            client = remote_client.RemoteClearLinkClient(
                remote_url,
                token or None,
                allow_insecure_http=bool(allow_override),
                ca_bundle=ca_bundle,
            )
            if not token:
                print(
                    "[ERROR] 使用 --remote 时必须通过环境变量 CLEARLINK_REMOTE_TOKEN 提供 Token"
                    "（不接受命令行明文 Token）",
                    file=sys.stderr,
                )
                return 1
        return remote_client.run_remote_mcp_stdio(client)

    # 原有本地 MCP 模式保持不变
    db_path = _resolve_db(args)
    user = str(args.user or "").strip()
    if not user:
        print("[ERROR] --user 不能为空", file=sys.stderr)
        return 1
    module, err = _import_optional("clearlink.mcp_server", "MCP 服务（mcp）")
    if err or module is None:
        print(f"[ERROR] {err}", file=sys.stderr)
        return 1
    argv = ["--user", user, "--db", str(db_path), "--home", effective_home]
    found, result = _invoke_entry(
        module,
        ("serve", "run_server", "run_stdio", "main", "run"),
        {
            "user": user,
            "user_id": user,
            "db_path": str(db_path),
            "home": effective_home,
        },
        argv,
    )
    if not found:
        print(
            "[ERROR] clearlink.mcp_server 未提供可调用入口（期望 serve / run_server / main）",
            file=sys.stderr,
        )
        return 1
    return _coerce_exit_code(result)


# ---------------------------------------------------------------- 跨网络协作命令


def _public_invite_view(item: Dict[str, Any]) -> Dict[str, Any]:
    """配对邀请安全视图：白名单字段，绝不含明文配对码或哈希。"""
    keys = (
        "invite_id",
        "code_prefix",
        "target_user_id",
        "target_display_name",
        "target_role",
        "target_org",
        "target_clearance",
        "created_by",
        "status",
        "created_at",
        "expires_at",
        "claimed_at",
        "claimed_token_id",
        "token_ttl_seconds",
        "note",
    )
    return {key: item.get(key) for key in keys}


def _public_token_view(item: Dict[str, Any]) -> Dict[str, Any]:
    """Token 安全视图：仅固定 6 个元数据字段，绝不含明文 Token 或哈希。"""
    return {
        "id": item.get("id") or item.get("token_id"),
        "token_prefix": item.get("token_prefix"),
        "user_id": item.get("user_id"),
        "status": item.get("status"),
        "expires_at": item.get("expires_at"),
        "last_used_at": item.get("last_used_at"),
    }


_TRUST_PROXY_HEADER_VALUES = (
    "auto",
    "cf-connecting-ip",
    "x-real-ip",
    "x-forwarded-for",
)


def _validate_trust_proxy_cidrs(raw: Any) -> Optional[str]:
    """严格校验 --trust-proxy-cidrs：显式传入空值或任意非法项都拒绝，绝不静默回落环境变量。"""
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValidationError("--trust-proxy-cidrs 必须是逗号分隔的 IP/CIDR 字符串")
    text = raw.strip()
    if not text:
        raise ValidationError(
            "--trust-proxy-cidrs 不能为空或仅含空白/逗号；如需禁用受信反代请不传该参数并清空 "
            "CLEARLINK_TRUSTED_PROXIES，或填写合法 CIDR（如 127.0.0.1/32）"
        )
    items = text.split(",")
    if any(not item.strip() for item in items):
        raise ValidationError(
            "--trust-proxy-cidrs 包含空的 CIDR 项；请填写合法 IP/CIDR（如 127.0.0.1/32），"
            "或不要传入该参数"
        )
    for item in items:
        candidate = item.strip()
        try:
            ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            raise ValidationError(
                f"--trust-proxy-cidrs 含非法 CIDR 项：{candidate!r}；"
                "请填写合法 IP/CIDR（如 127.0.0.1/32 或 10.0.0.0/8）"
            ) from None
    return text


def _validate_trust_proxy_header(raw: Any) -> Optional[str]:
    """严格校验 --trust-proxy-header 允许值；未传入保留 None（由网关读取环境变量/默认 auto）。"""
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValidationError(
            "--trust-proxy-header 非法：仅允许 " + " / ".join(_TRUST_PROXY_HEADER_VALUES)
        )
    value = raw.strip().lower()
    if value not in _TRUST_PROXY_HEADER_VALUES:
        raise ValidationError(
            f"--trust-proxy-header 非法值：{raw!r}；仅允许 "
            + " / ".join(_TRUST_PROXY_HEADER_VALUES)
        )
    return value


def _cmd_serve_gateway(args: argparse.Namespace) -> int:
    """启动远程 MCP 网关：启动前打印不含凭证的局域网/隧道提示。"""
    from . import gateway, remote_client

    # 先做严格参数校验，任意非法项立即失败，绝不打印启动提示或静默回落环境变量
    trusted_proxies = _validate_trust_proxy_cidrs(getattr(args, "trust_proxy_cidrs", None))
    trusted_proxy_header = _validate_trust_proxy_header(
        getattr(args, "trust_proxy_header", None)
    )
    port = int(args.port)
    lines: List[str] = [
        "=" * 60,
        "ClearLink 远程 MCP 网关启动前网络提示（不含任何凭证）",
    ]
    try:
        hints = remote_client.detect_network_hints(port=port)
    except Exception as exc:  # 端口为 0 或探测异常时不阻塞网关启动
        hints = {}
        lines.append(f"  网络提示不可用（{type(exc).__name__}），仍将继续启动网关")
    if hints:
        for hint in hints.get("hints") or []:
            lines.append(f"  - {hint}")
        cloud = hints.get("cloudflared") or {}
        tail = hints.get("tailscale") or {}
        lines.append(
            "  工具检测：cloudflared="
            + ("已检测到" if cloud.get("available") else "未检测到")
            + "；tailscale="
            + ("已检测到" if tail.get("available") else "未检测到")
        )
        lines.append("  可直接复制的跨公网 HTTPS 隧道命令（cloudflared）：")
        lines.append(
            f"    {cloud.get('command') or f'cloudflared tunnel --url http://127.0.0.1:{port or 8790}'}"
        )
        lines.append("  或内网 HTTPS 命令（tailscale）：")
        lines.append(
            f"    {tail.get('command') or f'tailscale serve --bg http://127.0.0.1:{port or 8790}'}"
        )
        if str(args.host) in ("0.0.0.0", "::", ""):
            lines.append("  提示：当前绑定所有网卡；请优先使用 TLS 或 HTTPS 隧道，纯 HTTP 仅限可信局域网。")
        else:
            lines.append("  提示：默认仅监听本机回环，跨公网请配合上述隧道命令；同局域网可绑定 0.0.0.0。")
    lines.append("=" * 60)
    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()

    db_path = _resolve_db(args)
    effective_home = _effective_home_text(args)
    server = gateway.make_gateway_server(
        args.host,
        port,
        db_path=str(db_path),
        home=effective_home,
        tls_cert=args.tls_cert,
        tls_key=args.tls_key,
        pair_rate_limit=int(args.pair_rate_limit),
        allow_insecure_http=bool(getattr(args, "allow_insecure_http", False)),
        trusted_proxies=trusted_proxies,
        trusted_proxy_header=trusted_proxy_header,
    )
    bound_port = int(server.server_address[1])
    display_host = "127.0.0.1" if str(args.host) in ("0.0.0.0", "::", "") else str(args.host)
    scheme = "https" if getattr(server, "tls_enabled", False) else "http"
    print(
        f"ClearLink 远程 MCP 网关已启动：{scheme}://{display_host}:{bound_port} "
        "（MCP 路径 /mcp，健康检查 /healthz）",
        flush=True,
    )
    print("配对码与 Token 仅通过配对流程传递，本服务不会打印任何凭证；按 Ctrl+C 停止。", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _cmd_invite_create(args: argparse.Namespace) -> int:
    from .remote_auth import RemoteAuthStore

    db_path = _resolve_db(args)
    store = Store(db_path)
    try:
        auth = RemoteAuthStore(store)
        created = auth.create_invite(
            created_by=args.by,
            target_user_id=args.user,
            display_name=args.display_name or "",
            role=args.role,
            org=args.org,
            clearance=args.clearance,
            ttl_seconds=int(args.ttl),
            token_ttl_seconds=int(args.token_ttl),
            note=args.note or "",
            public_url=args.public_url,
        )
    finally:
        store.close()

    invite_uri = created.get("invite_uri")
    code = created["code"]
    if invite_uri:
        join_command = f'python scripts/clearlink.py join "{invite_uri}"'
    else:
        join_command = f'python scripts/clearlink.py join --url <网关URL> --code "{code}"'

    payload = {
        "invite_id": created["invite_id"],
        "code": code,
        "code_prefix": created["code_prefix"],
        "invite_uri": invite_uri,
        "join_command": join_command,
        "target_user_id": created["target_user_id"],
        "target_display_name": created["target_display_name"],
        "target_role": created["target_role"],
        "target_org": created["target_org"],
        "target_clearance": created["target_clearance"],
        "created_by": created["created_by"],
        "status": created["status"],
        "created_at": created["created_at"],
        "expires_at": created["expires_at"],
        "token_ttl_seconds": created["token_ttl_seconds"],
        "note": created["note"],
    }
    if args.json:
        _emit_json(payload)
        return 0

    lines = [
        "=" * 60,
        "[OK] 一次性配对邀请已创建（配对码仅本次显示，请妥善保管并通过可信渠道发给合作方）",
        f"  邀请 ID：{_format_value(created['invite_id'])}（状态 {_format_value(created['status'])}）",
        f"  合作方：{_format_value(created['target_user_id'])}（显示名 {_format_value(created['target_display_name'])}，"
        f"role={_format_value(created['target_role'])}，org={_format_value(created['target_org'])}，clearance={_format_value(created['target_clearance'])}）",
        f"  配对码：{_sanitize_terminal_text(code)}（前缀 {_format_value(created['code_prefix'])}，仅可使用一次）",
        f"  邀请有效期至：{_format_value(created['expires_at'])}",
        f"  兑换后 Token 有效期：{_format_value(created['token_ttl_seconds'], '0')} 秒",
    ]
    if invite_uri:
        lines.append(f"  邀请链接：{_sanitize_terminal_text(invite_uri)}")
    else:
        lines.append("  邀请链接：未指定 --public-url，未生成 URI（可用 --url <网关URL> --code <配对码> 加入）")
    if created["note"]:
        lines.append(f"  备注：{_sanitize_terminal_text(created['note'])}")
    lines.append("  可直接发给合作方的一行 join 命令：")
    lines.append(f"    {_sanitize_terminal_text(join_command)}")
    lines.append(
        "  安全提醒：配对码/邀请链接仅可使用一次；不要提交 Git、发到公开群或截图传播；泄漏后立即吊销。"
    )
    lines.append("=" * 60)
    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()
    return 0


def _cmd_invite_list(args: argparse.Namespace) -> int:
    from .remote_auth import RemoteAuthStore

    db_path = _resolve_db(args)
    store = Store(db_path)
    try:
        auth = RemoteAuthStore(store)
        items = auth.list_invites(owner_id=args.owner, status=args.status)
    finally:
        store.close()
    safe_items = [_public_invite_view(item) for item in items]
    if args.json:
        _emit_json(safe_items)
        return 0
    if not safe_items:
        print("[INFO] 未找到符合条件的一次性配对邀请")
        return 0
    lines = ["一次性配对邀请列表（绝不显示明文配对码）："]
    for item in safe_items:
        lines.append(
            f"  - {_format_value(item.get('invite_id'))}"
            f"｜用户={_format_value(item.get('target_user_id'))}"
            f"｜status={_format_value(item.get('status'))}"
            f"｜前缀={_format_value(item.get('code_prefix'))}"
            f"｜创建者={_format_value(item.get('created_by'))}"
            f"｜有效期至={_format_value(item.get('expires_at'))}"
            f"｜兑换Token={_format_value(item.get('claimed_token_id'))}"
        )
    safe_lines = [_sanitize_terminal_text(line) for line in lines]
    sys.stdout.write("\n".join(safe_lines) + "\n")
    sys.stdout.flush()
    return 0


def _cmd_invite_revoke(args: argparse.Namespace) -> int:
    from .remote_auth import RemoteAuthStore

    db_path = _resolve_db(args)
    store = Store(db_path)
    try:
        auth = RemoteAuthStore(store)
        result = auth.revoke_invite(args.by, args.invite_id)
    finally:
        store.close()
    view = _public_invite_view(result)
    already = bool(result.get("already_revoked"))
    print(
        f"[OK] 配对邀请 {_format_value(view.get('invite_id'))} 状态：{_format_value(view.get('status'))}"
        f"（{'此前已撤销' if already else '本次已撤销'}；不会显示明文配对码）"
    )
    return 0


def _cmd_token_list(args: argparse.Namespace) -> int:
    from .remote_auth import RemoteAuthStore

    db_path = _resolve_db(args)
    store = Store(db_path)
    try:
        auth = RemoteAuthStore(store)
        items = auth.list_tokens(
            owner_id=args.owner, user_id=args.user, status=args.status
        )
    finally:
        store.close()
    safe_items = [_public_token_view(item) for item in items]
    if args.json:
        _emit_json(safe_items)
        return 0
    if not safe_items:
        print("[INFO] 未找到符合条件的远程访问 Token")
        return 0
    lines = ["远程访问 Token 列表（绝不显示明文 Token）："]
    for item in safe_items:
        lines.append(
            f"  - {_format_value(item.get('id'))}"
            f"｜前缀={_format_value(item.get('token_prefix'))}"
            f"｜用户={_format_value(item.get('user_id'))}"
            f"｜status={_format_value(item.get('status'))}"
            f"｜过期时间={_format_value(item.get('expires_at'))}"
            f"｜最近使用={_format_value(item.get('last_used_at'))}"
        )
    safe_lines = [_sanitize_terminal_text(line) for line in lines]
    sys.stdout.write("\n".join(safe_lines) + "\n")
    sys.stdout.flush()
    return 0


def _cmd_token_revoke(args: argparse.Namespace) -> int:
    from .remote_auth import RemoteAuthStore

    db_path = _resolve_db(args)
    store = Store(db_path)
    try:
        auth = RemoteAuthStore(store)
        result = auth.revoke_token(args.by, args.token_id, reason=args.reason or "")
    finally:
        store.close()
    already = bool(result.get("already_revoked"))
    print(
        f"[OK] Token {_format_value(result.get('id') or result.get('token_id'))} 状态：{_format_value(result.get('status'))}"
        f"（{'此前已吊销' if already else '本次已吊销'}；前缀={_format_value(result.get('token_prefix'))}；"
        f"用户={_format_value(result.get('user_id'))}）"
    )
    return 0


def _cmd_join(args: argparse.Namespace) -> int:
    """用一次性邀请加入远程协作：兑换 Token → whoami 验证 → 保存本地 Profile。"""
    from . import remote_client

    allow_insecure = bool(args.allow_insecure_http)
    invite_value = (args.invite or "").strip() if isinstance(args.invite, str) else ""
    url_value = (args.url or "").strip() if isinstance(args.url, str) else ""
    code_value = (args.code or "").strip() if isinstance(args.code, str) else ""
    if invite_value:
        base_url, code = remote_client.parse_invite(
            invite_value, allow_insecure_http=allow_insecure
        )
    else:
        if not url_value or not code_value:
            print(
                "[ERROR] 请提供邀请链接，或同时提供 --url 与 --code"
                "（推荐直接使用 invite create 生成的邀请链接）",
                file=sys.stderr,
            )
            return 1
        base_url = remote_client.validate_gateway_url(
            url_value, allow_insecure_http=allow_insecure
        )
        code = code_value

    # 1) 兑换一次性配对码，拿到新签发的个人访问 Token
    claim_client = remote_client.RemoteClearLinkClient(
        base_url,
        allow_insecure_http=allow_insecure,
        ca_bundle=args.ca_bundle,
    )
    claimed = claim_client.claim_invite(code, label=args.label or "")
    token = claimed.get("token")
    if not isinstance(token, str) or not token.strip():
        print("[ERROR] 网关响应缺少有效 Token，无法完成加入", file=sys.stderr)
        return 1
    token = token.strip()
    token_id = claimed.get("token_id")
    token_prefix = claimed.get("token_prefix") or token[:12]

    # 2) 用新 Token 调用 whoami 验证远程身份
    client = remote_client.RemoteClearLinkClient(
        base_url,
        token,
        allow_insecure_http=allow_insecure,
        ca_bundle=args.ca_bundle,
        token_id=token_id if isinstance(token_id, str) else None,
    )
    whoami = client.whoami()
    user_id = str(
        whoami.get("id") or (claimed.get("user") or {}).get("id") or ""
    ).strip()
    if not user_id:
        print("[ERROR] 网关 whoami 未返回有效用户 ID，无法保存 Profile", file=sys.stderr)
        return 1

    # 3) 保存本地 Profile（完整 Token 只落盘到本地 Profile 文件）
    alias = (args.profile or "").strip() or f"remote-{user_id}"
    alias = remote_client.normalize_profile_name(alias)
    profile_data: Dict[str, Any] = {
        "url": base_url,
        "token": token,
        "token_id": token_id,
        "token_prefix": token_prefix,
        "user_id": user_id,
        "user": whoami,
        "allow_insecure_http": allow_insecure,
        "ca_bundle": str(args.ca_bundle) if args.ca_bundle else None,
        "saved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "label": args.label or "",
        "expires_at": claimed.get("expires_at"),
    }
    effective_home = _effective_home_text(args)
    profile_path = remote_client.save_profile(alias, profile_data, home=effective_home)
    opencode_config = remote_client.build_opencode_remote_config(alias, home=effective_home)
    workbuddy_config = remote_client.build_workbuddy_remote_config(alias, home=effective_home)

    if args.json:
        # 注意：绝不包含完整明文 Token
        _emit_json(
            {
                "profile": alias,
                "profile_path": str(profile_path),
                "url": base_url,
                "token_id": token_id,
                "token_prefix": token_prefix,
                "user_id": user_id,
                "user": whoami,
                "allow_insecure_http": allow_insecure,
                "opencode_config": opencode_config,
                "workbuddy_config": workbuddy_config,
            }
        )
        return 0

    display_name = str(whoami.get("display_name") or user_id)
    lines = [
        "=" * 60,
        "[OK] 已加入 ClearLink 远程协作，本地 Profile 已保存（终端与配置均不显示明文 Token）",
        f"  Profile 别名：{_sanitize_terminal_text(alias)}",
        f"  Profile 路径：{_sanitize_terminal_text(profile_path)}",
        f"  网关地址：{_sanitize_terminal_text(base_url)}",
        f"  验证身份：{_sanitize_terminal_text(user_id)}｜{_sanitize_terminal_text(display_name)}｜role={_format_value(whoami.get('role'))}"
        f"｜org={_format_value(whoami.get('org'))}｜clearance={_format_value(whoami.get('clearance'))}",
        f"  Token 前缀：{_sanitize_terminal_text(token_prefix)}（Token ID：{_format_value(token_id)}）",
        f"  HTTP 明文开关：{'已显式允许（仅限可信局域网）' if allow_insecure else '未启用（默认要求 HTTPS）'}",
        "  说明：完整 Token 仅保存在上述本地 Profile 文件中，请勿分享该文件；终端与 MCP 配置不会包含明文 Token。",
        "",
        "  [OpenCode 远程 MCP 配置] 可直接复制并合并到 opencode.json：",
        json.dumps(opencode_config, ensure_ascii=False, indent=2),
        "",
        "  [WorkBuddy 远程 MCP 配置] 可合并到 mcp.json：",
        json.dumps(workbuddy_config, ensure_ascii=False, indent=2),
        "=" * 60,
    ]
    safe_lines = [_sanitize_terminal_text(line) for line in lines]
    sys.stdout.write("\n".join(safe_lines) + "\n")
    sys.stdout.flush()
    return 0


def _cmd_profiles(args: argparse.Namespace) -> int:
    from . import remote_client

    items = remote_client.list_profiles(home=_effective_home_text(args))
    if args.json:
        _emit_json(items)
        return 0
    if not items:
        print("[INFO] 当前 home 下没有已保存的远程 Profile")
        return 0
    lines = ["已保存的远程 Profile 摘要（绝不显示明文 Token）："]
    for item in items:
        lines.append(
            f"  - {_format_value(item.get('name'))}"
            f"｜user={_format_value(item.get('user_id'))}"
            f"｜token_prefix={_format_value(item.get('token_prefix'))}"
            f"｜url={_format_value(item.get('url'))}"
            f"｜saved_at={_format_value(item.get('saved_at'))}"
            f"｜path={_format_value(item.get('path'))}"
        )
    safe_lines = [_sanitize_terminal_text(line) for line in lines]
    sys.stdout.write("\n".join(safe_lines) + "\n")
    sys.stdout.flush()
    return 0


# ---------------------------------------------------------------- 主动敲门建联命令族

_JOIN_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,200}$")
_JOIN_VIEW_KEYS = (
    "request_id",
    "requester_name",
    "requested_user_id",
    "org",
    "purpose",
    "label",
    "status",
    "created_at",
    "expires_at",
    "decided_by",
    "decided_at",
    "decision_note",
    "approved_user_id",
    "approved_role",
    "approved_clearance",
    "token_ttl_seconds",
    "claimed_at",
    "claimed_token_id",
)


def _validate_join_request_id(value: Any) -> str:
    """校验建联申请编号（仅允许 [A-Za-z0-9_-]，防路径穿越）。"""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("建联申请编号不能为空")
    text = value.strip()
    if not _JOIN_REQUEST_ID_RE.fullmatch(text):
        raise ValidationError("建联申请编号格式非法：仅允许字母、数字、下划线和连字符")
    return text


def _public_join_view(item: Dict[str, Any]) -> Dict[str, Any]:
    """建联申请安全视图：固定白名单字段，绝不含 claim_secret / claim_secret_hash。"""
    data = item if isinstance(item, dict) else {}
    view = {key: data.get(key) for key in _JOIN_VIEW_KEYS}
    if not view.get("request_id"):
        view["request_id"] = data.get("id")
    return view


def _remote_profiles_dir(home: Optional[str]) -> Path:
    return Path(config.resolve_home(home)) / "remote-profiles"


def _pending_knock_path(home: Optional[str], request_id: str) -> Path:
    rid = _validate_join_request_id(request_id)
    return _remote_profiles_dir(home) / f".knock-{rid}.json"


def _atomic_write_private_bytes(
    path: Path, data: bytes, *, mode: int = 0o600
) -> bool:
    """统一私有原子写：拒绝符号链接、同目录 mkstemp + fsync + chmod + os.replace。

    返回值表示目标仅限权限是否成功设置（True=已成功 chmod；False=非 POSIX 平台
    chmod 失败并已输出告警）。POSIX 下 chmod 失败直接抛错，绝不假装 0600。
    """
    if not isinstance(data, (bytes, bytearray)):
        raise ValidationError("私有原子写只接受 bytes 数据")
    target = Path(path)
    try:
        if target.is_symlink():
            raise ValidationError(f"拒绝写入符号链接目标文件：{target.name}")
    except OSError as exc:
        raise ClearLinkError(f"无法校验目标路径：{type(exc).__name__}") from None
    parent = target.parent
    try:
        if parent.is_symlink():
            raise ValidationError(f"拒绝写入符号链接父目录：{parent.name}")
    except OSError as exc:
        raise ClearLinkError(f"无法校验父目录：{type(exc).__name__}") from None
    try:
        parent.mkdir(parents=True, exist_ok=True)
        if parent.is_symlink():
            raise ValidationError(f"拒绝写入符号链接父目录：{parent.name}")
    except ClearLinkError:
        raise
    except OSError as exc:
        raise ClearLinkError(f"无法创建私有目录：{type(exc).__name__}") from None
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    fd = -1
    tmp_path: Optional[Path] = None
    mode_ok = True
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=".tmp-private-", suffix=".tmp", dir=str(parent)
        )
        tmp_path = Path(tmp_name)
        handle = os.fdopen(fd, "wb")
        fd = -1
        with handle:
            handle.write(bytes(data))
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        try:
            os.chmod(tmp_path, mode)
        except OSError as exc:
            if os.name == "posix":
                raise ClearLinkError(
                    f"无法设置私有文件权限（{oct(mode)}）：{type(exc).__name__}"
                ) from None
            mode_ok = False
            _emit_error(
                f"[WARN] 非 POSIX 平台无法确保私有文件权限 {oct(mode)}（{type(exc).__name__}）"
            )
        try:
            if target.is_symlink():
                raise ValidationError(f"拒绝写入符号链接目标文件：{target.name}")
        except OSError:
            pass
        os.replace(tmp_path, target)
        tmp_path = None
        return mode_ok
    except ClearLinkError:
        raise
    except (OSError, TypeError, ValueError) as exc:
        raise ClearLinkError(f"无法写入私有文件（{target.name}）：{type(exc).__name__}") from None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _atomic_write_private_json(path: Path, payload: Dict[str, Any]) -> None:
    """原子写入私有 JSON 文件（复用统一私有原子写，0600 权限与符号链接拒绝）。"""
    encoded = (
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    _atomic_write_private_bytes(path, encoded, mode=0o600)


def _load_pending_knock_file(path: Path, request_id: str) -> Dict[str, Any]:
    """读取并校验临时 .knock-*.json；错误消息不回显领取凭据。"""
    if not path.is_file():
        raise ValidationError(
            f"未找到待领取的敲门申请文件：{path}（请先执行 knock，或检查 --home）"
        )
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, TypeError, ValueError):
        raise ValidationError("待领取的敲门申请文件损坏或格式非法") from None
    if not isinstance(data, dict):
        raise ValidationError("待领取的敲门申请文件内容必须是 JSON 对象")
    stored_rid = data.get("request_id")
    if stored_rid != request_id:
        raise ValidationError("待领取文件中的建联申请编号不匹配")
    for key in ("url", "claim_secret"):
        value = data.get(key)
        if not isinstance(value, str) or not value.strip():
            raise ValidationError("待领取的敲门申请文件缺少必要字段")
    return data


def _safe_unlink(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _write_command_result(
    args: argparse.Namespace, payload: Dict[str, Any], lines: List[str]
) -> None:
    if bool(getattr(args, "json", False)):
        _emit_json(payload)
        return
    safe_lines = [_sanitize_terminal_text(line) for line in lines]
    sys.stdout.write("\n".join(safe_lines) + "\n")
    sys.stdout.flush()


def _complete_knock_claim(
    *,
    args: argparse.Namespace,
    request_id: str,
    base_url: str,
    allow_insecure_http: bool,
    ca_bundle: Optional[str],
    result: Dict[str, Any],
    requested_profile: str,
    label: str,
    pending_path: Path,
) -> int:
    """领取成功后验证 whoami、落盘正式 Profile、删除临时文件并输出配置。"""
    from . import remote_client

    token = result.get("token")
    if not isinstance(token, str) or not token.strip():
        # 服务端已标记 CLAIMED 但未返回 Token（通常为二次领取）：无法重发明文
        _safe_unlink(pending_path)
        payload = {
            "request_id": request_id,
            "status": "CLAIMED",
            "token_issued_now": False,
            "pending_file": str(pending_path),
            "pending_file_removed": True,
            "message": "该建联申请此前已领取过 Token，明文 Token 不会再次下发；如需重新建联请重新执行 knock。",
        }
        lines = [f"[INFO] {payload['message']}"]
        _write_command_result(args, payload, lines)
        return 1

    token = token.strip()
    token_id = result.get("token_id")
    token_prefix = result.get("token_prefix")
    if not isinstance(token_prefix, str) or not token_prefix or token_prefix == token:
        token_prefix = token[:12]

    client = remote_client.RemoteClearLinkClient(
        base_url,
        token,
        allow_insecure_http=allow_insecure_http,
        ca_bundle=ca_bundle,
        token_id=token_id if isinstance(token_id, str) else None,
    )
    whoami = client.whoami()
    claimed_user = result.get("user") if isinstance(result.get("user"), dict) else {}
    user_id = str(whoami.get("id") or claimed_user.get("id") or "").strip()
    if not user_id:
        raise ValidationError("网关 whoami 未返回有效用户 ID，无法保存 Profile")

    alias = (requested_profile or "").strip() or f"remote-{user_id}"
    alias = remote_client.normalize_profile_name(alias)
    profile_data: Dict[str, Any] = {
        "url": base_url,
        "token": token,
        "token_id": token_id,
        "token_prefix": token_prefix,
        "user_id": user_id,
        "user": whoami,
        "allow_insecure_http": bool(allow_insecure_http),
        "ca_bundle": str(ca_bundle) if ca_bundle else None,
        "saved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "label": label or "",
        "expires_at": result.get("expires_at"),
    }
    effective_home = _effective_home_text(args)
    profile_path = remote_client.save_profile(alias, profile_data, home=effective_home)
    _safe_unlink(pending_path)

    opencode_config = remote_client.build_opencode_remote_config(alias, home=effective_home)
    workbuddy_config = remote_client.build_workbuddy_remote_config(alias, home=effective_home)
    payload = {
        "request_id": request_id,
        "status": "CLAIMED",
        "profile": alias,
        "profile_path": str(profile_path),
        "url": base_url,
        "token_id": token_id,
        "token_prefix": token_prefix,
        "user_id": user_id,
        "user": whoami,
        "allow_insecure_http": bool(allow_insecure_http),
        "expires_at": result.get("expires_at"),
        "pending_file": str(pending_path),
        "pending_file_removed": not pending_path.exists(),
        "opencode_config": opencode_config,
        "workbuddy_config": workbuddy_config,
    }
    display_name = str(whoami.get("display_name") or user_id)
    lines = [
        "=" * 60,
        "[OK] 建联申请已批准并领取成功，本地 Profile 已保存（终端与配置均不显示明文 Token）",
        f"  建联申请 ID：{request_id}",
        f"  Profile 别名：{alias}",
        f"  Profile 路径：{profile_path}",
        f"  网关地址：{base_url}",
        f"  验证身份：{user_id}｜{display_name}｜role={whoami.get('role', '-')}"
        f"｜org={whoami.get('org', '-')}｜clearance={whoami.get('clearance', '-')}",
        f"  Token 前缀：{token_prefix}（Token ID：{_format_value(token_id)}）",
        f"  HTTP 明文开关：{'已显式允许（仅限可信局域网）' if allow_insecure_http else '未启用（默认要求 HTTPS）'}",
        "  临时 .knock-*.json 已自动删除；完整 Token 仅保存在上述本地 Profile 文件中。",
        "",
        "  [OpenCode 远程 MCP 配置] 可直接复制并合并到 opencode.json：",
        json.dumps(opencode_config, ensure_ascii=False, indent=2),
        "",
        "  [WorkBuddy 远程 MCP 配置] 可合并到 mcp.json：",
        json.dumps(workbuddy_config, ensure_ascii=False, indent=2),
        "=" * 60,
    ]
    _write_command_result(args, payload, lines)
    return 0


def _cmd_knock(args: argparse.Namespace) -> int:
    """请求方在另一台电脑主动敲门申请建联；可选 --wait 轮询审批并自动领取。"""
    from . import remote_client

    try:
        poll_interval = float(args.poll_interval)
        timeout = float(args.timeout)
    except (TypeError, ValueError):
        raise ValidationError("--poll-interval 与 --timeout 必须是数字（秒）") from None
    if not math.isfinite(poll_interval) or poll_interval <= 0:
        raise ValidationError("--poll-interval 必须是大于 0 的有限秒数")
    if not math.isfinite(timeout) or timeout < 0:
        raise ValidationError("--timeout 必须是非负有限秒数")
    profile_raw = str(args.profile or "").strip()
    requested_profile = (
        remote_client.normalize_profile_name(profile_raw) if profile_raw else ""
    )

    allow_insecure = bool(args.allow_insecure_http)
    ca_bundle = str(args.ca_bundle) if args.ca_bundle else None
    client = remote_client.RemoteClearLinkClient(
        args.url,
        allow_insecure_http=allow_insecure,
        ca_bundle=ca_bundle,
    )
    base_url = client.base_url
    created = client.request_join(
        args.name,
        args.purpose,
        requested_user_id=args.user or "",
        org=args.org or "remote-collab",
        label=args.label or "",
    )
    request_id = _validate_join_request_id(created.get("request_id"))
    claim_secret = created.get("claim_secret")
    if not isinstance(claim_secret, str) or not claim_secret.strip():
        raise ValidationError("网关未返回有效领取凭据，无法保存待领取状态")
    claim_secret = claim_secret.strip()

    pending_path = _pending_knock_path(_effective_home_text(args), request_id)
    created_at = str(
        created.get("created_at")
        or datetime.now(timezone.utc).isoformat(timespec="seconds")
    )
    pending_payload: Dict[str, Any] = {
        "url": base_url,
        "request_id": request_id,
        "claim_secret": claim_secret,
        "profile": requested_profile,
        "allow_insecure_http": allow_insecure,
        "ca_bundle": ca_bundle,
        "label": args.label or "",
        "created_at": created_at,
    }
    _atomic_write_private_json(pending_path, pending_payload)

    next_command = f"python scripts/clearlink.py knock-claim {request_id}"
    if args.home:
        next_command += f' --home "{args.home}"'
    base_payload: Dict[str, Any] = {
        "request_id": request_id,
        "status": str(created.get("status") or "PENDING").upper(),
        "requester_name": created.get("requester_name") or args.name,
        "requested_user_id": created.get("requested_user_id") or (args.user or ""),
        "org": created.get("org") or (args.org or "remote-collab"),
        "purpose": created.get("purpose") or args.purpose,
        "created_at": created_at,
        "expires_at": created.get("expires_at"),
        "profile": requested_profile,
        "pending_file": str(pending_path),
        "next_command": next_command,
    }

    if not args.wait:
        lines = [
            "=" * 60,
            "[OK] 建联申请已提交，等待机主审批（领取凭据仅保存在本机私有临时文件，终端不显示明文）",
            f"  申请编号 request_id：{request_id}",
            f"  当前状态：{base_payload['status']}",
            f"  称呼：{base_payload['requester_name']}｜org={base_payload['org']}"
            f"｜期望账号={base_payload['requested_user_id'] or '（机主批准时自动生成）'}",
            f"  待领取凭据文件：{pending_path}（权限尽力 0600；领取成功后自动删除）",
            "  下一步：请机主在审批台 /remote 或执行 knock-approve 同意后，运行：",
            f"    {next_command}",
            "  或直接在敲门时加 --wait，审批通过后自动领取并保存本地 Profile。",
            "=" * 60,
        ]
        _write_command_result(args, base_payload, lines)
        return 0

    deadline = time.monotonic() + timeout
    wait_started = time.monotonic()
    last_notice: Optional[float] = None
    progress_interval = 10.0
    last_status = base_payload["status"]
    last_error = ""
    label = args.label or ""
    backoff = 0.0
    while True:
        result: Optional[Dict[str, Any]] = None
        rate_limit_error: Optional[str] = None
        try:
            result = client.check_or_claim_join(
                request_id, claim_secret, claim=True, label=label
            )
        except remote_client.RemoteRateLimitError as exc:
            # 429 限流不立即失败：按指数退避重试，直到恢复或达到总超时
            rate_limit_error = str(getattr(exc, "message", "") or "") or "网关限流"
            last_error = rate_limit_error
        except remote_client.RemoteUnavailableError as exc:
            last_error = str(getattr(exc, "message", "") or "")

        if result is not None:
            backoff = 0.0
            status = str(result.get("status") or "").upper()
            if status == "CLAIMED":
                if isinstance(result.get("token"), str) and result["token"].strip():
                    return _complete_knock_claim(
                        args=args,
                        request_id=request_id,
                        base_url=base_url,
                        allow_insecure_http=allow_insecure,
                        ca_bundle=ca_bundle,
                        result=result,
                        requested_profile=requested_profile,
                        label=label,
                        pending_path=pending_path,
                    )
                _safe_unlink(pending_path)
                payload = {
                    **base_payload,
                    "status": "CLAIMED",
                    "token_issued_now": False,
                    "pending_file_removed": True,
                    "message": "该建联申请此前已领取过 Token，明文 Token 不会再次下发；如需重新建联请重新执行 knock。",
                }
                _write_command_result(
                    args, payload, [f"[INFO] {payload['message']}"]
                )
                return 1
            if status in ("DENIED", "EXPIRED"):
                _safe_unlink(pending_path)
                reason_note = str(result.get("decision_note") or "").strip()
                payload = {
                    **base_payload,
                    "status": status,
                    "decision_note": reason_note,
                    "pending_file_removed": True,
                }
                if status == "DENIED":
                    lines = [
                        f"[INFO] 机主已拒绝本次建联申请（request_id={request_id}）。",
                        "  临时待领取文件已清理；可补充说明后重新执行 knock 申请。",
                    ]
                else:
                    lines = [
                        f"[INFO] 建联申请已过期（request_id={request_id}）。",
                        "  临时待领取文件已清理；请重新执行 knock 申请。",
                    ]
                if reason_note:
                    lines.append(f"  机主备注：{reason_note}")
                _write_command_result(args, payload, lines)
                return 1
            if status:
                last_status = status

        now = time.monotonic()
        if now >= deadline:
            payload = {
                **base_payload,
                "status": last_status,
                "timed_out": True,
                "pending_file": str(pending_path),
                "pending_file_removed": False,
                "next_command": next_command,
            }
            lines = [
                f"[INFO] 等待机主审批超时（已等待 {timeout:g} 秒，当前状态 {last_status}）。",
                f"  临时待领取凭据已保留：{pending_path}",
                "  机主批准后无需重新敲门，直接执行：",
                f"    {next_command}",
            ]
            if last_error:
                lines.append(f"  最近一次网络提示：{last_error}")
            _write_command_result(args, payload, lines)
            # 可续跑超时退出码：3 表示等待超时但待领取凭据已保留，可稍后 knock-claim
            return 3
        remaining = max(0.0, deadline - now)
        if rate_limit_error is not None:
            backoff = min(max(poll_interval * 2, backoff * 2), 15.0)
            sleep_for = min(backoff, remaining)
            detail = _sanitize_terminal_text(rate_limit_error)
            if len(detail) > 120:
                detail = detail[:120] + "…"
            sys.stderr.write(
                f"[INFO] 远程网关限流（HTTP 429），{sleep_for:g} 秒后重试…"
                + (f"（{detail}）" if detail else "")
                + "\n"
            )
            sys.stderr.flush()
        else:
            sleep_for = min(poll_interval, remaining)
        # 进度心跳：首轮及之后每 10 秒向 stderr 输出简洁提示，避免长时间静默卡死观感
        if last_notice is None or (now - last_notice) >= progress_interval:
            waited = max(0.0, now - wait_started)
            status_safe = _sanitize_terminal_text(last_status or "PENDING")[:40]
            sys.stderr.write(
                f"[等待] 已等待 {waited:.0f}s / {timeout:g}s，申请编号 {request_id}，"
                f"当前状态 {status_safe}（按 Ctrl+C 取消）\n"
            )
            sys.stderr.flush()
            last_notice = now
        if sleep_for > 0:
            time.sleep(sleep_for)


def _cmd_knock_claim(args: argparse.Namespace) -> int:
    """异步领取已批准（或仍在审批中）的敲门申请并保存本地 Profile。"""
    from . import remote_client

    request_id = _validate_join_request_id(args.request_id)
    pending_path = _pending_knock_path(_effective_home_text(args), request_id)
    pending = _load_pending_knock_file(pending_path, request_id)
    base_url = str(pending["url"]).strip()
    claim_secret = str(pending["claim_secret"]).strip()
    allow_insecure = bool(args.allow_insecure_http) or bool(
        pending.get("allow_insecure_http")
    )
    ca_value: Any = (
        args.ca_bundle if args.ca_bundle is not None else pending.get("ca_bundle")
    )
    ca_bundle = str(ca_value) if ca_value else None
    label = str(pending.get("label") or "")

    profile_raw = str(args.profile or "").strip()
    if profile_raw:
        requested_profile = remote_client.normalize_profile_name(profile_raw)
    elif pending.get("profile"):
        requested_profile = remote_client.normalize_profile_name(
            str(pending.get("profile"))
        )
    else:
        requested_profile = ""

    client = remote_client.RemoteClearLinkClient(
        base_url,
        allow_insecure_http=allow_insecure,
        ca_bundle=ca_bundle,
    )
    result = client.check_or_claim_join(
        request_id, claim_secret, claim=True, label=label
    )
    status = str(result.get("status") or "").upper()
    if status == "CLAIMED":
        return _complete_knock_claim(
            args=args,
            request_id=request_id,
            base_url=base_url,
            allow_insecure_http=allow_insecure,
            ca_bundle=ca_bundle,
            result=result,
            requested_profile=requested_profile,
            label=label,
            pending_path=pending_path,
        )
    if status in ("DENIED", "EXPIRED"):
        _safe_unlink(pending_path)
        reason_note = str(result.get("decision_note") or "").strip()
        payload = {
            "request_id": request_id,
            "status": status,
            "decision_note": reason_note,
            "pending_file": str(pending_path),
            "pending_file_removed": True,
        }
        if status == "DENIED":
            lines = [
                f"[INFO] 机主已拒绝本次建联申请（request_id={request_id}）。",
                "  临时待领取文件已清理；如需继续协作请重新执行 knock。",
            ]
        else:
            lines = [
                f"[INFO] 建联申请已过期（request_id={request_id}）。",
                "  临时待领取文件已清理；请重新执行 knock。",
            ]
        if reason_note:
            lines.append(f"  机主备注：{reason_note}")
        _write_command_result(args, payload, lines)
        return 1

    # PENDING / APPROVED（claim=True 且已批准时会直接返回 CLAIMED + token）
    payload = {
        "request_id": request_id,
        "status": status or "PENDING",
        "requester_name": result.get("requester_name"),
        "org": result.get("org"),
        "purpose": result.get("purpose"),
        "created_at": result.get("created_at"),
        "expires_at": result.get("expires_at"),
        "pending_file": str(pending_path),
        "pending_file_removed": False,
    }
    lines = [
        f"[INFO] 建联申请 {request_id} 当前状态：{payload['status']}，仍在等待机主审批。",
        f"  临时待领取凭据保留在：{pending_path}",
        f"  机主在审批台 /remote 或执行 knock-approve 同意后，再次运行 knock-claim {request_id} 即可领取。",
    ]
    _write_command_result(args, payload, lines)
    return 0


def _cmd_knock_list(args: argparse.Namespace) -> int:
    """机主命令行查看敲门建联申请（与 Web /remote 等价的安全列表）。"""
    from .remote_auth import RemoteAuthStore

    status_arg = str(args.status or "ALL").strip().upper()
    allowed_statuses = ("ALL", "PENDING", "APPROVED", "DENIED", "CLAIMED", "EXPIRED")
    if status_arg not in allowed_statuses:
        raise ValidationError(
            "status 仅允许：" + " / ".join(allowed_statuses)
        )
    status_filter = None if status_arg == "ALL" else status_arg
    db_path = _resolve_db(args)
    store = Store(db_path)
    try:
        items = RemoteAuthStore(store).list_join_requests(status=status_filter)
    finally:
        store.close()
    safe_items = [_public_join_view(item) for item in items]
    if args.json:
        _emit_json(safe_items)
        return 0
    if not safe_items:
        print(f"[INFO] 未找到符合条件（status={status_arg}）的远程建联申请")
        return 0
    lines = [f"远程建联申请列表（status={status_arg}，绝不显示领取凭据）："]
    for item in safe_items:
        lines.append(
            f"  - {_format_value(item.get('request_id'))}"
            f"｜称呼={_format_value(item.get('requester_name'))}"
            f"｜期望用户={_format_value(item.get('requested_user_id'), '（自动生成）')}"
            f"｜org={_format_value(item.get('org'))}"
            f"｜status={_format_value(item.get('status'))}"
            f"｜创建={_format_value(item.get('created_at'))}"
            f"｜过期={_format_value(item.get('expires_at'))}"
            f"｜处理人={_format_value(item.get('decided_by'))}"
            f"｜批准用户={_format_value(item.get('approved_user_id'))}"
            f"｜备注={_format_value(item.get('decision_note'))}"
        )
    safe_lines = [_sanitize_terminal_text(line) for line in lines]
    sys.stdout.write("\n".join(safe_lines) + "\n")
    sys.stdout.flush()
    return 0


def _cmd_knock_approve(args: argparse.Namespace) -> int:
    """机主命令行批准敲门建联申请（与 Web /remote 批准等价）。"""
    from .remote_auth import RemoteAuthStore

    db_path = _resolve_db(args)
    store = Store(db_path)
    try:
        auth = RemoteAuthStore(store)
        result = auth.decide_join_request(
            args.by,
            args.request_id,
            "approve",
            user_id=args.user,
            role=args.role,
            clearance=args.clearance,
            token_ttl_seconds=int(args.token_ttl),
            note=args.note or "",
        )
    finally:
        store.close()
    view = _public_join_view(result)
    view["decision"] = "approve"
    lines = [
        f"[OK] 建联申请 {_format_value(view.get('request_id'))} 已批准"
        f"（status={_format_value(view.get('status'))}）",
        f"  批准绑定用户：{_format_value(view.get('approved_user_id'))}"
        f"（role={_format_value(view.get('approved_role'))}，"
        f"clearance={_format_value(view.get('approved_clearance'))}）",
        f"  Token 有效期：{_format_value(view.get('token_ttl_seconds'))} 秒"
        f"｜处理人：{_format_value(view.get('decided_by'))}",
    ]
    if view.get("decision_note"):
        lines.append(f"  审批备注：{_sanitize_terminal_text(view['decision_note'])}")
    lines.append(
        "  下一步：合作方执行 python scripts/clearlink.py knock-claim "
        f"{_format_value(view.get('request_id'))} 领取 Token 并保存本地 Profile。"
    )
    _write_command_result(args, view, lines)
    return 0


def _cmd_knock_deny(args: argparse.Namespace) -> int:
    """机主命令行拒绝敲门建联申请（与 Web /remote 拒绝等价）。"""
    from .remote_auth import RemoteAuthStore

    db_path = _resolve_db(args)
    store = Store(db_path)
    try:
        auth = RemoteAuthStore(store)
        result = auth.decide_join_request(
            args.by,
            args.request_id,
            "deny",
            note=args.note or "",
        )
    finally:
        store.close()
    view = _public_join_view(result)
    view["decision"] = "deny"
    lines = [
        f"[OK] 建联申请 {_format_value(view.get('request_id'))} 已拒绝"
        f"（status={_format_value(view.get('status'))}）",
        f"  处理人：{_format_value(view.get('decided_by'))}",
    ]
    if view.get("decision_note"):
        lines.append(f"  拒绝备注：{_sanitize_terminal_text(view['decision_note'])}")
    _write_command_result(args, view, lines)
    return 0


# ---------------------------------------------------------------- v1.1 极速 CLI 命令


def _cmd_init(args: argparse.Namespace) -> int:
    """写入项目级 .clearlink/runtime.json，可选同步写入演示数据。"""
    from . import connect

    project_root = Path(args.project).expanduser()
    if not project_root.exists() or not project_root.is_dir():
        raise ValidationError(f"项目目录不存在或不是目录：{args.project}")
    project_root = project_root.resolve()
    owner = str(args.owner or "").strip()
    if not owner:
        raise ValidationError("--owner 不能为空")
    # 相对 --home 一律基于当前工作目录（CWD）解析为绝对路径再写入 runtime.json，
    # 避免后续在项目子目录中按项目根目录再次拼接成 <project>/<home> 的双重嵌套。
    raw_home = getattr(args, "home", None)
    if raw_home is None or not str(raw_home).strip():
        home_path = project_root / "var" / "lab"
    else:
        home_path = Path(str(raw_home).strip()).expanduser()
        if not home_path.is_absolute():
            home_path = Path.cwd() / home_path
    try:
        home_path = home_path.resolve()
    except OSError:
        pass
    home_value = str(home_path)
    gateway_port = _validate_port_arg(args.gateway_port, "--gateway-port", allow_zero=False)
    ui_port = _validate_port_arg(args.ui_port, "--ui-port", allow_zero=False)
    payload: Dict[str, Any] = {
        "version": 1,
        "home": home_value,
        "owner": owner,
        "gateway_port": gateway_port,
        "ui_port": ui_port,
        "project_root": str(project_root),
    }
    public_url = getattr(args, "public_url", None)
    if public_url is not None and str(public_url).strip():
        payload["public_url"] = str(public_url).strip()
    config_path = connect.save_runtime_config(project_root, payload)
    lines = [
        "=" * 60,
        "[OK] ClearLink 项目运行配置已写入 .clearlink/runtime.json",
        f"  配置文件：{config_path}",
        f"  项目目录：{project_root}",
        f"  运行数据目录（home）：{home_path}",
        f"  机主：{owner}｜网关端口：{gateway_port}｜审批台端口：{ui_port}",
    ]
    if payload.get("public_url"):
        lines.append(f"  对外网关地址：{payload['public_url']}")
    if args.demo:
        home_path.mkdir(parents=True, exist_ok=True)
        db_path = home_path / "clearlink.db"
        store = Store(db_path)
        try:
            result = seed_demo(store)
        finally:
            store.close()
        seeded_note = "已写入演示数据" if result.get("seeded") else "演示数据已存在（未重复写入）"
        lines.append(f"  [--demo] {seeded_note}：{db_path}")
        demo_users = "、".join(str(u) for u in (result.get("users") or []))
        if demo_users:
            lines.append(f"  演示用户：{demo_users}")
    lines.extend(
        [
            "下一步：",
            "  1) python scripts/clearlink.py scan . --report report.html   # 30 秒三色体检",
            "  2) python scripts/clearlink.py quickstart                    # 60 秒单人双屏演练",
            "  3) python scripts/clearlink.py up                            # 单命令启动网关 + 审批台",
            "  说明：在该项目目录下运行后续命令会自动读取 .clearlink/runtime.json 中的 home 与端口配置。",
            "=" * 60,
        ]
    )
    sys.stdout.write("\n".join(_sanitize_terminal_text(line) for line in lines) + "\n")
    sys.stdout.flush()
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    """只读三色体检：终端只打印脱敏统计，绝不输出任何敏感原文。"""
    from . import scanner

    project_root = Path(args.project_dir).expanduser()
    if not project_root.exists() or not project_root.is_dir():
        raise ValidationError(f"项目目录不存在或不是目录：{args.project_dir}")
    project_root = project_root.resolve()
    owner = str(args.owner or "").strip() or "alice"
    report_path = Path(args.report).expanduser() if args.report else None
    summary = scanner.scan_project(
        project_root,
        owner_id=owner,
        owner_display_name=owner,
        write_config=bool(args.write),
        overwrite_config=bool(args.overwrite),
        report_path=report_path,
    )
    json_out_raw = getattr(args, "json_out", None)
    json_out_path: Optional[Path] = None
    if json_out_raw is not None and str(json_out_raw).strip():
        json_out_path = Path(str(json_out_raw).strip()).expanduser()
        safe_summary = _sanitize_json_value(summary)
        json_text = json.dumps(safe_summary, ensure_ascii=False, indent=2) + "\n"
        _atomic_write_utf8_file(json_out_path, json_text)
    if args.json:
        _emit_json(summary)
        return 0
    counts = summary.get("counts") or {}
    format_counts = summary.get("format_counts") or {}
    dlp_counts = summary.get("dlp_type_counts") or {}
    hidden_counts = summary.get("hidden_risk_counts") or {}
    cfg = summary.get("config") or {}
    lines = [
        "=" * 60,
        "ClearLink 项目三色体检（只读扫描；终端只显示脱敏统计，绝不输出任何敏感原文）",
        f"  项目目录：{project_root}",
        f"  文件总数：{int(counts.get('total') or 0)}"
        f"（GREEN={int(counts.get('GREEN') or 0)} / AMBER={int(counts.get('AMBER') or 0)} / RED={int(counts.get('RED') or 0)}）",
        "  格式覆盖（文件数）："
        + ("、".join(f"{key}×{int(value)}" for key, value in sorted(format_counts.items())) or "无"),
        "  DLP 命中类型分布（仅类型与数量）："
        + ("、".join(f"{key}×{int(value)}" for key, value in sorted(dlp_counts.items())) or "无"),
        f"  隐藏内容泄漏：命中文件数 {int(summary.get('hidden_risk_files') or 0)}"
        + (
            "（" + "、".join(f"{key}×{int(value)}" for key, value in sorted(hidden_counts.items())) + "）"
            if hidden_counts
            else ""
        ),
        f"  高危密钥/强红文件数：{int(summary.get('high_risk_files') or 0)}",
    ]
    if cfg.get("written"):
        lines.append(
            f"  分区配置：已生成 {cfg.get('path')}（Wiki 草稿 {int(summary.get('wiki_draft_count') or 0)} 份；请复核后再入库）"
        )
    elif cfg.get("skipped_existing"):
        lines.append(
            f"  分区配置：检测到已有 {cfg.get('path')}，默认未覆盖（需覆盖请加 --write --overwrite）"
        )
    else:
        lines.append("  分区配置：未写入（加 --write 生成 .clearlink/zones.yaml 与 Wiki 草稿）")
    if summary.get("report_path"):
        lines.append(f"  HTML 报告：{summary.get('report_path')}")
    elif report_path is not None:
        lines.append("  HTML 报告：生成失败（请检查报告路径权限）")
    else:
        lines.append("  HTML 报告：未生成（加 --report report.html 生成可分享报告）")
    if json_out_path is not None:
        lines.append(f"  JSON 摘要：{json_out_path}（UTF-8 无 BOM 原子写入）")
    warnings = summary.get("warnings") or []
    if warnings:
        lines.append(f"  扫描告警：{len(warnings)} 条（示例：{warnings[0]}）")
    lines.append("  下一步：clearlink up   # 单命令启动网关 + 审批台（或 clearlink quickstart）")
    lines.append("=" * 60)
    sys.stdout.write("\n".join(_sanitize_terminal_text(line) for line in lines) + "\n")
    sys.stdout.flush()
    return 0


def _render_quickstart_html(
    *,
    home: Path,
    db_path: Path,
    ui_url: str,
    gateway_url: str,
    portal_url: str,
    invite_expires_at: str,
) -> str:
    """生成零外部资源的本地双视角引导页（左右卡片：Alice 审批台 / Bob 访客门户）。"""

    def esc(value: Any) -> str:
        return html.escape(str(value), quote=True)

    return (
        "<!DOCTYPE html>\n"
        '<html lang="zh-CN"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<title>ClearLink 60 秒双屏演练</title>"
        "<style>"
        ":root{--bg:#f4f6fb;--card:#fff;--text:#172033;--muted:#5b6b82;--border:#dde4ee;"
        "--accent:#2457d6;--owner:#0f8a4b;--guest:#b45309;}"
        "@media (prefers-color-scheme:dark){:root{--bg:#0e1420;--card:#161f2e;--text:#e7edf7;"
        "--muted:#9aa8bd;--border:#2a364a;--accent:#7aa2ff;--owner:#34d399;--guest:#fbbf24;}}"
        "*{box-sizing:border-box}body{margin:0;padding:28px 18px 48px;background:var(--bg);"
        "color:var(--text);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',"
        "'Microsoft YaHei','PingFang SC','Noto Sans SC',sans-serif;line-height:1.6}"
        "main{max-width:1060px;margin:0 auto}h1{font-size:26px;margin:0 0 6px}"
        "h2{font-size:18px;margin:0 0 10px}.sub{color:var(--muted);margin:0 0 20px}"
        ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px}"
        ".card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:18px 20px}"
        ".card.owner{border-top:4px solid var(--owner)}.card.guest{border-top:4px solid var(--guest)}"
        ".btn{display:inline-block;padding:10px 16px;border-radius:10px;background:var(--accent);"
        "color:#fff;text-decoration:none;font-weight:600}"
        ".note{color:var(--muted);font-size:13px}.steps{margin-top:20px;background:var(--card);"
        "border:1px solid var(--border);border-radius:14px;padding:18px 20px}"
        "ol{padding-left:22px}li{margin:8px 0}code{font-family:ui-monospace,Consolas,monospace;"
        "font-size:12px;word-break:break-all}"
        "</style></head><body><main>"
        "<h1>ClearLink 60 秒双屏演练</h1>"
        f'<p class="sub">同一台电脑、同一进程同时启动机主审批台（Alice）与合作方访客门户（Bob）。'
        f"所有数据仅保存在本机：<code>{esc(db_path)}</code>（home：<code>{esc(home)}</code>）。</p>"
        '<section class="grid">'
        '<article class="card owner"><h2>① Alice 机主审批台</h2>'
        "<p>打开带本地令牌的审批台链接（仅限机主本人本机使用，切勿发给合作方）：</p>"
        f'<p><a class="btn" href="{esc(ui_url)}" target="_blank" rel="noopener">打开 Alice 审批台</a></p>'
        '<p class="note">链接中的 ?token=... 是机主本机访问令牌；每次重启都会重新生成。</p>'
        "</article>"
        '<article class="card guest"><h2>② Bob 合作方访客门户 /portal</h2>'
        f"<p>一次性邀请码已预填在链接中（有效期至 {esc(invite_expires_at)}）：</p>"
        f'<p><a class="btn" href="{esc(portal_url)}" target="_blank" rel="noopener">打开 Bob 访客门户</a></p>'
        f'<p class="note">网关地址：<code>{esc(gateway_url)}</code></p></article>'
        "</section>"
        '<section class="steps"><h2>3 步交互指引</h2><ol>'
        "<li><strong>Bob 加入：</strong>打开右侧访客门户，邀请码已自动填入；点「加入协作」领取只保存在"
        "服务端会话中的个人访问令牌。</li>"
        "<li><strong>Bob 侦察并申请：</strong>在门户搜索目录、阅读黄色区 Wiki 摘要，勾选需要的文件提交一次性批量申请。</li>"
        "<li><strong>Alice 一次审批：</strong>在左侧审批台（待审批页）一次性批准整批；回到右侧「我的申请与原文」"
        "即可读取已批准原文并查看审计留痕。</li>"
        "</ol>"
        '<p class="note">此页面是一次性本地演练产物，请勿提交 Git 或发给无关人员；状态见同目录 quickstart.json。</p>'
        "</section></main></body></html>\n"
    )


def _cmd_quickstart(args: argparse.Namespace) -> int:
    """60 秒单人双角色演练：同进程启动审批台 + 网关/门户，生成预配对引导页。"""
    from . import gateway, web
    from .remote_auth import RemoteAuthStore

    port_ui = _validate_port_arg(args.port_ui, "--port-ui", allow_zero=True)
    port_gateway = _validate_port_arg(args.port_gateway, "--port-gateway", allow_zero=True)
    home_path = _resolve_home_path(args)
    db_path = home_path / "clearlink.db"
    store = Store(db_path)
    try:
        seed_result = seed_demo(store)
    finally:
        store.close()

    servers: List[Any] = []
    started: List[Tuple[Any, threading.Thread]] = []
    try:
        try:
            ui_server = web.make_server(
                "127.0.0.1",
                port_ui,
                db_path=str(db_path),
                home=str(home_path),
                default_user="alice",
            )
            servers.append(ui_server)
            gw_server = gateway.make_gateway_server(
                "127.0.0.1",
                port_gateway,
                db_path=str(db_path),
                home=str(home_path),
            )
            servers.append(gw_server)
        except OSError as exc:
            _emit_error(f"[ERROR] quickstart 启动失败（端口被占用或不可绑定）：{exc}")
            return 1

        actual_ui_port = int(ui_server.server_address[1])
        actual_gw_port = int(gw_server.server_address[1])
        ui_url = (
            f"http://127.0.0.1:{actual_ui_port}/?"
            + urlencode({"token": ui_server.access_token})
        )
        gateway_url = f"http://127.0.0.1:{actual_gw_port}"

        store = Store(db_path)
        try:
            auth = RemoteAuthStore(store)
            invite = auth.create_invite(
                "alice",
                "bob",
                display_name="Bob（合作方）",
                role="member",
                clearance="AMBER",
                ttl_seconds=3600,
                token_ttl_seconds=2592000,
                note="quickstart 一次性演练邀请",
                public_url=None,
            )
        finally:
            store.close()
        invite_code = str(invite.get("code") or "")
        if not invite_code:
            raise ClearLinkError("quickstart 未能生成一次性邀请码")
        portal_url = f"{gateway_url}/portal?invite={quote(invite_code, safe='')}"

        html_path = home_path / "quickstart.html"
        json_path = home_path / "quickstart.json"
        html_text = _render_quickstart_html(
            home=home_path,
            db_path=db_path,
            ui_url=ui_url,
            gateway_url=gateway_url,
            portal_url=portal_url,
            invite_expires_at=str(invite.get("expires_at") or ""),
        )
        _atomic_write_private_bytes(html_path, html_text.encode("utf-8"), mode=0o600)
        one_time = bool(args.once)
        status_payload = {
            "mode": "once" if one_time else "running",
            "home": str(home_path),
            "db_path": str(db_path),
            "seeded": bool(seed_result.get("seeded")),
            "owner": "alice",
            "requester": "bob",
            "ui_port": actual_ui_port,
            "gateway_port": actual_gw_port,
            "gateway_url": gateway_url,
            "ui_url": ui_url,
            "portal_url": portal_url,
            "invite_id": invite.get("invite_id"),
            "invite_code_prefix": invite.get("code_prefix"),
            "invite_expires_at": invite.get("expires_at"),
            "quickstart_html": str(html_path),
            "status_json": str(json_path),
        }
        _atomic_write_private_json(json_path, status_payload)
        lines = [
            "=" * 60,
            "[OK] ClearLink 60 秒双屏演练已准备就绪"
            + ("（--once 自检模式，已立即退出）" if one_time else ""),
            f"  运行数据目录：{home_path}",
            f"  演示数据库：{db_path}"
            + ("（已自动写入演示数据）" if seed_result.get("seeded") else "（复用现有数据）"),
            f"  双视角引导页：{html_path}",
            f"  状态 JSON：{json_path}",
            f"  Alice 审批台：{ui_url}  # 仅机主本人使用，含本地访问令牌",
            f"  Bob 访客门户：{portal_url}  # 一次性邀请码，仅本次有效",
            "  3 步指引：打开引导页 → 右侧 Bob 加入并提交申请 → 左侧 Alice 一次审批 → 右侧读取原文。",
        ]
        if one_time:
            lines.append("  说明：--once 已校验数据库初始化、一次性邀请生成与 HTML/JSON 落盘，并立即释放端口。")
        else:
            lines.append("  提示：浏览器将自动打开引导页；按 Ctrl+C 可优雅关闭审批台与网关。")
        lines.append("=" * 60)
        sys.stdout.write("\n".join(_sanitize_terminal_text(line) for line in lines) + "\n")
        sys.stdout.flush()
        if one_time:
            return 0

        for server_obj, thread_name in (
            (ui_server, "clearlink-quickstart-ui"),
            (gw_server, "clearlink-quickstart-gateway"),
        ):
            thread = threading.Thread(
                target=server_obj.serve_forever,
                kwargs={"poll_interval": 0.2},
                name=thread_name,
                daemon=True,
            )
            thread.start()
            started.append((server_obj, thread))
        if not args.no_open:
            try:
                webbrowser.open(html_path.resolve().as_uri())
            except Exception:
                pass
        try:
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            print("\n[INFO] 收到 Ctrl+C，正在关闭 quickstart 服务…", file=sys.stderr)
        return 0
    finally:
        for server_obj, _thread in started:
            try:
                server_obj.shutdown()
            except Exception:
                pass
        for _server_obj, thread in started:
            thread.join(timeout=3.0)
        for server_obj in servers:
            try:
                server_obj.server_close()
            except Exception:
                pass


_TUNNEL_URL_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com(?![a-z0-9.-])")


def _cloudflared_install_hint_lines() -> List[str]:
    """cloudflared 缺失时的跨平台安装指引（单行命令，不包含任何凭证）。"""
    return [
        "未找到 cloudflared，无法启动 --tunnel cloudflare 公网隧道（已清理已绑定端口）。",
        "请任选其一安装后重试：",
        "  Windows：winget install Cloudflare.cloudflared",
        "  macOS：brew install cloudflared",
        "  Linux：下载 cloudflared-linux-amd64 到 ./bin/cloudflared（并 chmod +x）",
        "  或改用 --tunnel auto（未检测到 cloudflared 时自动降级为仅本机启动）",
    ]


def _find_cloudflared_binary(project_root: Path) -> Optional[str]:
    """定位 cloudflared：优先 PATH，其次项目目录/仓库根/工作目录下的 bin/。"""
    which_hit = shutil.which("cloudflared")
    if which_hit:
        return which_hit
    roots: List[Path] = []
    for candidate_root in (project_root, config.PROJECT_ROOT, Path.cwd()):
        try:
            root = Path(candidate_root).expanduser().resolve()
        except OSError:
            root = Path(candidate_root)
        if root not in roots:
            roots.append(root)
    names = ("cloudflared.exe", "cloudflared") if os.name == "nt" else ("cloudflared",)
    for root in roots:
        for name in names:
            candidate = root / "bin" / name
            try:
                if not candidate.is_file():
                    continue
                if os.name != "nt" and not os.access(str(candidate), os.X_OK):
                    continue
            except OSError:
                continue
            return str(candidate)
    return None


def _close_process_stdout(proc: Any) -> None:
    """安全关闭子进程 stdout 管道，防止异常清理路径泄漏文件描述符。"""
    stream = getattr(proc, "stdout", None)
    if stream is None:
        return
    try:
        stream.close()
    except Exception:
        pass


def _terminate_process(proc: Any) -> None:
    """可靠终止子进程：terminate → 最多等待 3 秒 → 仍在运行则 kill，并关闭 stdout。"""
    if proc is None:
        return
    try:
        try:
            if proc.poll() is None:
                try:
                    proc.terminate()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=3.0)
                except Exception:
                    pass
                try:
                    if proc.poll() is None:
                        proc.kill()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=3.0)
                except Exception:
                    pass
        except Exception:
            pass
    finally:
        _close_process_stdout(proc)


def _start_cloudflared_tunnel(
    binary: str, gateway_port: int, timeout: float
) -> Tuple[Any, str]:
    """以零 shell 方式启动 cloudflared，等待并返回 (子进程, 规范化公网 HTTPS URL)。

    后台 daemon 线程持续读取 stdout（stderr 合并）并写入受限环形缓冲区；
    即使拿到 URL 后仍继续消费剩余输出，防止管道写满导致子进程阻塞。
    """
    from . import web

    command = [
        binary,
        "tunnel",
        "--url",
        f"http://127.0.0.1:{int(gateway_port)}",
        "--no-autoupdate",
    ]
    try:
        proc = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
        )
    except OSError as exc:
        raise ClearLinkError(
            f"无法启动 cloudflared（{type(exc).__name__}）；请检查可执行文件权限或安装状态"
        ) from None

    # Popen 成功后由本函数持有子进程所有权；在 return 转移所有权之前，
    # 任何 BaseException（含 KeyboardInterrupt/SystemExit）都必须先回收子进程再抛出。
    try:
        output_tail: "deque[str]" = deque(maxlen=80)
        state: Dict[str, Any] = {"url": None}
        found = threading.Event()
        eof = threading.Event()
        stdout = getattr(proc, "stdout", None)

        def _reader() -> None:
            try:
                if stdout is not None:
                    for raw_line in stdout:
                        line = str(raw_line)[:2000]
                        output_tail.append(line.rstrip("\r\n"))
                        if state["url"] is None:
                            match = _TUNNEL_URL_RE.search(line)
                            if match:
                                try:
                                    normalized = web._normalize_public_url(match.group(0))
                                except Exception:
                                    normalized = None
                                if normalized:
                                    state["url"] = normalized
                                    found.set()
            except Exception:
                pass
            finally:
                eof.set()

        threading.Thread(
            target=_reader,
            name="clearlink-cloudflared-output",
            daemon=True,
        ).start()

        deadline = time.monotonic() + max(0.0, float(timeout))
        while time.monotonic() < deadline:
            if found.wait(0.1):
                break
            if eof.is_set():
                break

        url = state.get("url")
        if isinstance(url, str) and url:
            return proc, url

        timed_out = not eof.is_set() and time.monotonic() >= deadline
        if timed_out:
            raise ClearLinkError(f"等待 cloudflared 打印公网地址超时（{timeout} 秒）")
        tail_text = " | ".join(line.strip() for line in list(output_tail)[-3:] if line.strip())
        detail = f"：{_sanitize_terminal_text(tail_text)}" if tail_text else ""
        raise ClearLinkError(f"cloudflared 在打印公网地址前提前退出{detail}")
    except BaseException:
        _terminate_process(proc)
        raise


def _cmd_up(args: argparse.Namespace) -> int:
    """单命令全栈启动：同进程后台线程拉起远程网关与机主审批台，并打印状态面板。"""
    from . import connect, gateway, remote_client, web

    # 严格参数校验：任意非法隧道/反代参数都在绑定端口前立即失败
    tunnel_mode = str(getattr(args, "tunnel", "none") or "none").strip().lower()
    if tunnel_mode not in ("none", "auto", "cloudflare"):
        raise ValidationError("--tunnel 仅允许 none / auto / cloudflare")
    timeout_raw = getattr(args, "tunnel_timeout", 30)
    if isinstance(timeout_raw, bool):
        raise ValidationError("--tunnel-timeout 必须是 3~180 之间的整数")
    try:
        tunnel_timeout = int(timeout_raw)
    except (TypeError, ValueError):
        raise ValidationError("--tunnel-timeout 必须是 3~180 之间的整数") from None
    if tunnel_timeout < 3 or tunnel_timeout > 180:
        raise ValidationError("--tunnel-timeout 必须在 3~180 之间")
    trusted_proxies = _validate_trust_proxy_cidrs(getattr(args, "trust_proxy_cidrs", None))
    trusted_proxy_header = _validate_trust_proxy_header(
        getattr(args, "trust_proxy_header", None)
    )
    state_file_raw = getattr(args, "state_file", None)
    state_file_path: Optional[Path] = None
    if state_file_raw is not None and str(state_file_raw).strip():
        state_file_path = Path(str(state_file_raw).strip()).expanduser()

    project_root = Path(args.project).expanduser()
    if not project_root.exists() or not project_root.is_dir():
        raise ValidationError(f"项目目录不存在或不是目录：{args.project}")
    project_root = project_root.resolve()
    loaded: Dict[str, Any] = {}
    config_path = connect.find_runtime_config(project_root)
    if config_path is not None:
        loaded = connect.load_runtime_config(project_root)
    runtime_root = config_path.parent.parent if config_path is not None else project_root

    owner_raw = args.owner if args.owner is not None else loaded.get("owner") or "alice"
    owner = str(owner_raw).strip()
    if not owner:
        raise ValidationError("--owner 不能为空")

    if args.home is not None and str(args.home).strip():
        home_path = Path(str(args.home).strip()).expanduser()
        if not home_path.is_absolute():
            home_path = config.PROJECT_ROOT / home_path
    elif loaded.get("home"):
        home_path = Path(str(loaded["home"])).expanduser()
        if not home_path.is_absolute():
            home_path = runtime_root / home_path
    else:
        home_path = _effective_home_default_path()
    try:
        home_path = home_path.resolve()
    except OSError:
        pass
    home_path.mkdir(parents=True, exist_ok=True)

    gateway_port = _validate_port_arg(
        args.gateway_port if args.gateway_port is not None else loaded.get("gateway_port", 8790),
        "--gateway-port",
        allow_zero=True,
    )
    ui_port = _validate_port_arg(
        args.ui_port if args.ui_port is not None else loaded.get("ui_port", 8787),
        "--ui-port",
        allow_zero=True,
    )
    public_url_raw = args.public_url if args.public_url is not None else loaded.get("public_url")
    public_url = str(public_url_raw).strip().rstrip("/") if public_url_raw else ""

    cloudflared_binary = _find_cloudflared_binary(project_root)
    tunnel_planned = tunnel_mode == "cloudflare" or (
        tunnel_mode == "auto" and cloudflared_binary is not None
    )
    if tunnel_planned:
        # 仅信任本机回环的 cloudflared 进程，绝不默认放宽为 0.0.0.0/0
        if trusted_proxies is None:
            trusted_proxies = "127.0.0.1/32"
        if trusted_proxy_header is None:
            trusted_proxy_header = "cf-connecting-ip"

    db_path = home_path / "clearlink.db"
    seed_note = ""
    if not db_path.exists():
        store = Store(db_path)
        try:
            seed_demo(store)
        finally:
            store.close()
        seed_note = "数据库不存在，已自动写入演示数据"

    servers: List[Any] = []
    threads: List[threading.Thread] = []
    tunnel_proc: Any = None
    tunnel_active = False
    tunnel_public_url = ""
    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        try:
            gw_server = gateway.make_gateway_server(
                "127.0.0.1",
                gateway_port,
                db_path=str(db_path),
                home=str(home_path),
                trusted_proxies=trusted_proxies,
                trusted_proxy_header=trusted_proxy_header,
            )
            servers.append(gw_server)
            ui_server = web.make_server(
                "127.0.0.1",
                ui_port,
                db_path=str(db_path),
                home=str(home_path),
                default_user=owner,
                public_url=public_url or None,
            )
            servers.append(ui_server)
        except OSError as exc:
            _emit_error(f"[ERROR] 端口绑定失败（可能被占用）：{exc}")
            return 1

        actual_gw_port = int(gw_server.server_address[1])
        actual_ui_port = int(ui_server.server_address[1])
        ui_url = (
            f"http://127.0.0.1:{actual_ui_port}/?"
            + urlencode({"token": ui_server.access_token})
        )
        local_gateway_url = f"http://127.0.0.1:{actual_gw_port}"
        collab_gateway = public_url or local_gateway_url
        portal_url = f"{collab_gateway}/portal"
        tunnel_degraded_note = ""

        if tunnel_mode == "cloudflare" and cloudflared_binary is None:
            for line in _cloudflared_install_hint_lines():
                _emit_error(line)
            return 1
        if tunnel_mode == "auto" and cloudflared_binary is None:
            tunnel_degraded_note = (
                "未检测到 cloudflared，--tunnel auto 已降级为仅本机启动"
                "（安装 cloudflared 后可重试 --tunnel auto / cloudflare）。"
            )
        if tunnel_planned and cloudflared_binary is not None:
            try:
                tunnel_proc, detected_raw = _start_cloudflared_tunnel(
                    cloudflared_binary, actual_gw_port, tunnel_timeout
                )
            except ClearLinkError as exc:
                _emit_error(f"[ERROR] {exc.code}: {exc.message}")
                return 1
            detected_url: Optional[str]
            try:
                detected_url = web._normalize_public_url(detected_raw)
            except ClearLinkError as exc:
                _emit_error(f"[ERROR] {exc.code}: {exc.message}")
                return 1
            if not detected_url:
                _emit_error("[ERROR] cloudflared 返回的公网地址无效")
                return 1
            tunnel_active = True
            tunnel_public_url = detected_url
            ui_server.public_url = detected_url
            collab_gateway = detected_url
            portal_url = f"{collab_gateway}/portal"

        try:
            hints = remote_client.detect_network_hints(port=actual_gw_port)
        except Exception:
            hints = {}
        cloud = hints.get("cloudflared") if isinstance(hints, dict) else {}
        tail = hints.get("tailscale") if isinstance(hints, dict) else {}
        cf_cmd = (
            cloud.get("command")
            if isinstance(cloud, dict) and cloud.get("command")
            else f"cloudflared tunnel --url http://127.0.0.1:{actual_gw_port}"
        )
        ts_cmd = (
            tail.get("command")
            if isinstance(tail, dict) and tail.get("command")
            else f"tailscale serve --bg http://127.0.0.1:{actual_gw_port}"
        )

        lines = [
            "=" * 62,
            "[OK] ClearLink 全栈已启动（远程网关 + 机主审批台）"
            + ("［--once 自检］" if args.once else ""),
            f"  项目目录：{project_root}",
            f"  运行数据目录（home）：{home_path}",
            f"  机主：{owner}｜网关端口：{actual_gw_port}｜审批台端口：{actual_ui_port}",
        ]
        if config_path is not None:
            lines.append(f"  已读取运行配置：{config_path}")
        else:
            lines.append("  未发现 .clearlink/runtime.json（使用命令行参数或默认端口；可先运行 clearlink init）")
        if seed_note:
            lines.append(f"  [初始化] {seed_note}：{db_path}")
        if tunnel_active:
            lines.extend(
                [
                    "【公网隧道】",
                    f"  隧道模式：{tunnel_mode}（cloudflared 已启动，退出时自动回收子进程）",
                    f"  公网网关地址：{collab_gateway}",
                    f"  公网门户地址：{portal_url}",
                    "  受信反代：仅信任本机 cloudflared（127.0.0.1/32，头 cf-connecting-ip）",
                ]
            )
        elif tunnel_degraded_note:
            lines.extend(["【隧道降级】", f"  {tunnel_degraded_note}"])
        lines.extend(
            [
                "【仅机主本人 · 勿分享】",
                f"  本机审批台（含本地访问令牌）：{ui_url}",
                "  提醒：URL 中的 ?token=... 只给你自己浏览器用，绝对不要发给合作方。",
                "【发给合作方】",
                f"  网关地址：{collab_gateway}",
                f"  访客门户地址：{portal_url}",
            ]
        )
        if tunnel_active:
            lines.append("  公网隧道已由 clearlink up 自动托管（无需手动再执行隧道命令）。")
        else:
            lines.extend(
                [
                    "  建议的隧道命令（在机主电脑执行，任选其一；隧道只做传输，不参与授权判断）：",
                    f"    Cloudflare 临时公网：{cf_cmd}",
                    f"    Tailscale 内网/公网：{ts_cmd}",
                ]
            )
        if state_file_path is not None:
            lines.append(f"  状态文件（纯公开状态，不含任何 Token/密钥）：{state_file_path}")
        hint_lines = hints.get("hints") if isinstance(hints, dict) else None
        if isinstance(hint_lines, list):
            for hint in hint_lines[:2]:
                lines.append(f"    提示：{hint}")
        lines.extend(
            [
                "【下一步】",
                f'  python scripts/clearlink.py invite create --user bob --url <网关URL> --home "{home_path}"',
                f"  或直接让合作方打开 {portal_url} 主动敲门申请建联。",
            ]
        )
        if args.once:
            lines.append("  --once 自检通过：配置与端口绑定可行，已立即释放端口并退出 0。")
        else:
            lines.append("  按 Ctrl+C 可优雅关闭网关与审批台。")
        lines.append("=" * 62)

        if state_file_path is not None:
            state_payload = _sanitize_json_value(
                {
                    "status": "once" if args.once else "running",
                    "owner": owner,
                    "home": str(home_path),
                    "project_root": str(project_root),
                    "gateway_port": actual_gw_port,
                    "ui_port": actual_ui_port,
                    "local_gateway_url": local_gateway_url,
                    "public_url": tunnel_public_url or public_url,
                    "portal_url": portal_url,
                    "tunnel_mode": tunnel_mode,
                    "tunnel_active": bool(tunnel_active),
                    "pid": os.getpid(),
                    "started_at": started_at,
                }
            )
            _atomic_write_utf8_file(
                state_file_path,
                json.dumps(state_payload, ensure_ascii=False, indent=2) + "\n",
            )

        sys.stdout.write("\n".join(_sanitize_terminal_text(line) for line in lines) + "\n")
        sys.stdout.flush()
        if args.once:
            return 0

        for server_obj, thread_name in (
            (gw_server, "clearlink-up-gateway"),
            (ui_server, "clearlink-up-ui"),
        ):
            thread = threading.Thread(
                target=server_obj.serve_forever,
                kwargs={"poll_interval": 0.2},
                name=thread_name,
                daemon=True,
            )
            thread.start()
            threads.append(thread)
        if args.open:
            try:
                webbrowser.open(ui_url)
            except Exception:
                pass
        try:
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            print("\n[INFO] 收到 Ctrl+C，正在关闭网关与审批台…", file=sys.stderr)
        return 0
    finally:
        if tunnel_proc is not None:
            _terminate_process(tunnel_proc)
        if threads:
            for server_obj in servers:
                try:
                    server_obj.shutdown()
                except Exception:
                    pass
            for thread in threads:
                thread.join(timeout=3.0)
        for server_obj in servers:
            try:
                server_obj.server_close()
            except Exception:
                pass


def _cmd_connect(args: argparse.Namespace) -> int:
    """安全备份并幂等合并目标客户端 MCP 配置，可选打印 Agent 任务模板。"""
    from . import connect

    project_dir = Path(args.project).expanduser()
    if not project_dir.exists() or not project_dir.is_dir():
        raise ValidationError(f"项目目录不存在或不是目录：{args.project}")
    target_path = Path(args.target).expanduser() if args.target else None
    result = connect.connect_mcp_client(
        args.client,
        profile=args.profile,
        local_user=args.local_user,
        project_dir=project_dir.resolve(),
        target_path=target_path,
        home=args.home,
        dry_run=bool(args.dry_run),
    )
    section_key = "mcp" if result.get("client") == "opencode" else "mcpServers"
    merged = result.get("merged_config") if isinstance(result.get("merged_config"), dict) else {}
    section = merged.get(section_key) if isinstance(merged.get(section_key), dict) else {}
    entry = section.get("clearlink")
    prefix = "[预览]" if result.get("dry_run") else "[OK]"
    action = str(result.get("action") or "")
    written = bool(result.get("written"))
    if written:
        written_text = "是"
    elif result.get("dry_run") or action == "preview":
        written_text = "否（dry-run 预览，未改动任何文件）"
    elif action == "unchanged":
        written_text = "否（配置已是最新）"
    else:
        written_text = "否"
    lines = [
        "=" * 60,
        f"{prefix} ClearLink MCP 配置合并结果（client={result.get('client')}，action={action}）",
        f"  目标文件：{result.get('path')}",
        f"  状态：{result.get('status')}",
        f"  是否写入磁盘：{written_text}",
        f"  原文件备份：{result.get('backup_path') or '无（目标文件此前不存在或为预览模式）'}",
        "  clearlink 配置项（只含 --profile/--local-user 引用，绝不含明文 Token）：",
        json.dumps(entry, ensure_ascii=False),
        "=" * 60,
    ]
    sys.stdout.write("\n".join(_sanitize_terminal_text(line) for line in lines) + "\n")
    if args.prompt:
        prompt_text = connect.build_agent_prompt_template("requester")
        sys.stdout.write("\n----- 可直接复制给合作方 Agent 的任务模板 -----\n")
        sys.stdout.write(prompt_text + "\n")
        sys.stdout.write("----- 模板结束（不含任何明文 Token / 密钥）-----\n")
    sys.stdout.flush()
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    """调用 connect.run_doctor 执行只读诊断并格式化输出。"""
    from . import connect

    home_text = _effective_home_text(args)
    home_path = Path(home_text).expanduser()
    if not home_path.is_absolute():
        home_path = config.PROJECT_ROOT / home_path
    db_path = _resolve_db(args)
    project_dir = Path(args.project).expanduser()
    if not project_dir.exists() or not project_dir.is_dir():
        raise ValidationError(f"项目目录不存在或不是目录：{args.project}")
    project_dir = project_dir.resolve()
    loaded: Dict[str, Any] = {}
    try:
        loaded = connect.load_runtime_config(project_dir)
    except ClearLinkError:
        loaded = {}
    gw_raw = loaded.get("gateway_port")
    ui_raw = loaded.get("ui_port")
    gateway_port = (
        gw_raw if isinstance(gw_raw, int) and not isinstance(gw_raw, bool) and 1 <= gw_raw <= 65535 else 8790
    )
    ui_port = (
        ui_raw if isinstance(ui_raw, int) and not isinstance(ui_raw, bool) and 1 <= ui_raw <= 65535 else 8787
    )
    report = connect.run_doctor(
        home=home_path,
        db_path=db_path,
        profile=args.profile,
        gateway_port=gateway_port,
        ui_port=ui_port,
        project_dir=project_dir,
    )
    has_error = any(
        isinstance(check, dict) and str(check.get("level")) == "error"
        for check in (report.get("checks") or [])
    )
    if args.json:
        _emit_json(report)
    else:
        report_text = connect.format_doctor_report(report)
        safe_text = "\n".join(_sanitize_terminal_text(line) for line in report_text.splitlines())
        sys.stdout.write(safe_text + "\n")
        sys.stdout.flush()
    return 1 if has_error else 0


def _cmd_stats(args: argparse.Namespace) -> int:
    """只读聚合本地数据库统计（脱敏，绝不含标题敏感值或正文）。"""
    db_path = _resolve_db(args)
    if not db_path.is_file():
        raise ValidationError(f"未找到数据库文件：{db_path}（请先运行 clearlink init --demo 或 init-demo）")
    store = Store(db_path)
    try:
        users = store.list_users()
        resources = store.list_resources()
        requests = store.list_requests()
        grants = store.list_grants()
        chain = store.verify_audit_chain()
        now = models.utcnow()
        policies: List[Dict[str, Any]] = []
        amber_enabled: List[str] = []
        red_enabled: List[str] = []
        for user in users:
            user_id = str(user.get("id") or "")
            if not user_id:
                continue
            policy = store.get_access_policy(user_id, now=now)
            if not policy:
                continue
            expired = bool(policy.get("expired"))
            amber_mode = str(policy.get("amber_mode") or models.AMBER_MODE_APPROVAL)
            red_mode = str(policy.get("red_mode") or models.RED_MODE_COMPANY)
            amber_on = amber_mode == models.AMBER_MODE_PASSTHROUGH and not expired
            red_on = red_mode == models.RED_MODE_PASSTHROUGH and not expired
            policies.append(
                {
                    "owner_id": user_id,
                    "amber_mode": amber_mode,
                    "red_mode": red_mode,
                    "expires_at": policy.get("expires_at"),
                    "expired": expired,
                    "amber_passthrough": amber_on,
                    "red_passthrough": red_on,
                }
            )
            if amber_on:
                amber_enabled.append(user_id)
            if red_on:
                red_enabled.append(user_id)
    finally:
        store.close()

    by_role: Dict[str, int] = {}
    for user in users:
        role = str(user.get("role") or "unknown")
        by_role[role] = by_role.get(role, 0) + 1
    zone_counts = {"GREEN": 0, "AMBER": 0, "RED": 0}
    for resource in resources:
        zone = str(resource.get("zone") or "")
        zone_counts[zone] = zone_counts.get(zone, 0) + 1
    request_by_status: Dict[str, int] = {status: 0 for status in models.REQUEST_STATUSES}
    for request in requests:
        status = str(request.get("status") or "UNKNOWN").upper()
        request_by_status[status] = request_by_status.get(status, 0) + 1
    grant_counts: Dict[str, int] = {"ACTIVE": 0, "USED": 0, "REVOKED": 0, "EXPIRED": 0}
    for grant in grants:
        status = str(grant.get("status") or "ACTIVE").upper()
        if status == "ACTIVE":
            expires_raw = grant.get("expires_at")
            if expires_raw:
                try:
                    if models.parse_iso(str(expires_raw)) <= now:
                        status = "EXPIRED"
                except ValidationError:
                    pass
        grant_counts[status] = grant_counts.get(status, 0) + 1
    audit_valid = bool(chain.get("valid"))
    audit_count = int(chain.get("count") or 0)
    payload = {
        "db_path": str(db_path),
        "users": {"total": len(users), "by_role": dict(sorted(by_role.items()))},
        "resources": {"total": len(resources), **zone_counts},
        "requests": {"total": len(requests), "by_status": dict(sorted(request_by_status.items()))},
        "grants": {
            "total": len(grants),
            "active": grant_counts.get("ACTIVE", 0),
            "used": grant_counts.get("USED", 0),
            "revoked": grant_counts.get("REVOKED", 0),
            "expired": grant_counts.get("EXPIRED", 0),
            "by_status": dict(sorted(grant_counts.items())),
        },
        "audit": {
            "valid": audit_valid,
            "count": audit_count,
            "reason": chain.get("reason"),
            "broken_at": chain.get("broken_at"),
        },
        "passthrough": {
            "amber_enabled_owners": sorted(amber_enabled),
            "red_enabled_owners": sorted(red_enabled),
            "policies": policies,
        },
    }
    if args.json:
        _emit_json(payload)
        return 0
    role_text = "、".join(f"{role}={count}" for role, count in sorted(by_role.items())) or "-"
    request_text = "、".join(f"{status}={count}" for status, count in sorted(request_by_status.items()))
    lines = [
        "=" * 60,
        "ClearLink 本地数据库统计（只读聚合；不含标题敏感值、原文正文或凭据）",
        f"  数据库：{db_path}",
        f"  用户：{len(users)}（{role_text}）",
        f"  资源：共 {len(resources)}（GREEN={zone_counts['GREEN']} / AMBER={zone_counts['AMBER']} / RED={zone_counts['RED']}）",
        f"  审批请求：共 {len(requests)}（{request_text}）",
        f"  授权：共 {len(grants)}（活跃={grant_counts.get('ACTIVE', 0)} / 已用={grant_counts.get('USED', 0)} / "
        f"已吊销={grant_counts.get('REVOKED', 0)} / 已过期={grant_counts.get('EXPIRED', 0)}）",
        f"  审计链：{'有效' if audit_valid else '异常'}（事件总数 {audit_count}）"
        + (f"，原因={chain.get('reason')}" if chain.get("reason") else ""),
        "  通行模式：黄色开启="
        + ("、".join(sorted(amber_enabled)) or "无")
        + "；红色开启="
        + ("、".join(sorted(red_enabled)) or "无"),
        "=" * 60,
    ]
    sys.stdout.write("\n".join(_sanitize_terminal_text(line) for line in lines) + "\n")
    sys.stdout.flush()
    return 0


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_sqlite_audit_count_and_head(db_path: Path) -> Tuple[int, str]:
    """读取 SQLite 审计表事件数与链头哈希（仅用于快照/锚点一致性校验）。"""
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = sqlite3.connect(str(db_path), timeout=30.0)
        row = conn.execute(
            "SELECT COUNT(*) AS c, "
            "(SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1) AS head_hash "
            "FROM audit_events"
        ).fetchone()
        count = int(row[0]) if row else 0
        head = str(row[1]) if row and row[1] else "GENESIS"
        return count, head
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass


def _verify_sqlite_hash_chain(db_path: Path) -> Dict[str, Any]:
    """仅用备份快照自身逐行校验 SQLite 审计哈希链（不依赖源库、锚点或密钥）。"""
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = sqlite3.connect(str(db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()
    except sqlite3.Error as exc:
        return {
            "valid": False,
            "count": 0,
            "broken_at": None,
            "reason": f"sqlite_error:{type(exc).__name__}",
        }
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
    expected_prev = "GENESIS"
    count = 0
    for row in rows:
        count += 1
        try:
            detail = json.loads(row["detail"] or "{}")
        except (TypeError, ValueError):
            return {
                "valid": False,
                "count": count,
                "broken_at": row["seq"],
                "reason": "detail_json_invalid",
            }
        if row["prev_hash"] != expected_prev:
            return {
                "valid": False,
                "count": count,
                "broken_at": row["seq"],
                "reason": "prev_hash_mismatch",
            }
        canonical = models.canonical_json(
            {
                "actor_id": row["actor_id"],
                "action": row["action"],
                "detail": detail,
                "target_id": row["target_id"],
                "target_type": row["target_type"],
                "ts": row["ts"],
            }
        )
        expected_hash = models.sha256_text(expected_prev + "|" + canonical)
        if row["event_hash"] != expected_hash:
            return {
                "valid": False,
                "count": count,
                "broken_at": row["seq"],
                "reason": "event_hash_mismatch",
            }
        expected_prev = row["event_hash"]
    return {"valid": True, "count": count, "broken_at": None, "reason": None}


def _cmd_backup(args: argparse.Namespace) -> int:
    """使用 SQLite Online Backup API 创建一致性快照，复制锚点与可选审计密钥并生成清单。"""
    db_path = _resolve_db(args)
    if not db_path.is_file():
        raise ValidationError(f"未找到数据库文件：{db_path}（请先运行 clearlink init --demo 或 init-demo）")
    out_dir = Path(args.out).expanduser()
    try:
        out_dir = out_dir.resolve()
    except OSError:
        pass
    if out_dir.exists() and not out_dir.is_dir():
        raise ValidationError(f"--out 必须指向目录：{args.out}")
    out_dir.mkdir(parents=True, exist_ok=True)
    dest_db = out_dir / "clearlink.db"
    try:
        if dest_db.exists() and dest_db.resolve() == db_path.resolve():
            raise ValidationError("备份输出目录不能与源数据库所在目录相同（会覆盖源库）")
    except OSError:
        pass

    # 1) SQLite Online Backup API 生成一致性快照；若快照与锚点不一致最多重试 3 次
    anchor_dest = Path(str(dest_db) + ".audit_anchor.json")
    anchor_source = Path(str(db_path) + ".audit_anchor.json")
    max_attempts = 3
    anchor_present = False
    anchor_bytes: Optional[bytes] = None
    snapshot_done = False
    last_conflict = ""
    for attempt in range(1, max_attempts + 1):
        tmp_dest = out_dir / f".tmp-backup-{os.getpid()}-{time.time_ns()}-{attempt}.db"
        src_conn: Optional[sqlite3.Connection] = None
        dst_conn: Optional[sqlite3.Connection] = None
        try:
            src_conn = sqlite3.connect(str(db_path), timeout=30.0)
            dst_conn = sqlite3.connect(str(tmp_dest))
            src_conn.backup(dst_conn)
            dst_conn.commit()
        except (sqlite3.Error, OSError) as exc:
            try:
                tmp_dest.unlink(missing_ok=True)
            except OSError:
                pass
            raise ClearLinkError(f"数据库快照创建失败（{type(exc).__name__}）：{exc}") from None
        finally:
            # 任何异常下都可靠关闭源/目标连接
            if dst_conn is not None:
                try:
                    dst_conn.close()
                except sqlite3.Error:
                    pass
            if src_conn is not None:
                try:
                    src_conn.close()
                except sqlite3.Error:
                    pass

        # 在源库 Store 锚点文件锁协调下复制锚点字节（保证读取到的锚点是完整一致的）
        anchor_present = False
        anchor_bytes = None
        anchor_obj: Optional[Dict[str, Any]] = None
        anchor_corrupt = False
        anchor_store: Optional[Store] = None
        try:
            anchor_store = Store(db_path)
            with anchor_store._anchor_file_lock():
                if anchor_source.is_file():
                    anchor_present = True
                    try:
                        anchor_bytes = anchor_source.read_bytes()
                        parsed_anchor = json.loads(anchor_bytes.decode("utf-8"))
                        anchor_obj = parsed_anchor if isinstance(parsed_anchor, dict) else None
                        if anchor_obj is None:
                            anchor_corrupt = True
                    except (OSError, UnicodeDecodeError, ValueError):
                        anchor_corrupt = True
                        anchor_obj = None
                else:
                    anchor_present = False
                    anchor_bytes = None
        finally:
            if anchor_store is not None:
                anchor_store.close()

        # 校验快照事件数/链头与锚点一致（无锚点文件时退化为仅纯哈希链校验）
        snap_count, snap_head = _read_sqlite_audit_count_and_head(tmp_dest)
        consistent = True
        if anchor_present:
            if anchor_corrupt or anchor_obj is None:
                consistent = False
                last_conflict = "审计锚点文件损坏或格式非法"
            else:
                try:
                    a_count = int(anchor_obj.get("count"))
                    a_head = str(anchor_obj.get("head_hash") or "GENESIS")
                except (TypeError, ValueError):
                    consistent = False
                    last_conflict = "审计锚点字段 count/head_hash 非法"
                else:
                    if snap_count != a_count or snap_head != a_head:
                        consistent = False
                        last_conflict = (
                            f"快照与锚点不一致（快照 count={snap_count} head={snap_head[:12]}…；"
                            f"锚点 count={a_count} head={a_head[:12]}…）"
                        )
        if consistent:
            for suffix in ("-wal", "-shm", "-journal"):
                stale = Path(str(dest_db) + suffix)
                try:
                    stale.unlink(missing_ok=True)
                except OSError:
                    pass
            try:
                os.replace(tmp_dest, dest_db)
            except OSError as exc:
                try:
                    tmp_dest.unlink(missing_ok=True)
                except OSError:
                    pass
                raise ClearLinkError(f"数据库快照落盘失败（{type(exc).__name__}）：{exc}") from None
            snapshot_done = True
            break
        try:
            tmp_dest.unlink(missing_ok=True)
        except OSError:
            pass
        if attempt < max_attempts:
            time.sleep(0.02 * attempt)
    if not snapshot_done:
        raise ClearLinkError(
            f"备份快照与审计锚点不一致（已重试 {max_attempts} 次仍失败）：{last_conflict}"
        )

    # 2) 写入/清理审计锚点；审计密钥仅在显式 --include-audit-key 时私有原子写复制
    anchor_copied = False
    if anchor_present and anchor_bytes is not None:
        _atomic_write_private_bytes(anchor_dest, anchor_bytes, mode=0o600)
        anchor_copied = True
    else:
        try:
            anchor_dest.unlink(missing_ok=True)
        except OSError:
            pass

    key_src = Path(str(db_path) + ".audit_key")
    key_dest = Path(str(dest_db) + ".audit_key")
    include_key = bool(args.include_audit_key)
    key_copied = False
    key_mode_ok = False
    if include_key and key_src.is_file():
        key_mode_ok = _atomic_write_private_bytes(
            key_dest, key_src.read_bytes(), mode=0o600
        )
        key_copied = True
    else:
        # 未包含密钥（或源库无独立密钥文件）时清理旧密钥文件，保证备份目录与清单一致
        try:
            key_dest.unlink(missing_ok=True)
        except OSError:
            pass

    # 3) 审计链校验：始终基于备份快照自身
    #    - 纯哈希链逐行校验：SQLite 快照内即可验证；
    #    - 含审计密钥时额外通过 Store(dest_db) 校验锚点 HMAC，失败必须返回非 0。
    hash_chain = _verify_sqlite_hash_chain(dest_db)
    if key_copied:
        try:
            snap_store = Store(dest_db)
            try:
                chain = snap_store.verify_audit_chain()
            finally:
                snap_store.close()
        except Exception as exc:  # noqa: BLE001 - 校验异常统一转为失败原因
            chain = {
                "valid": False,
                "count": int(hash_chain.get("count") or 0),
                "broken_at": hash_chain.get("broken_at"),
                "reason": f"snapshot_verify_error:{type(exc).__name__}",
            }
        verified_from = "snapshot"
        anchor_hmac_verified = bool(chain.get("valid") and anchor_copied)
    else:
        chain = hash_chain
        verified_from = "snapshot_hash_chain_only"
        anchor_hmac_verified = False

    created_at = models.iso(models.utcnow())
    db_sha = _sha256_file(dest_db)
    db_size = dest_db.stat().st_size
    anchor_sha = _sha256_file(anchor_dest) if anchor_copied else None
    key_sha = _sha256_file(key_dest) if key_copied else None
    included_files: List[str] = [dest_db.name]
    if anchor_copied:
        included_files.append(anchor_dest.name)
    if key_copied:
        included_files.append(key_dest.name)
    chain_valid = bool(chain.get("valid"))
    manifest = {
        "version": 1,
        "created_at": created_at,
        "time": created_at,
        "source_db": str(db_path),
        "backup_dir": str(out_dir),
        "snapshot": {"name": dest_db.name, "sha256": db_sha, "size": db_size},
        "sha256": db_sha,
        "audit_chain": {
            "valid": chain_valid,
            "count": int(chain.get("count") or 0),
            "reason": chain.get("reason"),
            "broken_at": chain.get("broken_at"),
            "verified_from": verified_from,
            "anchor_hmac_verified": anchor_hmac_verified,
            "hash_chain_valid": bool(hash_chain.get("valid")),
        },
        "audit_chain_valid": chain_valid,
        "anchor": {"name": anchor_dest.name, "included": anchor_copied, "sha256": anchor_sha},
        "audit_key": {
            "name": key_dest.name,
            "included": key_copied,
            "sha256": key_sha,
            "mode_0600_confirmed": bool(key_mode_ok) if key_copied else None,
        },
        "files": included_files,
    }
    manifest_path = out_dir / "backup-manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    if not chain_valid:
        _emit_error(
            f"[ERROR] 备份快照审计链校验失败（来源 {verified_from}）："
            f"reason={chain.get('reason') or 'unknown'}；已写入清单 {manifest_path.name} 供排查"
        )
        return 1
    if key_copied:
        if key_mode_ok:
            key_note = f"已包含 {key_dest.name}（权限 0600）"
        else:
            key_note = f"已包含 {key_dest.name}（警告：未能确认 0600 权限）"
    elif include_key:
        key_note = "源库未发现审计密钥文件，未复制"
    else:
        key_note = "未包含（默认不复制，更安全；需要独立校验时显式加 --include-audit-key）"
    source_note = (
        f"{verified_from}"
        + ("；锚点 HMAC 已校验" if anchor_hmac_verified else "；锚点 HMAC 未校验")
    )
    lines = [
        "=" * 60,
        "[OK] ClearLink 备份完成（SQLite Online Backup 一致性快照）",
        f"  备份目录：{out_dir}",
        f"  数据库快照：{dest_db.name}（{db_size} 字节，sha256={db_sha}）",
        f"  审计锚点：{'已复制 ' + anchor_dest.name if anchor_copied else '源库未发现锚点文件，未复制'}",
        f"  审计链校验（来源 {source_note}）：valid={str(chain_valid).lower()}，"
        f"事件数={int(chain.get('count') or 0)}",
        f"  审计密钥：{key_note}",
        f"  备份清单：{manifest_path}",
    ]
    if key_copied:
        lines.append(
            "  [WARN] 已包含明文审计密钥：该备份目录可独立校验，但请立即加密/离线保管，绝不提交 Git 或发给他人！"
        )
    lines.append("=" * 60)
    sys.stdout.write("\n".join(_sanitize_terminal_text(line) for line in lines) + "\n")
    sys.stdout.flush()
    return 0


# ---------------------------------------------------------------- 参数解析与入口

_TOP_LEVEL_GROUPS: Tuple[Tuple[str, Tuple[Tuple[str, str], ...]], ...] = (
    (
        "快速上手",
        (
            ("init", "初始化项目运行配置 .clearlink/runtime.json（可选 --demo 写入演示数据）"),
            ("scan", "项目三色体检：脱敏终端统计 + 可分享 HTML 报告（绝不输出敏感原文）"),
            ("quickstart", "60 秒单人双屏演练：自动初始化演示库并生成 Alice/Bob 双视角引导页"),
            ("up", "单命令全栈启动：远程网关 + 机主审批台 + 隧道与下一步提示"),
            ("doctor", "只读健康自检：Python/配置/数据库/审计链/端口/隧道/Profile/MCP"),
        ),
    ),
    (
        "机主管理",
        (
            ("serve-gateway", "启动远程 MCP HTTP/HTTPS 网关（默认仅监听 127.0.0.1）"),
            ("serve-ui", "启动本机机主 Web 审批台（默认 127.0.0.1:8787）"),
            ("invite", "管理一次性配对邀请（create / list / revoke）"),
            ("token", "管理远程访问 Token（list / revoke）"),
            ("knock-list", "查看对方主动敲门建联申请（绝不显示领取凭据）"),
            ("knock-approve", "批准敲门建联申请（与 Web /remote 等价）"),
            ("knock-deny", "拒绝敲门建联申请（与 Web /remote 等价）"),
            ("stats", "只读聚合本地数据库统计（脱敏，不含标题敏感值或正文）"),
            ("backup", "SQLite 一致性快照 + 锚点 + 可选审计密钥 + 校验清单"),
        ),
    ),
    (
        "合作方接入",
        (
            ("join", "用一次性邀请加入远程协作并保存本地 Profile（不打印明文 Token）"),
            ("knock", "向机主网关主动敲门申请建联（可 --wait 轮询审批并自动领取 Profile）"),
            ("knock-claim", "异步领取已批准的敲门建联申请并保存本地 Profile"),
            ("connect", "自动备份并幂等合并 OpenCode/WorkBuddy/Claude/Cursor MCP 配置"),
            ("profiles", "列出本地已保存的远程 Profile 摘要（不含明文 Token）"),
        ),
    ),
    (
        "兼容命令（旧版工作流）",
        (
            ("init-demo", "初始化演示用户、资源、Wiki 与审计数据"),
            ("demo", "运行端到端演示（三区 + Wiki + 批量审批 + 受控释放 + 审计链）"),
            ("print-opencode-config", "输出 OpenCode MCP 配置 JSON 片段"),
            ("mcp", "启动 MCP stdio 服务（本地或远程代理）"),
        ),
    ),
)


def _format_top_level_groups() -> str:
    lines: List[str] = ["分组命令："]
    for group_name, items in _TOP_LEVEL_GROUPS:
        lines.append(f"  {group_name}：")
        for name, desc in items:
            lines.append(f"    {name:<22} {desc}")
        lines.append("")
    lines.append("提示：所有子命令均支持 -h/--help 查看详细参数；未显式传 --home 时自动按")
    lines.append("      CLEARLINK_HOME > .clearlink/runtime.json > var 解析。")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="clearlink",
        description="ClearLink — 密级感知的 Agent 协作审批层（绿色自由区 / 黄色机主审批区 / 红色企业审批区）",
        epilog=_format_top_level_groups(),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")

    p_init = subparsers.add_parser("init-demo")
    p_init.add_argument("--reset", action="store_true", help="删除已有数据库（含 -wal/-shm）后重新写入演示数据")
    _add_common_path_args(p_init)
    p_init.set_defaults(func=_cmd_init_demo)

    p_demo = subparsers.add_parser("demo")
    _add_common_path_args(p_demo)
    p_demo.set_defaults(func=_cmd_demo)

    p_cfg = subparsers.add_parser("print-opencode-config")
    p_cfg.add_argument("--user", default="bob", help="MCP 服务使用的用户身份（默认：bob）")
    _add_common_path_args(p_cfg)
    p_cfg.set_defaults(func=_cmd_print_opencode_config)

    p_ui = subparsers.add_parser("serve-ui")
    p_ui.add_argument("--host", default="127.0.0.1", help="监听地址（默认：127.0.0.1）")
    p_ui.add_argument("--port", type=int, default=8787, help="监听端口（默认：8787）")
    p_ui.add_argument("--user", default="alice", help="审批台固定身份（默认：alice；不接受页面参数切换）")
    p_ui.add_argument(
        "--public-url",
        default=None,
        metavar="URL",
        help="对外可达的公网网关地址（http/https，可选；也可用环境变量 CLEARLINK_PUBLIC_URL）；"
        "注入后 /remote 自动预填并展示访客门户 /portal 二维码",
    )
    _add_common_path_args(p_ui)
    p_ui.set_defaults(func=_cmd_serve_ui)

    p_mcp = subparsers.add_parser("mcp")
    p_mcp.add_argument("--user", default="bob", help="本地模式服务使用的用户身份（默认：bob）")
    p_mcp.add_argument("--profile", default=None, help="远程 Profile 别名（传入即进入远程 MCP stdio 代理模式）")
    p_mcp.add_argument("--token-file", default=None, help="远程 Profile JSON 文件路径（传入即进入远程 MCP stdio 代理模式）")
    p_mcp.add_argument("--remote", default=None, help="远程网关基础 URL（配合环境变量 CLEARLINK_REMOTE_TOKEN）")
    p_mcp.add_argument("--allow-insecure-http", action="store_true", help="显式允许非本机明文 HTTP（仅限可信局域网）")
    p_mcp.add_argument("--ca-bundle", default=None, help="私有 CA 证书 PEM 路径（用于 HTTPS 校验）")
    _add_common_path_args(p_mcp)
    p_mcp.set_defaults(func=_cmd_mcp)

    p_gateway = subparsers.add_parser("serve-gateway")
    p_gateway.add_argument("--host", default="127.0.0.1", help="监听地址（默认：127.0.0.1；对外可绑定 0.0.0.0）")
    p_gateway.add_argument("--port", type=int, default=8790, help="监听端口（默认：8790）")
    p_gateway.add_argument("--tls-cert", default=None, help="TLS 证书链 PEM 路径（启用原生 HTTPS，需与 --tls-key 同时提供）")
    p_gateway.add_argument("--tls-key", default=None, help="TLS 私钥 PEM 路径（启用原生 HTTPS，需与 --tls-cert 同时提供）")
    p_gateway.add_argument("--pair-rate-limit", type=int, default=10, help="每个 IP 每分钟配对兑换次数上限（默认：10；0 表示不限流）")
    p_gateway.add_argument("--allow-insecure-http", action="store_true", help="允许非本机明文 HTTP 监听（仅限可信局域网临时测试）；未启用 TLS 且监听非回环地址时必须显式传入")
    p_gateway.add_argument(
        "--trust-proxy-cidrs",
        default=None,
        metavar="CIDRS",
        help="可信反向代理 IP/CIDR 逗号列表（例如 127.0.0.1/32,10.0.0.0/8）；未指定时读取 CLEARLINK_TRUSTED_PROXIES",
    )
    p_gateway.add_argument(
        "--trust-proxy-header",
        default=None,
        metavar="HEADER",
        help="可信反代客户端 IP 头（仅允许 auto / cf-connecting-ip / x-real-ip / x-forwarded-for；默认 auto）",
    )
    _add_common_path_args(p_gateway)
    p_gateway.set_defaults(func=_cmd_serve_gateway)

    p_invite = subparsers.add_parser("invite")
    invite_sub = p_invite.add_subparsers(dest="invite_action", metavar="<action>")
    p_invite.set_defaults(func=_help_handler(p_invite))

    p_invite_create = invite_sub.add_parser("create", help="创建一次性配对邀请（明文配对码仅本次输出）")
    p_invite_create.add_argument("--by", default="alice", help="创建者/机主 ID（默认：alice）")
    p_invite_create.add_argument("--user", required=True, help="合作方用户 ID（必填）")
    p_invite_create.add_argument("--display-name", default="", help="合作方显示名")
    p_invite_create.add_argument(
        "--role",
        default="member",
        choices=("member", "owner"),
        help="合作方角色（仅 member 或 owner，默认：member；禁止 admin）",
    )
    p_invite_create.add_argument("--org", default="remote-collab", help="合作方组织（默认：remote-collab）")
    p_invite_create.add_argument("--clearance", default="AMBER", help="合作方 clearance（默认：AMBER）")
    p_invite_create.add_argument("--ttl", type=int, default=900, help="邀请码有效期秒数（默认：900）")
    p_invite_create.add_argument("--token-ttl", type=int, default=2592000, help="兑换后 Token 有效期秒数（默认：2592000）")
    p_invite_create.add_argument("--public-url", "--url", dest="public_url", default=None, help="对外可达的网关 URL（HTTPS 或可信局域网 HTTP），用于生成邀请链接")
    p_invite_create.add_argument("--note", default="", help="邀请备注")
    p_invite_create.add_argument("--json", action="store_true", help="以 JSON 输出（含仅本次可见的配对码与邀请链接）")
    _add_common_path_args(p_invite_create)
    p_invite_create.set_defaults(func=_cmd_invite_create)

    p_invite_list = invite_sub.add_parser("list", help="列出配对邀请（绝不显示明文配对码）")
    p_invite_list.add_argument("--owner", default=None, help="按创建者（机主）ID 过滤")
    p_invite_list.add_argument("--status", default=None, help="按状态过滤（PENDING/CLAIMED/REVOKED/EXPIRED）")
    p_invite_list.add_argument("--json", action="store_true", help="以 JSON 输出（仅安全元数据）")
    _add_common_path_args(p_invite_list)
    p_invite_list.set_defaults(func=_cmd_invite_list)

    p_invite_revoke = invite_sub.add_parser("revoke", help="撤销尚未兑换的配对邀请")
    p_invite_revoke.add_argument("invite_id", help="配对邀请 ID（inv_...）")
    p_invite_revoke.add_argument("--by", default="alice", help="操作者/机主 ID（默认：alice）")
    _add_common_path_args(p_invite_revoke)
    p_invite_revoke.set_defaults(func=_cmd_invite_revoke)

    p_token = subparsers.add_parser("token")
    token_sub = p_token.add_subparsers(dest="token_action", metavar="<action>")
    p_token.set_defaults(func=_help_handler(p_token))

    p_token_list = token_sub.add_parser("list", help="列出远程访问 Token（绝不显示明文 Token）")
    p_token_list.add_argument("--owner", default=None, help="按签发者（机主）ID 过滤")
    p_token_list.add_argument("--user", default=None, help="按绑定用户 ID 过滤")
    p_token_list.add_argument("--status", default=None, help="按状态过滤（ACTIVE/REVOKED/EXPIRED）")
    p_token_list.add_argument("--json", action="store_true", help="以 JSON 输出（仅安全元数据）")
    _add_common_path_args(p_token_list)
    p_token_list.set_defaults(func=_cmd_token_list)

    p_token_revoke = token_sub.add_parser("revoke", help="吊销远程访问 Token（立即阻断该设备的后续远程调用）")
    p_token_revoke.add_argument("token_id", help="Token ID（tok_...）")
    p_token_revoke.add_argument("--by", default="alice", help="操作者/机主 ID（默认：alice）")
    p_token_revoke.add_argument("--reason", default="", help="吊销原因")
    _add_common_path_args(p_token_revoke)
    p_token_revoke.set_defaults(func=_cmd_token_revoke)

    p_join = subparsers.add_parser("join")
    p_join.add_argument("invite", nargs="?", default=None, help="邀请链接（clearlink-invite://v1?url=...&code=...）")
    p_join.add_argument("--url", default=None, help="网关基础 URL（与 --code 搭配；推荐直接传邀请链接）")
    p_join.add_argument("--code", default=None, help="一次性配对码（与 --url 搭配；推荐直接传邀请链接）")
    p_join.add_argument("--profile", default=None, help="本地 Profile 别名（默认：remote-<user_id>）")
    p_join.add_argument("--label", default="", help="本机设备备注（写入 Token 元数据）")
    p_join.add_argument("--allow-insecure-http", action="store_true", help="显式允许非本机明文 HTTP（仅限可信局域网/虚拟内网）")
    p_join.add_argument("--ca-bundle", default=None, help="私有 CA 证书 PEM 路径（用于 HTTPS 校验）")
    p_join.add_argument("--home", default=None, metavar="PATH", help="运行数据目录（Profile 保存到 <home>/remote-profiles/）")
    p_join.add_argument("--json", action="store_true", help="以 JSON 输出摘要与配置（绝不含明文 Token）")
    p_join.set_defaults(func=_cmd_join)

    p_profiles = subparsers.add_parser("profiles")
    p_profiles.add_argument("--home", default=None, metavar="PATH", help="运行数据目录")
    p_profiles.add_argument("--json", action="store_true", help="以 JSON 输出")
    p_profiles.set_defaults(func=_cmd_profiles)

    p_knock = subparsers.add_parser("knock")
    p_knock.add_argument("url", help="机主公开网关基础 URL（如 https://xxx.trycloudflare.com）")
    p_knock.add_argument("--name", required=True, help="你的称呼（必填）")
    p_knock.add_argument("--purpose", required=True, help="协作目的与说明（必填）")
    p_knock.add_argument("--user", default=None, help="期望使用的账号 ID（可选）")
    p_knock.add_argument("--org", default="remote-collab", help="团队/单位（默认：remote-collab）")
    p_knock.add_argument("--label", default="", help="本机设备备注（写入 Token 元数据）")
    p_knock.add_argument("--profile", default=None, help="获批后保存的本地 Profile 别名（默认：remote-<user_id>）")
    p_knock.add_argument("--wait", action="store_true", help="轮询等待机主批准，通过后自动领取并保存 Profile")
    p_knock.add_argument("--poll-interval", type=float, default=2.0, help="--wait 轮询间隔秒数（默认：2.0）")
    p_knock.add_argument("--timeout", type=float, default=300.0, help="--wait 最长等待秒数（默认：300）")
    p_knock.add_argument("--allow-insecure-http", action="store_true", help="显式允许非本机明文 HTTP（仅限可信局域网）")
    p_knock.add_argument("--ca-bundle", default=None, help="私有 CA 证书 PEM 路径（用于 HTTPS 校验）")
    p_knock.add_argument("--home", default=None, metavar="PATH", help="运行数据目录（待领取凭据写入 <home>/remote-profiles/）")
    p_knock.add_argument("--json", action="store_true", help="以 JSON 输出安全摘要（绝不包含明文领取凭据或 Token）")
    p_knock.set_defaults(func=_cmd_knock)

    p_knock_claim = subparsers.add_parser("knock-claim")
    p_knock_claim.add_argument("request_id", help="建联申请编号（join_...，仅允许字母数字下划线连字符）")
    p_knock_claim.add_argument("--profile", default=None, help="覆盖待领取文件中记录的本地 Profile 别名")
    p_knock_claim.add_argument("--allow-insecure-http", action="store_true", help="显式允许非本机明文 HTTP（仅限可信局域网）")
    p_knock_claim.add_argument("--ca-bundle", default=None, help="私有 CA 证书 PEM 路径（用于 HTTPS 校验）")
    p_knock_claim.add_argument("--home", default=None, metavar="PATH", help="运行数据目录（读取 <home>/remote-profiles/.knock-<id>.json）")
    p_knock_claim.add_argument("--json", action="store_true", help="以 JSON 输出安全摘要（绝不包含明文领取凭据或 Token）")
    p_knock_claim.set_defaults(func=_cmd_knock_claim)

    p_knock_list = subparsers.add_parser("knock-list")
    p_knock_list.add_argument(
        "--status",
        default="ALL",
        type=lambda value: str(value).strip().upper(),
        help="按状态过滤（PENDING/ALL/APPROVED/DENIED/CLAIMED/EXPIRED，默认：ALL）",
    )
    p_knock_list.add_argument("--json", action="store_true", help="以 JSON 输出安全元数据")
    _add_common_path_args(p_knock_list)
    p_knock_list.set_defaults(func=_cmd_knock_list)

    p_knock_approve = subparsers.add_parser("knock-approve")
    p_knock_approve.add_argument("request_id", help="建联申请编号（join_...）")
    p_knock_approve.add_argument("--by", default="alice", help="审批操作者/机主 ID（默认：alice）")
    p_knock_approve.add_argument("--user", default=None, help="批准后绑定的用户 ID（留空沿用申请期望 ID 或自动生成 guest_xxxxxxxx）")
    p_knock_approve.add_argument(
        "--role",
        default="member",
        type=lambda value: str(value).strip().lower(),
        help="批准授予角色（仅 member 或 owner，默认：member；禁止 admin）",
    )
    p_knock_approve.add_argument(
        "--clearance",
        default="AMBER",
        type=lambda value: str(value).strip().upper(),
        help="批准用户密级（GREEN/AMBER/RED，默认：AMBER）",
    )
    p_knock_approve.add_argument("--token-ttl", type=int, default=2592000, help="签发 Token 有效期秒数（默认：2592000，即 30 天）")
    p_knock_approve.add_argument("--note", default="", help="审批备注")
    p_knock_approve.add_argument("--json", action="store_true", help="以 JSON 输出安全元数据")
    _add_common_path_args(p_knock_approve)
    p_knock_approve.set_defaults(func=_cmd_knock_approve)

    p_knock_deny = subparsers.add_parser("knock-deny")
    p_knock_deny.add_argument("request_id", help="建联申请编号（join_...）")
    p_knock_deny.add_argument("--by", default="alice", help="审批操作者/机主 ID（默认：alice）")
    p_knock_deny.add_argument("--note", default="", help="拒绝备注")
    p_knock_deny.add_argument("--json", action="store_true", help="以 JSON 输出安全元数据")
    _add_common_path_args(p_knock_deny)
    p_knock_deny.set_defaults(func=_cmd_knock_deny)

    # ------------------------------------------------------------ v1.1 极速子命令
    p_v11_init = subparsers.add_parser("init")
    p_v11_init.add_argument("--project", default=".", help="项目目录（默认：当前目录）")
    p_v11_init.add_argument(
        "--home",
        default=None,
        metavar="PATH",
        help="运行数据目录（未指定时默认 <项目目录>/var/lab；显式相对路径按当前工作目录解析并以绝对路径写入 runtime.json）",
    )
    p_v11_init.add_argument("--owner", default="alice", help="机主用户 ID（默认：alice）")
    p_v11_init.add_argument("--gateway-port", type=int, default=8790, help="远程网关端口（默认：8790）")
    p_v11_init.add_argument("--ui-port", type=int, default=8787, help="机主审批台端口（默认：8787）")
    p_v11_init.add_argument("--public-url", default=None, help="对外可达的网关 HTTPS 地址（可选）")
    p_v11_init.add_argument("--demo", action="store_true", help="同步写入虚构演示数据（用户/资源/Wiki）")
    p_v11_init.set_defaults(func=_cmd_init)

    p_v11_scan = subparsers.add_parser("scan")
    p_v11_scan.add_argument("project_dir", nargs="?", default=".", help="待体检的项目目录（默认：当前目录）")
    p_v11_scan.add_argument("--owner", default="alice", help="机主用户 ID（默认：alice）")
    p_v11_scan.add_argument("--write", action="store_true", help="生成 .clearlink/zones.yaml 与 AMBER Wiki 草稿")
    p_v11_scan.add_argument("--overwrite", action="store_true", help="覆盖已有的 zones.yaml / Wiki 草稿（配合 --write）")
    p_v11_scan.add_argument("--report", default=None, metavar="PATH", help="输出可分享 HTML 体检报告路径")
    p_v11_scan.add_argument("--json", action="store_true", help="以 JSON 输出脱敏统计摘要到标准输出")
    p_v11_scan.add_argument(
        "--json-out",
        default=None,
        metavar="PATH",
        help="将脱敏 JSON 摘要以 UTF-8（无 BOM）原子写入指定文件（避免 PowerShell 重定向生成 UTF-16LE）",
    )
    p_v11_scan.set_defaults(func=_cmd_scan)

    p_v11_quickstart = subparsers.add_parser("quickstart")
    p_v11_quickstart.add_argument("--home", default=None, metavar="PATH", help="运行数据目录（默认按统一 --home 规则解析）")
    p_v11_quickstart.add_argument("--port-ui", type=int, default=0, help="审批台端口（默认：0 随机空闲端口）")
    p_v11_quickstart.add_argument("--port-gateway", type=int, default=0, help="网关端口（默认：0 随机空闲端口）")
    p_v11_quickstart.add_argument("--no-open", action="store_true", help="不自动打开浏览器")
    p_v11_quickstart.add_argument("--once", action="store_true", help="初始化并生成引导页/状态 JSON 后立即退出 0（不阻塞）")
    p_v11_quickstart.set_defaults(func=_cmd_quickstart)

    p_v11_up = subparsers.add_parser("up")
    p_v11_up.add_argument("--project", default=".", help="项目目录（用于读取 .clearlink/runtime.json，默认：当前目录）")
    p_v11_up.add_argument("--owner", default=None, help="机主用户 ID（默认读取 runtime.json 或 alice）")
    p_v11_up.add_argument("--home", default=None, metavar="PATH", help="运行数据目录（默认读取 runtime.json 或统一规则）")
    p_v11_up.add_argument("--gateway-port", type=int, default=None, help="网关端口（默认读取 runtime.json 或 8790）")
    p_v11_up.add_argument("--ui-port", type=int, default=None, help="审批台端口（默认读取 runtime.json 或 8787）")
    p_v11_up.add_argument("--public-url", default=None, help="对外可达的网关 URL（可选）")
    p_v11_up.add_argument(
        "--tunnel",
        default="none",
        choices=("none", "auto", "cloudflare"),
        help="公网 HTTPS 隧道模式：none（默认不启动）/ auto（检测到 cloudflared 自动启动，否则降级）/ cloudflare（强制启动 cloudflared 临时隧道）",
    )
    p_v11_up.add_argument(
        "--tunnel-timeout",
        type=int,
        default=30,
        metavar="SECONDS",
        help="等待 cloudflared 打印公网 HTTPS 地址的超时秒数（3~180，默认：30）",
    )
    p_v11_up.add_argument(
        "--state-file",
        default=None,
        metavar="PATH",
        help="将不含任何 Token/密钥的公开运行状态 JSON 原子写入指定路径",
    )
    p_v11_up.add_argument(
        "--trust-proxy-cidrs",
        default=None,
        metavar="CIDRS",
        help="可信反向代理 IP/CIDR 逗号列表（如 127.0.0.1/32）；启用 cloudflare 隧道且未指定时默认 127.0.0.1/32",
    )
    p_v11_up.add_argument(
        "--trust-proxy-header",
        default=None,
        metavar="HEADER",
        help="可信反代客户端 IP 头（auto / cf-connecting-ip / x-real-ip / x-forwarded-for）；cloudflare 隧道默认 cf-connecting-ip",
    )
    p_v11_up.add_argument("--open", action="store_true", help="启动后自动打开机主审批台")
    p_v11_up.add_argument("--once", action="store_true", help="验证配置与端口绑定可行后立即优雅退出 0")
    p_v11_up.set_defaults(func=_cmd_up)

    p_v11_connect = subparsers.add_parser(
        "connect",
        description="自动备份并幂等合并 OpenCode / WorkBuddy / Claude Code / Cursor 的 MCP 配置（绝不写入明文 Token）。",
        epilog=(
            "各客户端默认配置路径与适用模式：\n"
            "  opencode   <项目目录>/opencode.json               适用：远程 --profile / 本地 --local-user\n"
            "  workbuddy  ~/.workbuddy/mcp.json（用户目录）       适用：远程 --profile / 本地 --local-user\n"
            "  claude     <项目目录>/.mcp.json                   适用：远程 --profile / 本地 --local-user\n"
            "  cursor     <项目目录>/.cursor/mcp.json            适用：远程 --profile / 本地 --local-user\n"
            "模式说明：--profile <别名>（远程网关 Profile，推荐）与 --local-user <用户ID>（本地数据库）必须二选一；\n"
            "使用 --target <PATH> 可显式覆盖目标配置文件路径；--dry-run 只预览不修改磁盘；\n"
            "WorkBuddy 默认写入用户目录，测试/自定义场景请用 --target 注入临时路径。"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p_v11_connect.add_argument(
        "client",
        choices=("opencode", "workbuddy", "claude", "cursor"),
        help="目标 MCP 客户端",
    )
    p_v11_connect.add_argument("--profile", default=None, help="远程 Profile 别名（远程模式，与 --local-user 二选一）")
    p_v11_connect.add_argument("--local-user", default=None, help="本地用户 ID（本地模式，与 --profile 二选一）")
    p_v11_connect.add_argument("--project", default=".", help="项目目录（默认：当前目录）")
    p_v11_connect.add_argument("--target", default=None, metavar="PATH", help="显式指定目标配置文件路径")
    p_v11_connect.add_argument("--home", default=None, metavar="PATH", help="运行数据目录（默认按统一规则解析）")
    p_v11_connect.add_argument("--dry-run", action="store_true", help="只预览合并结果，不修改磁盘")
    p_v11_connect.add_argument("--prompt", action="store_true", help="同时打印可复制给合作方 Agent 的任务模板")
    p_v11_connect.set_defaults(func=_cmd_connect)

    p_v11_doctor = subparsers.add_parser("doctor")
    _add_common_path_args(p_v11_doctor)
    p_v11_doctor.add_argument("--profile", default=None, help="额外检查指定远程 Profile")
    p_v11_doctor.add_argument("--project", default=".", help="项目目录（默认：当前目录）")
    p_v11_doctor.add_argument("--json", action="store_true", help="以 JSON 输出诊断报告")
    p_v11_doctor.set_defaults(func=_cmd_doctor)

    p_v11_stats = subparsers.add_parser("stats")
    _add_common_path_args(p_v11_stats)
    p_v11_stats.add_argument("--json", action="store_true", help="以 JSON 输出统计结果")
    p_v11_stats.set_defaults(func=_cmd_stats)

    p_v11_backup = subparsers.add_parser("backup")
    p_v11_backup.add_argument("--out", required=True, metavar="DIR", help="备份输出目录（必填）")
    _add_common_path_args(p_v11_backup)
    p_v11_backup.add_argument(
        "--include-audit-key",
        action="store_true",
        help="同时复制审计 HMAC 密钥（0600；含强安全警告，默认不复制）",
    )
    p_v11_backup.set_defaults(func=_cmd_backup)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    _configure_stdio()
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    try:
        result = args.func(args)
    except ClearLinkError as exc:
        _emit_error(f"[ERROR] {exc.code}: {exc.message}")
        return 1
    except KeyboardInterrupt:
        print("\n[INFO] 已取消", file=sys.stderr)
        return 130
    except Exception as exc:  # pragma: no cover - 兜底友好提示
        _emit_error(f"[ERROR] 命令执行失败：{type(exc).__name__}: {exc}")
        return 1
    try:
        return int(result or 0)
    except (TypeError, ValueError):
        return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
