#!/usr/bin/env python
"""把“每人一夹、三色分区”的测试资料夹导入 ClearLink 网关数据库。

用法（PowerShell）：
    python scripts\\load_lab.py --reset
    python scripts\\load_lab.py --root <lab-dir> --home var\\lab --reset

说明：
- 默认资料夹根目录：仓库同级目录 `clearlink-lab`；
- 默认运行目录：`var\\lab`（数据库为 `var\\lab\\clearlink.db`，已 gitignore）；
- 输出只包含 ID、标题、分区、计数与 DLP 命中类型，不打印任何敏感原文。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from clearlink import config  # noqa: E402
from clearlink.errors import ClearLinkError  # noqa: E402
from clearlink.lab import load_lab  # noqa: E402


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError, OSError):
            pass


def _print_summary(summary: Dict[str, Any]) -> None:
    counts = summary["counts"]
    lines: List[str] = [
        "=" * 64,
        "[OK] ClearLink 测试资料夹导入完成",
        f"  资料夹根目录：{summary['root']}",
        f"  数据库路径：{summary['db_path']}",
        f"  用户（{len(summary['users'])}）：",
    ]
    for user in summary["users"]:
        zones = user["zones"]
        lines.append(
            f"    - {user['id']}：{user['display_name']}｜role={user['role']}｜clearance={user['clearance']}"
            f"｜资料夹={user['dir']}｜GREEN={zones['GREEN']} AMBER={zones['AMBER']} RED={zones['RED']}"
        )
    lines.append(
        f"  资源（{counts['total']}）：GREEN={counts['GREEN']} AMBER={counts['AMBER']} "
        f"RED={counts['RED']}；已发布 Wiki={counts['wiki']}"
    )
    for res in summary["resources"]:
        wiki_note = f"wiki_v{res['wiki_version']}" if res["wiki_version"] else "no-wiki"
        dlp_note = (
            "DLP=" + ",".join(f"{k}:{v}" for k, v in sorted(res["dlp_counts"].items()))
            if res["dlp_counts"]
            else "DLP=none"
        )
        lines.append(
            f"    - [{res['zone']}] {res['id']}｜{res['title']}｜owner={res['owner_id']}｜{wiki_note}｜{dlp_note}"
        )
        if res.get("allowed_purposes"):
            lines.append(f"      allowed_purposes={res['allowed_purposes']}")
    if summary["warnings"]:
        lines.append("  提示：")
        for warning in summary["warnings"]:
            lines.append(f"    - {warning}")
    lines.extend(
        [
            "  下一步：",
            "    1) python scripts\\clearlink.py serve-ui --user alice --home var\\lab --port 8787",
            "    2) 分别用 WorkBuddy / OpenCode 打开两个资料夹（详见 docs\\lab-testing.md）",
            "=" * 64,
        ]
    )
    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()


def main(argv: List[str] | None = None) -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(description="导入 ClearLink 两人三色测试资料夹")
    parser.add_argument(
        "--root",
        default=str(ROOT.parent / "clearlink-lab"),
        help="资料夹根目录（默认：仓库同级 clearlink-lab/）",
    )
    parser.add_argument(
        "--home",
        default="var/lab",
        help="运行数据目录（默认：var/lab）",
    )
    parser.add_argument("--db", default=None, help="SQLite 数据库路径（默认：<home>/clearlink.db）")
    parser.add_argument("--reset", action="store_true", help="导入前删除旧数据库与审计旁路文件")
    args = parser.parse_args(list(argv) if argv is not None else None)

    db_path = config.get_db_path(args.home, args.db).resolve()
    try:
        summary = load_lab(args.root, db_path, reset=args.reset)
    except ClearLinkError as exc:
        print(f"[ERROR] {exc.code}: {exc.message}", file=sys.stderr)
        return 1
    except Exception as exc:  # pragma: no cover - 兜底
        print(f"[ERROR] 导入失败：{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    _print_summary(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
