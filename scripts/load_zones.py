#!/usr/bin/env python
"""按 `.clearlink/zones.yaml`（或 `.json`）建立虚拟分区索引并导入 ClearLink 网关数据库。

用法（PowerShell）：
    python scripts\\load_zones.py --project E:\\my-project --home var\\zones --reset
    python scripts\\load_zones.py --project E:\\my-project --manifest .clearlink\\zones.json --dry-run

说明：
- 绝不移动、不修改项目中的任何原始文件，只做只读扫描并写入数据库；
- 默认清单：`<project>/.clearlink/zones.yaml`，不存在时回退 `.clearlink/zones.json`；
- 默认运行目录：`var/zones`（数据库为 `var/zones/clearlink.db`，已 gitignore）；
- 输出只包含 ID、标题、分区、类型计数与告警，不打印任何敏感原文。
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from clearlink import config  # noqa: E402
from clearlink.errors import ClearLinkError  # noqa: E402
from clearlink.zones import load_zones  # noqa: E402


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError, OSError):
            pass


def _database_has_audit_records(db_path: Path) -> bool:
    """Fail-Closed 探测目标数据库是否已有审计/异常状态（用于 --reset 护栏）。

    规则：文件不存在或 0 字节视为新库放行；只要文件存在且 >0 字节，唯有
    成功查询确认 `audit_events` 为 0 行时才返回 False，其余损坏/锁定/缺表/
    查询异常一律返回 True（强制要求 --confirm-destroy-audit）。
    """
    if not db_path.is_file():
        return False
    try:
        size = db_path.stat().st_size
    except OSError:
        return True
    if size <= 0:
        return False
    conn = None
    try:
        try:
            conn = sqlite3.connect(
                db_path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0
            )
        except sqlite3.Error:
            conn = sqlite3.connect(str(db_path), timeout=5.0)
        row = conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()
        if row is None:
            return True
        return int(row[0]) > 0
    except (sqlite3.Error, OSError, ValueError, TypeError):
        return True
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass


def _print_summary(summary: Dict[str, Any]) -> None:
    counts = summary["counts"]
    dry_run = bool(summary.get("dry_run"))
    title = (
        "[DRY-RUN] ClearLink 虚拟分区索引规划完成（未写入数据库）"
        if dry_run
        else "[OK] ClearLink 虚拟分区索引导入完成"
    )
    lines: List[str] = [
        "=" * 64,
        title,
        f"  项目目录：{summary['root']}",
        f"  清单文件：{summary['manifest']}",
        f"  数据库路径：{summary['db_path']}",
        f"  项目标识：{summary.get('project') or '(未命名)'}",
        f"  机主（{len(summary['users'])}）：",
    ]
    for user in summary["users"]:
        zones = user["zones"]
        lines.append(
            f"    - {user['id']}：{user['display_name']}｜role={user['role']}｜clearance={user['clearance']}"
            f"｜GREEN={zones['GREEN']} AMBER={zones['AMBER']} RED={zones['RED']}"
        )
    lines.append(
        f"  资源（{counts['total']}）：GREEN={counts['GREEN']} AMBER={counts['AMBER']} "
        f"RED={counts['RED']}；已发布 Wiki={counts['wiki']}"
    )
    lines.append(
        f"  跳过统计：IGNORED={counts['ignored']} UNCLASSIFIED={counts['unclassified']} "
        f"非文本/空文件={counts['skipped']}"
    )
    for res in summary["resources"]:
        wiki_note = f"wiki_v{res['wiki_version']}" if res["wiki_version"] else "no-wiki"
        dlp_counts = res.get("dlp_counts") or {}
        dlp_note = (
            "DLP=" + ",".join(f"{k}:{v}" for k, v in sorted(dlp_counts.items()))
            if dlp_counts
            else "DLP=none"
        )
        lines.append(
            f"    - [{res['zone']}] {res['id']}｜{res['title']}｜owner={res['owner_id']}｜"
            f"{wiki_note}｜{dlp_note}｜source={res.get('source', '')}"
        )
        if res.get("allowed_purposes"):
            lines.append(f"      allowed_purposes={res['allowed_purposes']}")
    skipped_details = summary.get("skipped_details") or []
    if skipped_details:
        lines.append(f"  跳过明细（{len(skipped_details)}）：")
        for detail in skipped_details:
            size_note = (
                f"｜size={detail['size']}"
                if isinstance(detail, dict) and "size" in detail
                else ""
            )
            lines.append(
                f"    - {detail.get('path', '')}｜reason={detail.get('reason', '')}{size_note}"
            )
    stale_ids = summary.get("stale_resource_ids") or []
    if stale_ids:
        lines.append(
            f"  失踪资源（本次扫描缺失，stale={len(stale_ids)}）：{', '.join(stale_ids)}"
        )
    pruned_ids = summary.get("pruned_resource_ids") or []
    if pruned_ids:
        lines.append(
            f"  已归档资源（prune，Fail-Closed）：{', '.join(pruned_ids)}"
        )
    if summary["warnings"]:
        lines.append("  告警 / 提示：")
        for warning in summary["warnings"]:
            lines.append(f"    - {warning}")
    if dry_run:
        lines.append("  说明：dry-run 仅完成校验与规划统计，未创建或修改数据库。")
    lines.append("=" * 64)
    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()


def main(argv: List[str] | None = None) -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(description="按虚拟分区清单索引项目原文件并导入 ClearLink 网关")
    parser.add_argument("--project", required=True, help="项目根目录（包含 .clearlink/zones.yaml 或 .json）")
    parser.add_argument(
        "--manifest",
        default=None,
        help="分区清单路径（默认：<project>/.clearlink/zones.yaml，不存在时回退 .clearlink/zones.json）",
    )
    parser.add_argument("--home", default="var/zones", help="运行数据目录（默认：var/zones）")
    parser.add_argument("--db", default=None, help="SQLite 数据库路径（默认：<home>/clearlink.db）")
    parser.add_argument("--reset", action="store_true", help="导入前删除旧数据库与审计旁路文件（dry-run 时忽略）")
    parser.add_argument(
        "--confirm-destroy-audit",
        action="store_true",
        help="显式确认 --reset 会销毁目标数据库中已有审计记录（请先备份）",
    )
    parser.add_argument(
        "--overwrite-wiki",
        action="store_true",
        help="允许用项目清单中的 Wiki 覆盖数据库已发布的高版本 Wiki（默认保留高版本）",
    )
    parser.add_argument(
        "--prune",
        action="store_true",
        help="将本次项目扫描中已缺失的同 owner 旧资源 Fail-Closed 归档（RED + 清空正文）",
    )
    parser.add_argument("--dry-run", action="store_true", help="只校验并输出规划统计，不写入数据库")
    args = parser.parse_args(list(argv) if argv is not None else None)

    db_path = config.get_db_path(args.home, args.db).resolve()
    if (
        args.reset
        and not args.dry_run
        and not args.confirm_destroy_audit
        and _database_has_audit_records(db_path)
    ):
        print(
            "[REFUSED] 目标数据库已包含审计记录，--reset 会销毁审计哈希链；"
            "请先备份数据库，或显式追加 --confirm-destroy-audit 确认销毁后再执行。",
            file=sys.stderr,
        )
        return 2
    try:
        summary = load_zones(
            args.project,
            db_path,
            manifest_path=args.manifest,
            reset=args.reset,
            dry_run=args.dry_run,
            overwrite_wiki=args.overwrite_wiki,
            prune=args.prune,
        )
    except ClearLinkError as exc:
        print(f"[ERROR] {exc.code}: {exc.message}", file=sys.stderr)
        return 1
    except Exception as exc:  # pragma: no cover - 兜底，避免打印可能含敏感原文的异常信息
        print(f"[ERROR] 导入失败：{type(exc).__name__}", file=sys.stderr)
        return 1
    _print_summary(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
