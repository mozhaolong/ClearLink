"""测试资料夹导入：从“每人一夹、三色分区”的目录载入 ClearLink 用户、资源与 Wiki。

目录约定（每个资料夹代表一位用户）：
    <root>/<person>/person.json          用户资料 + 资源元数据清单
    <root>/<person>/green/*.md           绿色区资源（自由读取）
    <root>/<person>/amber/*.md           黄色区资源（需发布 Wiki 与批量审批）
    <root>/<person>/amber/*.wiki.json    黄色区资源的 Wiki 摘要负载（与内容同目录）
    <root>/<person>/red/*.md             红色区资源（本地阻断占位，不进入普通目录）

本模块只使用 Python 标准库；所有写入复用 Store 的统一接口与审计哈希链。
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import dlp, models, wiki as wiki_module
from .errors import ValidationError
from .store import Store

ZONE_DIRS: Dict[str, str] = {
    "green": models.ZONE_GREEN,
    "amber": models.ZONE_AMBER,
    "red": models.ZONE_RED,
}


def _read_json(path: Path, label: str) -> Dict[str, Any]:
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


def _resolve_member_file(person_dir: Path, rel_value: Any, field: str) -> Tuple[Path, str]:
    """校验清单内相对路径位于资料夹内，并返回（绝对路径, 规范化相对路径）。"""
    if not isinstance(rel_value, str) or not rel_value.strip():
        raise ValidationError(f"{field} 必须是非空相对路径")
    rel = Path(rel_value.replace("\\", "/"))
    if rel.is_absolute() or ".." in rel.parts:
        raise ValidationError(f"{field} 必须位于资料夹内部，禁止绝对路径或 ..: {rel_value}")
    try:
        candidate = (person_dir / rel).resolve()
        candidate.relative_to(person_dir.resolve())
    except (OSError, ValueError) as exc:
        raise ValidationError(f"{field} 越出资料夹范围: {rel_value}") from exc
    if not candidate.is_file():
        raise ValidationError(f"找不到资料文件: {rel_value}")
    return candidate, rel.as_posix()


def _read_text_file(path: Path) -> str:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValidationError(f"无法以 UTF-8 读取资料文件: {path.name}") from exc
    text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not text:
        raise ValidationError(f"资料文件内容为空: {path.name}")
    return text + "\n"


def _validate_person_manifest(person_dir: Path, manifest: Dict[str, Any]) -> Dict[str, Any]:
    """校验单个资料夹的 person.json，返回规范化后的用户与资源定义。"""
    user_raw = manifest.get("user")
    if not isinstance(user_raw, dict):
        raise ValidationError(f"{person_dir.name}/person.json 缺少 user 对象")
    user = {
        "id": models.normalize_user_id(user_raw.get("id")),
        "display_name": models.clean_str(user_raw.get("display_name"), "display_name", required=True, max_len=80),
        "role": models.normalize_role(user_raw.get("role") or models.ROLE_MEMBER),
        "org": models.clean_str(user_raw.get("org"), "org", max_len=80, default="demo-team") or "demo-team",
        "clearance": models.normalize_zone(user_raw.get("clearance") or models.ZONE_AMBER),
    }

    resources_raw = manifest.get("resources")
    if not isinstance(resources_raw, list) or not resources_raw:
        raise ValidationError(f"{person_dir.name}/person.json 的 resources 必须是非空数组")

    resources: List[Dict[str, Any]] = []
    for idx, raw in enumerate(resources_raw):
        label = f"{person_dir.name}.resources[{idx}]"
        if not isinstance(raw, dict):
            raise ValidationError(f"{label} 必须是对象")
        resource_id = models.clean_str(raw.get("id"), f"{label}.id", required=True, max_len=100)
        file_abs, file_rel = _resolve_member_file(person_dir, raw.get("file"), f"{label}.file")
        first_part = Path(file_rel).parts[0].lower()
        if first_part not in ZONE_DIRS:
            raise ValidationError(
                f"{label}.file 必须放在 green / amber / red 三个分区目录之一: {file_rel}"
            )
        zone = ZONE_DIRS[first_part]
        if raw.get("zone") is not None and models.normalize_zone(raw.get("zone")) != zone:
            raise ValidationError(f"{label}.zone 与所在分区目录不一致: {file_rel}")
        title = models.clean_str(raw.get("title"), f"{label}.title", required=True, max_len=200)
        category = models.clean_str(raw.get("category"), f"{label}.category", max_len=80, default="general") or "general"
        media_default = "text/markdown" if file_abs.suffix.lower() in (".md", ".markdown") else "text/plain"
        media_type = models.clean_str(raw.get("media_type"), f"{label}.media_type", max_len=80, default=media_default) or media_default
        allowed_purposes_raw = raw.get("allowed_purposes")
        allowed_purposes: Optional[List[str]] = None
        if allowed_purposes_raw is not None:
            cleaned = models.clean_str_list(
                allowed_purposes_raw,
                f"{label}.allowed_purposes",
                max_items=20,
                max_len=200,
            )
            if cleaned:
                allowed_purposes = cleaned

        content = _read_text_file(file_abs)
        wiki_payload: Optional[Dict[str, Any]] = None
        if zone == models.ZONE_AMBER:
            wiki_abs, wiki_rel = _resolve_member_file(person_dir, raw.get("wiki"), f"{label}.wiki")
            wiki_raw = _read_json(wiki_abs, f"{label}.wiki")
            wiki_payload = wiki_module.normalize_wiki_payload(wiki_raw)
            # 提前做敏感值校验（不通过时报错只包含类型，不包含原文）
            wiki_module.ensure_wiki_safe(wiki_payload)
            wiki_file = wiki_rel
        else:
            if raw.get("wiki"):
                raise ValidationError(
                    f"{label}.wiki 仅允许用于黄色区（AMBER）资源，绿色区/红色区不需要 Wiki: {file_rel}"
                )
            wiki_file = None

        resources.append(
            {
                "id": resource_id,
                "title": title,
                "zone": zone,
                "owner_id": user["id"],
                "category": category,
                "media_type": media_type,
                "content": content,
                "file": file_rel,
                "wiki_payload": wiki_payload,
                "wiki_file": wiki_file,
                "allowed_purposes": allowed_purposes,
            }
        )
    return {"user": user, "resources": resources, "dir_name": person_dir.name}


def _discover_person_dirs(root: Path) -> List[Path]:
    if not root.is_dir():
        raise ValidationError(f"资料夹根目录不存在: {root}")
    return sorted(
        [p for p in root.iterdir() if p.is_dir() and (p / "person.json").is_file()],
        key=lambda p: p.name.lower(),
    )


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


def load_lab(
    root: str | Path,
    db_path: str | Path,
    *,
    reset: bool = False,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """把 `root` 下的各用户三色资料夹导入到 `db_path` 指向的网关数据库。

    导入前会完整校验所有资料夹；任一文件缺失、分区不一致、Wiki 含敏感值或路径越界
    都会报 ValidationError，且不会写入半成品数据。
    """
    root_path = Path(root).resolve()
    db_file = Path(db_path).resolve()
    person_dirs = _discover_person_dirs(root_path)
    if not person_dirs:
        raise ValidationError(f"未找到任何包含 person.json 的资料夹: {root_path}")

    people: List[Dict[str, Any]] = []
    seen_users: set = set()
    seen_resources: Dict[str, str] = {}
    for person_dir in person_dirs:
        manifest = _read_json(person_dir / "person.json", "person.json")
        parsed = _validate_person_manifest(person_dir, manifest)
        user_id = parsed["user"]["id"]
        if user_id in seen_users:
            raise ValidationError(f"用户 ID 重复: {user_id}")
        seen_users.add(user_id)
        for res in parsed["resources"]:
            if res["id"] in seen_resources:
                raise ValidationError(f"资源 ID 重复: {res['id']}（{seen_resources[res['id']]} 与 {parsed['dir_name']}）")
            seen_resources[res["id"]] = parsed["dir_name"]
        people.append(parsed)

    if reset:
        _reset_db_files(db_file)
    db_file.parent.mkdir(parents=True, exist_ok=True)

    ts = models.iso(now or models.utcnow())
    summary_resources: List[Dict[str, Any]] = []
    counts: Dict[str, int] = {"GREEN": 0, "AMBER": 0, "RED": 0, "total": 0, "wiki": 0}
    warnings: List[str] = []
    user_summaries: List[Dict[str, Any]] = []

    store = Store(db_file)
    try:
        with store.transaction():
            for person in people:
                user = person["user"]
                store.upsert_user(
                    user["id"],
                    user["display_name"],
                    role=user["role"],
                    org=user["org"],
                    clearance=user["clearance"],
                    created_at=ts,
                )
                store.append_audit(
                    "system",
                    "user_seeded",
                    "user",
                    user["id"],
                    {"role": user["role"], "clearance": user["clearance"], "source": "lab_import"},
                    ts=ts,
                )
                zone_counts = {"GREEN": 0, "AMBER": 0, "RED": 0}
                for res in person["resources"]:
                    wiki_obj = None
                    wiki_version = 0
                    if res["zone"] == models.ZONE_AMBER:
                        wiki_obj = wiki_module.finalize_wiki(res["wiki_payload"], 1, user["id"], ts)
                        wiki_version = 1
                    stored = store.upsert_resource(
                        res["id"],
                        title=res["title"],
                        zone=res["zone"],
                        owner_id=res["owner_id"],
                        content=res["content"],
                        media_type=res["media_type"],
                        category=res["category"],
                        wiki=wiki_obj,
                        wiki_version=wiki_version,
                        allowed_purposes=res["allowed_purposes"],
                        created_at=ts,
                        updated_at=ts,
                    )
                    zone_counts[res["zone"]] += 1
                    counts[res["zone"]] += 1
                    counts["total"] += 1
                    dlp_counts = dlp.scan_summary(res["content"])
                    if res["zone"] == models.ZONE_GREEN and dlp_counts:
                        warnings.append(
                            f"绿色区资源 {res['id']} 命中疑似敏感类型 {sorted(dlp_counts)}，建议脱敏或移入黄色区"
                        )
                    store.append_audit(
                        user["id"],
                        "resource_seeded",
                        "resource",
                        stored["id"],
                        {
                            "zone": stored["zone"],
                            "content_hash": stored["content_hash"],
                            "source": "lab_import",
                            "file": res["file"],
                        },
                        ts=ts,
                    )
                    if wiki_obj is not None:
                        counts["wiki"] += 1
                        store.append_audit(
                            user["id"],
                            "wiki_published",
                            "resource",
                            stored["id"],
                            {
                                "wiki_version": wiki_version,
                                "topics": len(wiki_obj["topics"]),
                                "highlights": len(wiki_obj["highlights"]),
                                "text_length": len(wiki_module.wiki_text(wiki_obj)),
                                "source": "lab_import",
                            },
                            ts=ts,
                        )
                    summary_resources.append(
                        {
                            "id": stored["id"],
                            "title": stored["title"],
                            "zone": stored["zone"],
                            "owner_id": stored["owner_id"],
                            "category": stored["category"],
                            "file": res["file"],
                            "wiki_version": wiki_version,
                            "wiki_file": res["wiki_file"],
                            "allowed_purposes": res["allowed_purposes"],
                            "dlp_counts": dlp_counts,
                        }
                    )
                user_summaries.append(
                    {
                        "id": user["id"],
                        "display_name": user["display_name"],
                        "role": user["role"],
                        "org": user["org"],
                        "clearance": user["clearance"],
                        "dir": person["dir_name"],
                        "zones": zone_counts,
                    }
                )
    finally:
        store.close()

    return {
        "root": str(root_path),
        "db_path": str(db_file),
        "users": user_summaries,
        "resources": summary_resources,
        "counts": counts,
        "warnings": warnings,
    }


__all__ = ["load_lab", "ZONE_DIRS"]
