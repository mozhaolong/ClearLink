"""虚拟分区映射加载器（clearlink.zones / scripts/load_zones.py）回归测试。"""

from __future__ import annotations

import _bootstrap  # noqa: F401

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from clearlink import models
from clearlink.errors import (
    ApprovalRequiredError,
    CompanyApprovalRequiredError,
    ValidationError,
)
from clearlink.service import ClearLinkService
from clearlink.store import Store
from clearlink.zones import (
    _is_reparse_or_symlink,
    load_config,
    load_zones,
    make_resource_id,
    make_wiki_safe_id,
    make_wiki_safe_id_with_hash,
    match_glob,
    normalize_config,
    parse_simple_yaml,
    resolve_zone,
)

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "load_zones.py"
FIXED_NOW = datetime(2026, 12, 25, 8, 0, 0, tzinfo=timezone.utc)

SAFE_WIKI_INTERNAL = {
    "abstract": "这是内部纪要的受控摘要，仅说明评审主题与关键结论，不含任何联系方式。",
    "topics": ["内部纪要", "联合评审"],
    "entities": ["海洋遥感课题组"],
    "highlights": ["记录联合评审安排与材料清单。"],
    "suggested_questions": ["内部纪要包含哪些评审要点？"],
    "generated_by": "test-agent",
}

SAFE_WIKI_DATASET = {
    "abstract": "这是内部观测数据集的受控摘要，仅说明字段范围与质控结论，不含联系方式。",
    "topics": ["内部数据", "联合研究"],
    "entities": ["观测数据集"],
    "highlights": ["包含内部观测参数与质控说明。"],
    "suggested_questions": ["数据集包含哪些观测字段？"],
    "generated_by": "test-agent",
}

MANIFEST_YAML = """\
version: 1
project: "ocean-demo"
owner:
  id: "alice"
  display_name: "Alice"
  role: "owner"
  org: "海洋遥感课题组"
  clearance: "AMBER"
defaults:
  unmatched_zone: "UNCLASSIFIED"
  wiki_dir: ".clearlink/wiki"
ignore:
  - ".git/**"
  - ".clearlink/**"
  - "node_modules/**"
  - "__pycache__/**"
  - "var/**"
rules:
  - pattern: "secrets/**"
    zone: "RED"
    reason: "敏感凭证目录"
    confidence: "high"
  - pattern: "docs/public/**"
    zone: "GREEN"
    category: "docs"
    reason: "公开文档"
    confidence: "high"
  - pattern: "data/**"
    zone: "AMBER"
    category: "research"
    allowed_purposes:
      - "联合研究"
    reason: "内部数据"
    confidence: "medium"
overrides:
  - path: "docs/public/internal-notes.md"
    zone: "AMBER"
    id: "alice-internal-notes"
    title: "内部纪要"
    category: "notes"
    wiki: ".clearlink/wiki/internal-notes.wiki.json"
    allowed_purposes:
      - "联合评审"
    reason: "命中邮箱与内部信息"
    confidence: "high"
"""


def _base_config_dict() -> dict:
    return {
        "version": 1,
        "project": "ocean-demo",
        "owner": {
            "id": "alice",
            "display_name": "Alice",
            "role": "owner",
            "org": "海洋遥感课题组",
            "clearance": "AMBER",
        },
        "defaults": {"unmatched_zone": "UNCLASSIFIED", "wiki_dir": ".clearlink/wiki"},
        "ignore": [".git/**", ".clearlink/**", "node_modules/**", "__pycache__/**", "var/**"],
        "rules": [
            {"pattern": "secrets/**", "zone": "RED", "reason": "敏感凭证目录", "confidence": "high"},
            {
                "pattern": "docs/public/**",
                "zone": "GREEN",
                "category": "docs",
                "reason": "公开文档",
                "confidence": "high",
            },
            {
                "pattern": "data/**",
                "zone": "AMBER",
                "category": "research",
                "allowed_purposes": ["联合研究"],
                "reason": "内部数据",
                "confidence": "medium",
            },
        ],
        "overrides": [
            {
                "path": "docs/public/internal-notes.md",
                "zone": "AMBER",
                "id": "alice-internal-notes",
                "title": "内部纪要",
                "category": "notes",
                "wiki": ".clearlink/wiki/internal-notes.wiki.json",
                "allowed_purposes": ["联合评审"],
                "reason": "命中邮箱与内部信息",
                "confidence": "high",
            }
        ],
    }


def _write_project(root: Path, *, manifest_kind: str = "yaml") -> None:
    """创建用于测试的虚构海洋遥感项目（全部内容均为虚构示例值）。"""
    clearlink_dir = root / ".clearlink"
    wiki_dir = clearlink_dir / "wiki"
    wiki_dir.mkdir(parents=True, exist_ok=True)
    if manifest_kind == "json":
        (clearlink_dir / "zones.json").write_text(
            json.dumps(_base_config_dict(), ensure_ascii=False, indent=2), encoding="utf-8"
        )
    else:
        (clearlink_dir / "zones.yaml").write_text(MANIFEST_YAML, encoding="utf-8")
    (wiki_dir / "internal-notes.wiki.json").write_text(
        json.dumps(SAFE_WIKI_INTERNAL, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (wiki_dir / "data-dataset-md.wiki.json").write_text(
        json.dumps(SAFE_WIKI_DATASET, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    (root / "docs" / "public").mkdir(parents=True, exist_ok=True)
    (root / "docs" / "public" / "guide.md").write_text(
        "# 公开指南\n这是可以直接共享的公开说明文档。\n", encoding="utf-8"
    )
    (root / "docs" / "public" / "leak.md").write_text(
        "# 公开草稿\n联系人邮箱：zhangwei@example.com\n", encoding="utf-8"
    )
    (root / "docs" / "public" / "internal-notes.md").write_text(
        "# 内部纪要\n联系人邮箱：lisi@example.com\n仅限联合评审使用。\n", encoding="utf-8"
    )
    (root / "docs" / "public" / "blob.bin").write_bytes(b"\x00\x01\x02binary-content")
    (root / "docs" / "public" / "empty.md").write_text("", encoding="utf-8")
    (root / "docs" / "public" / "nonutf8.txt").write_bytes(b"\xff\xfe\xfa\xfb")

    (root / "data").mkdir(parents=True, exist_ok=True)
    (root / "data" / "dataset.md").write_text(
        "# 数据集说明\n包含内部观测参数。\n", encoding="utf-8"
    )
    (root / "data" / "no-wiki.md").write_text(
        "# 未写 Wiki 的数据\n暂未发布摘要。\n", encoding="utf-8"
    )
    (root / "secrets").mkdir(parents=True, exist_ok=True)
    (root / "secrets" / "token.md").write_text(
        "# 凭证说明\n本文件位于红色区，仅本地阻断占位。\n", encoding="utf-8"
    )
    (root / "notes").mkdir(parents=True, exist_ok=True)
    (root / "notes" / "random.txt").write_text("未命中任何规则的说明文件。\n", encoding="utf-8")
    (root / "var").mkdir(parents=True, exist_ok=True)
    (root / "var" / "log.txt").write_text("运行日志占位。\n", encoding="utf-8")
    (root / ".git").mkdir(parents=True, exist_ok=True)
    (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    # 嵌套的 .git / .clearlink 目录必须被无条件忽略并剪枝
    (root / "docs" / "public" / "vendor" / "lib" / ".git").mkdir(parents=True, exist_ok=True)
    (root / "docs" / "public" / "vendor" / "lib" / ".git" / "config").write_text(
        "# nested git metadata\n", encoding="utf-8"
    )
    (root / "docs" / "public" / "nested" / ".clearlink").mkdir(parents=True, exist_ok=True)
    (root / "docs" / "public" / "nested" / ".clearlink" / "meta.txt").write_text(
        "nested clearlink metadata\n", encoding="utf-8"
    )
    (root / "node_modules" / "pkg").mkdir(parents=True, exist_ok=True)
    (root / "node_modules" / "pkg" / "index.js").write_text("module.exports = {};\n", encoding="utf-8")


def _snapshot(root: Path) -> dict:
    """记录项目内全部文件路径与字节内容，用于验证原文件未被移动或修改。"""
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


class ZonesTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_zones_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.root = self.tmp / "project"
        self.db_path = self.tmp / "var" / "clearlink.db"

    # ------------------------------------------------------------ YAML / JSON 解析

    def test_parse_simple_yaml_supports_schema_features(self) -> None:
        text = """\
# 顶部注释
version: 1
project: "ocean # demo"   # 引号内的 # 不是注释
owner:
  id: 'alice'
  display_name: "Alice"
  active: true
  disabled: False
  retries: 3
  note: ~
  nothing: null
  escaped: "line\\nnext"
ignore:
  - ".git/**"
  - .clearlink/**
rules:
  - pattern: "secrets/**"
    zone: "RED"
    allowed_purposes:
      - "联合研究"
      - '内部审计'
overrides:
  - path: "docs/a.md"
    zone: "AMBER"
    title: it's ok
    confidence: "high"
"""
        parsed = parse_simple_yaml(text)
        self.assertEqual(parsed["version"], 1)
        self.assertEqual(parsed["project"], "ocean # demo")
        self.assertEqual(parsed["owner"]["id"], "alice")
        self.assertEqual(parsed["owner"]["display_name"], "Alice")
        self.assertIs(parsed["owner"]["active"], True)
        self.assertIs(parsed["owner"]["disabled"], False)
        self.assertEqual(parsed["owner"]["retries"], 3)
        self.assertIsNone(parsed["owner"]["note"])
        self.assertIsNone(parsed["owner"]["nothing"])
        self.assertEqual(parsed["owner"]["escaped"], "line\nnext")
        self.assertEqual(parsed["ignore"], [".git/**", ".clearlink/**"])
        self.assertEqual(parsed["rules"][0]["allowed_purposes"], ["联合研究", "内部审计"])
        self.assertEqual(parsed["overrides"][0]["title"], "it's ok")

        # 内容以 { 开头时直接按 JSON 解析
        json_parsed = parse_simple_yaml('{"version": 1, "project": "x"}')
        self.assertEqual(json_parsed, {"version": 1, "project": "x"})

    def test_parse_simple_yaml_rejects_illegal_syntax(self) -> None:
        invalid_samples = [
            "owner:\n  id: alice\n   role: owner\n",  # 非法缩进
            "rules:\n\t- pattern: x\n",  # Tab 缩进
            "version 1\n",  # 缺少键值冒号
            'project: "未闭合\n',  # 引号未闭合
            "just-a-scalar\n",  # 顶层不是映射
            "  - a\n  - b\n",  # 顶层是列表
        ]
        for sample in invalid_samples:
            with self.subTest(sample=sample):
                with self.assertRaises(ValidationError):
                    parse_simple_yaml(sample)

        with self.assertRaises(ValidationError):
            parse_simple_yaml("")

    def test_json_manifest_compatibility_and_fallback(self) -> None:
        _write_project(self.root, manifest_kind="json")
        manifest_path = self.root / ".clearlink" / "zones.json"
        raw = load_config(manifest_path)
        self.assertEqual(raw["version"], 1)
        normalized = normalize_config(raw)
        self.assertEqual(normalized["owner"]["id"], "alice")

        # manifest_path=None 时应自动从 zones.yaml 回退到 zones.json
        summary = load_zones(self.root, self.db_path, manifest_path=None, reset=True, now=FIXED_NOW)
        self.assertEqual(summary["manifest"], str(manifest_path.resolve()))
        self.assertEqual(summary["counts"]["GREEN"], 2)
        self.assertEqual(summary["counts"]["AMBER"], 3)
        self.assertEqual(summary["counts"]["RED"], 1)
        self.assertEqual(summary["counts"]["wiki"], 2)

    # ------------------------------------------------------------ Glob 与匹配优先级

    def test_glob_matching_recursive_and_wildcards(self) -> None:
        self.assertTrue(match_glob("secrets/a.txt", "secrets/**"))
        self.assertTrue(match_glob("secrets/sub/deep/b.txt", "secrets/**"))
        self.assertFalse(match_glob("other/secrets/a.txt", "secrets/**"))
        self.assertTrue(match_glob("docs/a.md", "**/*.md"))
        self.assertTrue(match_glob("a.md", "**/*.md"))
        self.assertTrue(match_glob("docs/sub/b.md", "**/*.md"))
        self.assertFalse(match_glob("docs/a.txt", "**/*.md"))
        self.assertTrue(match_glob("a.md", "*.md"))
        self.assertFalse(match_glob("dir/a.md", "*.md"))
        self.assertTrue(match_glob("notes/a1.txt", "notes/a?.txt"))
        self.assertFalse(match_glob("notes/a12.txt", "notes/a?.txt"))
        self.assertTrue(match_glob("docs\\public\\a.md", "docs/public/**"))

        with self.assertRaises(ValidationError):
            match_glob("../escape.md", "**/*.md")
        with self.assertRaises(ValidationError):
            match_glob("/abs/path.md", "**/*.md")

    def test_resolve_zone_priority_and_path_traversal_rejection(self) -> None:
        config = {
            "defaults": {"unmatched_zone": "UNCLASSIFIED"},
            "ignore": ["ignored/**"],
            "overrides": [
                {"path": "docs/public/a.md", "zone": "AMBER", "title": "覆盖标题"},
            ],
            "rules": [
                {"pattern": "docs/public/**", "zone": "GREEN", "category": "docs"},
                {"pattern": "docs/public/special.md", "zone": "RED"},
                {"pattern": "ignored/**", "zone": "GREEN"},
            ],
        }
        # 内置强制忽略优先
        git_result = resolve_zone(".git/config", config)
        self.assertEqual(git_result["zone"], "IGNORED")
        self.assertEqual(git_result["source"], "ignore")
        clearlink_result = resolve_zone(".clearlink/zones.yaml", config)
        self.assertEqual(clearlink_result["zone"], "IGNORED")
        # 配置 ignore 优先于 rule
        ignored_result = resolve_zone("ignored/x.md", config)
        self.assertEqual(ignored_result["zone"], "IGNORED")
        self.assertEqual(ignored_result["source"], "ignore")
        self.assertEqual(ignored_result["pattern"], "ignored/**")
        # override 优先于 rule（即使该路径在 docs/public/** 下）
        override_result = resolve_zone("docs/public/a.md", config)
        self.assertEqual(override_result["zone"], "AMBER")
        self.assertEqual(override_result["source"], "override")
        self.assertEqual(override_result["title"], "覆盖标题")
        # rules 自上而下首次命中（宽规则在前，窄规则在后）
        rule_result = resolve_zone("docs/public/special.md", config)
        self.assertEqual(rule_result["zone"], "GREEN")
        self.assertEqual(rule_result["source"], "rule")
        self.assertEqual(rule_result["pattern"], "docs/public/**")
        # 未命中采用默认 Fail-Closed 分区
        default_result = resolve_zone("notes/random.txt", config)
        self.assertEqual(default_result["zone"], "UNCLASSIFIED")
        self.assertEqual(default_result["source"], "default")

        for bad_path in ("../escape.md", "docs/../secret.md", "/etc/passwd", "C:/secret.md", ""):
            with self.subTest(bad_path=bad_path):
                with self.assertRaises(ValidationError):
                    resolve_zone(bad_path, config)

    def test_resource_id_is_stable_short_and_valid(self) -> None:
        rid1 = make_resource_id("alice", "data/deep/nested/dataset.md")
        rid2 = make_resource_id("alice", "data/deep/nested/dataset.md")
        rid3 = make_resource_id("alice", "data/other/dataset.md")
        self.assertEqual(rid1, rid2)
        self.assertNotEqual(rid1, rid3)
        self.assertLessEqual(len(rid1), 64)
        self.assertEqual(models.normalize_user_id(rid1), rid1)

    def test_unmatched_zone_must_be_unclassified(self) -> None:
        for invalid in ("GREEN", "AMBER", "RED", "IGNORED", "green", "unknown", "", None, 1):
            with self.subTest(invalid=invalid):
                config = _base_config_dict()
                config["defaults"]["unmatched_zone"] = invalid
                with self.assertRaises(ValidationError):
                    normalize_config(config)

        lc_config = _base_config_dict()
        lc_config["defaults"]["unmatched_zone"] = "unclassified"
        normalized = normalize_config(lc_config)
        self.assertEqual(normalized["defaults"]["unmatched_zone"], "UNCLASSIFIED")

        raw = {
            "defaults": {"unmatched_zone": "GREEN"},
            "ignore": [],
            "rules": [],
            "overrides": [],
        }
        with self.assertRaises(ValidationError):
            resolve_zone("notes/random.txt", raw)

    def test_nested_git_and_clearlink_are_ignored_unconditionally(self) -> None:
        config = normalize_config(_base_config_dict())
        nested_git = resolve_zone("docs/public/vendor/lib/.git/config", config)
        self.assertEqual(nested_git["zone"], "IGNORED")
        self.assertEqual(nested_git["source"], "ignore")
        nested_clearlink = resolve_zone("docs/public/nested/.clearlink/meta.txt", config)
        self.assertEqual(nested_clearlink["zone"], "IGNORED")
        self.assertEqual(nested_clearlink["source"], "ignore")
        self.assertEqual(resolve_zone("docs/public/.GIT/config", config)["zone"], "IGNORED")

        # ignore 优先级绝对高于 overrides 与 rules
        override_config = _base_config_dict()
        override_config["overrides"].append(
            {
                "path": "docs/public/vendor/lib/.git/config",
                "zone": "AMBER",
                "title": "不应生效",
                "reason": "测试 ignore 优先",
                "confidence": "high",
            }
        )
        normalized_override = normalize_config(override_config)
        self.assertEqual(
            resolve_zone("docs/public/vendor/lib/.git/config", normalized_override)["zone"],
            "IGNORED",
        )

        _write_project(self.root)
        summary = load_zones(self.root, self.db_path, dry_run=True, now=FIXED_NOW)
        files = {res["file"] for res in summary["resources"]}
        self.assertNotIn("docs/public/vendor/lib/.git/config", files)
        self.assertNotIn("docs/public/nested/.clearlink/meta.txt", files)
        self.assertEqual(summary["counts"]["GREEN"], 2)
        self.assertEqual(summary["counts"]["total"], 6)

    def test_wiki_safe_id_discovery_and_no_stem_collision(self) -> None:
        self.assertEqual(
            make_wiki_safe_id("docs/public/field-contacts.md"),
            "docs-public-field-contacts-md",
        )
        self.assertEqual(make_wiki_safe_id("src/coastal_alert.py"), "src-coastal-alert-py")
        self.assertEqual(make_wiki_safe_id(".env.example"), "env-example")
        self.assertEqual(make_wiki_safe_id("中文"), "item")
        self.assertLessEqual(len(make_wiki_safe_id("docs/" + "很长的文件名" * 30 + ".md")), 64)
        expected_hashed = "data-c-notes-md-" + models.sha256_text("data/c/notes.md")[:8]
        self.assertEqual(make_wiki_safe_id_with_hash("data/c/notes.md"), expected_hashed)
        long_hashed = make_wiki_safe_id_with_hash("docs/" + "verylongfilename" * 20 + ".md")
        self.assertLessEqual(len(long_hashed), 64)

        root = self.tmp / "wikiproj"
        wiki_dir = root / ".clearlink" / "wiki"
        wiki_dir.mkdir(parents=True, exist_ok=True)
        config = _base_config_dict()
        config["overrides"] = []
        (root / ".clearlink" / "zones.json").write_text(
            json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        for sub in ("a", "b", "c"):
            (root / "data" / sub).mkdir(parents=True, exist_ok=True)
            (root / "data" / sub / "notes.md").write_text(
                f"# 目录 {sub} 的同名笔记\n仅用于测试 Wiki 不串目录。\n", encoding="utf-8"
            )
        (root / "data" / "dataset.md").write_text("# 无 Wiki 数据集\n", encoding="utf-8")

        # 旧的纯 stem 命名不应再被任何同名文件错配
        (wiki_dir / "notes.wiki.json").write_text(
            json.dumps(SAFE_WIKI_INTERNAL, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        # data/a 使用纯 safe-id 命名
        (wiki_dir / "data-a-notes-md.wiki.json").write_text(
            json.dumps(SAFE_WIKI_INTERNAL, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        # data/c 同时存在带哈希与纯 safe-id 时优先带哈希形式
        (wiki_dir / "data-c-notes-md.wiki.json").write_text(
            json.dumps(SAFE_WIKI_INTERNAL, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        hashed_c_name = make_wiki_safe_id_with_hash("data/c/notes.md")
        (wiki_dir / f"{hashed_c_name}.wiki.json").write_text(
            json.dumps(SAFE_WIKI_DATASET, ensure_ascii=False, indent=2), encoding="utf-8"
        )

        summary = load_zones(root, self.tmp / "wiki.db", dry_run=True, now=FIXED_NOW)
        by_file = {res["file"]: res for res in summary["resources"]}
        self.assertEqual(
            by_file["data/a/notes.md"]["wiki_file"], ".clearlink/wiki/data-a-notes-md.wiki.json"
        )
        self.assertEqual(by_file["data/a/notes.md"]["wiki_version"], 1)
        # b 的 stem 也是 notes，但绝不能错用 notes.wiki.json 或 a 的 Wiki
        self.assertEqual(by_file["data/b/notes.md"]["wiki_version"], 0)
        self.assertIsNone(by_file["data/b/notes.md"]["wiki_file"])
        self.assertEqual(
            by_file["data/c/notes.md"]["wiki_file"],
            f".clearlink/wiki/{hashed_c_name}.wiki.json",
        )
        self.assertEqual(by_file["data/c/notes.md"]["wiki_version"], 1)

        # 为 b 补上带哈希后缀的 Wiki 后可被正确自动发现
        hashed_b_name = make_wiki_safe_id_with_hash("data/b/notes.md")
        (wiki_dir / f"{hashed_b_name}.wiki.json").write_text(
            json.dumps(SAFE_WIKI_DATASET, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        summary2 = load_zones(root, self.tmp / "wiki.db", dry_run=True, now=FIXED_NOW)
        by_file2 = {res["file"]: res for res in summary2["resources"]}
        self.assertEqual(
            by_file2["data/b/notes.md"]["wiki_file"],
            f".clearlink/wiki/{hashed_b_name}.wiki.json",
        )
        self.assertEqual(by_file2["data/b/notes.md"]["wiki_version"], 1)

    def test_symlink_or_reparse_file_is_skipped_in_scan(self) -> None:
        root = self.tmp / "linkproj"
        _write_project(root)
        link_path = root / "docs" / "public" / "evil-link.md"
        real_link = False
        try:
            os.symlink("../../secrets/token.md", link_path)
            real_link = True
        except (OSError, NotImplementedError, AttributeError):
            link_path.write_text("# 伪装成公开文档的红色内容\n", encoding="utf-8")

        if real_link:
            self.assertTrue(_is_reparse_or_symlink(link_path))
            summary = load_zones(root, self.tmp / "link.db", dry_run=True, now=FIXED_NOW)
        else:
            with mock.patch(
                "clearlink.zones._is_reparse_or_symlink",
                side_effect=lambda p: Path(p).name == "evil-link.md",
            ):
                summary = load_zones(root, self.tmp / "link.db", dry_run=True, now=FIXED_NOW)

        files = {res["file"]: res for res in summary["resources"]}
        self.assertNotIn("docs/public/evil-link.md", files)
        self.assertIn("secrets/token.md", files)
        self.assertEqual(files["secrets/token.md"]["zone"], "RED")
        self.assertEqual(summary["counts"]["GREEN"], 2)
        self.assertEqual(summary["counts"]["skipped"], 4)
        self.assertTrue(
            any(
                "跳过符号链接/重解析点以防绕过分区规则" in warning and "evil-link.md" in warning
                for warning in summary["warnings"]
            ),
            msg=summary["warnings"],
        )

    def test_explicit_override_and_wiki_reparse_are_rejected(self) -> None:
        # 显式 overrides 命中模拟重解析点文件 → ValidationError
        root = self.tmp / "override-link"
        _write_project(root, manifest_kind="json")
        manifest_path = root / ".clearlink" / "zones.json"
        config = json.loads(manifest_path.read_text(encoding="utf-8"))
        config["overrides"].append(
            {
                "path": "docs/public/override-link.md",
                "zone": "AMBER",
                "title": "覆盖链接",
                "reason": "测试显式 override 安全校验",
                "confidence": "high",
            }
        )
        manifest_path.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
        (root / "docs" / "public" / "override-link.md").write_text(
            "# 普通内容但模拟为链接\n", encoding="utf-8"
        )
        with mock.patch(
            "clearlink.zones._is_reparse_or_symlink",
            side_effect=lambda p: Path(p).name == "override-link.md",
        ):
            with self.assertRaises(ValidationError) as ctx:
                load_zones(root, self.tmp / "override.db", dry_run=True, now=FIXED_NOW)
        self.assertIn("overrides", str(ctx.exception.message))
        self.assertFalse((self.tmp / "override.db").exists())

        # 自动发现的 Wiki 文件是模拟重解析点 → ValidationError
        root_wiki = self.tmp / "wiki-link"
        _write_project(root_wiki)
        with mock.patch(
            "clearlink.zones._is_reparse_or_symlink",
            side_effect=lambda p: Path(p).name == "data-dataset-md.wiki.json",
        ):
            with self.assertRaises(ValidationError) as ctx:
                load_zones(root_wiki, self.tmp / "wiki-link.db", dry_run=True, now=FIXED_NOW)
        self.assertIn("Wiki", str(ctx.exception.message))
        self.assertIn("符号链接/重解析点", str(ctx.exception.message))
        self.assertFalse((self.tmp / "wiki-link.db").exists())

        # 显式 override.wiki 是模拟重解析点 → ValidationError
        root_explicit = self.tmp / "wiki-explicit-link"
        _write_project(root_explicit)
        with mock.patch(
            "clearlink.zones._is_reparse_or_symlink",
            side_effect=lambda p: Path(p).name == "internal-notes.wiki.json",
        ):
            with self.assertRaises(ValidationError) as ctx:
                load_zones(root_explicit, self.tmp / "wiki-explicit.db", dry_run=True, now=FIXED_NOW)
        self.assertIn("Wiki", str(ctx.exception.message))
        self.assertIn("符号链接/重解析点", str(ctx.exception.message))
        self.assertFalse((self.tmp / "wiki-explicit.db").exists())

    def test_directory_reparse_pruned_and_root_escape_blocked(self) -> None:
        # 目录是模拟重解析点时整目录剪枝并记录告警
        root = self.tmp / "dir-reparse"
        _write_project(root)
        linked_dir = root / "docs" / "public" / "linkeddir"
        linked_dir.mkdir(parents=True, exist_ok=True)
        (linked_dir / "secret.md").write_text("# 不应被遍历\n", encoding="utf-8")
        with mock.patch(
            "clearlink.zones._is_reparse_or_symlink",
            side_effect=lambda p: Path(p).name == "linkeddir",
        ):
            summary = load_zones(root, self.tmp / "dir-reparse.db", dry_run=True, now=FIXED_NOW)
        files = {res["file"] for res in summary["resources"]}
        self.assertNotIn("docs/public/linkeddir/secret.md", files)
        self.assertEqual(summary["counts"]["GREEN"], 2)
        self.assertTrue(
            any(
                "跳过符号链接/重解析点以防绕过分区规则" in warning and "linkeddir" in warning
                for warning in summary["warnings"]
            ),
            msg=summary["warnings"],
        )

        # 目录与文件 resolve 后越出项目根时被阻断并记录告警
        root_escape = self.tmp / "escape-proj"
        _write_project(root_escape)
        escape_dir = root_escape / "docs" / "public" / "escape"
        escape_dir.mkdir(parents=True, exist_ok=True)
        (escape_dir / "hidden.md").write_text("# 越界目录内容\n", encoding="utf-8")
        (root_escape / "docs" / "public" / "escape-file.md").write_text(
            "# 越界文件内容\n", encoding="utf-8"
        )
        outside_dir = self.tmp / "outside_dir"
        outside_file = self.tmp / "outside_file.md"
        real_resolve = Path.resolve

        def fake_resolve(path_obj, *args, **kwargs):
            if path_obj.name == "escape" and "public" in path_obj.parts:
                return outside_dir
            if path_obj.name == "escape-file.md":
                return outside_file
            return real_resolve(path_obj, *args, **kwargs)

        with mock.patch.object(Path, "resolve", fake_resolve):
            escape_summary = load_zones(
                root_escape, self.tmp / "escape.db", dry_run=True, now=FIXED_NOW
            )
        escape_files = {res["file"] for res in escape_summary["resources"]}
        self.assertNotIn("docs/public/escape/hidden.md", escape_files)
        self.assertNotIn("docs/public/escape-file.md", escape_files)
        self.assertEqual(escape_summary["counts"]["GREEN"], 2)
        self.assertEqual(escape_summary["counts"]["skipped"], 4)
        warnings_text = "\n".join(escape_summary["warnings"])
        self.assertIn("跳过越出项目根目录的目录: docs/public/escape", warnings_text)
        self.assertIn("跳过越出项目根目录的文件: docs/public/escape-file.md", warnings_text)

    # ------------------------------------------------------------ 索引入库

    def test_load_zones_ingests_and_never_touches_originals(self) -> None:
        _write_project(self.root)
        before = _snapshot(self.root)
        summary = load_zones(self.root, self.db_path, reset=True, now=FIXED_NOW)
        after = _snapshot(self.root)

        # 原文件未移动、未修改、未新增
        self.assertEqual(before, after)

        counts = summary["counts"]
        self.assertEqual(counts["GREEN"], 2)
        self.assertEqual(counts["AMBER"], 3)
        self.assertEqual(counts["RED"], 1)
        self.assertEqual(counts["total"], 6)
        self.assertEqual(counts["wiki"], 2)
        self.assertEqual(counts["ignored"], 2)
        self.assertEqual(counts["unclassified"], 1)
        self.assertEqual(counts["skipped"], 3)

        by_file = {res["file"]: res for res in summary["resources"]}
        self.assertNotIn("notes/random.txt", by_file)
        self.assertNotIn("var/log.txt", by_file)
        self.assertNotIn(".clearlink/zones.yaml", by_file)
        self.assertEqual(by_file["docs/public/internal-notes.md"]["id"], "alice-internal-notes")
        self.assertEqual(by_file["docs/public/internal-notes.md"]["source"], "override")
        self.assertEqual(by_file["data/dataset.md"]["source"], "rule")
        self.assertEqual(by_file["data/dataset.md"]["wiki_version"], 1)
        self.assertEqual(by_file["data/dataset.md"]["wiki_file"], ".clearlink/wiki/data-dataset-md.wiki.json")
        self.assertEqual(by_file["docs/public/internal-notes.md"]["wiki_version"], 1)
        self.assertEqual(by_file["data/no-wiki.md"]["wiki_version"], 0)
        self.assertIsNone(by_file["data/no-wiki.md"]["wiki_file"])

        # 所有资源 ID 满足合法性约束，非 override 的 ID 由 owner:rel 稳定生成
        for res in summary["resources"]:
            self.assertEqual(models.normalize_user_id(res["id"]), res["id"])
            self.assertLessEqual(len(res["id"]), 64)
            self.assertFalse(any(ch.isspace() for ch in res["id"]))
        self.assertEqual(
            by_file["data/dataset.md"]["id"], make_resource_id("alice", "data/dataset.md")
        )

        # 告警只包含类型/文件名，不包含敏感原文
        dumped = json.dumps(summary, ensure_ascii=False)
        self.assertNotIn("zhangwei@example.com", dumped)
        self.assertNotIn("lisi@example.com", dumped)
        self.assertIn("email", dumped)
        warning_text = "\n".join(summary["warnings"])
        self.assertIn("暂未提供 Wiki", warning_text)
        self.assertIn("疑似二进制文件", warning_text)
        self.assertIn("空文件", warning_text)
        self.assertIn("非 UTF-8", warning_text)
        self.assertIn("绿色区资源", warning_text)

        # 数据库写入与审计链校验
        store = Store(self.db_path)
        try:
            self.assertEqual(store.get_user("alice")["display_name"], "Alice")
            self.assertEqual(len(store.list_resources()), 6)
            self.assertEqual(store.get_resource("alice-internal-notes")["wiki_version"], 1)
            self.assertEqual(store.get_resource(by_file["data/no-wiki.md"]["id"])["wiki_version"], 0)
            chain = store.verify_audit_chain()
            self.assertTrue(chain["valid"])
            events = store.list_audit(limit=100)
            self.assertTrue(all(ev["detail"].get("source") == "zones_import" for ev in events))
            audit_dump = json.dumps(events, ensure_ascii=False)
            self.assertNotIn("zhangwei@example.com", audit_dump)
            self.assertNotIn("lisi@example.com", audit_dump)
        finally:
            store.close()

        # 重复导入（不 reset）ID 与计数保持稳定
        again = load_zones(self.root, self.db_path, reset=False, now=FIXED_NOW)
        ids_first = {res["file"]: res["id"] for res in summary["resources"]}
        ids_again = {res["file"]: res["id"] for res in again["resources"]}
        self.assertEqual(ids_first, ids_again)
        self.assertEqual(again["counts"]["total"], 6)
        store2 = Store(self.db_path)
        try:
            self.assertEqual(len(store2.list_resources()), 6)
        finally:
            store2.close()

    def test_unsafe_wiki_aborts_import_without_leaking_raw_value(self) -> None:
        _write_project(self.root)
        wiki_path = self.root / ".clearlink" / "wiki" / "internal-notes.wiki.json"
        unsafely = dict(SAFE_WIKI_INTERNAL)
        unsafely["abstract"] = "泄露联系方式 attacker@example.com 的摘要，不应被导入发布。"
        wiki_path.write_text(json.dumps(unsafely, ensure_ascii=False, indent=2), encoding="utf-8")
        before = _snapshot(self.root)
        with self.assertRaises(ValidationError) as ctx:
            load_zones(self.root, self.db_path, reset=True, now=FIXED_NOW)
        message = str(ctx.exception.message)
        self.assertIn("email", message)
        self.assertNotIn("attacker@example.com", message)
        # 校验在写库前完成：数据库不应被创建，原文件保持不变
        self.assertFalse(self.db_path.exists())
        self.assertEqual(_snapshot(self.root), before)

    def test_missing_explicit_override_wiki_is_rejected(self) -> None:
        _write_project(self.root)
        (self.root / ".clearlink" / "wiki" / "internal-notes.wiki.json").unlink()
        with self.assertRaises(ValidationError) as ctx:
            load_zones(self.root, self.db_path, reset=True, now=FIXED_NOW)
        self.assertIn("wiki", str(ctx.exception.message).lower())
        self.assertFalse(self.db_path.exists())

    def test_dry_run_does_not_write_database_or_touch_files(self) -> None:
        _write_project(self.root)
        before = _snapshot(self.root)
        summary = load_zones(self.root, self.db_path, reset=True, dry_run=True, now=FIXED_NOW)
        self.assertTrue(summary["dry_run"])
        self.assertEqual(summary["counts"]["total"], 6)
        self.assertEqual(summary["counts"]["GREEN"], 2)
        self.assertEqual(summary["counts"]["AMBER"], 3)
        self.assertEqual(summary["counts"]["RED"], 1)
        self.assertEqual(len(summary["resources"]), 6)
        self.assertFalse(self.db_path.exists())
        self.assertFalse(self.db_path.parent.exists())
        self.assertEqual(_snapshot(self.root), before)

    # ------------------------------------------------------------ 与 ClearLinkService 端到端集成

    def test_end_to_end_with_clearlink_service(self) -> None:
        _write_project(self.root)
        summary = load_zones(self.root, self.db_path, reset=True, now=FIXED_NOW)
        by_file = {res["file"]: res for res in summary["resources"]}
        green_id = by_file["docs/public/guide.md"]["id"]
        amber_id = by_file["docs/public/internal-notes.md"]["id"]
        dataset_id = by_file["data/dataset.md"]["id"]
        no_wiki_id = by_file["data/no-wiki.md"]["id"]
        red_id = by_file["secrets/token.md"]["id"]

        store = Store(self.db_path)
        try:
            store.upsert_user("bob", "Bob", role="member", org="协作组", clearance="AMBER", created_at=models.iso(FIXED_NOW))
            alice = ClearLinkService(store, "alice")
            bob = ClearLinkService(store, "bob")

            catalog = bob.search_catalog()
            catalog_ids = {item["resource_id"] for item in catalog["items"]}
            self.assertIn(green_id, catalog_ids)
            self.assertIn(amber_id, catalog_ids)
            self.assertIn(dataset_id, catalog_ids)
            self.assertNotIn(red_id, catalog_ids)

            # GREEN 直读
            green = bob.read_resource(green_id)
            self.assertEqual(green["zone"], "GREEN")
            self.assertIn("公开说明文档", green["content"])

            # AMBER 未审批前拒绝直读，Wiki 卡片可读且已发布
            with self.assertRaises(ApprovalRequiredError):
                bob.read_resource(amber_id)
            wiki_view = bob.get_wiki(amber_id)
            self.assertTrue(wiki_view["wiki_published"])
            self.assertEqual(wiki_view["wiki"]["wiki_version"], 1)
            self.assertNotIn("lisi@example.com", json.dumps(wiki_view, ensure_ascii=False))

            # AMBER 批量申请 → 机主审批 → 按原文下发
            requested = bob.request_access(
                purpose="联合评审",
                items=[{"resource_id": amber_id, "requested_mode": "redacted", "reason": "评审纪要"}],
            )
            self.assertEqual(len(requested["requests"]), 1)
            request_id = requested["requests"][0]["request_id"]
            item_id = requested["requests"][0]["items"][0]["item_id"]
            decided = alice.decide_batch(
                request_id,
                [{"item_id": item_id, "decision": "approve", "approved_mode": "redacted"}],
            )
            grant_id = decided["grants"][0]["grant_id"]
            released = bob.fetch_grant(grant_id)
            self.assertEqual(released["mode"], "original")
            self.assertIn("lisi@example.com", released["content"])

            # 未写 Wiki 的 AMBER 资源进入申请时被阻断并提示需先补发 Wiki
            no_wiki_req = bob.request_access(
                purpose="联合研究",
                items=[{"resource_id": no_wiki_id, "requested_mode": "summary", "reason": "预检"}],
            )
            self.assertEqual(no_wiki_req["requests"], [])
            self.assertEqual(no_wiki_req["non_approval_items"][0]["status"], "BLOCKED_WIKI_MISSING")

            # RED 一律阻断
            with self.assertRaises(CompanyApprovalRequiredError):
                bob.read_resource(red_id)
            red_req = bob.request_access(
                purpose="联合研究",
                items=[{"resource_id": red_id, "requested_mode": "summary", "reason": "测试阻断"}],
            )
            self.assertEqual(red_req["requests"], [])
            self.assertEqual(red_req["non_approval_items"][0]["status"], "BLOCKED_RED")

            # UNCLASSIFIED 不入库、不可见
            missing_id = make_resource_id("alice", "notes/random.txt")
            self.assertIsNone(store.get_resource(missing_id))
            self.assertNotIn(missing_id, catalog_ids)
            self.assertNotIn("random.txt", {res["file"] for res in summary["resources"]})

            # 全流程结束后审计链仍完整
            self.assertTrue(store.verify_audit_chain()["valid"])
        finally:
            store.close()

    # ------------------------------------------------------------ CLI

    def test_cli_output_does_not_leak_raw_sensitive_values(self) -> None:
        _write_project(self.root)
        env = os.environ.copy()
        env.pop("CLEARLINK_HOME", None)
        env.pop("CLEARLINK_DB_PATH", None)
        home_dir = self.tmp / "cli-home"
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--project",
                str(self.root),
                "--home",
                str(home_dir),
                "--reset",
            ],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        output = proc.stdout + proc.stderr
        self.assertIn("GREEN=2", output)
        self.assertIn("AMBER=3", output)
        self.assertIn("RED=1", output)
        self.assertIn("Wiki=2", output)
        self.assertIn("IGNORED=2", output)
        self.assertIn("UNCLASSIFIED=1", output)
        self.assertIn("email", proc.stdout)
        self.assertNotIn("zhangwei@example.com", output)
        self.assertNotIn("lisi@example.com", output)
        self.assertNotIn("Traceback", proc.stderr)

        # CLI --dry-run 不写数据库，且输出规划摘要
        dry_db = self.tmp / "cli-dry" / "clearlink.db"
        proc_dry = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--project",
                str(self.root),
                "--db",
                str(dry_db),
                "--dry-run",
            ],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        self.assertEqual(proc_dry.returncode, 0, msg=proc_dry.stderr)
        self.assertIn("DRY-RUN", proc_dry.stdout)
        self.assertIn("GREEN=2", proc_dry.stdout)
        self.assertNotIn("zhangwei@example.com", proc_dry.stdout + proc_dry.stderr)
        self.assertFalse(dry_db.exists())


if __name__ == "__main__":
    unittest.main()
