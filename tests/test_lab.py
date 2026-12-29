"""测试资料夹导入（clearlink.lab / scripts/load_lab.py）回归测试。"""

from __future__ import annotations

import _bootstrap  # noqa: F401

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from clearlink import dlp
from clearlink.errors import ValidationError
from clearlink.lab import load_lab
from clearlink.service import ClearLinkService
from clearlink.store import Store

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "load_lab.py"

SAFE_WIKI = {
    "abstract": "这是测试黄色区资料的受控摘要，不包含联系方式和账户信息，仅说明主题与关键结论。",
    "topics": ["测试预算", "联合研究"],
    "entities": ["测试课题组"],
    "highlights": ["包含预算科目与谈判底线等敏感信息，对外释放前需要脱敏。"],
    "suggested_questions": ["这份资料包含哪些预算科目？"],
    "generated_by": "test-agent",
}


def _write_person(root: Path, person_id: str, *, amber_wiki: bool = True, zone_mismatch: bool = False) -> None:
    base = root / person_id
    for sub in ("green", "amber", "red"):
        (base / sub).mkdir(parents=True, exist_ok=True)
    (base / "green" / "G01-公开说明.md").write_text("# 公开说明\n这是可以直接共享的公开资料。\n", encoding="utf-8")
    (base / "amber" / "A01-预算草案.md").write_text(
        "# 预算草案（内部）\n联系人邮箱：zhangwei@example.com\n预算科目：服务器采购 12 万元。\n",
        encoding="utf-8",
    )
    (base / "red" / "R01-绝密说明.md").write_text("# 绝密说明\n本文件仅可通过公司审批系统访问。\n", encoding="utf-8")
    if amber_wiki:
        (base / "amber" / "A01-预算草案.wiki.json").write_text(
            json.dumps(SAFE_WIKI, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    user_id = person_id
    manifest = {
        "user": {
            "id": user_id,
            "display_name": f"{person_id}（测试用户）",
            "role": "owner",
            "org": "测试课题组",
            "clearance": "AMBER",
        },
        "resources": [
            {
                "id": f"{person_id}-green-01",
                "file": "green/G01-公开说明.md",
                "title": "公开说明",
                "category": "handbook",
            },
            {
                "id": f"{person_id}-amber-01",
                "file": "amber/A01-预算草案.md",
                "title": "预算草案（内部）",
                "category": "finance",
                "zone": "GREEN" if zone_mismatch else "AMBER",
                "allowed_purposes": ["联合研究"],
                **({"wiki": "amber/A01-预算草案.wiki.json"} if amber_wiki else {}),
            },
            {
                "id": f"{person_id}-red-01",
                "file": "red/R01-绝密说明.md",
                "title": "绝密说明",
                "category": "restricted",
            },
        ],
    }
    (base / "person.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")


class LabLoaderTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_lab_test_")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "lab"
        self.db_path = Path(self._tmp.name) / "var" / "clearlink.db"

    def test_load_two_personas_and_end_to_end_release(self) -> None:
        _write_person(self.root, "alice")
        _write_person(self.root, "bob")
        summary = load_lab(self.root, self.db_path, reset=True)
        self.assertEqual(summary["counts"]["GREEN"], 2)
        self.assertEqual(summary["counts"]["AMBER"], 2)
        self.assertEqual(summary["counts"]["RED"], 2)
        self.assertEqual(summary["counts"]["wiki"], 2)
        self.assertEqual(len(summary["users"]), 2)
        # 输出摘要只含类型计数，不包含敏感原文
        dumped = json.dumps(summary, ensure_ascii=False)
        self.assertNotIn("zhangwei@example.com", dumped)
        self.assertIn("email", dumped)

        store = Store(self.db_path)
        try:
            bob = ClearLinkService(store, "bob")
            alice = ClearLinkService(store, "alice")
            catalog = bob.search_catalog()
            ids = {item["resource_id"] for item in catalog["items"]}
            self.assertIn("alice-green-01", ids)
            self.assertIn("alice-amber-01", ids)
            self.assertNotIn("alice-red-01", ids)

            green = bob.read_resource("alice-green-01")
            self.assertEqual(green["zone"], "GREEN")

            requested = bob.request_access(
                purpose="联合研究",
                items=[{"resource_id": "alice-amber-01", "requested_mode": "redacted", "reason": "预算评估"}],
            )
            self.assertEqual(len(requested["requests"]), 1)
            request_id = requested["requests"][0]["request_id"]
            item_id = requested["requests"][0]["items"][0]["item_id"]
            decided = alice.decide_batch(
                request_id, [{"item_id": item_id, "decision": "approve", "approved_mode": "redacted"}]
            )
            grant_id = decided["grants"][0]["grant_id"]
            released = bob.fetch_grant(grant_id)
            # 机主显式选择 redacted 时按脱敏全文发放
            self.assertEqual(released["mode"], "redacted")
            self.assertNotIn("zhangwei@example.com", released["content"])
            self.assertEqual(released["uses_left"], -1)

            red_req = bob.request_access(
                purpose="联合研究",
                items=[{"resource_id": "alice-red-01", "requested_mode": "summary", "reason": "测试阻断"}],
            )
            self.assertEqual(red_req["requests"], [])
            self.assertEqual(red_req["non_approval_items"][0]["status"], "BLOCKED_RED")
        finally:
            store.close()

        # 未 --reset 时也可幂等重复导入；--reset 会清理旧库
        again = load_lab(self.root, self.db_path, reset=False)
        self.assertEqual(again["counts"]["total"], 6)
        reset = load_lab(self.root, self.db_path, reset=True)
        self.assertEqual(reset["counts"]["total"], 6)

    def test_zone_mismatch_missing_wiki_and_traversal_are_rejected(self) -> None:
        _write_person(self.root, "alice", amber_wiki=False)
        with self.assertRaises(ValidationError) as ctx:
            load_lab(self.root, self.db_path, reset=True)
        self.assertIn("wiki", str(ctx.exception.message).lower())
        self.assertFalse(self.db_path.exists())

        _write_person(self.root, "alice", zone_mismatch=True)
        with self.assertRaises(ValidationError):
            load_lab(self.root, self.db_path, reset=True)

        _write_person(self.root, "alice")
        manifest_path = self.root / "alice" / "person.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["resources"][0]["file"] = "../escape.md"
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")
        with self.assertRaises(ValidationError):
            load_lab(self.root, self.db_path, reset=True)

    def test_unsafe_wiki_is_rejected_without_leaking_raw_value(self) -> None:
        _write_person(self.root, "alice")
        wiki_path = self.root / "alice" / "amber" / "A01-预算草案.wiki.json"
        wiki = dict(SAFE_WIKI)
        wiki["abstract"] = "泄露联系方式 zhangwei@example.com 的摘要草稿，不应被发布。"
        wiki_path.write_text(json.dumps(wiki, ensure_ascii=False), encoding="utf-8")
        with self.assertRaises(ValidationError) as ctx:
            load_lab(self.root, self.db_path, reset=True)
        self.assertIn("email", str(ctx.exception.message))
        self.assertNotIn("zhangwei@example.com", str(ctx.exception.message))

    def test_cli_import_output_does_not_leak_raw_sensitive_values(self) -> None:
        _write_person(self.root, "alice")
        _write_person(self.root, "bob")
        env = os.environ.copy()
        env.pop("CLEARLINK_HOME", None)
        env.pop("CLEARLINK_DB_PATH", None)
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--root",
                str(self.root),
                "--home",
                str(self.db_path.parent),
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
        self.assertIn("GREEN=2", proc.stdout)
        self.assertIn("AMBER=2", proc.stdout)
        self.assertIn("RED=2", proc.stdout)
        self.assertNotIn("zhangwei@example.com", proc.stdout + proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_dlp_helper_still_detects_seed_like_values(self) -> None:
        # 防止测试数据中使用的虚构值在校验规则变更后静默失效
        self.assertIn("email", [f.type for f in dlp.detect("zhangwei@example.com")])


if __name__ == "__main__":
    unittest.main()
