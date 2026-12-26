"""CLI 与端到端 demo 验收测试（子进程黑盒测试，零第三方依赖）。"""

from __future__ import annotations

import _bootstrap  # noqa: F401

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "clearlink.py"

RAW_SENSITIVE_VALUES = [
    "zhangwei@example.com",
    "13800138000",
    "11010519491231002X",
    "6222020200112233446",
    "sk-demo-1234567890abcdef",
    "lina@vendor-example.com",
    "13900139000",
    "13700137000",
    "zhaomin@example.com",
]


class CliSubprocessTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_cli_test_")
        self.addCleanup(self._tmp.cleanup)
        self.home = Path(self._tmp.name)
        self.db_path = self.home / "clearlink.db"
        env = os.environ.copy()
        # 隔离外部环境与项目 .env 可能带来的路径/引擎覆盖
        for key in ("CLEARLINK_DB_PATH", "CLEARLINK_HOME", "CLEARLINK_DLP_ENGINE", "PYTHONPATH"):
            env.pop(key, None)
        self.env = env

    def run_cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            cwd=str(ROOT),
            env=self.env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )

    def assert_no_raw_sensitive_values(self, text: str) -> None:
        for value in RAW_SENSITIVE_VALUES:
            self.assertNotIn(value, text, msg="CLI 输出泄露了演示敏感值")

    # ------------------------------------------------------------ 测试用例

    def test_help_lists_all_subcommands_without_optional_modules(self):
        proc = self.run_cli("--help")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        for command in ("init-demo", "demo", "print-opencode-config", "serve-ui", "mcp"):
            self.assertIn(command, proc.stdout)
        self.assertNotIn("Traceback", proc.stderr)

    def test_init_demo_reset_is_repeatable_and_cleans_wal_shm(self):
        proc = self.run_cli("init-demo", "--home", str(self.home), "--reset")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertTrue(self.db_path.is_file())
        self.assertIn("GREEN=1", proc.stdout)
        self.assertIn("AMBER=3", proc.stdout)
        self.assertIn("RED=1", proc.stdout)
        self.assertIn("alice", proc.stdout)
        self.assertIn("bob", proc.stdout)
        self.assertIn(str(self.db_path.resolve()), proc.stdout)
        self.assert_no_raw_sensitive_values(proc.stdout)

        # 写入伪造的 WAL/SHM 残留，验证 --reset 会清理旧数据库及 -wal/-shm
        wal = Path(str(self.db_path) + "-wal")
        shm = Path(str(self.db_path) + "-shm")
        wal.write_text("stale-wal", encoding="utf-8")
        shm.write_text("stale-shm", encoding="utf-8")
        proc2 = self.run_cli("init-demo", "--home", str(self.home), "--reset")
        self.assertEqual(proc2.returncode, 0, msg=proc2.stderr)
        self.assertTrue(self.db_path.is_file())
        self.assertIn("演示数据初始化完成", proc2.stdout)
        if wal.exists():
            self.assertNotEqual(wal.read_text(encoding="utf-8", errors="replace"), "stale-wal")
        if shm.exists():
            self.assertNotEqual(shm.read_text(encoding="utf-8", errors="replace"), "stale-shm")

        # 不带 --reset 再跑：应识别已存在而不重复写入
        proc3 = self.run_cli("init-demo", "--home", str(self.home))
        self.assertEqual(proc3.returncode, 0, msg=proc3.stderr)
        self.assertIn("已存在", proc3.stdout)

    def test_demo_auto_seeds_and_prints_safe_end_to_end_flow(self):
        proc = self.run_cli("demo", "--home", str(self.home))
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertTrue(self.db_path.is_file())
        out = proc.stdout
        self.assertIn("[OK] ClearLink 端到端演示完成", out)
        self.assertIn("Wiki", out)
        self.assertIn("BLOCKED_RED", out)
        self.assertIn("公司", out)
        self.assertIn("mode=original", out)
        self.assertIn("不限次数", out)
        self.assertIn("一周", out)
        self.assertIn("PARTIAL", out)
        self.assertIn('"valid": true', out)
        self.assert_no_raw_sensitive_values(out)
        self.assert_no_raw_sensitive_values(proc.stderr)

        # 同一数据库可重复运行 demo（复用已有演示数据，不重复 seed）
        again = self.run_cli("demo", "--home", str(self.home))
        self.assertEqual(again.returncode, 0, msg=again.stdout + again.stderr)
        self.assertIn("[OK] ClearLink 端到端演示完成", again.stdout)
        self.assertIn("复用已有演示数据", again.stdout)
        self.assert_no_raw_sensitive_values(again.stdout)

    def test_demo_works_after_init_demo(self):
        init = self.run_cli("init-demo", "--home", str(self.home), "--reset")
        self.assertEqual(init.returncode, 0, msg=init.stderr)
        demo = self.run_cli("demo", "--home", str(self.home))
        self.assertEqual(demo.returncode, 0, msg=demo.stdout + demo.stderr)
        self.assertIn("[OK] ClearLink 端到端演示完成", demo.stdout)
        self.assert_no_raw_sensitive_values(demo.stdout)

    def test_print_opencode_config_outputs_valid_json_with_resolved_paths(self):
        proc = self.run_cli("print-opencode-config", "--user", "bob", "--home", str(self.home))
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["$schema"], "https://opencode.ai/config.json")
        entry = payload["mcp"]["clearlink"]
        self.assertEqual(entry["type"], "local")
        self.assertTrue(entry["enabled"])
        command = entry["command"]
        self.assertIsInstance(command, list)
        self.assertEqual(command[0], "python")

        # 说明：scripts/run_mcp.py 由 MCP 工作流提供；这里校验路径为绝对路径且父目录存在
        script = Path(command[1])
        self.assertTrue(script.is_absolute())
        self.assertEqual(script.name, "run_mcp.py")
        self.assertEqual(script, (ROOT / "scripts" / "run_mcp.py").resolve())
        self.assertTrue(script.parent.is_dir())
        self.assertIn("--user", command)
        self.assertEqual(command[command.index("--user") + 1], "bob")
        self.assertIn("--db", command)
        db_path = Path(command[command.index("--db") + 1])
        self.assertTrue(db_path.is_absolute())
        self.assertEqual(db_path, self.db_path.resolve())
        self.assertTrue(db_path.parent.is_dir())

        # 自定义 --db：父目录被创建，路径写入配置
        custom_db = self.home / "nested" / "data" / "custom.db"
        proc2 = self.run_cli(
            "print-opencode-config", "--user", "alice", "--home", str(self.home), "--db", str(custom_db)
        )
        self.assertEqual(proc2.returncode, 0, msg=proc2.stderr)
        payload2 = json.loads(proc2.stdout)
        command2 = payload2["mcp"]["clearlink"]["command"]
        self.assertEqual(command2[command2.index("--user") + 1], "alice")
        self.assertEqual(Path(command2[command2.index("--db") + 1]), custom_db.resolve())
        self.assertTrue(custom_db.parent.is_dir())

    def test_optional_commands_report_missing_modules_gracefully(self):
        import importlib.util

        web_missing = importlib.util.find_spec("clearlink.web") is None
        mcp_missing = importlib.util.find_spec("clearlink.mcp_server") is None
        if not web_missing and not mcp_missing:
            self.skipTest("web/mcp 模块已合入，缺少模块回退路径不适用当前代码树")
        if web_missing:
            proc = self.run_cli("serve-ui", "--home", str(self.home))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("未找到模块", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)
        if mcp_missing:
            proc = self.run_cli("mcp", "--user", "bob", "--home", str(self.home))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("未找到模块", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)


if __name__ == "__main__":
    unittest.main()
