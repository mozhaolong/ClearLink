"""T51-3 `scripts/run_mcp.py --help` 分组帮助回归测试。"""

from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUN_MCP = ROOT / "scripts" / "run_mcp.py"


class RunMcpHelpTestCase(unittest.TestCase):
    def _run_help(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(RUN_MCP), *args],
            cwd=str(ROOT),
            env=os.environ.copy(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )

    def test_help_exits_zero_and_lists_local_and_remote_flags(self) -> None:
        proc = self._run_help("--help")
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        output = proc.stdout + proc.stderr
        for flag in (
            "--user",
            "--db",
            "--home",
            "--profile",
            "--remote",
            "--token-file",
            "--ca-bundle",
            "--allow-insecure-http",
            "--timeout",
        ):
            with self.subTest(flag=flag):
                self.assertIn(flag, output)
        # 明确分组标题与三端远程接入示例
        self.assertIn("本地模式参数", output)
        self.assertIn("远程代理模式参数", output)
        for client_hint in ("OpenCode", "WorkBuddy", "Claude Code"):
            with self.subTest(client_hint=client_hint):
                self.assertIn(client_hint, output)

    def test_short_help_flag_matches_long_help(self) -> None:
        proc = self._run_help("-h")
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        output = proc.stdout + proc.stderr
        for flag in (
            "--user",
            "--home",
            "--profile",
            "--remote",
            "--token-file",
            "--ca-bundle",
            "--allow-insecure-http",
        ):
            self.assertIn(flag, output)


if __name__ == "__main__":
    unittest.main()
