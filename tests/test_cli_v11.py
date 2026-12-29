"""T5-6 统一极速 CLI（init/scan/quickstart/up/connect/doctor/stats/backup）回归测试。

约束：
- 全部使用 tempfile.TemporaryDirectory + 随机空闲端口（port=0），绝不触碰真实家目录与固定端口；
- 通过真实子进程黑盒验证 `scripts/clearlink.py` 的退出码、输出与文件产物；
- 断言终端与报告零敏感原文泄露，凭据绝不出现在明文输出或 MCP 配置中。
"""

from __future__ import annotations

import _bootstrap  # noqa: F401

import argparse
import hashlib
import io
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlparse

from clearlink import cli, config, remote_client
from clearlink.errors import ClearLinkError
from clearlink.remote_auth import RemoteAuthStore
from clearlink.service import ClearLinkService
from clearlink.store import Store

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "clearlink.py"

SCAN_SECRET_KEY = "sk-scan-v11-secret-0123456789abcdef"
SCAN_SECRET_EMAIL = "scan.v11.leak@example.com"
SCAN_SECRET_PHONE = "13912345678"
SCAN_DOCX_EMAIL = "docx.v11.secret@example.com"
CONNECT_TOKEN = "cltok_cli_v11_secret_0123456789abcdef"
KNOCK_CLAIM_SECRET = "clsec_cli_v11_claim_secret_0123456789abcdef"


def _free_port() -> int:
    import socket

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def _make_zip(path: Path, parts: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in parts.items():
            if isinstance(content, str):
                content = content.encode("utf-8")
            zf.writestr(name, content)
    return path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class _TrackingLines:
    """可计数行迭代器：用于验证后台线程持续消费隧道剩余输出。"""

    def __init__(self, lines: list[str]) -> None:
        self._lines = list(lines)
        self.count = 0

    def __iter__(self):
        return self

    def __next__(self):
        if not self._lines:
            raise StopIteration
        self.count += 1
        return self._lines.pop(0)


class _FakeTunnelProcess:
    """离线模拟 cloudflared 子进程。"""

    def __init__(self, lines: list[str]) -> None:
        self.stdout = _TrackingLines(lines)
        self.returncode = None
        self.terminated = False
        self.killed = False
        self.wait_timeouts = []

    def poll(self):
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True
        if self.returncode is None:
            self.returncode = -15

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9

    def wait(self, timeout=None):
        self.wait_timeouts.append(timeout)
        return self.returncode


class _BlockingStdout:
    """永不输出且不结束的 stdout，用于触发隧道超时与 kill 升级路径。"""

    def __init__(self) -> None:
        self.stop = threading.Event()
        self.closed = False

    def close(self) -> None:
        self.closed = True
        self.stop.set()

    def __iter__(self):
        return self

    def __next__(self):
        self.stop.wait(60)
        raise StopIteration


class _StubbornTunnelProcess:
    """terminate 不生效、必须 kill 才能退出的假子进程。"""

    def __init__(self) -> None:
        self.stdout = _BlockingStdout()
        self.returncode = None
        self.terminated = False
        self.killed = False

    def poll(self):
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9

    def wait(self, timeout=None):
        if self.returncode is None:
            raise subprocess.TimeoutExpired("cloudflared", timeout)
        return self.returncode


class CliV11TestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_cli_v11_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.project = self.tmpdir / "project"
        self.project.mkdir(parents=True, exist_ok=True)
        self.home = self.tmpdir / "home"
        env = os.environ.copy()
        for key in ("CLEARLINK_DB_PATH", "CLEARLINK_HOME", "CLEARLINK_DLP_ENGINE", "PYTHONPATH"):
            env.pop(key, None)
        # 显式置空可防止仓库根目录 .env 被 config.load_dotenv 注入测试环境
        env["CLEARLINK_DB_PATH"] = ""
        env["CLEARLINK_HOME"] = ""
        env["CLEARLINK_DLP_ENGINE"] = ""
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        self.env = env

    def run_cli(
        self,
        *args: str,
        cwd: Path | None = None,
        timeout: float = 90,
    ) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            cwd=str(cwd or self.project),
            env=self.env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )

    def assert_no_scan_secrets(self, text: str) -> None:
        for secret in (
            SCAN_SECRET_KEY,
            SCAN_SECRET_EMAIL,
            SCAN_SECRET_PHONE,
            SCAN_DOCX_EMAIL,
        ):
            self.assertNotIn(secret, text, msg="输出或报告泄露了敏感原文")

    def assert_no_terminal_controls(self, text: str) -> None:
        # 换行符是正常行分隔符，不视为终端转义注入
        checked = text.replace("\r", "").replace("\n", "")
        self.assertNotIn("\x1b", checked, msg="stderr/stdout 不应包含 ESC")
        self.assertNotIn("\x07", checked, msg="stderr/stdout 不应包含 BEL")
        self.assertNotIn("\x9b", checked, msg="stderr/stdout 不应包含 C1 CSI")
        bad = [ord(ch) for ch in checked if ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F]
        self.assertFalse(bad, msg=f"stderr/stdout 含 C0/C1 控制字符：{bad!r}")

    def _symlink_or_skip(
        self, link: Path, target: Path, *, target_is_directory: bool = False
    ) -> None:
        try:
            if target_is_directory:
                os.symlink(str(target), str(link), target_is_directory=True)
            else:
                os.symlink(str(target), str(link))
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"当前环境不支持创建符号链接：{exc}")

    def _clean_env(self) -> dict:
        env = {key: value for key, value in os.environ.items() if not key.startswith("CLEARLINK_")}
        env["CLEARLINK_DB_PATH"] = ""
        env["CLEARLINK_HOME"] = ""
        env["CLEARLINK_DLP_ENGINE"] = ""
        return env

    # ------------------------------------------------------------ 0. 帮助分组

    def test_help_is_grouped_with_all_new_and_legacy_commands(self) -> None:
        proc = self.run_cli("--help")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        out = proc.stdout
        for heading in ("快速上手", "机主管理", "合作方接入"):
            self.assertIn(heading, out)
        for command in (
            "init",
            "scan",
            "quickstart",
            "up",
            "doctor",
            "serve-gateway",
            "serve-ui",
            "invite",
            "token",
            "knock-list",
            "knock-approve",
            "knock-deny",
            "stats",
            "backup",
            "join",
            "knock",
            "knock-claim",
            "connect",
            "profiles",
            "init-demo",
            "demo",
            "print-opencode-config",
            "mcp",
        ):
            self.assertIn(command, out)
        self.assertIn("CLEARLINK_HOME", out)
        self.assertIn("runtime.json", out)
        # 快速上手分组应位于机主管理 / 合作方接入之前
        self.assertLess(out.index("快速上手"), out.index("机主管理"))
        self.assertLess(out.index("机主管理"), out.index("合作方接入"))

    # ------------------------------------------------------------ 1. init + 自动 home 解析

    def test_init_writes_runtime_json_and_subsequent_commands_resolve_home(self) -> None:
        gw_port = _free_port()
        ui_port = _free_port()
        proc = self.run_cli(
            "init",
            "--project",
            str(self.project),
            "--home",
            "data/lab",
            "--owner",
            "alice",
            "--gateway-port",
            str(gw_port),
            "--ui-port",
            str(ui_port),
            "--demo",
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        runtime_path = self.project / ".clearlink" / "runtime.json"
        self.assertTrue(runtime_path.is_file())
        runtime = json.loads(runtime_path.read_text(encoding="utf-8"))
        self.assertEqual(runtime["version"], 1)
        self.assertTrue(Path(runtime["home"]).is_absolute())
        self.assertEqual(Path(runtime["home"]).resolve(), (self.project / "data" / "lab").resolve())
        self.assertEqual(runtime["owner"], "alice")
        self.assertEqual(runtime["gateway_port"], gw_port)
        self.assertEqual(runtime["ui_port"], ui_port)
        self.assertTrue((self.project / "data" / "lab" / "clearlink.db").is_file())
        self.assertIn("下一步", proc.stdout)
        self.assertIn("scan", proc.stdout)
        self.assertIn("quickstart", proc.stdout)
        self.assertIn("up", proc.stdout)

        # 在项目目录下不显式传 --home，stats 应自动解析 runtime.json 中的 data/lab
        stats = self.run_cli("stats", "--json", cwd=self.project)
        self.assertEqual(stats.returncode, 0, msg=stats.stdout + stats.stderr)
        payload = json.loads(stats.stdout)
        self.assertEqual(payload["users"]["total"], 3)
        self.assertEqual(payload["resources"]["total"], 5)
        self.assertTrue(payload["audit"]["valid"])
        self.assertEqual(
            Path(payload["db_path"]).resolve(),
            (self.project / "data" / "lab" / "clearlink.db").resolve(),
        )

        # 显式 --home 仍然优先于 runtime.json（100% 向后兼容）
        override_home = self.tmpdir / "explicit-home"
        explicit = self.run_cli("stats", "--json", "--home", str(override_home), cwd=self.project)
        self.assertNotEqual(explicit.returncode, 0)  # 该目录下没有数据库
        self.assertFalse((override_home / "clearlink.db").exists())

    # ------------------------------------------------------------ 2. scan 脱敏体检

    def test_scan_mixed_project_reports_without_raw_sensitive_leaks(self) -> None:
        scan_root = self.tmpdir / "scan-proj"
        scan_root.mkdir()
        (scan_root / ".env").write_text(f"API_KEY={SCAN_SECRET_KEY}\n", encoding="utf-8")
        (scan_root / "README.md").write_text("# 公开说明\n\n公开可分享的项目使用文档。\n", encoding="utf-8")
        (scan_root / "docs").mkdir()
        (scan_root / "docs" / "notes.txt").write_text(
            f"联系人邮箱：{SCAN_SECRET_EMAIL}，手机：{SCAN_SECRET_PHONE}\n",
            encoding="utf-8",
        )
        _make_zip(
            scan_root / "docs" / "report.docx",
            {
                "word/document.xml": (
                    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                    "<w:body><w:p><w:r><w:t>内部文档联系邮箱 "
                    + SCAN_DOCX_EMAIL
                    + "</w:t></w:r></w:p></w:body></w:document>"
                ),
            },
        )
        report_path = self.tmpdir / "out" / "report.html"

        proc = self.run_cli(
            "scan",
            str(scan_root),
            "--owner",
            "alice",
            "--report",
            str(report_path),
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        out = proc.stdout
        self.assertIn("GREEN=", out)
        self.assertIn("AMBER=", out)
        self.assertIn("RED=", out)
        self.assertIn("格式覆盖", out)
        self.assertIn("DLP 命中类型分布", out)
        self.assertIn("隐藏内容泄漏", out)
        self.assertIn(str(report_path), out)
        self.assertIn("clearlink up", out)
        self.assertTrue(report_path.is_file())
        self.assert_no_scan_secrets(out)
        self.assert_no_scan_secrets(proc.stderr)
        self.assert_no_scan_secrets(report_path.read_text(encoding="utf-8"))

        # --json 输出脱敏摘要结构与计数
        as_json = self.run_cli("scan", str(scan_root), "--json")
        self.assertEqual(as_json.returncode, 0, msg=as_json.stderr)
        summary = json.loads(as_json.stdout)
        self.assertEqual(summary["counts"]["total"], 4)
        self.assertEqual(summary["counts"]["GREEN"], 1)
        self.assertGreaterEqual(summary["counts"]["AMBER"], 2)
        self.assertEqual(summary["counts"]["RED"], 1)
        self.assertIn("text", summary["format_counts"])
        self.assertIn("docx", summary["format_counts"])
        self.assertIn("email", summary["dlp_type_counts"])
        self.assertIn("phone", summary["dlp_type_counts"])
        self.assert_no_scan_secrets(as_json.stdout)

        # --write 生成 zones.yaml 与 Wiki 草稿；再扫默认不覆盖
        write_proc = self.run_cli("scan", str(scan_root), "--write")
        self.assertEqual(write_proc.returncode, 0, msg=write_proc.stdout + write_proc.stderr)
        self.assertTrue((scan_root / ".clearlink" / "zones.yaml").is_file())
        self.assert_no_scan_secrets(write_proc.stdout)

    # ------------------------------------------------------------ 3. quickstart --once

    def test_quickstart_once_generates_dual_view_html_and_claimable_invite(self) -> None:
        proc = self.run_cli("quickstart", "--home", str(self.home), "--once", timeout=60)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        html_path = self.home / "quickstart.html"
        json_path = self.home / "quickstart.json"
        self.assertTrue(html_path.is_file())
        self.assertTrue(json_path.is_file())
        status = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(status["mode"], "once")
        self.assertTrue((self.home / "clearlink.db").is_file())
        ui_url = status["ui_url"]
        portal_url = status["portal_url"]
        self.assertIn("/?token=", ui_url)
        self.assertIn("/portal?invite=clpair_", portal_url)
        html_text = html_path.read_text(encoding="utf-8")
        self.assertIn("Alice 机主审批台", html_text)
        self.assertIn("Bob 合作方访客门户", html_text)
        self.assertIn("3 步交互指引", html_text)
        self.assertIn(ui_url, html_text)
        self.assertIn(portal_url, html_text)

        # 预配对一次性邀请码可直接兑换（证明不是只写死的假链接）
        invite_code = parse_qs(urlparse(portal_url).query)["invite"][0]
        store = Store(self.home / "clearlink.db")
        try:
            auth = RemoteAuthStore(store)
            claimed = auth.claim_invite(invite_code, label="quickstart-test")
        finally:
            store.close()
        self.assertEqual(claimed["user"]["id"], "bob")
        self.assertTrue(str(claimed.get("token") or "").startswith("cltok_"))
        # 状态 JSON 记录双视角链接与一次性邀请摘要（不额外保存明文 Token）
        self.assertTrue(str(status.get("invite_id") or "").startswith("inv_"))
        self.assertNotIn("cltok_", json_path.read_text(encoding="utf-8"))

    # ------------------------------------------------------------ 4. up --once

    def test_up_once_reads_runtime_panel_and_does_not_leak_owner_token(self) -> None:
        gw_port = _free_port()
        ui_port = _free_port()
        init = self.run_cli(
            "init",
            "--project",
            str(self.project),
            "--home",
            str(self.home),
            "--owner",
            "alice",
            "--gateway-port",
            str(gw_port),
            "--ui-port",
            str(ui_port),
            "--demo",
        )
        self.assertEqual(init.returncode, 0, msg=init.stdout + init.stderr)
        proc = self.run_cli("up", "--project", str(self.project), "--once", timeout=60)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        out = proc.stdout
        self.assertIn("全栈已启动", out)
        self.assertIn("本机审批台", out)
        self.assertIn(f"127.0.0.1:{ui_port}", out)
        self.assertIn(f"127.0.0.1:{gw_port}", out)
        self.assertIn("/portal", out)
        self.assertIn("隧道", out)
        self.assertIn("invite create", out)
        self.assertIn("--once", out)
        token_match = re.search(r"\?token=([^\s]+)", out)
        self.assertIsNotNone(token_match)
        owner_token = token_match.group(1)
        # 合作方提示区绝不能出现机主审批令牌
        marker = "【发给合作方】"
        self.assertIn(marker, out)
        collaborator_block = out.split(marker, 1)[1].split("【下一步】", 1)[0]
        self.assertNotIn(owner_token, collaborator_block)
        self.assertNotIn("?token=", collaborator_block)

        # 没有 runtime.json 时也可用显式随机端口 --once 退出 0 并自动初始化
        fresh_home = self.tmpdir / "fresh-up-home"
        proc2 = self.run_cli(
            "up",
            "--project",
            str(self.project),
            "--home",
            str(fresh_home),
            "--gateway-port",
            "0",
            "--ui-port",
            "0",
            "--once",
            cwd=self.tmpdir,
        )
        self.assertEqual(proc2.returncode, 0, msg=proc2.stdout + proc2.stderr)
        self.assertTrue((fresh_home / "clearlink.db").is_file())

    # ------------------------------------------------------------ 5. connect

    def test_connect_dry_run_write_backup_prompt_and_no_plaintext_token(self) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        remote_client.save_profile(
            "bob-remote",
            {
                "url": "https://gateway.example.com",
                "token": CONNECT_TOKEN,
                "user_id": "bob",
                "token_id": "tok_test123",
            },
            home=self.home,
        )
        target = self.project / "opencode.json"
        original = {
            "theme": "dark",
            "mcp": {"other": {"type": "local", "command": ["echo"]}},
        }
        target.write_text(json.dumps(original, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        original_text = target.read_text(encoding="utf-8")

        # dry-run：不改文件、不建备份，输出任务模板且不含明文 Token
        dry = self.run_cli(
            "connect",
            "opencode",
            "--profile",
            "bob-remote",
            "--project",
            str(self.project),
            "--home",
            str(self.home),
            "--dry-run",
            "--prompt",
        )
        self.assertEqual(dry.returncode, 0, msg=dry.stdout + dry.stderr)
        self.assertEqual(target.read_text(encoding="utf-8"), original_text)
        self.assertEqual(list(self.project.glob("opencode.json.bak.*")), [])
        self.assertIn("预览", dry.stdout)
        self.assertIn("clearlink_search_catalog", dry.stdout)
        self.assertIn("--profile", dry.stdout)
        self.assertNotIn(CONNECT_TOKEN, dry.stdout)
        self.assertNotIn("cltok_", dry.stdout + dry.stderr)

        # 真实写入：备份原配置、保留其他服务与主题、只合并 clearlink 项
        real = self.run_cli(
            "connect",
            "opencode",
            "--profile",
            "bob-remote",
            "--project",
            str(self.project),
            "--home",
            str(self.home),
            "--prompt",
        )
        self.assertEqual(real.returncode, 0, msg=real.stdout + real.stderr)
        merged = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(merged["theme"], "dark")
        self.assertIn("other", merged["mcp"])
        entry = merged["mcp"]["clearlink"]
        self.assertEqual(entry["type"], "local")
        self.assertIn("--profile", entry["command"])
        self.assertIn("bob-remote", entry["command"])
        backups = list(self.project.glob("opencode.json.bak.*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(encoding="utf-8"), original_text)
        self.assertIn("clearlink_search_catalog", real.stdout)
        self.assertNotIn(CONNECT_TOKEN, target.read_text(encoding="utf-8"))
        self.assertNotIn(CONNECT_TOKEN, real.stdout + real.stderr)
        self.assertNotIn("cltok_", target.read_text(encoding="utf-8"))
        self.assertNotIn("cltok_", real.stdout + real.stderr)

        # 幂等：再次执行配置内容不变
        second = self.run_cli(
            "connect",
            "opencode",
            "--profile",
            "bob-remote",
            "--project",
            str(self.project),
            "--home",
            str(self.home),
        )
        self.assertEqual(second.returncode, 0, msg=second.stdout + second.stderr)
        self.assertEqual(json.loads(target.read_text(encoding="utf-8")), merged)
        self.assertIn("unchanged", second.stdout)

    # ------------------------------------------------------------ 6. doctor

    def test_doctor_json_after_init_demo_returns_zero_and_valid_audit_chain(self) -> None:
        init = self.run_cli(
            "init",
            "--project",
            str(self.project),
            "--home",
            str(self.home),
            "--demo",
        )
        self.assertEqual(init.returncode, 0, msg=init.stdout + init.stderr)
        proc = self.run_cli("doctor", "--json", "--project", str(self.project), cwd=self.project)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(Path(report["home"]).resolve(), self.home.resolve())
        checks = {item["name"]: item for item in report["checks"]}
        self.assertEqual(checks["database_and_audit"]["level"], "ok")
        self.assertIn("审计链校验通过", checks["database_and_audit"]["detail"])
        self.assertEqual(checks["runtime_config"]["level"], "ok")
        self.assertEqual(checks["python_version"]["level"], "ok")

        # 缺失数据库时必须返回非 0（error 级别）
        missing_home = self.tmpdir / "missing-home"
        missing = self.run_cli(
            "doctor",
            "--json",
            "--home",
            str(missing_home),
            "--project",
            str(self.project),
            cwd=self.tmpdir,
        )
        self.assertNotEqual(missing.returncode, 0)
        missing_report = json.loads(missing.stdout)
        missing_checks = {item["name"]: item for item in missing_report["checks"]}
        self.assertEqual(missing_checks["database_and_audit"]["level"], "error")
        self.assertFalse((missing_home / "clearlink.db").exists())

    # ------------------------------------------------------------ 7. stats

    def test_stats_json_accurate_redacted_counts_and_passthrough_status(self) -> None:
        init = self.run_cli("init", "--project", str(self.project), "--home", str(self.home), "--demo")
        self.assertEqual(init.returncode, 0, msg=init.stdout + init.stderr)
        db_path = self.home / "clearlink.db"

        # 造一条已批准请求 + 1 个活跃 grant，并开启黄色通行模式
        store = Store(db_path)
        try:
            bob = ClearLinkService(store, "bob")
            alice = ClearLinkService(store, "alice")
            requested = bob.request_access(
                purpose="Q3 项目联合风险评估",
                items=[
                    {
                        "resource_id": "amber-q3-budget",
                        "requested_mode": "original",
                        "reason": "stats 测试",
                    }
                ],
            )
            req_id = requested["requests"][0]["request_id"]
            pending = alice.list_approvals("PENDING")
            listed = next(r for r in pending["requests"] if r["request_id"] == req_id)
            item_id = listed["items"][0]["item_id"]
            alice.decide_batch(
                req_id,
                [{"item_id": item_id, "decision": "approve", "note": "批准"}],
                note="stats 测试批准",
            )
            store.set_access_policy("alice", amber_mode="passthrough", red_mode="company")
        finally:
            store.close()

        proc = self.run_cli("stats", "--home", str(self.home), "--json")
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["users"]["total"], 3)
        self.assertEqual(payload["users"]["by_role"], {"member": 2, "owner": 1})
        self.assertEqual(payload["resources"]["total"], 5)
        self.assertEqual(payload["resources"]["GREEN"], 1)
        self.assertEqual(payload["resources"]["AMBER"], 3)
        self.assertEqual(payload["resources"]["RED"], 1)
        self.assertEqual(payload["requests"]["total"], 1)
        self.assertEqual(payload["requests"]["by_status"]["APPROVED"], 1)
        self.assertEqual(payload["grants"]["total"], 1)
        self.assertEqual(payload["grants"]["active"], 1)
        self.assertEqual(payload["grants"]["used"], 0)
        self.assertEqual(payload["grants"]["revoked"], 0)
        self.assertEqual(payload["grants"]["expired"], 0)
        self.assertTrue(payload["audit"]["valid"])
        self.assertGreater(payload["audit"]["count"], 0)
        self.assertEqual(payload["passthrough"]["amber_enabled_owners"], ["alice"])
        self.assertEqual(payload["passthrough"]["red_enabled_owners"], [])

        # 不含任何敏感原文、资源正文片段或标题
        for forbidden in (
            "zhangwei@example.com",
            "13800138000",
            "11010519491231002X",
            "6222020200112233446",
            "sk-demo-1234567890abcdef",
            "2026 Q3 项目预算草案",
            "供应商折扣底线",
        ):
            self.assertNotIn(forbidden, proc.stdout, msg=f"stats 输出泄露了敏感内容：{forbidden}")

        # 缺失数据库时友好报错非 0
        missing = self.run_cli("stats", "--home", str(self.tmpdir / "no-db-home"), "--json")
        self.assertNotEqual(missing.returncode, 0)
        self.assertNotIn("Traceback", missing.stderr)

    # ------------------------------------------------------------ 8. backup

    def test_backup_snapshot_anchor_manifest_and_independent_audit_verify(self) -> None:
        init = self.run_cli("init", "--project", str(self.project), "--home", str(self.home), "--demo")
        self.assertEqual(init.returncode, 0, msg=init.stdout + init.stderr)
        source_db = self.home / "clearlink.db"
        self.assertTrue(source_db.is_file())
        self.assertTrue(Path(str(source_db) + ".audit_anchor.json").is_file())
        self.assertTrue(Path(str(source_db) + ".audit_key").is_file())

        # 默认备份：快照 + 锚点 + manifest，不复制审计密钥
        out1 = self.tmpdir / "backup-default"
        proc = self.run_cli("backup", "--out", str(out1), "--home", str(self.home))
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        snapshot = out1 / "clearlink.db"
        anchor = out1 / "clearlink.db.audit_anchor.json"
        manifest_path = out1 / "backup-manifest.json"
        self.assertTrue(snapshot.is_file())
        self.assertTrue(anchor.is_file())
        self.assertTrue(manifest_path.is_file())
        self.assertFalse((out1 / "clearlink.db.audit_key").exists())
        manifest1 = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest1["sha256"], _sha256(snapshot))
        self.assertEqual(manifest1["snapshot"]["sha256"], _sha256(snapshot))
        self.assertTrue(manifest1["audit_chain"]["valid"])
        # 默认不含密钥：必须基于备份快照自身做纯 SQLite 哈希链校验，不得冒用源库校验结果
        self.assertEqual(
            manifest1["audit_chain"]["verified_from"], "snapshot_hash_chain_only"
        )
        self.assertIs(manifest1["audit_chain"]["anchor_hmac_verified"], False)
        self.assertTrue(manifest1["audit_chain"]["hash_chain_valid"])
        self.assertFalse(manifest1["audit_key"]["included"])
        self.assertTrue(manifest1["anchor"]["included"])

        # 快照是完整一致副本
        conn = sqlite3.connect(str(snapshot))
        try:
            user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(user_count, 3)

        # 带 --include-audit-key：复制密钥（0600 尝试）+ 强警告 + 备份库独立校验通过
        out2 = self.tmpdir / "backup-with-key"
        proc2 = self.run_cli(
            "backup",
            "--out",
            str(out2),
            "--home",
            str(self.home),
            "--include-audit-key",
        )
        self.assertEqual(proc2.returncode, 0, msg=proc2.stdout + proc2.stderr)
        snapshot2 = out2 / "clearlink.db"
        key2 = out2 / "clearlink.db.audit_key"
        self.assertTrue(snapshot2.is_file())
        self.assertTrue((out2 / "clearlink.db.audit_anchor.json").is_file())
        self.assertTrue(key2.is_file())
        self.assertIn("绝不提交 Git", proc2.stdout)
        manifest2 = json.loads((out2 / "backup-manifest.json").read_text(encoding="utf-8"))
        self.assertTrue(manifest2["audit_key"]["included"])
        self.assertTrue(manifest2["audit_chain"]["valid"])
        self.assertEqual(manifest2["audit_chain"]["verified_from"], "snapshot")
        self.assertIs(manifest2["audit_chain"]["anchor_hmac_verified"], True)
        self.assertIs(manifest2["audit_key"]["mode_0600_confirmed"], True)

        # 独立校验：全新 Store 仅依赖备份目录内 DB + 锚点 + 密钥
        backup_store = Store(snapshot2)
        try:
            chain = backup_store.verify_audit_chain()
        finally:
            backup_store.close()
        self.assertTrue(chain["valid"], msg=f"备份库独立校验失败：{chain}")
        self.assertGreater(chain["count"], 0)

        # 同一目录再次默认备份：清理旧密钥，保持目录与 manifest 一致
        proc3 = self.run_cli("backup", "--out", str(out2), "--home", str(self.home))
        self.assertEqual(proc3.returncode, 0, msg=proc3.stdout + proc3.stderr)
        self.assertFalse(key2.exists())
        manifest3 = json.loads((out2 / "backup-manifest.json").read_text(encoding="utf-8"))
        self.assertFalse(manifest3["audit_key"]["included"])

        # 禁止把输出目录指向源数据库同目录（防覆盖源库）
        same_dir = self.run_cli("backup", "--out", str(self.home), "--home", str(self.home))
        self.assertNotEqual(same_dir.returncode, 0)
        self.assertTrue(source_db.is_file())

    # ------------------------------------------------------------ 8b. 备份一致性与快照校验失败

    def test_backup_retries_and_fails_on_anchor_snapshot_mismatch(self) -> None:
        init = self.run_cli("init", "--project", str(self.project), "--home", str(self.home), "--demo")
        self.assertEqual(init.returncode, 0, msg=init.stdout + init.stderr)
        db_path = self.home / "clearlink.db"
        anchor_path = Path(str(db_path) + ".audit_anchor.json")
        anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
        anchor["count"] = int(anchor["count"]) + 1
        anchor_path.write_text(json.dumps(anchor, ensure_ascii=False), encoding="utf-8")

        out_dir = self.tmpdir / "backup-mismatch"
        proc = self.run_cli("backup", "--out", str(out_dir), "--home", str(self.home))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("重试 3 次", proc.stderr)
        self.assertIn("不一致", proc.stderr)
        self.assertFalse((out_dir / "clearlink.db").exists())
        self.assertEqual(list(out_dir.glob(".tmp-backup-*")), [])

    def test_backup_with_key_fails_nonzero_when_snapshot_chain_is_tampered(self) -> None:
        init = self.run_cli("init", "--project", str(self.project), "--home", str(self.home), "--demo")
        self.assertEqual(init.returncode, 0, msg=init.stdout + init.stderr)
        db_path = self.home / "clearlink.db"
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                "UPDATE audit_events SET event_hash='tampered-event-hash' "
                "WHERE seq=(SELECT MIN(seq) FROM audit_events)"
            )
            conn.commit()
        finally:
            conn.close()

        out_dir = self.tmpdir / "backup-tampered"
        proc = self.run_cli(
            "backup", "--out", str(out_dir), "--home", str(self.home), "--include-audit-key"
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("审计链校验失败", proc.stderr)
        manifest = json.loads((out_dir / "backup-manifest.json").read_text(encoding="utf-8"))
        self.assertFalse(manifest["audit_chain"]["valid"])
        self.assertFalse(manifest["audit_chain_valid"])

    # ------------------------------------------------------------ 8c. 私有原子写拒绝符号链接

    def test_quickstart_and_backup_reject_symlink_targets(self) -> None:
        # quickstart.html 为符号链接：拒绝写入且绝不覆盖链接目标
        home_dir = self.tmpdir / "symlink-quickstart-home"
        home_dir.mkdir(parents=True, exist_ok=True)
        victim = self.tmpdir / "victim.html"
        victim.write_text("ORIGINAL-HTML", encoding="utf-8")
        self._symlink_or_skip(home_dir / "quickstart.html", victim)
        proc = self.run_cli("quickstart", "--home", str(home_dir), "--once")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("符号链接", proc.stderr)
        self.assertEqual(victim.read_text(encoding="utf-8"), "ORIGINAL-HTML")

        # backup --include-audit-key 的 .audit_key 为符号链接：拒绝写入且不覆盖目标
        init = self.run_cli("init", "--project", str(self.project), "--home", str(self.home), "--demo")
        self.assertEqual(init.returncode, 0, msg=init.stdout + init.stderr)
        out_dir = self.tmpdir / "symlink-backup-out"
        out_dir.mkdir(parents=True, exist_ok=True)
        victim_key = self.tmpdir / "victim.key"
        victim_key.write_text("DO-NOT-OVERWRITE", encoding="utf-8")
        self._symlink_or_skip(out_dir / "clearlink.db.audit_key", victim_key)
        proc2 = self.run_cli(
            "backup", "--out", str(out_dir), "--home", str(self.home), "--include-audit-key"
        )
        self.assertNotEqual(proc2.returncode, 0)
        self.assertIn("符号链接", proc2.stderr)
        self.assertEqual(victim_key.read_text(encoding="utf-8"), "DO-NOT-OVERWRITE")

        # 父目录为符号链接时同样拒绝（直接验证统一私有原子写函数）
        real_dir = self.tmpdir / "real-private-dir"
        real_dir.mkdir()
        linked_dir = self.tmpdir / "linked-private-dir"
        self._symlink_or_skip(linked_dir, real_dir)
        with self.assertRaises(ClearLinkError):
            cli._atomic_write_private_bytes(linked_dir / "secret.txt", b"data")
        self.assertFalse((real_dir / "secret.txt").exists())

    # ------------------------------------------------------------ H4 home/db 兼容

    def test_effective_home_text_loads_dotenv_clearlink_home(self) -> None:
        fake_root = self.tmpdir / "dotenv-repo-root"
        fake_root.mkdir(parents=True, exist_ok=True)
        dotenv_home = self.tmpdir / "dotenv-home"
        (fake_root / ".env").write_text(
            f"CLEARLINK_HOME={dotenv_home}\n", encoding="utf-8"
        )
        env = self._clean_env()
        # 注意：空字符串会阻止 setdefault 生效，这里移除相关键以模拟未设置环境变量
        for key in ("CLEARLINK_HOME", "CLEARLINK_DB_PATH", "CLEARLINK_DLP_ENGINE"):
            env.pop(key, None)
        with mock.patch.object(config, "PROJECT_ROOT", fake_root), mock.patch.dict(
            os.environ, env, clear=True
        ):
            resolved = cli._effective_home_text(argparse.Namespace(home=None))
        self.assertEqual(Path(resolved).resolve(), dotenv_home.resolve())

    def test_explicit_db_ignores_corrupt_runtime_json(self) -> None:
        init = self.run_cli("init", "--project", str(self.project), "--home", str(self.home), "--demo")
        self.assertEqual(init.returncode, 0, msg=init.stdout + init.stderr)
        runtime_path = self.project / ".clearlink" / "runtime.json"
        runtime_path.write_text("{这不是合法 JSON", encoding="utf-8")

        explicit_db = self.home / "clearlink.db"
        proc = self.run_cli(
            "stats", "--json", "--db", str(explicit_db), cwd=self.project
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(Path(payload["db_path"]).resolve(), explicit_db.resolve())
        self.assertEqual(payload["users"]["total"], 3)
        self.assertNotIn("Traceback", proc.stderr)

    # ------------------------------------------------------------ H5 终端净化全链路

    def test_malicious_runtime_json_stderr_is_sanitized(self) -> None:
        runtime_dir = self.project / ".clearlink"
        runtime_dir.mkdir(parents=True, exist_ok=True)
        malicious_key = "evil\x1b]0;pwn\x07\x9b31mfield"
        (runtime_dir / "runtime.json").write_text(
            json.dumps({malicious_key: "x"}, ensure_ascii=False), encoding="utf-8"
        )
        proc = self.run_cli("stats", "--json", cwd=self.project)
        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(proc.stderr.strip())
        self.assert_no_terminal_controls(proc.stderr)
        self.assert_no_terminal_controls(proc.stdout)

    def test_quickstart_and_up_oserror_stderr_is_sanitized(self) -> None:
        malicious_error = "bind failed\x1b]0;pwn\x07\x9b31m"
        env = self._clean_env()
        # quickstart OSError 路径
        qs_out = io.StringIO()
        qs_err = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), mock.patch(
            "clearlink.web.make_server", side_effect=OSError(malicious_error)
        ), redirect_stdout(qs_out), redirect_stderr(qs_err):
            qs_code = cli.main(
                ["quickstart", "--home", str(self.tmpdir / "qs-err-home"), "--once"]
            )
        self.assertEqual(qs_code, 1)
        self.assertIn("quickstart 启动失败", qs_err.getvalue())
        self.assert_no_terminal_controls(qs_err.getvalue())

        # up OSError 路径
        up_out = io.StringIO()
        up_err = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), mock.patch(
            "clearlink.gateway.make_gateway_server",
            side_effect=OSError(malicious_error),
        ), redirect_stdout(up_out), redirect_stderr(up_err):
            up_code = cli.main(
                [
                    "up",
                    "--project",
                    str(self.project),
                    "--home",
                    str(self.tmpdir / "up-err-home"),
                    "--gateway-port",
                    "0",
                    "--ui-port",
                    "0",
                    "--once",
                ]
            )
        self.assertEqual(up_code, 1)
        self.assertIn("端口绑定失败", up_err.getvalue())
        self.assert_no_terminal_controls(up_err.getvalue())

    # ------------------------------------------------------------ 9. knock --wait 进度与可续跑退出码

    def test_knock_wait_timeout_returns_resume_code_3_and_progress_heartbeat(self) -> None:
        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _send(self, payload: dict) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                if length:
                    self.rfile.read(length)
                if self.path == "/pair/request":
                    self._send(
                        {
                            "request_id": "join_cli_v11_timeout_01",
                            "claim_secret": KNOCK_CLAIM_SECRET,
                            "status": "PENDING",
                            "requester_name": "Timeout Tester",
                            "requested_user_id": "bob",
                            "org": "remote-collab",
                            "purpose": "进度心跳测试",
                            "created_at": "2026-12-29T00:00:00Z",
                            "expires_at": "2026-12-30T00:00:00Z",
                        }
                    )
                    return
                if self.path == "/pair/status":
                    self._send(
                        {
                            "request_id": "join_cli_v11_timeout_01",
                            "status": "PENDING",
                            "requester_name": "Timeout Tester",
                            "org": "remote-collab",
                            "purpose": "进度心跳测试",
                            "created_at": "2026-12-29T00:00:00Z",
                            "expires_at": "2026-12-30T00:00:00Z",
                        }
                    )
                    return
                self.send_error(404)

        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = int(server.server_address[1])
            knock_home = self.tmpdir / "knock-home"
            proc = self.run_cli(
                "knock",
                f"http://127.0.0.1:{port}",
                "--name",
                "Timeout Tester",
                "--purpose",
                "进度心跳测试",
                "--wait",
                "--poll-interval",
                "0.02",
                "--timeout",
                "0.12",
                "--home",
                str(knock_home),
                "--json",
                timeout=30,
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

        self.assertEqual(proc.returncode, 3, msg=proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertIs(payload["timed_out"], True)
        self.assertIn("knock-claim", payload["next_command"])
        self.assertIn("已等待", proc.stderr)
        self.assertIn("申请编号 join_cli_v11_timeout_01", proc.stderr)
        self.assertNotIn(KNOCK_CLAIM_SECRET, proc.stdout + proc.stderr)
        pending = (
            knock_home
            / "remote-profiles"
            / ".knock-join_cli_v11_timeout_01.json"
        )
        self.assertTrue(pending.is_file())


    # ------------------------------------------------------------ T51-4 CLI/Web 运维回归

    def test_init_relative_home_resolves_against_cwd_without_double_nesting(self) -> None:
        work = self.tmpdir / "workspace"
        project_dir = work / "sub" / "proj"
        expected_home = (work / "sub" / "home").resolve()
        project_dir.mkdir(parents=True)
        proc = self.run_cli(
            "init",
            "--project",
            "sub/proj",
            "--home",
            "sub/home",
            "--owner",
            "alice",
            "--demo",
            cwd=work,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        runtime_path = project_dir / ".clearlink" / "runtime.json"
        self.assertTrue(runtime_path.is_file())
        runtime = json.loads(runtime_path.read_text(encoding="utf-8"))
        stored_home = Path(runtime["home"])
        self.assertTrue(stored_home.is_absolute())
        self.assertEqual(stored_home.resolve(), expected_home)
        doubled = (project_dir / "sub" / "home").resolve()
        self.assertNotEqual(stored_home.resolve(), doubled)
        self.assertNotIn(str(doubled), runtime["home"])
        # 绝对 home 输出清晰可见
        self.assertIn(str(expected_home), proc.stdout)
        # 在 sub/proj 目录内解析生效 home 应与之完全一致（stats 读取 runtime.json）
        stats = self.run_cli("stats", "--json", cwd=project_dir)
        self.assertEqual(stats.returncode, 0, msg=stats.stdout + stats.stderr)
        payload = json.loads(stats.stdout)
        self.assertEqual(
            Path(payload["db_path"]).resolve(),
            (expected_home / "clearlink.db").resolve(),
        )

    def test_init_without_home_defaults_to_project_var_lab_absolute(self) -> None:
        work = self.tmpdir / "default-home-work"
        project_dir = work / "proj"
        project_dir.mkdir(parents=True)
        proc = self.run_cli("init", "--project", "proj", cwd=work)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        runtime = json.loads(
            (project_dir / ".clearlink" / "runtime.json").read_text(encoding="utf-8")
        )
        expected = (project_dir / "var" / "lab").resolve()
        self.assertTrue(Path(runtime["home"]).is_absolute())
        self.assertEqual(Path(runtime["home"]).resolve(), expected)
        self.assertIn(str(expected), proc.stdout)

    def test_scan_json_out_utf8_no_bom_atomic_and_rejects_symlink(self) -> None:
        scan_root = self.tmpdir / "scan-json-out-proj"
        scan_root.mkdir()
        (scan_root / "README.md").write_text("# 公开说明\n", encoding="utf-8")
        (scan_root / ".env").write_text(f"API_KEY={SCAN_SECRET_KEY}\n", encoding="utf-8")
        out_path = self.tmpdir / "json-out" / "summary.json"
        proc = self.run_cli(
            "scan", str(scan_root), "--json-out", str(out_path)
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertTrue(out_path.is_file())
        raw = out_path.read_bytes()
        self.assertFalse(raw.startswith(b"\xff\xfe"), "不得为 UTF-16LE BOM")
        self.assertFalse(raw.startswith(b"\xfe\xff"), "不得为 UTF-16BE BOM")
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "不得为 UTF-8 BOM")
        decoded = raw.decode("utf-8")
        summary = json.loads(decoded)
        self.assertEqual(summary["counts"]["total"], 2)
        self.assertGreaterEqual(summary["counts"]["RED"], 1)
        self.assert_no_scan_secrets(decoded)
        self.assertIn(str(out_path), proc.stdout)

        # --json 与 --json-out 同时使用时：stdout 仍输出 JSON，文件内容一致
        combo = self.run_cli(
            "scan", str(scan_root), "--json", "--json-out", str(out_path)
        )
        self.assertEqual(combo.returncode, 0, msg=combo.stdout + combo.stderr)
        combo_payload = json.loads(combo.stdout)
        combo_file_payload = json.loads(out_path.read_text(encoding="utf-8"))
        # 同一次调用的 stdout 与 --json-out 文件必须完全一致
        self.assertEqual(combo_payload, combo_file_payload)
        # 与前次 summary 对比时忽略跨秒可能变化的 generated_at，避免偶发抖动
        combo_stable = {k: v for k, v in combo_payload.items() if k != "generated_at"}
        summary_stable = {k: v for k, v in summary.items() if k != "generated_at"}
        self.assertEqual(combo_stable, summary_stable)

        # 拒绝符号链接目标：不跟随、不篡改链接指向的目标文件
        victim = self.tmpdir / "victim.json"
        victim.write_text("original-content", encoding="utf-8")
        link = self.tmpdir / "summary-link.json"
        self._symlink_or_skip(link, victim)
        rejected = self.run_cli("scan", str(scan_root), "--json-out", str(link))
        self.assertNotEqual(rejected.returncode, 0)
        self.assertEqual(victim.read_text(encoding="utf-8"), "original-content")
        self.assertIn("符号链接", rejected.stderr)

        # 拒绝中间祖先目录为符号链接：base/linkdir/sub/out.json 不得穿过 linkdir 写入外部目录
        real_dir = self.tmpdir / "scan-outside-real"
        real_dir.mkdir()
        base_dir = self.tmpdir / "scan-outside-base"
        base_dir.mkdir()
        link_dir = base_dir / "linkdir"
        self._symlink_or_skip(link_dir, real_dir, target_is_directory=True)
        ancestor_out = base_dir / "linkdir" / "sub" / "out.json"
        rejected_ancestor = self.run_cli(
            "scan", str(scan_root), "--json-out", str(ancestor_out)
        )
        self.assertNotEqual(rejected_ancestor.returncode, 0)
        self.assertIn("符号链接", rejected_ancestor.stderr)
        self.assertFalse((real_dir / "sub").exists())
        self.assertEqual(list(real_dir.iterdir()), [])

    def test_serve_gateway_cli_parser_and_trusted_proxy_passthrough(self) -> None:
        parser = cli._build_parser()
        parsed = parser.parse_args(
            [
                "serve-gateway",
                "--trust-proxy-cidrs",
                "127.0.0.1/32,10.0.0.0/8",
                "--trust-proxy-header",
                "cf-connecting-ip",
            ]
        )
        self.assertEqual(parsed.trust_proxy_cidrs, "127.0.0.1/32,10.0.0.0/8")
        self.assertEqual(parsed.trust_proxy_header, "cf-connecting-ip")

        from clearlink import gateway

        fake_server = mock.MagicMock()
        fake_server.server_address = ("127.0.0.1", 8790)
        fake_server.tls_enabled = False
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(
            gateway, "make_gateway_server", return_value=fake_server
        ) as make_mock, redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(
                [
                    "serve-gateway",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "8790",
                    "--home",
                    str(self.home),
                    "--trust-proxy-cidrs",
                    "127.0.0.1/32",
                    "--trust-proxy-header",
                    "x-real-ip",
                ]
            )
        self.assertEqual(rc, 0, msg=out.getvalue() + err.getvalue())
        kwargs = make_mock.call_args.kwargs
        self.assertEqual(kwargs.get("trusted_proxies"), "127.0.0.1/32")
        self.assertEqual(kwargs.get("trusted_proxy_header"), "x-real-ip")
        self.assertIn("远程 MCP 网关已启动", out.getvalue())

    def test_serve_gateway_rejects_invalid_trust_proxy_options_and_never_falls_back(self) -> None:
        from clearlink import gateway

        cases = (
            (["--trust-proxy-cidrs", "not-a-cidr"], "not-a-cidr"),
            (["--trust-proxy-cidrs", ""], "--trust-proxy-cidrs"),
            (["--trust-proxy-cidrs", " , "], "--trust-proxy-cidrs"),
            (["--trust-proxy-cidrs", "127.0.0.1/32,bad-item"], "bad-item"),
            (["--trust-proxy-header", "bogus-header"], "bogus-header"),
        )
        for extra_args, expected_hint in cases:
            out = io.StringIO()
            err = io.StringIO()
            with mock.patch.dict(
                os.environ, {"CLEARLINK_TRUSTED_PROXIES": "0.0.0.0/0"}, clear=False
            ), mock.patch.object(gateway, "make_gateway_server") as make_mock, redirect_stdout(
                out
            ), redirect_stderr(err):
                rc = cli.main(
                    [
                        "serve-gateway",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        "0",
                        "--home",
                        str(self.home),
                        *extra_args,
                    ]
                )
            self.assertNotEqual(rc, 0, msg=f"{extra_args}: {out.getvalue()} {err.getvalue()}")
            self.assertIn("VALIDATION_ERROR", err.getvalue())
            self.assertIn(expected_hint, err.getvalue())
            self.assertNotIn("Traceback", err.getvalue())
            self.assertNotIn("启动前网络提示", out.getvalue())
            make_mock.assert_not_called()

        # 子进程级验证：即使环境变量允许 0.0.0.0/0，显式空 --trust-proxy-cidrs 也必须非 0 退出
        old_env = self.env.get("CLEARLINK_TRUSTED_PROXIES")
        self.env["CLEARLINK_TRUSTED_PROXIES"] = "0.0.0.0/0"
        try:
            proc = self.run_cli(
                "serve-gateway",
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--home",
                str(self.home),
                "--trust-proxy-cidrs",
                "",
                timeout=30,
            )
        finally:
            if old_env is None:
                self.env.pop("CLEARLINK_TRUSTED_PROXIES", None)
            else:
                self.env["CLEARLINK_TRUSTED_PROXIES"] = old_env
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("VALIDATION_ERROR", proc.stderr)
        self.assertIn("--trust-proxy-cidrs", proc.stderr)
        self.assertNotIn("已启动", proc.stdout)
        self.assertNotIn("Traceback", proc.stderr)

    def test_serve_ui_cli_parses_and_passes_public_url(self) -> None:
        parser = cli._build_parser()
        parsed = parser.parse_args(
            [
                "serve-ui",
                "--public-url",
                "https://demo.trycloudflare.com",
                "--home",
                str(self.home),
            ]
        )
        self.assertEqual(parsed.public_url, "https://demo.trycloudflare.com")

        out = io.StringIO()
        err = io.StringIO()
        with mock.patch("clearlink.web.run_server", return_value=0) as run_mock, redirect_stdout(
            out
        ), redirect_stderr(err):
            rc = cli.main(
                [
                    "serve-ui",
                    "--home",
                    str(self.home),
                    "--public-url",
                    "https://demo.trycloudflare.com",
                ]
            )
        self.assertEqual(rc, 0, msg=out.getvalue() + err.getvalue())
        call_kwargs = run_mock.call_args.kwargs
        self.assertEqual(call_kwargs.get("public_url"), "https://demo.trycloudflare.com")

        # CLI 启动时对非法 --public-url 给出清晰报错并退出非 0（不打印 Traceback）
        bad = self.run_cli(
            "serve-ui",
            "--home",
            str(self.home),
            "--port",
            "0",
            "--public-url",
            "javascript:alert(1)",
            timeout=30,
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("VALIDATION_ERROR", bad.stderr)
        self.assertIn("public_url", bad.stderr)
        self.assertNotIn("Traceback", bad.stderr)

    def test_connect_help_lists_client_default_paths_and_unchanged_written_false(self) -> None:
        proc = self.run_cli("connect", "--help")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        out = proc.stdout
        for token in (
            "opencode",
            "workbuddy",
            "claude",
            "cursor",
            ".workbuddy/mcp.json",
            "opencode.json",
            ".mcp.json",
            ".cursor/mcp.json",
            "--profile",
            "--local-user",
        ):
            self.assertIn(token, out)

        fake_result = {
            "client": "opencode",
            "action": "unchanged",
            "path": str(self.project / "opencode.json"),
            "status": "配置已是最新",
            "written": False,
            "dry_run": False,
            "backup_path": None,
            "merged_config": {"mcp": {"clearlink": {"type": "local", "command": ["python"]}}},
        }
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch(
            "clearlink.connect.connect_mcp_client", return_value=fake_result
        ), redirect_stdout(stdout), redirect_stderr(stderr):
            rc = cli.main(
                [
                    "connect",
                    "opencode",
                    "--project",
                    str(self.project),
                    "--home",
                    str(self.home),
                    "--dry-run",
                ]
            )
        self.assertEqual(rc, 0, msg=stdout.getvalue() + stderr.getvalue())
        self.assertIn("是否写入磁盘：否（配置已是最新）", stdout.getvalue())
        self.assertNotIn("是否写入磁盘：是", stdout.getvalue())

    # ------------------------------------------------------------ T52-1 up 隧道与状态文件

    def test_up_tunnel_cloudflare_missing_binary_guides_install_and_releases_ports(self) -> None:
        import socket

        gw_port = _free_port()
        ui_port = _free_port()
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(
            cli, "_find_cloudflared_binary", return_value=None
        ), mock.patch.object(cli.subprocess, "Popen") as popen_mock, redirect_stdout(
            out
        ), redirect_stderr(err):
            rc = cli.main(
                [
                    "up",
                    "--project",
                    str(self.project),
                    "--home",
                    str(self.home),
                    "--gateway-port",
                    str(gw_port),
                    "--ui-port",
                    str(ui_port),
                    "--once",
                    "--tunnel",
                    "cloudflare",
                ]
            )
        combined = out.getvalue() + err.getvalue()
        self.assertNotEqual(rc, 0)
        self.assertIn("winget install Cloudflare.cloudflared", combined)
        self.assertIn("brew install cloudflared", combined)
        self.assertIn("cloudflared-linux-amd64", combined)
        self.assertNotIn("Traceback", combined)
        popen_mock.assert_not_called()
        # 已绑定的网关/审批台端口必须被释放
        for port in (gw_port, ui_port):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("127.0.0.1", port))
            finally:
                sock.close()

    def test_up_tunnel_cloudflare_once_injects_public_url_state_file_and_cleans_child(self) -> None:
        from clearlink import gateway, web

        tunnel_url = "https://mock-demo-tunnel.trycloudflare.com"
        trailing_lines = [f"2026-12-29T00:00:{idx:02d}Z INF leftover output line {idx}" for idx in range(200)]
        fake_proc = _FakeTunnelProcess(
            [
                "2026-12-29T00:00:00Z INF Thank you for trying Cloudflare Tunnel.",
                f"2026-12-29T00:00:01Z INF |  {tunnel_url}  |",
                *trailing_lines,
            ]
        )
        state_path = self.tmpdir / "state-out" / "up-state.json"
        captured: dict = {}
        original_make_server = web.make_server

        def _capture_make_server(*args, **kwargs):
            server = original_make_server(*args, **kwargs)
            captured["ui_server"] = server
            return server

        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(
            cli, "_find_cloudflared_binary", return_value="C:/fake/cloudflared.exe"
        ), mock.patch.object(
            cli.subprocess, "Popen", return_value=fake_proc
        ) as popen_mock, mock.patch.object(
            gateway, "make_gateway_server", wraps=gateway.make_gateway_server
        ) as gw_mock, mock.patch.object(
            web, "make_server", side_effect=_capture_make_server
        ), redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(
                [
                    "up",
                    "--project",
                    str(self.project),
                    "--home",
                    str(self.home),
                    "--gateway-port",
                    "0",
                    "--ui-port",
                    "0",
                    "--once",
                    "--tunnel",
                    "cloudflare",
                    "--tunnel-timeout",
                    "5",
                    "--state-file",
                    str(state_path),
                ]
            )
        combined = out.getvalue() + err.getvalue()
        self.assertEqual(rc, 0, msg=combined)
        self.assertIn(f"公网门户地址：{tunnel_url}/portal", out.getvalue())
        self.assertIn(tunnel_url, out.getvalue())
        # gateway 自动采用仅信任本机 cloudflared 的默认反代配置
        gw_kwargs = gw_mock.call_args.kwargs
        self.assertEqual(gw_kwargs.get("trusted_proxies"), "127.0.0.1/32")
        self.assertEqual(gw_kwargs.get("trusted_proxy_header"), "cf-connecting-ip")
        # 公网地址已注入 ui_server.public_url（/remote 页面预填与二维码）
        self.assertEqual(captured["ui_server"].public_url, tunnel_url)
        # Popen 参数零 shell 注入
        popen_args, popen_kwargs = popen_mock.call_args
        self.assertEqual(len(popen_args[0]), 5)
        self.assertEqual(popen_args[0][0], "C:/fake/cloudflared.exe")
        self.assertEqual(popen_args[0][1], "tunnel")
        self.assertEqual(popen_args[0][2], "--url")
        self.assertTrue(popen_args[0][3].startswith("http://127.0.0.1:"))
        self.assertEqual(popen_args[0][4], "--no-autoupdate")
        self.assertIs(popen_kwargs.get("shell"), False)
        # 拿到 URL 后后台 daemon 线程继续排空剩余输出，避免管道阻塞
        total_lines = len(fake_proc.stdout._lines) + fake_proc.stdout.count
        for _ in range(100):
            if fake_proc.stdout.count >= total_lines:
                break
            time.sleep(0.01)
        self.assertEqual(fake_proc.stdout.count, total_lines)
        # 退出后子进程已被终止回收
        self.assertTrue(fake_proc.terminated)
        self.assertIsNotNone(fake_proc.poll())
        # 状态文件：UTF-8 无 BOM、原子写入、字段完整且绝不含任何 Token/凭据
        self.assertTrue(state_path.is_file())
        raw_bytes = state_path.read_bytes()
        self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"))
        raw_text = raw_bytes.decode("utf-8")
        self.assertNotIn("token", raw_text.lower())
        self.assertNotIn("cltok_", raw_text)
        payload = json.loads(raw_text)
        expected_keys = {
            "status",
            "owner",
            "home",
            "project_root",
            "gateway_port",
            "ui_port",
            "local_gateway_url",
            "public_url",
            "portal_url",
            "tunnel_mode",
            "tunnel_active",
            "pid",
            "started_at",
        }
        self.assertEqual(set(payload), expected_keys)
        self.assertEqual(payload["owner"], "alice")
        self.assertEqual(payload["public_url"], tunnel_url)
        self.assertEqual(payload["portal_url"], f"{tunnel_url}/portal")
        self.assertEqual(payload["tunnel_mode"], "cloudflare")
        self.assertIs(payload["tunnel_active"], True)
        self.assertEqual(payload["pid"], os.getpid())
        self.assertEqual(payload["status"], "once")
        self.assertTrue(payload["local_gateway_url"].startswith("http://127.0.0.1:"))
        self.assertTrue(str(payload["started_at"]).endswith("Z"))

    def test_up_tunnel_cloudflare_respects_explicit_trust_proxy_overrides(self) -> None:
        from clearlink import gateway

        tunnel_url = "https://explicit-trust-tunnel.trycloudflare.com"
        fake_proc = _FakeTunnelProcess([])
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(
            cli, "_find_cloudflared_binary", return_value="C:/fake/cloudflared.exe"
        ), mock.patch.object(
            cli, "_start_cloudflared_tunnel", return_value=(fake_proc, tunnel_url)
        ) as start_mock, mock.patch.object(
            gateway, "make_gateway_server", wraps=gateway.make_gateway_server
        ) as gw_mock, redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(
                [
                    "up",
                    "--project",
                    str(self.project),
                    "--home",
                    str(self.home),
                    "--gateway-port",
                    "0",
                    "--ui-port",
                    "0",
                    "--once",
                    "--tunnel",
                    "cloudflare",
                    "--trust-proxy-cidrs",
                    "10.0.0.0/8",
                    "--trust-proxy-header",
                    "x-real-ip",
                ]
            )
        self.assertEqual(rc, 0, msg=out.getvalue() + err.getvalue())
        self.assertEqual(start_mock.call_args.args[0], "C:/fake/cloudflared.exe")
        gw_kwargs = gw_mock.call_args.kwargs
        self.assertEqual(gw_kwargs.get("trusted_proxies"), "10.0.0.0/8")
        self.assertEqual(gw_kwargs.get("trusted_proxy_header"), "x-real-ip")
        self.assertTrue(fake_proc.terminated)

    def test_up_tunnel_auto_degrades_safely_when_cloudflared_missing(self) -> None:
        state_path = self.tmpdir / "auto-state.json"
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(
            cli, "_find_cloudflared_binary", return_value=None
        ), mock.patch.object(cli.subprocess, "Popen") as popen_mock, redirect_stdout(
            out
        ), redirect_stderr(err):
            rc = cli.main(
                [
                    "up",
                    "--project",
                    str(self.project),
                    "--home",
                    str(self.home),
                    "--gateway-port",
                    "0",
                    "--ui-port",
                    "0",
                    "--once",
                    "--tunnel",
                    "auto",
                    "--state-file",
                    str(state_path),
                ]
            )
        combined = out.getvalue() + err.getvalue()
        self.assertEqual(rc, 0, msg=combined)
        self.assertIn("降级", out.getvalue())
        self.assertIn("cloudflared", out.getvalue())
        popen_mock.assert_not_called()
        payload = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertEqual(payload["tunnel_mode"], "auto")
        self.assertIs(payload["tunnel_active"], False)
        self.assertEqual(payload["public_url"], "")

    def test_up_state_file_rejects_symlink_target(self) -> None:
        victim = self.tmpdir / "victim-state.json"
        victim.write_text("ORIGINAL-STATE", encoding="utf-8")
        link = self.tmpdir / "up-state-link.json"
        self._symlink_or_skip(link, victim)
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(
            cli, "_find_cloudflared_binary", return_value=None
        ), redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(
                [
                    "up",
                    "--project",
                    str(self.project),
                    "--home",
                    str(self.home),
                    "--gateway-port",
                    "0",
                    "--ui-port",
                    "0",
                    "--once",
                    "--state-file",
                    str(link),
                ]
            )
        self.assertNotEqual(rc, 0)
        self.assertIn("符号链接", err.getvalue())
        self.assertEqual(victim.read_text(encoding="utf-8"), "ORIGINAL-STATE")

    def test_up_rejects_invalid_tunnel_timeout_and_trust_proxy_options(self) -> None:
        from clearlink import gateway

        with mock.patch.object(cli, "_find_cloudflared_binary", return_value=None):
            for bad_timeout in ("2", "181", "0", "-1"):
                out = io.StringIO()
                err = io.StringIO()
                with mock.patch.object(
                    gateway, "make_gateway_server"
                ) as make_mock, redirect_stdout(out), redirect_stderr(err):
                    rc = cli.main(
                        [
                            "up",
                            "--project",
                            str(self.project),
                            "--home",
                            str(self.home),
                            "--gateway-port",
                            "0",
                            "--ui-port",
                            "0",
                            "--once",
                            "--tunnel-timeout",
                            bad_timeout,
                        ]
                    )
                self.assertNotEqual(rc, 0, msg=f"timeout={bad_timeout}")
                self.assertIn("--tunnel-timeout", err.getvalue())
                self.assertIn("VALIDATION_ERROR", err.getvalue())
                make_mock.assert_not_called()

            bad_proxy_cases = (
                (["--trust-proxy-cidrs", "not-a-cidr"], "not-a-cidr"),
                (["--trust-proxy-cidrs", ""], "--trust-proxy-cidrs"),
                (["--trust-proxy-cidrs", "127.0.0.1/32,bad-item"], "bad-item"),
                (["--trust-proxy-header", "bogus-header"], "bogus-header"),
            )
            for extra_args, expected_hint in bad_proxy_cases:
                out = io.StringIO()
                err = io.StringIO()
                with mock.patch.object(
                    gateway, "make_gateway_server"
                ) as make_mock, redirect_stdout(out), redirect_stderr(err):
                    rc = cli.main(
                        [
                            "up",
                            "--project",
                            str(self.project),
                            "--home",
                            str(self.home),
                            "--gateway-port",
                            "0",
                            "--ui-port",
                            "0",
                            "--once",
                            *extra_args,
                        ]
                    )
                self.assertNotEqual(rc, 0, msg=f"{extra_args}")
                self.assertIn("VALIDATION_ERROR", err.getvalue())
                self.assertIn(expected_hint, err.getvalue())
                self.assertNotIn("Traceback", err.getvalue())
                make_mock.assert_not_called()

        # 非整数超时由 argparse 拒绝（子进程级验证非 0 退出）
        non_int = self.run_cli(
            "up",
            "--project",
            str(self.project),
            "--home",
            str(self.home),
            "--once",
            "--tunnel-timeout",
            "abc",
        )
        self.assertNotEqual(non_int.returncode, 0)
        self.assertIn("--tunnel-timeout", non_int.stderr)
        self.assertNotIn("Traceback", non_int.stderr)

    def test_find_cloudflared_binary_prefers_path_and_checks_local_bin(self) -> None:
        with mock.patch.object(cli.shutil, "which", return_value="/usr/bin/cloudflared"):
            self.assertEqual(
                cli._find_cloudflared_binary(self.project), "/usr/bin/cloudflared"
            )

        name = "cloudflared.exe" if os.name == "nt" else "cloudflared"
        bin_dir = self.project / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        candidate = bin_dir / name
        candidate.write_text("stub", encoding="utf-8")
        if os.name != "nt":
            candidate.chmod(0o755)
        empty_root = self.tmpdir / "empty-root"
        empty_root.mkdir()
        with mock.patch.object(cli.shutil, "which", return_value=None), mock.patch.object(
            cli.config, "PROJECT_ROOT", empty_root
        ), mock.patch.object(cli.Path, "cwd", return_value=empty_root):
            found = cli._find_cloudflared_binary(self.project)
        self.assertEqual(found, str(candidate.resolve()))

        # 目录不是可执行文件，必须拒绝
        candidate.unlink()
        candidate.mkdir()
        with mock.patch.object(cli.shutil, "which", return_value=None), mock.patch.object(
            cli.config, "PROJECT_ROOT", empty_root
        ), mock.patch.object(cli.Path, "cwd", return_value=empty_root):
            self.assertIsNone(cli._find_cloudflared_binary(self.project))

    def test_start_cloudflared_tunnel_error_paths_and_kill_escalation(self) -> None:
        tunnel_url = "https://mock-demo-tunnel.trycloudflare.com"
        proc = _FakeTunnelProcess(
            [f"INF |  {tunnel_url}  |", "trailing line 1", "trailing line 2"]
        )
        with mock.patch.object(cli.subprocess, "Popen", return_value=proc) as popen_mock:
            got_proc, url = cli._start_cloudflared_tunnel("/fake/cloudflared", 8790, 5)
        self.assertIs(got_proc, proc)
        self.assertEqual(url, tunnel_url)
        args, kwargs = popen_mock.call_args
        self.assertEqual(
            args[0],
            [
                "/fake/cloudflared",
                "tunnel",
                "--url",
                "http://127.0.0.1:8790",
                "--no-autoupdate",
            ],
        )
        self.assertIs(kwargs.get("shell"), False)
        self.assertIs(kwargs.get("stderr"), subprocess.STDOUT)
        self.assertIs(kwargs.get("stdout"), subprocess.PIPE)
        self.assertTrue(kwargs.get("text"))

        # 提前退出（无 URL）必须终止子进程并报错
        early_proc = _FakeTunnelProcess(["ERR failed to connect", "bye"])
        with mock.patch.object(cli.subprocess, "Popen", return_value=early_proc):
            with self.assertRaises(ClearLinkError) as ctx:
                cli._start_cloudflared_tunnel("/fake/cloudflared", 8790, 5)
        self.assertIn("提前退出", str(ctx.exception))
        self.assertTrue(early_proc.terminated)

        # 超时且 terminate 无效时升级 kill
        stubborn = _StubbornTunnelProcess()
        try:
            with mock.patch.object(cli.subprocess, "Popen", return_value=stubborn):
                with self.assertRaises(ClearLinkError) as timeout_ctx:
                    cli._start_cloudflared_tunnel("/fake/cloudflared", 8790, 0.2)
            self.assertIn("超时", str(timeout_ctx.exception))
            self.assertTrue(stubborn.terminated)
            self.assertTrue(stubborn.killed)
        finally:
            stubborn.stdout.stop.set()

    def test_start_cloudflared_tunnel_cleans_up_on_keyboard_interrupt(self) -> None:
        stubborn = _StubbornTunnelProcess()
        try:
            with mock.patch.object(
                cli.subprocess, "Popen", return_value=stubborn
            ), mock.patch.object(
                cli.threading.Event, "wait", side_effect=KeyboardInterrupt
            ):
                with self.assertRaises(KeyboardInterrupt):
                    cli._start_cloudflared_tunnel("/fake/cloudflared", 8790, 30)
            # 等待期间 Ctrl+C：子进程必须被终止（terminate 无效则升级 kill），stdout 管道必须关闭
            self.assertTrue(stubborn.terminated)
            self.assertTrue(stubborn.killed)
            self.assertIsNotNone(stubborn.poll())
            self.assertTrue(stubborn.stdout.closed)
        finally:
            stubborn.stdout.stop.set()


if __name__ == "__main__":
    unittest.main()
