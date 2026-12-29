"""T5-4 connect / doctor 回归测试。

全部使用 tempfile.TemporaryDirectory 隔离，绝不读取或写入用户真实家目录；
覆盖运行配置优先级、4 个客户端 MCP 安全合并、doctor 诊断与 Agent 提示词模板。
"""

from __future__ import annotations

import _bootstrap  # noqa: F401

import json
import os
import socket
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from clearlink import connect, remote_client
from clearlink.connect import (
    ALLOWED_RUNTIME_FIELDS,
    CLIENT_HELP_NOTES,
    SUPPORTED_CLIENTS,
    build_agent_prompt_template,
    connect_mcp_client,
    find_runtime_config,
    format_doctor_report,
    get_client_help,
    load_runtime_config,
    resolve_effective_home,
    run_doctor,
    save_runtime_config,
)
from clearlink.errors import ValidationError
from clearlink.seed import seed_demo
from clearlink.store import Store

SENSITIVE_TOKEN = "cltok_test_connect_secret_0123456789abcdef"


def _tunnel_hints(cloudflared: bool = True, tailscale: bool = True) -> dict:
    return {
        "cloudflared": {
            "available": cloudflared,
            "path": "cloudflared" if cloudflared else None,
            "command": "cloudflared tunnel --url http://127.0.0.1:8790",
        },
        "tailscale": {
            "available": tailscale,
            "path": "tailscale" if tailscale else None,
            "command": "tailscale serve --bg http://127.0.0.1:8790",
        },
    }


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


class ConnectTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_connect_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.home = self.tmpdir / "home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.project = self.tmpdir / "project"
        self.project.mkdir(parents=True, exist_ok=True)

    def _save_test_profile(self, name: str = "bob-remote") -> Path:
        return remote_client.save_profile(
            name,
            {
                "url": "https://gateway.example.com",
                "token": SENSITIVE_TOKEN,
                "user_id": "bob",
                "token_id": "tok_test123",
            },
            home=self.home,
        )

    def _seed_demo_db(self, home: Path) -> Path:
        db_path = home / "clearlink.db"
        store = Store(db_path)
        try:
            seed_demo(store)
        finally:
            store.close()
        return db_path

    # ------------------------------------------------------------ 运行配置

    def test_runtime_config_roundtrip_and_atomic_save(self) -> None:
        payload = {
            "home": str(self.home),
            "owner": "alice",
            "gateway_port": 8790,
            "ui_port": 8787,
            "public_url": "https://gateway.example.com",
            "project_root": str(self.project),
            "tunnel_mode": "cloudflared",
        }
        saved = save_runtime_config(self.project, payload)
        self.assertEqual(saved, self.project / ".clearlink" / "runtime.json")
        self.assertTrue(saved.is_file())
        raw = json.loads(saved.read_text(encoding="utf-8"))
        self.assertEqual(raw["version"], 1)
        for key, value in payload.items():
            self.assertEqual(raw[key], value)
        self.assertTrue(set(raw).issubset(ALLOWED_RUNTIME_FIELDS))

        loaded = load_runtime_config(self.project)
        self.assertEqual(loaded["version"], 1)
        self.assertEqual(loaded["owner"], "alice")
        self.assertEqual(loaded["gateway_port"], 8790)
        self.assertEqual(loaded["tunnel_mode"], "cloudflared")

        # 不存在时返回空字典
        empty = self.tmpdir / "no-config"
        empty.mkdir()
        self.assertEqual(load_runtime_config(empty), {})

    def test_runtime_config_rejects_bad_or_sensitive_data(self) -> None:
        with self.assertRaises(ValidationError):
            save_runtime_config(self.project, {"token": SENSITIVE_TOKEN})
        with self.assertRaises(ValidationError):
            save_runtime_config(self.project, {"secret": "abc"})
        with self.assertRaises(ValidationError):
            save_runtime_config(self.project, {"unknown": "x"})
        with self.assertRaises(ValidationError):
            save_runtime_config(self.project, {"version": 2})
        with self.assertRaises(ValidationError):
            save_runtime_config(self.project, {"gateway_port": 70000})
        with self.assertRaises(ValidationError):
            save_runtime_config(self.project, {"gateway_port": True})
        with self.assertRaises(ValidationError):
            save_runtime_config(self.project, {"owner": f"leaked {SENSITIVE_TOKEN}"})
        # 失败写入不得留下配置文件
        self.assertFalse((self.project / ".clearlink" / "runtime.json").exists())

        # 损坏 JSON 加载必须抛 ValidationError
        target = self.project / ".clearlink" / "runtime.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("{not valid json", encoding="utf-8")
        with self.assertRaises(ValidationError):
            load_runtime_config(self.project)

    def test_runtime_config_search_depth_and_upward_discovery(self) -> None:
        save_runtime_config(self.project, {"home": "data"})
        # 起点向上 4 层可找到
        nested_inside = self.project / "a" / "b" / "c" / "d"
        nested_inside.mkdir(parents=True)
        self.assertEqual(
            find_runtime_config(nested_inside),
            self.project / ".clearlink" / "runtime.json",
        )
        # 另一个根下的深 6 层目录超出“最多向上 5 层”
        far_root = self.tmpdir / "far_root"
        far_start = far_root / "a" / "b" / "c" / "d" / "e" / "f"
        far_start.mkdir(parents=True)
        (far_root / ".clearlink").mkdir()
        (far_root / ".clearlink" / "runtime.json").write_text(
            json.dumps({"version": 1, "home": "unused"}), encoding="utf-8"
        )
        self.assertIsNone(find_runtime_config(far_start))

    def test_resolve_effective_home_priority(self) -> None:
        runtime_home = self.tmpdir / "runtime_home"
        env_home = self.tmpdir / "env_home"
        explicit_home = self.tmpdir / "explicit_home"
        save_runtime_config(
            self.project, {"home": str(runtime_home), "owner": "alice"}
        )

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CLEARLINK_HOME", None)
            # 1) runtime.json
            self.assertEqual(
                resolve_effective_home(start_dir=self.project), runtime_home
            )
            # 2) 环境变量覆盖 runtime.json
            os.environ["CLEARLINK_HOME"] = str(env_home)
            self.assertEqual(
                resolve_effective_home(start_dir=self.project), env_home
            )
            # 3) 显式参数覆盖环境变量与 runtime.json
            self.assertEqual(
                resolve_effective_home(
                    explicit_home=explicit_home, start_dir=self.project
                ),
                explicit_home,
            )

        # 4) 全部缺失时默认 Path("var")
        empty_project = self.tmpdir / "empty_project"
        empty_project.mkdir()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CLEARLINK_HOME", None)
            self.assertEqual(
                resolve_effective_home(start_dir=empty_project), Path("var")
            )

    # ------------------------------------------------------------ MCP 配置合并

    def test_connect_all_clients_profile_mode_preserves_and_backs_up(self) -> None:
        self._save_test_profile()
        self.assertEqual(SUPPORTED_CLIENTS, ("opencode", "workbuddy", "claude", "cursor"))
        for client in SUPPORTED_CLIENTS:
            with self.subTest(client=client):
                case_root = self.tmpdir / f"case_{client}"
                project_dir = case_root / "project"
                project_dir.mkdir(parents=True)
                if client == "opencode":
                    target = project_dir / "opencode.json"
                    original: dict = {
                        "$schema": "https://opencode.ai/config.json",
                        "theme": "dark",
                        "mcp": {
                            "other": {"type": "local", "command": ["echo", "hi"]}
                        },
                    }
                elif client == "workbuddy":
                    target = case_root / "workbuddy" / "mcp.json"
                    target.parent.mkdir(parents=True)
                    original = {
                        "extraTop": True,
                        "mcpServers": {"other": {"command": "other-cmd"}},
                    }
                elif client == "claude":
                    target = project_dir / ".mcp.json"
                    original = {
                        "extraTop": 1,
                        "mcpServers": {"other": {"command": "other-cmd"}},
                    }
                else:
                    target = project_dir / ".cursor" / "mcp.json"
                    target.parent.mkdir(parents=True)
                    original = {
                        "extraTop": {"k": "v"},
                        "mcpServers": {"other": {"command": "other-cmd"}},
                    }
                original_text = json.dumps(original, ensure_ascii=False, indent=2)
                target.write_text(original_text, encoding="utf-8")

                result = connect_mcp_client(
                    client,
                    profile="bob-remote",
                    project_dir=project_dir,
                    target_path=target if client == "workbuddy" else None,
                    home=self.home,
                )
                self.assertTrue(result["written"])
                self.assertFalse(result["dry_run"])
                self.assertEqual(Path(result["path"]), target)
                self.assertIn("merged_config", result)
                self.assertIn("content", result)
                self.assertTrue(result["status"])

                # 自动备份，内容与原文件一致
                backup_path = result["backup_path"]
                self.assertIsNotNone(backup_path)
                backup = Path(str(backup_path))
                self.assertTrue(backup.is_file())
                self.assertRegex(backup.name, r"\.bak\.\d{14}(?:-\d+)?$")
                self.assertEqual(backup.read_text(encoding="utf-8"), original_text)

                content = target.read_text(encoding="utf-8")
                self.assertEqual(content, result["content"])
                self.assertNotIn("cltok_", content)
                self.assertNotIn(SENSITIVE_TOKEN, content)
                merged = json.loads(content)
                section_key = "mcp" if client == "opencode" else "mcpServers"
                section = merged[section_key]
                self.assertIn("other", section)
                self.assertEqual(
                    section["other"],
                    original[section_key]["other"],
                )
                clearlink_entry = section["clearlink"]
                if client == "opencode":
                    command = clearlink_entry["command"]
                    self.assertIn("--profile", command)
                    self.assertIn("bob-remote", command)
                    self.assertEqual(merged["theme"], "dark")
                    self.assertIn("CLEARLINK_HOME", clearlink_entry["environment"])
                    self.assertEqual(
                        clearlink_entry["environment"]["CLEARLINK_HOME"],
                        str(self.home.resolve()),
                    )
                else:
                    args = clearlink_entry["args"]
                    self.assertIn("--profile", args)
                    self.assertIn("bob-remote", args)
                    self.assertEqual(
                        clearlink_entry["env"]["CLEARLINK_HOME"],
                        str(self.home.resolve()),
                    )
                    self.assertEqual(
                        merged["extraTop"], original["extraTop"]
                    )

                # 再次调用保持幂等：不新增 service，其他内容不变
                second = connect_mcp_client(
                    client,
                    profile="bob-remote",
                    project_dir=project_dir,
                    target_path=target if client == "workbuddy" else None,
                    home=self.home,
                )
                self.assertFalse(second["changed"])
                merged_again = json.loads(target.read_text(encoding="utf-8"))
                self.assertEqual(merged_again, merged)
                self.assertEqual(list(merged_again[section_key]).count("clearlink"), 1)

    def test_connect_all_clients_local_user_mode(self) -> None:
        for client in SUPPORTED_CLIENTS:
            with self.subTest(client=client):
                case_root = self.tmpdir / f"local_{client}"
                project_dir = case_root / "project"
                project_dir.mkdir(parents=True)
                target = (
                    case_root / "workbuddy" / "mcp.json"
                    if client == "workbuddy"
                    else None
                )
                result = connect_mcp_client(
                    client,
                    local_user="alice",
                    project_dir=project_dir,
                    target_path=target,
                    home=self.home,
                )
                target_path = Path(result["path"])
                self.assertTrue(target_path.is_file())
                self.assertIsNone(result["backup_path"])
                text = target_path.read_text(encoding="utf-8")
                self.assertNotIn("cltok_", text)
                merged = json.loads(text)
                if client == "opencode":
                    self.assertEqual(
                        merged["$schema"], "https://opencode.ai/config.json"
                    )
                    entry = merged["mcp"]["clearlink"]
                    self.assertEqual(entry["type"], "local")
                    self.assertIn("--user", entry["command"])
                    self.assertIn("alice", entry["command"])
                    self.assertIn("--db", entry["command"])
                    self.assertIn("CLEARLINK_HOME", entry["environment"])
                else:
                    entry = merged["mcpServers"]["clearlink"]
                    self.assertIn("--user", entry["args"])
                    self.assertIn("alice", entry["args"])
                    self.assertIn("--db", entry["args"])
                    self.assertIn("CLEARLINK_HOME", entry["env"])
                    self.assertEqual(
                        entry["env"]["CLEARLINK_HOME"], str(self.home.resolve())
                    )

    def test_connect_dry_run_does_not_touch_disk(self) -> None:
        target = self.project / ".cursor" / "mcp.json"
        result = connect_mcp_client(
            "cursor",
            local_user="bob",
            project_dir=self.project,
            home=self.home,
            dry_run=True,
        )
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["written"])
        self.assertEqual(Path(result["path"]), target)
        self.assertFalse(target.exists())
        self.assertFalse(target.parent.exists(), "dry_run 不应创建任何目录")
        preview = json.loads(result["content"])
        self.assertIn("clearlink", preview["mcpServers"])
        self.assertIsNone(result["backup_path"])

        # 目标已存在时 dry_run 同样不修改、不备份
        target.parent.mkdir(parents=True)
        original = '{"mcpServers": {"other": {"command": "x"}}}\n'
        target.write_text(original, encoding="utf-8")
        result2 = connect_mcp_client(
            "cursor",
            local_user="bob",
            project_dir=self.project,
            home=self.home,
            dry_run=True,
        )
        self.assertEqual(target.read_text(encoding="utf-8"), original)
        self.assertEqual(list(target.parent.glob("*.bak.*")), [])
        self.assertIn("clearlink", json.loads(result2["content"])["mcpServers"])

    def test_connect_rejects_corrupt_json_without_overwrite(self) -> None:
        target = self.project / "opencode.json"
        corrupt = "{broken json !!!"
        target.write_text(corrupt, encoding="utf-8")
        with self.assertRaises(ValidationError):
            connect_mcp_client(
                "opencode",
                local_user="alice",
                project_dir=self.project,
                home=self.home,
            )
        self.assertEqual(target.read_text(encoding="utf-8"), corrupt)
        self.assertEqual(list(self.project.glob("*.bak.*")), [])

        # 非对象 JSON 与非法 section 结构同样拒绝覆盖
        target.write_text("[1, 2, 3]", encoding="utf-8")
        with self.assertRaises(ValidationError):
            connect_mcp_client(
                "opencode",
                local_user="alice",
                project_dir=self.project,
                home=self.home,
            )
        target.write_text('{"mcp": "not-an-object"}', encoding="utf-8")
        with self.assertRaises(ValidationError):
            connect_mcp_client(
                "opencode",
                local_user="alice",
                project_dir=self.project,
                home=self.home,
            )

    def test_connect_unchanged_skips_backup_and_rewrite(self) -> None:
        project_dir = self.tmpdir / "idempotent_project"
        project_dir.mkdir(parents=True)
        target = project_dir / "opencode.json"

        # 1) 首次 created：不生成 .bak
        first = connect_mcp_client(
            "opencode",
            local_user="alice",
            project_dir=project_dir,
            home=self.home,
        )
        self.assertEqual(first["action"], "created")
        self.assertTrue(first["written"])
        self.assertIsNone(first["backup_path"])
        self.assertEqual(list(project_dir.glob("opencode.json.bak.*")), [])

        # 2) 加入其他服务后切换绑定用户再合并：updated 必须先生成 1 个 .bak 再写盘
        data = json.loads(target.read_text(encoding="utf-8"))
        data["mcp"]["other"] = {"type": "local", "command": ["echo", "hi"]}
        before_update = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
        target.write_text(before_update, encoding="utf-8")
        second = connect_mcp_client(
            "opencode",
            local_user="bob",
            project_dir=project_dir,
            home=self.home,
        )
        self.assertEqual(second["action"], "updated")
        self.assertTrue(second["written"])
        self.assertIsNotNone(second["backup_path"])
        self.assertEqual(second["merged_config"]["mcp"]["other"], data["mcp"]["other"])
        self.assertIn("bob", second["merged_config"]["mcp"]["clearlink"]["command"])
        backups = sorted(project_dir.glob("opencode.json.bak.*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(encoding="utf-8"), before_update)

        # 3) 第三次完全相同参数：unchanged 不写盘、不建新备份
        content_before_third = target.read_text(encoding="utf-8")
        third = connect_mcp_client(
            "opencode",
            local_user="bob",
            project_dir=project_dir,
            home=self.home,
        )
        self.assertEqual(third["action"], "unchanged")
        self.assertFalse(third["written"])
        self.assertIsNone(third["backup_path"])
        self.assertFalse(third["changed"])
        self.assertEqual(len(list(project_dir.glob("opencode.json.bak.*"))), 1)
        self.assertEqual(target.read_text(encoding="utf-8"), content_before_third)

        # dry_run 在 unchanged 状态下仍只预览、不写盘、不建备份
        preview = connect_mcp_client(
            "opencode",
            local_user="alice",
            project_dir=project_dir,
            home=self.home,
            dry_run=True,
        )
        self.assertEqual(preview["action"], "preview")
        self.assertFalse(preview["written"])
        self.assertIsNone(preview["backup_path"])
        self.assertEqual(len(list(project_dir.glob("opencode.json.bak.*"))), 1)

    def test_connect_argument_validation(self) -> None:
        with self.assertRaises(ValidationError):
            connect_mcp_client("unknown", local_user="alice", project_dir=self.project, home=self.home)
        with self.assertRaises(ValidationError):
            connect_mcp_client("claude", project_dir=self.project, home=self.home)
        with self.assertRaises(ValidationError):
            connect_mcp_client(
                "claude",
                profile="bob-remote",
                local_user="alice",
                project_dir=self.project,
                home=self.home,
            )
        with self.assertRaises(ValidationError):
            connect_mcp_client(
                "claude",
                profile="../escape",
                project_dir=self.project,
                home=self.home,
            )

    # ------------------------------------------------------------ Doctor 诊断

    def _doctor(
        self,
        home: Path,
        *,
        project_dir: Path,
        profile: str | None = None,
        db_path: Path | None = None,
        gateway_port: int | None = None,
        ui_port: int | None = None,
        tunnel: dict | None = None,
    ) -> dict:
        tunnel_value = tunnel if tunnel is not None else _tunnel_hints(True, True)
        with mock.patch.object(
            remote_client,
            "detect_network_hints",
            return_value=tunnel_value,
        ):
            return run_doctor(
                home=home,
                db_path=db_path,
                profile=profile,
                gateway_port=gateway_port or _free_port(),
                ui_port=ui_port or _free_port(),
                project_dir=project_dir,
            )

    @staticmethod
    def _checks_by_name(report: dict) -> dict:
        return {item["name"]: item for item in report["checks"]}

    def _assert_check_shape(self, check: dict) -> None:
        self.assertEqual(
            set(check), {"name", "ok", "level", "detail", "fix"}
        )
        self.assertIn(check["level"], ("ok", "warn", "error"))
        self.assertIsInstance(check["ok"], bool)
        self.assertIsInstance(check["detail"], str)
        self.assertIsInstance(check["fix"], str)

    def test_doctor_empty_directory(self) -> None:
        empty_home = self.tmpdir / "empty_home"
        empty_home.mkdir()
        empty_project = self.tmpdir / "empty_project"
        empty_project.mkdir()
        report = self._doctor(empty_home, project_dir=empty_project)
        self.assertIn("checks", report)
        self.assertFalse(report["ok"])
        names = [item["name"] for item in report["checks"]]
        self.assertEqual(
            names,
            [
                "python_version",
                "runtime_config",
                "database_and_audit",
                "ports",
                "tunnel_tools",
                "remote_profiles",
                "mcp_configs",
            ],
        )
        for check in report["checks"]:
            self._assert_check_shape(check)
        by_name = self._checks_by_name(report)
        self.assertTrue(by_name["python_version"]["ok"])
        self.assertEqual(by_name["runtime_config"]["level"], "warn")
        self.assertEqual(by_name["database_and_audit"]["level"], "error")
        self.assertTrue(by_name["database_and_audit"]["fix"])
        self.assertEqual(by_name["remote_profiles"]["level"], "warn")
        self.assertEqual(by_name["mcp_configs"]["level"], "warn")
        # 空目录不应被诊断逻辑意外创建数据库
        self.assertFalse((empty_home / "clearlink.db").exists())

        text = format_doctor_report(report)
        self.assertIn("✓", text)
        self.assertIn("!", text)
        self.assertIn("✗", text)
        self.assertIn("汇总", text)
        self.assertNotIn("cltok_", text)

    def test_doctor_initialized_demo_all_ok(self) -> None:
        self._seed_demo_db(self.home)
        save_runtime_config(
            self.project,
            {"home": str(self.home), "owner": "alice", "gateway_port": 8790},
        )
        self._save_test_profile("bob-remote")
        connect_mcp_client(
            "opencode",
            local_user="alice",
            project_dir=self.project,
            home=self.home,
        )
        report = self._doctor(
            self.home,
            project_dir=self.project,
            profile="bob-remote",
        )
        self.assertTrue(report["ok"])
        self.assertTrue(report["all_ok"], msg=json.dumps(report, ensure_ascii=False))
        by_name = self._checks_by_name(report)
        for name, check in by_name.items():
            self.assertTrue(check["ok"], msg=f"{name}: {check}")
        db_check = by_name["database_and_audit"]
        self.assertIn("审计链", db_check["detail"])
        self.assertIn("用户 3 个", db_check["detail"])
        self.assertIn("资源 5 个", db_check["detail"])
        self.assertEqual(by_name["runtime_config"]["level"], "ok")
        self.assertEqual(by_name["remote_profiles"]["level"], "ok")
        self.assertEqual(by_name["mcp_configs"]["level"], "ok")
        self.assertIn("opencode", by_name["mcp_configs"]["detail"])

        text = format_doctor_report(report)
        self.assertIn("[✓]", text)
        self.assertNotIn("[✗]", text)
        self.assertNotIn(SENSITIVE_TOKEN, text)
        self.assertNotIn("cltok_", text)
        # 报告对象本身也不应携带明文 Token
        self.assertNotIn(SENSITIVE_TOKEN, json.dumps(report, ensure_ascii=False))

    def test_doctor_detects_audit_tampering(self) -> None:
        db_path = self._seed_demo_db(self.home)
        store = Store(db_path)
        try:
            before = store.verify_audit_chain()
            self.assertTrue(before["valid"])
        finally:
            store.close()

        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                "UPDATE audit_events SET detail = ? WHERE seq = 1",
                ('{"tampered": true}',),
            )
            conn.commit()
        finally:
            conn.close()

        report = self._doctor(self.home, project_dir=self.project)
        db_check = self._checks_by_name(report)["database_and_audit"]
        self.assertFalse(db_check["ok"])
        self.assertEqual(db_check["level"], "error")
        self.assertIn("审计", db_check["detail"])
        self.assertTrue(db_check["fix"])
        self.assertIn("✗", format_doctor_report(report))

    def test_doctor_port_probe_occupied_and_free(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            occupied_port = int(listener.getsockname()[1])
            free_port = _free_port()
            report = self._doctor(
                self.home,
                project_dir=self.project,
                gateway_port=occupied_port,
                ui_port=free_port,
            )
        finally:
            listener.close()
        ports_check = self._checks_by_name(report)["ports"]
        self.assertIn(f"127.0.0.1:{occupied_port}", ports_check["detail"])
        self.assertIn("已有服务在运行", ports_check["detail"])
        self.assertIn("空闲", ports_check["detail"])
        self.assertEqual(ports_check["level"], "warn")

    def test_doctor_profile_present_missing_and_incomplete(self) -> None:
        self._save_test_profile("bob-remote")
        report = self._doctor(
            self.home, project_dir=self.project, profile="bob-remote"
        )
        profile_check = self._checks_by_name(report)["remote_profiles"]
        self.assertTrue(profile_check["ok"])
        self.assertIn("bob-remote", profile_check["detail"])
        self.assertNotIn(SENSITIVE_TOKEN, profile_check["detail"])

        missing = self._doctor(self.home, project_dir=self.project, profile="nobody")
        missing_check = self._checks_by_name(missing)["remote_profiles"]
        self.assertFalse(missing_check["ok"])
        self.assertEqual(missing_check["level"], "error")
        self.assertIn("未找到", missing_check["detail"])
        self.assertNotIn("cltok_", format_doctor_report(missing))

        # 结构不完整（缺少 token）必须被检出
        remote_client.save_profile(
            "broken-profile",
            {"url": "https://gateway.example.com", "user_id": "bob"},
            home=self.home,
        )
        incomplete = self._doctor(
            self.home, project_dir=self.project, profile="broken-profile"
        )
        broken_check = self._checks_by_name(incomplete)["remote_profiles"]
        self.assertFalse(broken_check["ok"])
        self.assertIn("结构不完整", broken_check["detail"])
        self.assertNotIn(SENSITIVE_TOKEN, json.dumps(incomplete, ensure_ascii=False))

    def test_doctor_tunnel_tools_detection(self) -> None:
        no_tools = self._doctor(
            self.home, project_dir=self.project, tunnel=_tunnel_hints(False, False)
        )
        tunnel_check = self._checks_by_name(no_tools)["tunnel_tools"]
        self.assertEqual(tunnel_check["level"], "warn")
        self.assertIn("cloudflared", tunnel_check["detail"])
        self.assertIn("tailscale", tunnel_check["detail"])

        both = self._doctor(
            self.home, project_dir=self.project, tunnel=_tunnel_hints(True, True)
        )
        both_check = self._checks_by_name(both)["tunnel_tools"]
        self.assertEqual(both_check["level"], "ok")
        self.assertTrue(both_check["ok"])

    def test_doctor_reads_ports_from_runtime_config(self) -> None:
        custom_gateway_port = _free_port()
        custom_ui_port = _free_port()
        while custom_ui_port == custom_gateway_port:
            custom_ui_port = _free_port()
        save_runtime_config(
            self.project,
            {
                "home": str(self.home),
                "gateway_port": custom_gateway_port,
                "ui_port": custom_ui_port,
            },
        )
        with mock.patch.object(
            remote_client,
            "detect_network_hints",
            return_value=_tunnel_hints(True, True),
        ), mock.patch.object(connect, "_probe_port_in_use", return_value=False):
            report = run_doctor(home=self.home, project_dir=self.project)
        ports_check = self._checks_by_name(report)["ports"]
        self.assertEqual(ports_check["level"], "ok")
        self.assertIn(f"127.0.0.1:{custom_gateway_port}", ports_check["detail"])
        self.assertIn(f"127.0.0.1:{custom_ui_port}", ports_check["detail"])
        self.assertNotIn("127.0.0.1:8790", ports_check["detail"])
        self.assertNotIn("127.0.0.1:8787", ports_check["detail"])

        # 未配置 runtime.json 时沿用默认 8790 / 8787
        empty_project = self.tmpdir / "no_runtime_project"
        empty_project.mkdir()
        with mock.patch.object(
            remote_client,
            "detect_network_hints",
            return_value=_tunnel_hints(True, True),
        ), mock.patch.object(connect, "_probe_port_in_use", return_value=False):
            default_report = run_doctor(home=self.home, project_dir=empty_project)
        default_ports = self._checks_by_name(default_report)["ports"]
        self.assertIn("127.0.0.1:8790", default_ports["detail"])
        self.assertIn("127.0.0.1:8787", default_ports["detail"])

    def test_doctor_detects_local_bin_cloudflared(self) -> None:
        bin_dir = self.project / "bin"
        bin_dir.mkdir(parents=True)
        tool_name = "cloudflared.exe" if os.name == "nt" else "cloudflared"
        local_tool = bin_dir / tool_name
        local_tool.write_bytes(b"#!/bin/sh\nexit 0\n")
        if os.name != "nt":
            os.chmod(local_tool, 0o755)

        report = self._doctor(
            self.home,
            project_dir=self.project,
            tunnel=_tunnel_hints(False, False),
        )
        tunnel_check = self._checks_by_name(report)["tunnel_tools"]
        self.assertEqual(tunnel_check["level"], "ok")
        self.assertTrue(tunnel_check["ok"])
        self.assertIn("cloudflared：可用", tunnel_check["detail"])
        self.assertIn(str(local_tool.resolve()), tunnel_check["detail"])
        self.assertIn(str(local_tool.resolve()), tunnel_check["fix"])

        # 同名目录不是可执行普通文件，必须忽略
        local_tool.unlink()
        local_tool.mkdir()
        dir_report = self._doctor(
            self.home,
            project_dir=self.project,
            tunnel=_tunnel_hints(False, False),
        )
        dir_check = self._checks_by_name(dir_report)["tunnel_tools"]
        self.assertEqual(dir_check["level"], "warn")
        self.assertIn("cloudflared：未检测到", dir_check["detail"])

    def test_doctor_explicit_home_with_healthy_db_downgrades_missing_runtime(self) -> None:
        self._seed_demo_db(self.home)
        empty_project = self.tmpdir / "explicit_home_project"
        empty_project.mkdir()
        report = self._doctor(self.home, project_dir=empty_project)
        runtime_check = self._checks_by_name(report)["runtime_config"]
        self.assertEqual(runtime_check["level"], "ok")
        self.assertTrue(runtime_check["ok"])
        self.assertIn("显式 --home", runtime_check["detail"])
        self.assertIn("clearlink init", runtime_check["detail"])

        # 数据库不存在时仍应保持缺失 runtime.json 的警告
        missing_home = self.tmpdir / "missing_home_for_runtime"
        missing_home.mkdir()
        missing_report = self._doctor(missing_home, project_dir=empty_project)
        missing_runtime = self._checks_by_name(missing_report)["runtime_config"]
        self.assertEqual(missing_runtime["level"], "warn")

    def test_client_help_notes_cover_supported_clients(self) -> None:
        self.assertEqual(set(CLIENT_HELP_NOTES), set(SUPPORTED_CLIENTS))
        expectations = {
            "opencode": ("opencode.json", "mcp"),
            "workbuddy": (".workbuddy", "mcpServers"),
            "claude": (".mcp.json", "mcpServers"),
            "cursor": (".cursor", "mcpServers"),
        }
        for client, (path_fragment, section_key) in expectations.items():
            with self.subTest(client=client):
                info = get_client_help(client)
                self.assertIsInstance(info, dict)
                self.assertIn(path_fragment, info["path"])
                self.assertIn(path_fragment, info["format"] + info["path"])
                self.assertEqual(info["section"], section_key)
                self.assertIn(section_key, info["format"])
                self.assertTrue(info["notes"])
                # 返回副本，外部修改不污染常量
                info["path"] = "mutated"
                self.assertNotEqual(get_client_help(client)["path"], "mutated")
                # 客户端名大小写与空白容错
                self.assertEqual(
                    get_client_help(f"  {client.upper()}  ")["section"], section_key
                )
        with self.assertRaises(ValidationError):
            get_client_help("unknown-client")
        with self.assertRaises(ValidationError):
            get_client_help("")

    def test_format_doctor_report_scrubs_credentials(self) -> None:
        crafted = {
            "home": "C:/tmp/home",
            "checks": [
                {
                    "name": "profile",
                    "ok": False,
                    "level": "error",
                    "detail": f"leaked {SENSITIVE_TOKEN} and clpair_abc123",
                    "fix": "clsec_fixsecret123 reset",
                }
            ],
        }
        text = format_doctor_report(crafted)
        self.assertIn("✗", text)
        self.assertIn("[已脱敏]", text)
        self.assertNotIn("cltok_", text)
        self.assertNotIn("clpair_", text)
        self.assertNotIn("clsec_", text)

    # ------------------------------------------------------------ Agent 模板

    def test_build_agent_prompt_template_roles(self) -> None:
        requester = build_agent_prompt_template(
            "requester", owner_name="Alice", topic="Q3 预算协作"
        )
        self.assertIn("Alice", requester)
        self.assertIn("Q3 预算协作", requester)
        for tool_name in (
            "clearlink_search_catalog",
            "clearlink_get_wiki",
            "clearlink_request_access",
            "clearlink_fetch_grant",
            "clearlink_read_resource",
        ):
            self.assertIn(tool_name, requester)
        # 4 步标准指令均出现
        for step in ("1.", "2.", "3.", "4."):
            self.assertIn(step, requester)

        owner = build_agent_prompt_template(
            "owner", owner_name="Alice", topic="Q3 预算协作"
        )
        self.assertIn("Alice", owner)
        self.assertIn("Q3 预算协作", owner)
        self.assertIn("clearlink_list_approvals", owner)
        self.assertIn("clearlink_decide_batch", owner)

        # 默认参数可用
        default_prompt = build_agent_prompt_template()
        self.assertIn("机主", default_prompt)
        self.assertIn("本项目联合协作", default_prompt)
        with self.assertRaises(ValidationError):
            build_agent_prompt_template("admin")


if __name__ == "__main__":
    unittest.main()
