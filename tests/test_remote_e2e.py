"""跨网络双人协作端到端回归测试（真实网关线程 + 真实 MCP stdio 子进程）。

全程仅使用 Python 标准库：
- Alice 侧在后台线程启动真实 `clearlink.gateway.make_gateway_server("127.0.0.1", 0, ...)`；
- Bob 侧通过 `cli.main(["join", ...])` 保存本地 Profile；
- 用真实子进程 `scripts/run_mcp.py --profile ... --home ...` 走完整个远程 MCP 协作链路；
- 所有数据目录均为 `tempfile.TemporaryDirectory()`，端口为 0（随机空闲端口），不访问外网。
"""

from __future__ import annotations

import _bootstrap  # noqa: F401

import contextlib
import io
import json
import os
import queue
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from clearlink import __version__, cli
from clearlink.gateway import make_gateway_server
from clearlink.remote_auth import RemoteAuthStore
from clearlink.seed import seed_demo
from clearlink.service import ClearLinkService
from clearlink.store import Store

ROOT = Path(__file__).resolve().parents[1]
RUN_MCP = ROOT / "scripts" / "run_mcp.py"


def _utc_iso_offset(hours: float = 0.0) -> str:
    """基于当前 UTC 时间生成相对偏移的 ISO 时间字符串，避免硬编码日期过期。"""
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat(
        timespec="seconds"
    )

EXPECTED_TOOL_NAMES = {
    "clearlink_whoami",
    "clearlink_search_catalog",
    "clearlink_get_wiki",
    "clearlink_read_resource",
    "clearlink_request_access",
    "clearlink_check_request",
    "clearlink_list_approvals",
    "clearlink_decide_batch",
    "clearlink_fetch_grant",
    "clearlink_publish_wiki",
    "clearlink_draft_wiki",
    "clearlink_audit_tail",
    "clearlink_list_grants",
    "clearlink_revoke_grant",
    "clearlink_list_notifications",
}

# 演示数据中的虚构敏感值与敏感原文片段（用于断言 Wiki/审计绝不泄露原文）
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
    "8.5 折",
    "违约金底线 15 万元",
    "服务器采购 12 万元",
]


def _clean_env(**updates: str) -> Dict[str, str]:
    """隔离外部环境变量（避免宿主机 CLEARLINK_* / PYTHONPATH 干扰）。"""
    env = os.environ.copy()
    for key in (
        "CLEARLINK_DB_PATH",
        "CLEARLINK_HOME",
        "CLEARLINK_USER",
        "CLEARLINK_DLP_ENGINE",
        "CLEARLINK_REMOTE_PROFILE",
        "CLEARLINK_REMOTE_URL",
        "CLEARLINK_REMOTE_TOKEN",
        "PYTHONPATH",
    ):
        env.pop(key, None)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    env.update(updates)
    return env


def _run_cli(argv: Sequence[str]) -> tuple[int, str, str]:
    """在当前进程内调用 cli.main 并捕获 stdout/stderr。"""
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return int(code), out.getvalue(), err.getvalue()


class _MockKnockState:
    """本地轻量敲门网关状态（覆盖 /pair/request、/pair/status、/api/whoami）。"""

    def __init__(
        self,
        *,
        auto_approve_after: Optional[int] = None,
        deny_after: Optional[int] = None,
        rate_limit_times: int = 0,
    ) -> None:
        self.lock = threading.Lock()
        self.auto_approve_after = auto_approve_after
        self.deny_after = deny_after
        self.rate_limit_remaining = int(rate_limit_times)
        self.rate_limit_hits = 0
        self.request_id = "join_0123456789abcdef"
        self.claim_secret = "clsec_mock_secret_0123456789abcdef"
        self.token = "cltok_mock_secret_token_0123456789abcdef"
        self.token_id = "tok_mock0000000001"
        self.status = "PENDING"
        self.claimed = False
        self.status_polls = 0
        self.token_claims = 0
        self.whoami_calls = 0
        self.request_body: Optional[Dict[str, Any]] = None

    def approve(self) -> None:
        with self.lock:
            if self.status == "PENDING":
                self.status = "APPROVED"

    def status_view(self) -> Dict[str, Any]:
        return {
            "request_id": self.request_id,
            "status": self.status,
            "requester_name": "Dana（合作方）",
            "org": "ocean-lab",
            "purpose": "联合分析海洋遥感数据",
            "created_at": _utc_iso_offset(-1),
            "expires_at": _utc_iso_offset(24),
            "decided_at": _utc_iso_offset(0) if self.status != "PENDING" else None,
            "decision_note": "同意建立协作" if self.status in ("APPROVED", "CLAIMED") else "",
            "approved_user_id": "dana",
        }


class _QuietMockServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    state: _MockKnockState

    def handle_error(self, request: Any, client_address: Any) -> None:
        return


class _MockKnockHandler(BaseHTTPRequestHandler):
    server: _QuietMockServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._send_json(200, {"status": "ok", "service": "mock-knock-gateway"})
            return
        if self.path == "/api/whoami":
            state = self.server.state
            header = str(self.headers.get("Authorization") or "")
            with state.lock:
                state.whoami_calls += 1
                ok = header == f"Bearer {state.token}"
            if not ok:
                self._send_json(
                    401,
                    {"error": {"code": "UNAUTHENTICATED", "message": "Token 无效或已过期"}},
                )
                return
            self._send_json(
                200,
                {
                    "id": "dana",
                    "display_name": "Dana（合作方）",
                    "role": "member",
                    "org": "ocean-lab",
                    "clearance": "AMBER",
                    "token_id": state.token_id,
                    "token_prefix": state.token[:12],
                    "token_label": "Dana 笔记本",
                },
            )
            return
        self._send_json(404, {"error": {"code": "NOT_FOUND", "message": "接口不存在"}})

    def do_POST(self) -> None:  # noqa: N802
        state = self.server.state
        body = self._read_json()
        if self.path == "/pair/request":
            with state.lock:
                state.request_body = dict(body)
            self._send_json(
                200,
                {
                    "request_id": state.request_id,
                    "claim_secret": state.claim_secret,
                    "requester_name": body.get("requester_name", ""),
                    "requested_user_id": body.get("requested_user_id", ""),
                    "org": body.get("org", "remote-collab"),
                    "purpose": body.get("purpose", ""),
                    "status": "PENDING",
                    "created_at": _utc_iso_offset(-1),
                    "expires_at": _utc_iso_offset(24),
                },
            )
            return
        if self.path == "/pair/status":
            should_rate_limit = False
            with state.lock:
                if state.rate_limit_remaining > 0:
                    state.rate_limit_remaining -= 1
                    state.rate_limit_hits += 1
                    should_rate_limit = True
            if should_rate_limit:
                self._send_json(
                    429,
                    {
                        "error": {
                            "code": "RATE_LIMITED",
                            "message": "请求过于频繁，请稍后重试",
                        }
                    },
                )
                return
            with state.lock:
                if (
                    body.get("request_id") != state.request_id
                    or body.get("claim_secret") != state.claim_secret
                ):
                    self._send_json(
                        401,
                        {
                            "error": {
                                "code": "UNAUTHENTICATED",
                                "message": "建联申请凭证无效",
                            }
                        },
                    )
                    return
                state.status_polls += 1
                if state.deny_after is not None and state.status_polls >= state.deny_after:
                    state.status = "DENIED"
                elif (
                    state.auto_approve_after is not None
                    and state.status == "PENDING"
                    and state.status_polls >= state.auto_approve_after
                ):
                    state.status = "APPROVED"
                if state.status == "APPROVED" and body.get("claim") is True:
                    if not state.claimed:
                        state.claimed = True
                        state.status = "CLAIMED"
                        state.token_claims += 1
                        payload: Dict[str, Any] = {
                            "status": "CLAIMED",
                            "request_id": state.request_id,
                            "token": state.token,
                            "token_id": state.token_id,
                            "token_prefix": state.token[:12],
                            "expires_at": "2027-01-25T00:00:00+00:00",
                            "user": {
                                "id": "dana",
                                "display_name": "Dana（合作方）",
                                "role": "member",
                                "org": "ocean-lab",
                                "clearance": "AMBER",
                            },
                            "gateway": {
                                "mcp_path": "/mcp",
                                "whoami_path": "/api/whoami",
                                "version": __version__,
                            },
                        }
                    else:
                        payload = state.status_view()
                else:
                    payload = state.status_view()
            self._send_json(200, payload)
            return
        self._send_json(404, {"error": {"code": "NOT_FOUND", "message": "接口不存在"}})


def _extract_json_object(text: str, marker: str) -> Dict[str, Any]:
    """从混合文本中按 marker 定位并解析紧邻的完整 JSON 对象。"""
    index = text.find(marker)
    if index < 0:
        raise AssertionError(f"输出中未找到标记: {marker!r}")
    start = text.rfind("{", 0, index + 1)
    if start < 0:
        raise AssertionError(f"标记 {marker!r} 前未找到 JSON 对象起始大括号")
    payload, _end = json.JSONDecoder().raw_decode(text, start)
    if not isinstance(payload, dict):
        raise AssertionError("解析结果不是 JSON 对象")
    return payload


class _StdioMCPProxyClient:
    """以真实子进程运行 `scripts/run_mcp.py` 的 MCP stdio 测试客户端。"""

    def __init__(self, argv: Sequence[str], *, cwd: Path, env: Dict[str, str]) -> None:
        self.proc = subprocess.Popen(
            list(argv),
            cwd=str(cwd),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        self.raw_lines: List[str] = []
        self._lines: "queue.Queue[Optional[str]]" = queue.Queue()
        self._stderr_chunks: List[str] = []
        self._reader = threading.Thread(target=self._read_stdout, daemon=True)
        self._stderr_reader = threading.Thread(target=self._read_stderr, daemon=True)
        self._reader.start()
        self._stderr_reader.start()
        self._next_id = 0
        self._closed = False

    def _read_stdout(self) -> None:
        try:
            assert self.proc.stdout is not None
            for line in self.proc.stdout:
                self.raw_lines.append(line)
                self._lines.put(line)
        finally:
            self._lines.put(None)

    def _read_stderr(self) -> None:
        try:
            assert self.proc.stderr is not None
            for line in self.proc.stderr:
                self._stderr_chunks.append(line)
        except Exception:
            pass

    def send_json(self, payload: Dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        message: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self.send_json(message)

    def request(
        self, method: str, params: Optional[Dict[str, Any]] = None, timeout: float = 30.0
    ) -> Dict[str, Any]:
        self._next_id += 1
        req_id = self._next_id
        message: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            message["params"] = params
        self.send_json(message)
        try:
            line = self._lines.get(timeout=timeout)
        except queue.Empty as exc:
            raise AssertionError(f"等待 MCP 响应超时（{timeout}s，method={method}）") from exc
        if line is None:
            raise AssertionError(
                f"MCP 代理子进程提前退出（returncode={self.proc.poll()}，method={method}）；"
                f"stderr={self.stderr_text!r}"
            )
        response = json.loads(line)
        if response.get("id") != req_id:
            raise AssertionError(
                f"响应 id 不匹配：期望 {req_id}，实际 {response.get('id')}；响应={response!r}"
            )
        return response

    @property
    def stderr_text(self) -> str:
        return "".join(self._stderr_chunks)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        self._reader.join(timeout=2)
        self._stderr_reader.join(timeout=2)
        for stream in (self.proc.stdout, self.proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass


class RemoteTwoProcessEndToEndTestCase(unittest.TestCase):
    """真实网关线程 + 真实 Bob 侧 MCP 代理子进程的完整跨网络协作回归测试。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_remote_e2e_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.alice_home = self.tmpdir / "alice-home"
        self.alice_home.mkdir()
        self.alice_db = self.alice_home / "clearlink.db"
        self.bob_home = self.tmpdir / "bob-home"
        self.bob_home.mkdir()

        store = Store(self.alice_db)
        try:
            seed_demo(store)
        finally:
            store.close()

        # 需求：port=0 随机空闲端口，在独立后台线程运行真实网关
        self.server = make_gateway_server(
            "127.0.0.1", 0, db_path=self.alice_db, access_log=False
        )
        self.port = int(self.server.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self.thread.start()
        self.addCleanup(self._stop_gateway)

    def _stop_gateway(self) -> None:
        try:
            self.server.shutdown()
        finally:
            self.server.server_close()
            self.thread.join(timeout=5)

    def _tool_ok(
        self,
        client: _StdioMCPProxyClient,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
    ) -> tuple[Dict[str, Any], str]:
        response = client.request(
            "tools/call", {"name": name, "arguments": arguments or {}}
        )
        self.assertIn("result", response, msg=f"工具 {name} 返回协议错误: {response!r}")
        result = response["result"]
        self.assertIs(result.get("isError"), False, msg=f"工具 {name} 调用失败: {result!r}")
        content = result["content"][0]
        self.assertEqual(content["type"], "text")
        text = content["text"]
        payload = json.loads(text)
        self.assertIsInstance(payload, dict)
        return payload, text

    def test_two_process_remote_collaboration_end_to_end(self) -> None:
        # ------------------------------------------------------------ 1. Alice 创建一次性配对邀请
        code, out, err = _run_cli(
            [
                "invite",
                "create",
                "--by",
                "alice",
                "--user",
                "bob",
                "--display-name",
                "Bob（跨网络合作方）",
                "--role",
                "member",
                "--org",
                "remote-collab",
                "--clearance",
                "AMBER",
                "--ttl",
                "900",
                "--token-ttl",
                "2592000",
                "--public-url",
                self.base_url,
                "--note",
                "真实双进程端到端测试",
                "--home",
                str(self.alice_home),
                "--json",
            ]
        )
        self.assertEqual(code, 0, msg=err)
        self.assertNotIn("Traceback", err)
        invite_payload = json.loads(out)
        invite_id = invite_payload["invite_id"]
        invite_code = invite_payload["code"]
        invite_uri = invite_payload["invite_uri"]
        self.assertTrue(invite_id.startswith("inv_"))
        self.assertTrue(invite_code.startswith("clpair_"))
        self.assertTrue(invite_uri.startswith("clearlink-invite://v1?url="))
        self.assertEqual(invite_payload["target_user_id"], "bob")
        self.assertEqual(invite_payload["status"], "PENDING")
        self.assertIn("join", invite_payload["join_command"])

        # ------------------------------------------------------------ 2. Bob 执行 join 保存 Profile
        code, join_out, join_err = _run_cli(
            [
                "join",
                invite_uri,
                "--profile",
                "alice-team",
                "--label",
                "Bob 的跨网络笔记本",
                "--home",
                str(self.bob_home),
            ]
        )
        self.assertEqual(code, 0, msg=join_err)
        self.assertNotIn("Traceback", join_err)

        profile_path = self.bob_home / "remote-profiles" / "alice-team.json"
        self.assertTrue(profile_path.is_file())
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        token = profile["token"]
        self.assertTrue(token.startswith("cltok_"))
        self.assertGreater(len(token), 20)
        self.assertEqual(profile["url"], self.base_url)
        self.assertEqual(profile["token_prefix"], token[:12])
        self.assertTrue(str(profile["token_id"]).startswith("tok_"))
        self.assertEqual(profile["user_id"], "bob")
        self.assertIs(profile["allow_insecure_http"], False)
        self.assertIsNone(profile["ca_bundle"])
        self.assertTrue(isinstance(profile["saved_at"], str) and profile["saved_at"])
        self.assertNotEqual(profile["token_prefix"], token)

        # stdout 绝不打印完整明文 Token，且包含合法 OpenCode 配置与 alice-team
        self.assertNotIn(token, join_out)
        self.assertNotIn(token, join_err)
        self.assertIn("alice-team", join_out)
        self.assertIn("https://opencode.ai/config.json", join_out)
        opencode_cfg = _extract_json_object(
            join_out, '"$schema": "https://opencode.ai/config.json"'
        )
        entry = opencode_cfg["mcp"]["clearlink"]
        self.assertEqual(entry["type"], "local")
        self.assertTrue(entry["enabled"])
        command = entry["command"]
        self.assertIn("--profile", command)
        self.assertEqual(command[command.index("--profile") + 1], "alice-team")
        self.assertEqual(
            entry["environment"]["CLEARLINK_HOME"], str(self.bob_home.resolve())
        )
        self.assertNotIn(token, json.dumps(opencode_cfg, ensure_ascii=False))
        self.assertIn("mcpServers", join_out)

        # ------------------------------------------------------------ 3. 真实子进程启动 Bob 远程 MCP 代理
        mcp_client = _StdioMCPProxyClient(
            [
                sys.executable,
                "scripts/run_mcp.py",
                "--profile",
                "alice-team",
                "--home",
                str(self.bob_home),
            ],
            cwd=ROOT,
            env=_clean_env(),
        )
        self.addCleanup(mcp_client.close)

        init_response = mcp_client.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "remote-e2e-tester", "version": "1.0"},
            },
        )
        self.assertEqual(init_response["result"]["serverInfo"]["name"], "clearlink")
        self.assertEqual(init_response["result"]["serverInfo"]["version"], __version__)
        mcp_client.notify("notifications/initialized")

        tools_response = mcp_client.request("tools/list", {})
        tools = tools_response["result"]["tools"]
        self.assertEqual(len(tools), 15)
        self.assertEqual({t["name"] for t in tools}, EXPECTED_TOOL_NAMES)

        whoami_payload, _whoami_text = self._tool_ok(mcp_client, "clearlink_whoami")
        self.assertEqual(whoami_payload["id"], "bob")
        self.assertEqual(whoami_payload["role"], "member")
        self.assertEqual(whoami_payload["clearance"], "AMBER")

        catalog_payload, _catalog_text = self._tool_ok(
            mcp_client, "clearlink_search_catalog", {"query": ""}
        )
        catalog_items = list(catalog_payload["items"])
        catalog_ids = {item["resource_id"] for item in catalog_items}
        self.assertIn("green-team-handbook", catalog_ids)
        self.assertIn("amber-q3-budget", catalog_ids)
        self.assertIn("amber-vendor-risk", catalog_ids)
        self.assertNotIn("red-ma-target", catalog_ids)
        self.assertTrue(all(item["zone"] in ("GREEN", "AMBER") for item in catalog_items))

        green_payload, _green_text = self._tool_ok(
            mcp_client,
            "clearlink_read_resource",
            {"resource_id": "green-team-handbook"},
        )
        self.assertEqual(green_payload["zone"], "GREEN")
        self.assertIn("团队协作手册", green_payload["content"])

        wiki_payload, wiki_text = self._tool_ok(
            mcp_client, "clearlink_get_wiki", {"resource_id": "amber-q3-budget"}
        )
        self.assertEqual(wiki_payload["access"], "approval_required")
        self.assertIsNotNone(wiki_payload.get("wiki"))
        self.assertTrue(wiki_payload["wiki"].get("abstract"))
        self.assertNotIn("content", wiki_payload)
        for sensitive in RAW_SENSITIVE_VALUES:
            self.assertNotIn(sensitive, wiki_text, msg="get_wiki 不应返回原文敏感值")

        request_payload, _request_text = self._tool_ok(
            mcp_client,
            "clearlink_request_access",
            {
                "purpose": "跨网络联合评审 Q3 预算与供应商风险",
                "question": "请提供预算科目与供应商风险结论的关键信息",
                "items": [
                    {
                        "resource_id": "amber-q3-budget",
                        "requested_mode": "original",
                        "reason": "审核 Q3 预算草案",
                    },
                    {
                        "resource_id": "amber-vendor-risk",
                        "requested_mode": "original",
                        "reason": "评估供应商风险结论",
                    },
                ],
            },
        )
        requests = list(request_payload["requests"])
        self.assertEqual(len(requests), 1)
        pending_request = requests[0]
        request_id = pending_request["request_id"]
        self.assertEqual(pending_request["owner_id"], "alice")
        self.assertEqual(pending_request["requester_id"], "bob")
        self.assertEqual(pending_request["status"], "PENDING")
        request_items = list(pending_request["items"])
        self.assertEqual(len(request_items), 2)
        items_by_resource = {it["resource_id"]: it for it in request_items}
        self.assertEqual(
            set(items_by_resource.keys()), {"amber-q3-budget", "amber-vendor-risk"}
        )
        budget_item_id = items_by_resource["amber-q3-budget"]["item_id"]
        vendor_item_id = items_by_resource["amber-vendor-risk"]["item_id"]

        # Alice 侧未读通知立即可见
        alice_store = Store(self.alice_db)
        try:
            alice_service = ClearLinkService(alice_store, "alice")
            notifications = alice_service.list_notifications(unread_only=True)
        finally:
            alice_store.close()
        self.assertGreaterEqual(int(notifications["unread_count"]), 1)
        matching = [
            n
            for n in notifications["notifications"]
            if n.get("request_id") == request_id
        ]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0].get("kind"), "approval_requested")
        self.assertEqual(int(matching[0].get("is_read", 1)), 0)

        # Alice 本地批量审批：批准 1 项（原文，3 天有效）、拒绝 1 项
        alice_store = Store(self.alice_db)
        try:
            alice_service = ClearLinkService(alice_store, "alice")
            decided = alice_service.decide_batch(
                request_id,
                [
                    {
                        "item_id": budget_item_id,
                        "decision": "approve",
                        "note": "批准提供 Q3 预算原文",
                    },
                    {
                        "item_id": vendor_item_id,
                        "decision": "deny",
                        "note": "供应商风险暂不对外提供",
                    },
                ],
                note="跨网络协作批量审批：预算批准，供应商风险拒绝",
                grant_ttl_seconds=259200,
            )
        finally:
            alice_store.close()
        self.assertEqual(decided["status"], "PARTIAL")
        grants = list(decided["grants"])
        self.assertEqual(len(grants), 1)
        grant = grants[0]
        self.assertEqual(grant["resource_id"], "amber-q3-budget")
        self.assertEqual(grant["mode"], "original")
        self.assertEqual(grant["grant_ttl_seconds"], 259200)
        self.assertTrue(grant["unlimited"])
        self.assertEqual(grant["uses_left"], -1)
        decided_items = {it["resource_id"]: it for it in decided["items"]}
        self.assertEqual(decided_items["amber-q3-budget"]["status"], "APPROVED")
        self.assertEqual(decided_items["amber-vendor-risk"]["status"], "DENIED")

        # Bob 远程查询审批结果并兑换批准的原文全文
        checked_payload, _checked_text = self._tool_ok(
            mcp_client, "clearlink_check_request", {"request_id": request_id}
        )
        self.assertEqual(checked_payload["status"], "PARTIAL")
        checked_items = {it["resource_id"]: it for it in checked_payload["items"]}
        budget_grant_id = checked_items["amber-q3-budget"].get("grant_id")
        self.assertEqual(budget_grant_id, grant["grant_id"])
        self.assertIsNone(checked_items["amber-vendor-risk"].get("grant_id"))

        fetched_payload, _fetched_text = self._tool_ok(
            mcp_client, "clearlink_fetch_grant", {"grant_id": budget_grant_id}
        )
        self.assertEqual(fetched_payload["mode"], "original")
        self.assertEqual(fetched_payload["resource_id"], "amber-q3-budget")
        self.assertEqual(fetched_payload["uses_left"], -1)
        raw_store = Store(self.alice_db)
        try:
            budget_resource = raw_store.get_resource("amber-q3-budget")
        finally:
            raw_store.close()
        self.assertIsNotNone(budget_resource)
        self.assertEqual(fetched_payload["content"], budget_resource["content"])
        self.assertIn("8.5 折", fetched_payload["content"])
        self.assertIn("zhangwei@example.com", fetched_payload["content"])

        # ------------------------------------------------------------ 4. Alice 通过 CLI 吊销 Bob 的 Token
        token_id = profile["token_id"]
        code, revoke_out, revoke_err = _run_cli(
            [
                "token",
                "revoke",
                token_id,
                "--by",
                "alice",
                "--reason",
                "跨网络协作结束",
                "--home",
                str(self.alice_home),
            ]
        )
        self.assertEqual(code, 0, msg=revoke_err)
        self.assertIn("REVOKED", revoke_out)
        self.assertNotIn("Traceback", revoke_err)
        self.assertNotIn(token, revoke_out)
        self.assertNotIn(token, revoke_err)

        # Bob 再次经远程 MCP 子进程调用 whoami -> 标准 JSON-RPC 错误 -32001，且不含明文 Token
        revoked_response = mcp_client.request(
            "tools/call", {"name": "clearlink_whoami", "arguments": {}}
        )
        self.assertIn("error", revoked_response, msg=revoked_response)
        self.assertEqual(revoked_response["error"]["code"], -32001)
        error_blob = json.dumps(revoked_response, ensure_ascii=False)
        self.assertNotIn(token, error_blob)
        self.assertNotIn(invite_code, error_blob)

        # 关闭子进程：stdin EOF 后应正常退出 0；日志与 stdout 均不含明文 Token
        mcp_client.close()
        self.assertEqual(mcp_client.proc.returncode, 0)
        self.assertNotIn("Traceback", mcp_client.stderr_text)
        self.assertNotIn(token, mcp_client.stderr_text)
        self.assertNotIn(token, "".join(mcp_client.raw_lines))
        self.assertNotIn(invite_code, "".join(mcp_client.raw_lines))

        # ------------------------------------------------------------ 5. 审计哈希链与敏感信息检查
        audit_store = Store(self.alice_db)
        try:
            chain = audit_store.verify_audit_chain()
            audit_events = audit_store.list_audit(limit=1000)
        finally:
            audit_store.close()
        self.assertIs(chain["valid"], True, msg=chain)
        audit_blob = json.dumps(audit_events, ensure_ascii=False)
        self.assertNotIn(invite_code, audit_blob)
        self.assertNotIn(token, audit_blob)
        for sensitive in RAW_SENSITIVE_VALUES:
            self.assertNotIn(sensitive, audit_blob)
        actions = {event["action"] for event in audit_events}
        for expected_action in (
            "pairing_invite_created",
            "pairing_invite_claimed",
            "api_token_issued",
            "access_requested",
            "batch_decided",
            "grant_issued",
            "grant_redeemed",
            "api_token_revoked",
        ):
            self.assertIn(expected_action, actions)

        # ------------------------------------------------------------ 6. 管理命令列表绝不打印明文凭据
        # token list（JSON + 文本）
        code, out_tl, err_tl = _run_cli(
            [
                "token",
                "list",
                "--owner",
                "alice",
                "--user",
                "bob",
                "--status",
                "REVOKED",
                "--home",
                str(self.alice_home),
                "--json",
            ]
        )
        self.assertEqual(code, 0, msg=err_tl)
        self.assertNotIn(token, out_tl)
        token_items = json.loads(out_tl)
        self.assertEqual(len(token_items), 1)
        token_row = token_items[0]
        self.assertEqual(
            set(token_row.keys()),
            {"id", "token_prefix", "user_id", "status", "expires_at", "last_used_at"},
        )
        self.assertEqual(token_row["id"], token_id)
        self.assertEqual(token_row["token_prefix"], profile["token_prefix"])
        self.assertEqual(token_row["user_id"], "bob")
        self.assertEqual(token_row["status"], "REVOKED")
        self.assertNotIn(token, json.dumps(token_items, ensure_ascii=False))

        code, out_tl_text, err_tl_text = _run_cli(
            ["token", "list", "--home", str(self.alice_home)]
        )
        self.assertEqual(code, 0, msg=err_tl_text)
        self.assertIn("REVOKED", out_tl_text)
        self.assertIn(token_id, out_tl_text)
        self.assertNotIn(token, out_tl_text)
        self.assertNotIn(token, err_tl_text)

        # invite list（JSON + 文本，绝不含明文配对码）
        code, out_il, err_il = _run_cli(
            [
                "invite",
                "list",
                "--owner",
                "alice",
                "--status",
                "CLAIMED",
                "--home",
                str(self.alice_home),
                "--json",
            ]
        )
        self.assertEqual(code, 0, msg=err_il)
        self.assertNotIn(invite_code, out_il)
        invite_rows = json.loads(out_il)
        self.assertEqual(len(invite_rows), 1)
        invite_row = invite_rows[0]
        self.assertEqual(invite_row["invite_id"], invite_id)
        self.assertEqual(invite_row["status"], "CLAIMED")
        self.assertEqual(invite_row["claimed_token_id"], token_id)
        self.assertNotIn("code", invite_row)
        self.assertNotIn("code_hash", invite_row)

        code, out_il_text, err_il_text = _run_cli(
            ["invite", "list", "--home", str(self.alice_home)]
        )
        self.assertEqual(code, 0, msg=err_il_text)
        self.assertIn(invite_id, out_il_text)
        self.assertIn("CLAIMED", out_il_text)
        self.assertNotIn(invite_code, out_il_text)
        self.assertNotIn(invite_code, err_il_text)

        # profiles（JSON + 文本，绝不输出明文 Token）
        code, out_pr, err_pr = _run_cli(
            ["profiles", "--home", str(self.bob_home), "--json"]
        )
        self.assertEqual(code, 0, msg=err_pr)
        self.assertNotIn(token, out_pr)
        profile_rows = json.loads(out_pr)
        self.assertEqual(len(profile_rows), 1)
        profile_row = profile_rows[0]
        self.assertEqual(profile_row["name"], "alice-team")
        self.assertEqual(profile_row["user_id"], "bob")
        self.assertEqual(profile_row["token_prefix"], profile["token_prefix"])
        self.assertEqual(profile_row["url"], self.base_url)
        self.assertNotIn("token", profile_row)

        code, out_pr_text, err_pr_text = _run_cli(
            ["profiles", "--home", str(self.bob_home)]
        )
        self.assertEqual(code, 0, msg=err_pr_text)
        self.assertIn("alice-team", out_pr_text)
        self.assertIn(profile["token_prefix"], out_pr_text)
        self.assertNotIn(token, out_pr_text)
        self.assertNotIn(token, err_pr_text)


class KnockCliTestCase(unittest.TestCase):
    """主动敲门建联命令族（knock/knock-claim/knock-list/knock-approve/knock-deny）回归测试。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_knock_cli_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.alice_home = self.tmpdir / "alice-home"
        self.alice_home.mkdir()
        self.bob_home = self.tmpdir / "bob-home"
        self.bob_home.mkdir()

    def _start_mock(self, state: _MockKnockState) -> str:
        server = _QuietMockServer(("127.0.0.1", 0), _MockKnockHandler)
        server.state = state
        port = int(server.server_address[1])
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        thread.start()

        def _stop() -> None:
            try:
                server.shutdown()
            finally:
                server.server_close()
                thread.join(timeout=5)

        self.addCleanup(_stop)
        return f"http://127.0.0.1:{port}"

    def _seed_alice_db(self) -> Path:
        db_path = self.alice_home / "clearlink.db"
        store = Store(db_path)
        try:
            seed_demo(store)
        finally:
            store.close()
        return db_path

    def test_knock_owner_cli_list_approve_deny_closed_loop(self) -> None:
        db_path = self._seed_alice_db()
        store = Store(db_path)
        try:
            auth = RemoteAuthStore(store)
            req1 = auth.create_join_request(
                "Dana（合作方）",
                "联合分析海洋遥感数据",
                requested_user_id="dana",
                org="ocean-lab",
                label="联合课题",
            )
            req2 = auth.create_join_request(
                "Eve（外部访客）",
                "短期数据核验协作",
                requested_user_id="eve",
            )
        finally:
            store.close()
        rid1 = req1["request_id"]
        rid2 = req2["request_id"]
        secret1 = req1["claim_secret"]
        secret2 = req2["claim_secret"]

        # knock-list 默认 PENDING（JSON + 文本），绝不泄露 claim_secret/hash
        code, out, err = _run_cli(
            ["knock-list", "--home", str(self.alice_home), "--json"]
        )
        self.assertEqual(code, 0, msg=err)
        rows = json.loads(out)
        self.assertEqual({row["request_id"] for row in rows}, {rid1, rid2})
        self.assertTrue(all(row["status"] == "PENDING" for row in rows))
        self.assertNotIn(secret1, out)
        self.assertNotIn(secret2, out)
        self.assertNotIn("claim_secret", out)
        self.assertNotIn("claim_secret_hash", out)

        code, text, err = _run_cli(["knock-list", "--home", str(self.alice_home)])
        self.assertEqual(code, 0, msg=err)
        self.assertIn(rid1, text)
        self.assertIn("PENDING", text)
        self.assertNotIn(secret1, text)
        self.assertNotIn("Traceback", err)

        # knock-approve 批准（绑定用户/角色/密级/TTL/备注）
        code, out, err = _run_cli(
            [
                "knock-approve",
                rid1,
                "--by",
                "alice",
                "--user",
                "dana",
                "--role",
                "member",
                "--clearance",
                "AMBER",
                "--token-ttl",
                "604800",
                "--note",
                "同意建立协作",
                "--home",
                str(self.alice_home),
                "--json",
            ]
        )
        self.assertEqual(code, 0, msg=err)
        approved = json.loads(out)
        self.assertEqual(approved["request_id"], rid1)
        self.assertEqual(approved["status"], "APPROVED")
        self.assertEqual(approved["decision"], "approve")
        self.assertEqual(approved["approved_user_id"], "dana")
        self.assertEqual(approved["approved_role"], "member")
        self.assertEqual(approved["approved_clearance"], "AMBER")
        self.assertEqual(approved["token_ttl_seconds"], 604800)
        self.assertEqual(approved["decided_by"], "alice")
        self.assertEqual(approved["decision_note"], "同意建立协作")
        self.assertNotIn(secret1, out)

        # 重复批准同一申请应失败（状态机不允许重复决定）
        code, out, err = _run_cli(
            [
                "knock-approve",
                rid1,
                "--by",
                "alice",
                "--home",
                str(self.alice_home),
            ]
        )
        self.assertNotEqual(code, 0)
        self.assertNotIn("Traceback", err)
        self.assertIn("INVALID_STATE", err)

        # 列出 APPROVED（--status 小写也应规范化）
        code, out, err = _run_cli(
            [
                "knock-list",
                "--status",
                "approved",
                "--home",
                str(self.alice_home),
                "--json",
            ]
        )
        self.assertEqual(code, 0, msg=err)
        approved_rows = json.loads(out)
        self.assertEqual([row["request_id"] for row in approved_rows], [rid1])

        # knock-deny 拒绝
        code, out, err = _run_cli(
            [
                "knock-deny",
                rid2,
                "--by",
                "alice",
                "--note",
                "本轮暂不合作",
                "--home",
                str(self.alice_home),
                "--json",
            ]
        )
        self.assertEqual(code, 0, msg=err)
        denied = json.loads(out)
        self.assertEqual(denied["request_id"], rid2)
        self.assertEqual(denied["status"], "DENIED")
        self.assertEqual(denied["decision"], "deny")
        self.assertEqual(denied["decided_by"], "alice")
        self.assertEqual(denied["decision_note"], "本轮暂不合作")
        self.assertNotIn(secret2, out)

        # 普通成员不能审批；ALL 列表可看到已处理记录
        store = Store(db_path)
        try:
            req3 = RemoteAuthStore(store).create_join_request(
                "Frank", "越权审批防护验证", requested_user_id="frank"
            )
        finally:
            store.close()
        rid3 = req3["request_id"]
        code, out, err = _run_cli(
            [
                "knock-approve",
                rid3,
                "--by",
                "bob",
                "--home",
                str(self.alice_home),
            ]
        )
        self.assertNotEqual(code, 0)
        self.assertNotIn("Traceback", err)
        self.assertIn("PERMISSION_DENIED", err)
        code, out, err = _run_cli(
            [
                "knock-list",
                "--status",
                "ALL",
                "--home",
                str(self.alice_home),
                "--json",
            ]
        )
        self.assertEqual(code, 0, msg=err)
        status_by_id = {row["request_id"]: row["status"] for row in json.loads(out)}
        self.assertEqual(
            status_by_id,
            {rid1: "APPROVED", rid2: "DENIED", rid3: "PENDING"},
        )
        self.assertNotIn(secret1, out)
        self.assertNotIn(secret2, out)
        self.assertNotIn(req3["claim_secret"], out)

    def test_knock_and_claim_async_pending_file_and_redaction(self) -> None:
        from clearlink import remote_client

        state = _MockKnockState()
        base_url = self._start_mock(state)
        code, out, err = _run_cli(
            [
                "knock",
                base_url,
                "--name",
                "Dana（合作方）",
                "--purpose",
                "联合分析海洋遥感数据",
                "--user",
                "dana",
                "--org",
                "ocean-lab",
                "--label",
                "Dana 笔记本",
                "--profile",
                "dana-remote",
                "--home",
                str(self.bob_home),
                "--json",
            ]
        )
        self.assertEqual(code, 0, msg=err)
        self.assertNotIn("Traceback", err)
        payload = json.loads(out)
        request_id = payload["request_id"]
        self.assertEqual(request_id, state.request_id)
        self.assertEqual(payload["status"], "PENDING")
        self.assertIn("knock-claim", payload["next_command"])
        self.assertNotIn("claim_secret", payload)
        self.assertNotIn(state.claim_secret, out)
        self.assertNotIn(state.token, out)
        self.assertEqual(state.request_body["requester_name"], "Dana（合作方）")
        self.assertEqual(state.request_body["requested_user_id"], "dana")
        self.assertEqual(state.request_body["org"], "ocean-lab")

        # 临时 .knock-*.json 0600 落盘且字段完整
        pending_path = (
            self.bob_home / "remote-profiles" / f".knock-{request_id}.json"
        )
        self.assertTrue(pending_path.is_file())
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(pending_path.stat().st_mode), 0o600)
            self.assertEqual(
                stat.S_IMODE(pending_path.parent.stat().st_mode), 0o700
            )
        pending = json.loads(pending_path.read_text(encoding="utf-8"))
        self.assertEqual(
            set(pending.keys()),
            {
                "url",
                "request_id",
                "claim_secret",
                "profile",
                "allow_insecure_http",
                "ca_bundle",
                "label",
                "created_at",
            },
        )
        self.assertEqual(pending["url"], base_url)
        self.assertEqual(pending["claim_secret"], state.claim_secret)
        self.assertEqual(pending["profile"], "dana-remote")
        self.assertIs(pending["allow_insecure_http"], False)
        self.assertIsNone(pending["ca_bundle"])
        self.assertEqual(pending["label"], "Dana 笔记本")

        # 未批准时 knock-claim 友好提示并保留临时文件
        code, out, err = _run_cli(
            [
                "knock-claim",
                request_id,
                "--home",
                str(self.bob_home),
                "--json",
            ]
        )
        self.assertEqual(code, 0, msg=err)
        pending_view = json.loads(out)
        self.assertEqual(pending_view["status"], "PENDING")
        self.assertTrue(pending_path.is_file())
        self.assertNotIn(state.claim_secret, out)
        self.assertNotIn(state.token, out)

        # 机主批准后再次 knock-claim：落盘正式 Profile、删除临时文件、输出配置
        state.approve()
        code, out, err = _run_cli(
            [
                "knock-claim",
                request_id,
                "--home",
                str(self.bob_home),
                "--json",
            ]
        )
        self.assertEqual(code, 0, msg=err)
        self.assertNotIn("Traceback", err)
        claimed = json.loads(out)
        self.assertEqual(claimed["status"], "CLAIMED")
        self.assertEqual(claimed["profile"], "dana-remote")
        self.assertEqual(claimed["user_id"], "dana")
        self.assertEqual(claimed["token_prefix"], state.token[:12])
        self.assertEqual(claimed["url"], base_url)
        self.assertFalse(pending_path.exists())
        self.assertNotIn(state.token, out)
        self.assertNotIn(state.claim_secret, out)
        self.assertNotIn(state.token, err)
        self.assertNotIn(state.claim_secret, err)
        self.assertIn("https://opencode.ai/config.json", json.dumps(claimed))
        self.assertIn("mcpServers", json.dumps(claimed))
        self.assertNotIn(
            state.token, json.dumps(claimed["opencode_config"], ensure_ascii=False)
        )
        self.assertNotIn(
            state.token, json.dumps(claimed["workbuddy_config"], ensure_ascii=False)
        )

        profile_path = self.bob_home / "remote-profiles" / "dana-remote.json"
        self.assertTrue(profile_path.is_file())
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(profile_path.stat().st_mode), 0o600)
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        self.assertEqual(profile["token"], state.token)
        self.assertEqual(profile["token_prefix"], state.token[:12])
        self.assertEqual(profile["token_id"], state.token_id)
        self.assertEqual(profile["user_id"], "dana")
        self.assertEqual(profile["url"], base_url)
        self.assertEqual(profile["label"], "Dana 笔记本")
        self.assertIs(profile["allow_insecure_http"], False)

        # 保存的 Profile 可直接构造可用客户端访问 whoami
        client = remote_client.make_client_from_profile(
            "dana-remote", home=self.bob_home
        )
        whoami = client.whoami()
        self.assertEqual(whoami["id"], "dana")
        self.assertGreaterEqual(state.whoami_calls, 2)

        # 已领取并删除临时文件后再次 knock-claim：安全报错且无 Traceback/明文
        code, out, err = _run_cli(
            [
                "knock-claim",
                request_id,
                "--home",
                str(self.bob_home),
            ]
        )
        self.assertNotEqual(code, 0)
        self.assertNotIn("Traceback", err)
        self.assertNotIn(state.token, err)
        self.assertNotIn(state.claim_secret, err)

    def test_knock_wait_auto_polls_and_saves_usable_profile(self) -> None:
        from clearlink import remote_client

        state = _MockKnockState(auto_approve_after=2)
        base_url = self._start_mock(state)
        code, out, err = _run_cli(
            [
                "knock",
                base_url,
                "--name",
                "Dana（合作方）",
                "--purpose",
                "联合分析海洋遥感数据",
                "--user",
                "dana",
                "--profile",
                "dana-wait",
                "--label",
                "Dana 工作站",
                "--wait",
                "--poll-interval",
                "0.02",
                "--timeout",
                "5",
                "--home",
                str(self.bob_home),
            ]
        )
        self.assertEqual(code, 0, msg=err)
        self.assertNotIn("Traceback", err)
        self.assertIn("建联申请已批准并领取成功", out)
        self.assertIn("dana-wait", out)
        self.assertIn("https://opencode.ai/config.json", out)
        self.assertIn("mcpServers", out)
        self.assertNotIn(state.token, out)
        self.assertNotIn(state.claim_secret, out)
        self.assertNotIn(state.token, err)
        self.assertNotIn(state.claim_secret, err)
        self.assertGreaterEqual(state.status_polls, 2)
        self.assertEqual(state.token_claims, 1)
        self.assertGreaterEqual(state.whoami_calls, 1)
        pending_path = (
            self.bob_home
            / "remote-profiles"
            / f".knock-{state.request_id}.json"
        )
        self.assertFalse(pending_path.exists())
        profile = remote_client.load_profile("dana-wait", home=self.bob_home)
        self.assertEqual(profile["token"], state.token)
        self.assertEqual(profile["user_id"], "dana")
        self.assertEqual(profile["url"], base_url)
        client = remote_client.make_client_from_profile(
            "dana-wait", home=self.bob_home
        )
        self.assertEqual(client.whoami()["id"], "dana")

    def test_knock_wait_timeout_keeps_pending_file_and_denied_cleans_up(self) -> None:
        # 超时：保留临时文件，提示稍后 knock-claim，返回非 0，不泄露凭据
        timeout_home = self.tmpdir / "timeout-home"
        timeout_home.mkdir()
        state_timeout = _MockKnockState()
        base_url_timeout = self._start_mock(state_timeout)
        code, out, err = _run_cli(
            [
                "knock",
                base_url_timeout,
                "--name",
                "Timeout User",
                "--purpose",
                "等待超时验证",
                "--wait",
                "--poll-interval",
                "0.02",
                "--timeout",
                "0.08",
                "--home",
                str(timeout_home),
                "--json",
            ]
        )
        self.assertNotEqual(code, 0)
        payload = json.loads(out)
        self.assertIs(payload["timed_out"], True)
        self.assertIn("knock-claim", payload["next_command"])
        self.assertNotIn(state_timeout.claim_secret, out)
        self.assertNotIn(state_timeout.claim_secret, err)
        self.assertNotIn("Traceback", err)
        pending_timeout = (
            timeout_home
            / "remote-profiles"
            / f".knock-{state_timeout.request_id}.json"
        )
        self.assertTrue(pending_timeout.is_file())

        # 被拒绝：清理临时文件并返回非 0
        denied_home = self.tmpdir / "denied-home"
        denied_home.mkdir()
        state_denied = _MockKnockState(deny_after=1)
        base_url_denied = self._start_mock(state_denied)
        code, out, err = _run_cli(
            [
                "knock",
                base_url_denied,
                "--name",
                "Denied User",
                "--purpose",
                "拒绝清理验证",
                "--wait",
                "--poll-interval",
                "0.02",
                "--timeout",
                "2",
                "--home",
                str(denied_home),
                "--json",
            ]
        )
        self.assertNotEqual(code, 0)
        denied_payload = json.loads(out)
        self.assertEqual(denied_payload["status"], "DENIED")
        pending_denied = (
            denied_home
            / "remote-profiles"
            / f".knock-{state_denied.request_id}.json"
        )
        self.assertFalse(pending_denied.exists())
        self.assertNotIn(state_denied.claim_secret, out)
        self.assertNotIn(state_denied.claim_secret, err)

    def test_knock_list_sanitizes_ansi_osc_and_control_chars_from_dirty_sqlite(self) -> None:
        sanitized = cli._sanitize_terminal_text(
            "A\x1b[31mB\x1b]8;;https://evil.example\x07C\x1b]0;title\x1b\\D"
            "\x9b31mE\x00\x07\x7f\x85F"
        )
        self.assertFalse(any(
            ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in sanitized
        ))
        for visible in ("A", "B", "C", "D", "E", "F"):
            self.assertIn(visible, sanitized)

        db_path = self._seed_alice_db()
        dirty_id = "join_dirty0000000001"
        evil_name = (
            "Evil\x1b[31mRED\x1b[0m"
            "\x1b]8;;https://evil.example\x07link\x1b]8;;\x07"
        )
        evil_user = "u\x1b[2J\x9b31mser"
        evil_org = "org\x1b]0;title\x07\x07"
        evil_purpose = (
            "purpose\x1b[31m\x1b]8;;https://evil.example\x07hot\x1b]8;;\x07\r\nnext"
        )
        evil_note = "note\x1b[0m\x1b]8;;https://evil.example\x07更多"
        store = Store(db_path)
        try:
            RemoteAuthStore(store)  # 确保 join_requests 表已创建
            with store.transaction():
                store.conn.execute(
                    """INSERT INTO join_requests
                    (id, requester_name, requested_user_id, org, purpose, label,
                     claim_secret_hash, status, created_at, expires_at,
                     decided_by, decided_at, decision_note, approved_user_id,
                     approved_role, approved_clearance, token_ttl_seconds,
                     claimed_at, claimed_token_id)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        dirty_id,
                        evil_name,
                        evil_user,
                        evil_org,
                        evil_purpose,
                        "label\x1b[31m",
                        "a" * 64,
                        "PENDING",
                        _utc_iso_offset(-1) + "\x1b[31m",
                        _utc_iso_offset(24),
                        "alice\x1b[5m",
                        _utc_iso_offset(-0.5),
                        evil_note,
                        "dana\x1b[31m",
                        "member",
                        "AMBER",
                        2592000,
                        None,
                        None,
                    ),
                )
        finally:
            store.close()

        code, out, err = _run_cli(
            ["knock-list", "--home", str(self.alice_home)]
        )
        self.assertEqual(code, 0, msg=err)
        self.assertIn(dirty_id, out)
        self.assertIn("Evil", out)
        self.assertIn("RED", out)
        self.assertIn("link", out)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x1b", err)
        for ch in out:
            if ch == "\n":
                continue
            self.assertGreaterEqual(ord(ch), 0x20)
            self.assertFalse(0x7F <= ord(ch) <= 0x9F)

        # 审批命令输出同样保持终端净化（正常备注 + 历史脏数据字段不泄出控制字符）
        code, approve_out, approve_err = _run_cli(
            [
                "knock-approve",
                dirty_id,
                "--by",
                "alice",
                "--user",
                "dana",
                "--note",
                "同意建立协作",
                "--home",
                str(self.alice_home),
            ]
        )
        self.assertEqual(code, 0, msg=approve_err)
        self.assertNotIn("\x1b", approve_out)
        self.assertNotIn("\x07", approve_out)
        self.assertNotIn("\x9b", approve_out)
        for ch in approve_out:
            if ch == "\n":
                continue
            self.assertGreaterEqual(ord(ch), 0x20)
            self.assertFalse(0x7F <= ord(ch) <= 0x9F)

    def test_knock_wait_retries_after_rate_limit_429(self) -> None:
        from clearlink import remote_client

        state = _MockKnockState(auto_approve_after=1, rate_limit_times=1)
        base_url = self._start_mock(state)
        code, out, err = _run_cli(
            [
                "knock",
                base_url,
                "--name",
                "Dana（合作方）",
                "--purpose",
                "429 退避后成功领取",
                "--user",
                "dana",
                "--profile",
                "dana-backoff",
                "--wait",
                "--poll-interval",
                "0.02",
                "--timeout",
                "5",
                "--home",
                str(self.bob_home),
            ]
        )
        self.assertEqual(code, 0, msg=err)
        self.assertEqual(state.rate_limit_hits, 1)
        self.assertEqual(state.token_claims, 1)
        self.assertIn("429", err)
        self.assertIn("限流", err)
        self.assertNotIn("Traceback", err)
        self.assertIn("建联申请已批准并领取成功", out)
        self.assertNotIn(state.token, out)
        self.assertNotIn(state.token, err)
        self.assertNotIn(state.claim_secret, out)
        self.assertNotIn(state.claim_secret, err)
        pending_path = (
            self.bob_home
            / "remote-profiles"
            / f".knock-{state.request_id}.json"
        )
        self.assertFalse(pending_path.exists())
        profile = remote_client.load_profile("dana-backoff", home=self.bob_home)
        self.assertEqual(profile["token"], state.token)
        self.assertEqual(profile["user_id"], "dana")

    def test_documented_knock_commands_parse(self) -> None:
        parser = cli._build_parser()
        # 兼容开源发布仓（docs/protocol/）与开发工作区（docs/specs/）路径
        spec_doc = ROOT / "docs" / "protocol" / "04-remote-collaboration.md"
        if not spec_doc.exists():
            spec_doc = ROOT / "docs" / "specs" / "04-remote-collaboration.md"
        docs = [
            ROOT / "docs" / "remote-collaboration.md",
            spec_doc,
        ]
        commands: List[tuple[str, str]] = []
        for doc in docs:
            text = doc.read_text(encoding="utf-8")
            for line in text.splitlines():
                stripped = line.strip()
                if re.match(
                    r"^python\s+scripts[\\/]clearlink\.py\s+knock(?:\s|-)",
                    stripped,
                ):
                    commands.append((doc.name, stripped))
        self.assertGreaterEqual(len(commands), 5, msg=f"文档中 knock 命令过少: {commands!r}")
        seen: set[str] = set()
        for doc_name, command in commands:
            normalized = command.replace("\\", "/")
            tokens = shlex.split(normalized, posix=True)
            self.assertEqual(tokens[0], "python")
            self.assertTrue(tokens[1].endswith("clearlink.py"))
            argv = tokens[2:]
            with self.subTest(doc=doc_name, command=command):
                parsed = parser.parse_args(argv)
                self.assertIn(
                    parsed.command,
                    {
                        "knock",
                        "knock-claim",
                        "knock-list",
                        "knock-approve",
                        "knock-deny",
                    },
                )
                self.assertTrue(callable(parsed.func))
                seen.add(parsed.command)
        self.assertEqual(
            seen,
            {"knock", "knock-claim", "knock-list", "knock-approve", "knock-deny"},
        )


class ServeGatewayCliSecurityTestCase(unittest.TestCase):
    """serve-gateway 服务端安全校验的 CLI 透传回归测试。"""

    def test_serve_gateway_rejects_non_loopback_plain_http_without_flag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="clearlink_serve_gateway_") as tmp:
            code, out, err = _run_cli(
                [
                    "serve-gateway",
                    "--host",
                    "0.0.0.0",
                    "--port",
                    "0",
                    "--home",
                    tmp,
                ]
            )
        self.assertNotEqual(code, 0, msg=f"stdout={out!r}, stderr={err!r}")
        self.assertNotIn("Traceback", err)
        self.assertIn("VALIDATION_ERROR", err)
        self.assertIn("--allow-insecure-http", err)


class RunMcpRemoteEntryTestCase(unittest.TestCase):
    """scripts/run_mcp.py 远程入口的安全拒绝与友好报错测试。"""

    def _run_mcp(self, *args: str, env: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(RUN_MCP), *args],
            cwd=str(ROOT),
            env=env if env is not None else _clean_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )

    def test_remote_insecure_http_rejected(self) -> None:
        # 非本机明文 HTTP 且未加 --allow-insecure-http：必须被拒绝并退出非 0
        proc = self._run_mcp("--remote", "http://example.com")
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "")
        self.assertNotIn("Traceback", proc.stderr)
        stderr_lower = proc.stderr.lower()
        self.assertTrue(
            "https" in stderr_lower or "allow-insecure-http" in stderr_lower,
            msg=f"应提示需要 HTTPS 或 --allow-insecure-http，实际: {proc.stderr!r}",
        )

        # 环境变量 CLEARLINK_REMOTE_URL 同样进入远程模式并拒绝明文 HTTP
        env = _clean_env(
            CLEARLINK_REMOTE_URL="http://example.com",
            CLEARLINK_REMOTE_TOKEN="cltok_dummy_should_not_be_printed",
        )
        proc2 = self._run_mcp(env=env)
        self.assertNotEqual(proc2.returncode, 0)
        self.assertEqual(proc2.stdout.strip(), "")
        self.assertNotIn("Traceback", proc2.stderr)
        self.assertNotIn("cltok_dummy_should_not_be_printed", proc2.stderr)
        stderr2 = proc2.stderr.lower()
        self.assertTrue(
            "https" in stderr2 or "allow-insecure-http" in stderr2,
            msg=f"应提示需要 HTTPS 或 --allow-insecure-http，实际: {proc2.stderr!r}",
        )

    def test_remote_profile_missing_reports_error_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="clearlink_remote_missing_") as tmp:
            proc = self._run_mcp("--profile", "not-exist-profile", "--home", tmp)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "")
        self.assertNotIn("Traceback", proc.stderr)
        self.assertIn("Profile", proc.stderr)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
