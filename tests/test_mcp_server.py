"""MCP stdio 服务协议与工具验收测试（零第三方依赖）。"""

import _bootstrap  # noqa: F401

import contextlib
import io
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

from clearlink import __version__ as PACKAGE_VERSION
from clearlink.mcp_server import DEFAULT_PROTOCOL_VERSION, SERVER_VERSION, run_stdio
from clearlink.seed import seed_demo
from clearlink.service import ClearLinkService
from clearlink.store import Store

ROOT = Path(__file__).resolve().parents[1]
RUN_MCP = ROOT / "scripts" / "run_mcp.py"

R10_TOOL_NAMES = [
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
]

RAW_SECRETS = [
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


class MCPClient:
    """以子进程方式启动 scripts/run_mcp.py 的测试客户端。"""

    def __init__(
        self,
        db_path: Path,
        user: str,
        *,
        use_home: bool = False,
        cwd: Optional[Path] = None,
    ) -> None:
        env = os.environ.copy()
        for key in ("CLEARLINK_DB_PATH", "CLEARLINK_HOME", "CLEARLINK_USER"):
            env.pop(key, None)
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        cmd = [sys.executable, "-u", str(RUN_MCP), "--user", user]
        if use_home:
            cmd += ["--home", str(db_path.parent)]
        else:
            cmd += ["--db", str(db_path)]
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(cwd or ROOT),
            env=env,
            bufsize=1,
        )
        self.raw_lines: List[str] = []
        self._lines: "queue.Queue[Optional[str]]" = queue.Queue()
        self._reader = threading.Thread(target=self._read_stdout, daemon=True)
        self._reader.start()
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

    def send_raw(self, line: str) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def send_json(self, obj: Dict[str, Any]) -> None:
        self.send_raw(json.dumps(obj, ensure_ascii=False))

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        message: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self.send_json(message)

    def read_message(self, timeout: float = 15.0) -> Dict[str, Any]:
        try:
            item = self._lines.get(timeout=timeout)
        except queue.Empty as exc:
            raise AssertionError(f"等待 MCP 响应超时（{timeout}s）") from exc
        if item is None:
            stderr_text = ""
            if self.proc.poll() is not None and self.proc.stderr is not None:
                try:
                    stderr_text = self.proc.stderr.read()
                except Exception:
                    stderr_text = ""
            raise AssertionError(
                f"MCP 服务提前关闭 stdout（returncode={self.proc.poll()}）；stderr={stderr_text!r}"
            )
        return json.loads(item)

    def request(
        self,
        method: str,
        params: Optional[Any] = None,
        *,
        req_id: Optional[int] = None,
    ):
        if req_id is None:
            self._next_id += 1
            req_id = self._next_id
        message: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            message["params"] = params
        self.send_json(message)
        response = self.read_message()
        if response.get("id") != req_id:
            raise AssertionError(
                f"响应 id 不匹配：期望 {req_id!r}，实际 {response.get('id')!r}，响应={response!r}"
            )
        return req_id, response

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        params: Dict[str, Any] = {"name": name}
        if arguments is not None:
            params["arguments"] = arguments
        _, response = self.request("tools/call", params)
        return response

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self.proc.poll() is None:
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
        for stream in (self.proc.stdout, self.proc.stderr, self.proc.stdin):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass


def _seed_db(db_path: Path) -> None:
    store = Store(db_path)
    try:
        seed_demo(store)
    finally:
        store.close()


class McpStdioTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_mcp_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.db_path = self.tmpdir / "clearlink.db"
        _seed_db(self.db_path)

    def start(
        self, user: str, *, use_home: bool = False, cwd: Optional[Path] = None
    ) -> MCPClient:
        client = MCPClient(self.db_path, user, use_home=use_home, cwd=cwd)
        self.addCleanup(client.close)
        return client

    def assert_no_secrets(self, text: str) -> None:
        for secret in RAW_SECRETS:
            self.assertNotIn(secret, text, msg=f"响应泄露敏感值: {secret}")

    def assert_stdout_lines_are_json(self, client: MCPClient) -> None:
        client.close()
        self.assertEqual(client.proc.returncode, 0, msg="EOF 后服务应正常退出（退出码 0）")
        raw_lines = [line for line in client.raw_lines if line.strip()]
        self.assertGreater(len(raw_lines), 0)
        for line in raw_lines:
            parsed = json.loads(line)
            self.assertIsInstance(parsed, dict)
            self.assertEqual(parsed.get("jsonrpc"), "2.0")

    def initialize(self, client: MCPClient, protocol_version: str = "2025-06-18") -> Dict[str, Any]:
        req_id, response = client.request(
            "initialize",
            {
                "protocolVersion": protocol_version,
                "capabilities": {},
                "clientInfo": {"name": "clearlink-tests", "version": "1.0.0"},
            },
        )
        self.assertEqual(response["jsonrpc"], "2.0")
        self.assertEqual(response["id"], req_id)
        result = response["result"]
        self.assertEqual(result["protocolVersion"], protocol_version)
        self.assertIs(result["capabilities"]["tools"]["listChanged"], False)
        self.assertEqual(result["serverInfo"], {"name": "clearlink", "version": PACKAGE_VERSION})
        client.notify("notifications/initialized")
        return result

    def call_tool_ok(
        self,
        client: MCPClient,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        *,
        allow_secrets: bool = False,
    ):
        response = client.call_tool(name, arguments)
        self.assertIn("result", response, msg=f"工具 {name} 返回协议错误: {response!r}")
        result = response["result"]
        self.assertIs(result["isError"], False, msg=f"工具 {name} 调用失败: {result!r}")
        self.assertEqual(result["content"][0]["type"], "text")
        text = result["content"][0]["text"]
        payload = json.loads(text)
        self.assertIsInstance(payload, dict)
        if not allow_secrets:
            self.assert_no_secrets(text)
        return payload, text

    def call_tool_error(
        self,
        client: MCPClient,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        expected_code: Optional[str] = None,
    ):
        response = client.call_tool(name, arguments)
        self.assertIn("result", response, msg=f"工具 {name} 应返回工具级错误，实际: {response!r}")
        result = response["result"]
        self.assertIs(result["isError"], True, msg=f"工具 {name} 应失败: {result!r}")
        self.assertEqual(result["content"][0]["type"], "text")
        text = result["content"][0]["text"]
        payload = json.loads(text)
        self.assertIsInstance(payload, dict)
        self.assertIn("error", payload)
        error = payload["error"]
        self.assertIn("code", error)
        self.assertIn("message", error)
        self.assertIn("details", error)
        if expected_code is not None:
            self.assertEqual(error["code"], expected_code)
        return payload, text

    def test_handshake_tools_list_schema_and_ping(self) -> None:
        # 从非项目 cwd 启动并只用 --home，覆盖任意工作目录与默认 <home>/clearlink.db 路径解析
        bob = self.start("bob", use_home=True, cwd=self.tmpdir)
        self.initialize(bob, "2025-03-26")

        req_id, listed = bob.request("tools/list")
        self.assertEqual(listed["id"], req_id)
        tools = listed["result"]["tools"]
        self.assertEqual(len(tools), 15)
        self.assertEqual([tool["name"] for tool in tools], R10_TOOL_NAMES)
        for tool in tools:
            self.assertIsInstance(tool["description"], str)
            self.assertTrue(tool["description"])
            schema = tool["inputSchema"]
            self.assertEqual(schema["type"], "object")
            self.assertIsInstance(schema["properties"], dict)

        by_name = {tool["name"]: tool for tool in tools}
        self.assertEqual(by_name["clearlink_whoami"]["inputSchema"]["properties"], {})
        self.assertEqual(
            by_name["clearlink_search_catalog"]["inputSchema"]["properties"]["zone"]["enum"],
            ["GREEN", "AMBER"],
        )
        self.assertEqual(
            by_name["clearlink_get_wiki"]["inputSchema"]["required"], ["resource_id"]
        )
        self.assertEqual(
            by_name["clearlink_read_resource"]["inputSchema"]["required"], ["resource_id"]
        )
        request_schema = by_name["clearlink_request_access"]["inputSchema"]
        self.assertEqual(request_schema["required"], ["purpose", "items"])
        item_schema = request_schema["properties"]["items"]["items"]
        self.assertEqual(item_schema["required"], ["resource_id", "requested_mode"])
        self.assertIn("reason", item_schema["properties"])
        self.assertEqual(
            item_schema["properties"]["requested_mode"]["enum"],
            ["summary", "excerpt", "redacted", "original"],
        )
        self.assertEqual(
            by_name["clearlink_check_request"]["inputSchema"]["required"], ["request_id"]
        )
        self.assertEqual(
            by_name["clearlink_list_approvals"]["inputSchema"]["properties"]["status"]["enum"],
            ["PENDING", "ALL"],
        )
        decide_schema = by_name["clearlink_decide_batch"]["inputSchema"]
        self.assertEqual(decide_schema["required"], ["request_id", "decisions"])
        decision_schema = decide_schema["properties"]["decisions"]["items"]
        self.assertEqual(decision_schema["required"], ["item_id", "decision"])
        self.assertEqual(decision_schema["properties"]["decision"]["enum"], ["approve", "deny"])
        self.assertIn("approved_mode", decision_schema["properties"])
        self.assertEqual(
            by_name["clearlink_fetch_grant"]["inputSchema"]["required"], ["grant_id"]
        )
        publish_schema = by_name["clearlink_publish_wiki"]["inputSchema"]
        self.assertEqual(publish_schema["required"], ["resource_id", "abstract"])
        for key in ("topics", "entities", "highlights", "suggested_questions", "generated_by"):
            self.assertIn(key, publish_schema["properties"])
        self.assertEqual(
            by_name["clearlink_audit_tail"]["inputSchema"]["properties"]["limit"]["type"],
            "integer",
        )
        self.assertEqual(
            by_name["clearlink_list_grants"]["inputSchema"]["properties"]["status"]["type"],
            "string",
        )

        _, pong = bob.request("ping")
        self.assertEqual(pong["result"], {})
        self.assert_stdout_lines_are_json(bob)

    def test_missing_user_returns_structured_error_and_keeps_running(self) -> None:
        client = self.start("nobody")
        self.initialize(client)
        self.call_tool_error(client, "clearlink_whoami", {}, "UNAUTHENTICATED")
        _, pong = client.request("ping")
        self.assertEqual(pong["result"], {})
        self.assert_stdout_lines_are_json(client)

    def test_bob_and_alice_collaboration_flow(self) -> None:
        bob = self.start("bob")
        self.initialize(bob)

        whoami, _ = self.call_tool_ok(bob, "clearlink_whoami")
        self.assertEqual(whoami["id"], "bob")
        self.assertEqual(whoami["role"], "member")
        self.assertEqual(whoami["clearance"], "AMBER")

        catalog, _ = self.call_tool_ok(
            bob, "clearlink_search_catalog", {"query": "预算", "zone": "AMBER"}
        )
        self.assertGreaterEqual(catalog["count"], 1)
        budget_card = next(
            item for item in catalog["items"] if item["resource_id"] == "amber-q3-budget"
        )
        self.assertEqual(budget_card["zone"], "AMBER")
        self.assertIsNotNone(budget_card["wiki"])

        wiki, _ = self.call_tool_ok(
            bob, "clearlink_get_wiki", {"resource_id": "amber-q3-budget"}
        )
        self.assertEqual(wiki["access"], "approval_required")
        self.assertEqual(wiki["wiki"]["wiki_version"], 1)

        green, _ = self.call_tool_ok(
            bob, "clearlink_read_resource", {"resource_id": "green-team-handbook"}
        )
        self.assertEqual(green["zone"], "GREEN")
        self.assertIn("团队协作手册", green["content"])

        self.call_tool_error(
            bob,
            "clearlink_read_resource",
            {"resource_id": "amber-q3-budget"},
            "APPROVAL_REQUIRED",
        )

        created, _ = self.call_tool_ok(
            bob,
            "clearlink_request_access",
            {
                "purpose": "Q3 项目联合风险评估",
                "question": "请提供预算科目与供应商风险的受控信息",
                "items": [
                    {
                        "resource_id": "amber-q3-budget",
                        "requested_mode": "redacted",
                        "reason": "需要预算科目用于评估",
                    },
                    # reason 可选：不传也应被接受
                    {"resource_id": "amber-vendor-risk", "requested_mode": "summary"},
                ],
            },
        )
        self.assertEqual(len(created["requests"]), 1)
        req = created["requests"][0]
        request_id = req["request_id"]
        self.assertEqual(req["owner_id"], "alice")
        self.assertEqual(req["status"], "PENDING")
        self.assertEqual(len(req["items"]), 2)
        item_by_res = {item["resource_id"]: item["item_id"] for item in req["items"]}
        budget_item = item_by_res["amber-q3-budget"]
        vendor_item = item_by_res["amber-vendor-risk"]

        checked, _ = self.call_tool_ok(
            bob, "clearlink_check_request", {"request_id": request_id}
        )
        self.assertEqual(checked["request_id"], request_id)
        self.assertEqual(checked["status"], "PENDING")
        self.assertEqual(len(checked["items"]), 2)

        self.call_tool_error(bob, "clearlink_list_approvals", {}, "PERMISSION_DENIED")
        self.call_tool_error(
            bob,
            "clearlink_decide_batch",
            {
                "request_id": request_id,
                "decisions": [
                    {"item_id": budget_item, "decision": "approve", "approved_mode": "redacted"},
                    {"item_id": vendor_item, "decision": "approve", "approved_mode": "summary"},
                ],
            },
            "PERMISSION_DENIED",
        )
        self.call_tool_error(bob, "clearlink_audit_tail", {"limit": 5}, "PERMISSION_DENIED")

        alice = self.start("alice")
        self.initialize(alice)

        approvals, _ = self.call_tool_ok(
            alice, "clearlink_list_approvals", {"status": "PENDING"}
        )
        self.assertEqual(approvals["count"], 1)
        listed = next(
            r for r in approvals["requests"] if r["request_id"] == request_id
        )
        self.assertEqual(len(listed["items"]), 2)
        self.assertTrue(all(it["hash_matches_snapshot"] for it in listed["items"]))
        self.assertTrue(all(it.get("wiki") is not None for it in listed["items"]))

        decided, _ = self.call_tool_ok(
            alice,
            "clearlink_decide_batch",
            {
                "request_id": request_id,
                "note": "仅批准预算脱敏件",
                "decisions": [
                    {
                        "item_id": budget_item,
                        "decision": "approve",
                        "approved_mode": "redacted",
                    },
                    {"item_id": vendor_item, "decision": "deny", "note": "风险报告暂不释放"},
                ],
            },
        )
        self.assertEqual(decided["status"], "PARTIAL")
        self.assertEqual(len(decided["grants"]), 1)
        grant_id = decided["grants"][0]["grant_id"]
        decided_by_res = {it["resource_id"]: it for it in decided["items"]}
        self.assertEqual(decided_by_res["amber-q3-budget"]["status"], "APPROVED")
        self.assertEqual(decided_by_res["amber-vendor-risk"]["status"], "DENIED")

        alice_grants, _ = self.call_tool_ok(
            alice, "clearlink_list_grants", {"status": "ACTIVE"}
        )
        self.assertIn(grant_id, [g["id"] for g in alice_grants["grants"]])
        listed_grant = next(g for g in alice_grants["grants"] if g["id"] == grant_id)
        self.assertEqual(listed_grant["grant_id"], grant_id)
        self.assertEqual(listed_grant["grant_id"], listed_grant["id"])

        # 机主不是被授权人，不能兑换 grant
        self.call_tool_error(
            alice, "clearlink_fetch_grant", {"grant_id": grant_id}, "PERMISSION_DENIED"
        )

        published, _ = self.call_tool_ok(
            alice,
            "clearlink_publish_wiki",
            {
                "resource_id": "amber-hiring-plan",
                "abstract": (
                    "更新后的招聘计划摘要：说明岗位编制与目标院校，"
                    "不包含候选人联系方式或薪资敏感细节。"
                ),
                "topics": ["秋季招聘", "岗位编制"],
                "entities": ["招聘组"],
                "highlights": ["包含岗位与院校信息"],
                "suggested_questions": ["招聘岗位有哪些？"],
                "generated_by": "manual",
            },
        )
        self.assertEqual(published["wiki_version"], 2)
        self.assertEqual(published["wiki"]["generated_by"], "manual")

        # 含敏感值的 Wiki 必须拒绝，且错误文本不得回显敏感值
        bad_wiki, bad_text = self.call_tool_error(
            alice,
            "clearlink_publish_wiki",
            {
                "resource_id": "amber-hiring-plan",
                "abstract": (
                    "包含敏感邮箱 zhangwei@example.com 与密钥 "
                    "sk-demo-1234567890abcdef 的摘要不应发布。"
                ),
            },
            "VALIDATION_ERROR",
        )
        self.assertNotIn("zhangwei@example.com", bad_text)
        self.assertNotIn("sk-demo-1234567890abcdef", bad_text)
        self.assertIn("types", bad_wiki["error"]["details"])

        self.call_tool_error(
            bob,
            "clearlink_publish_wiki",
            {
                "resource_id": "amber-hiring-plan",
                "abstract": "成员不应该能发布 Wiki 摘要内容。",
            },
            "PERMISSION_DENIED",
        )

        tail, _ = self.call_tool_ok(alice, "clearlink_audit_tail", {"limit": 20})
        self.assertIs(tail["chain"]["valid"], True)
        self.assertGreater(len(tail["events"]), 0)

        # 被授权人 bob 兑换授权：机主显式 redacted 按脱敏全文发放；一周内不限次数
        fetched, fetched_text = self.call_tool_ok(
            bob,
            "clearlink_fetch_grant",
            {"grant_id": grant_id},
        )
        self.assertEqual(fetched["grant_id"], grant_id)
        self.assertEqual(fetched["mode"], "redacted")
        self.assertEqual(fetched["effective_mode"], "redacted")
        self.assertEqual(fetched["uses_left"], -1)
        self.assertTrue(fetched["unlimited"])
        self.assertIn("服务器采购", fetched["content"])
        self.assertIn("12 万元", fetched["content"])
        self.assertIn("[REDACTED:EMAIL]", fetched["content"])
        self.assert_no_secrets(fetched_text)
        self.assertEqual(fetched["manifest"]["grant_id"], grant_id)
        self.assertEqual(fetched["manifest"]["mode"], "redacted")

        # 再次兑换仍成功（不限次数，授权保持 ACTIVE）
        fetched2, _ = self.call_tool_ok(
            bob,
            "clearlink_fetch_grant",
            {"grant_id": grant_id},
        )
        self.assertEqual(fetched2["content"], fetched["content"])
        self.assertEqual(fetched2["uses_left"], -1)

        active_grants, _ = self.call_tool_ok(
            bob, "clearlink_list_grants", {"status": "ACTIVE"}
        )
        self.assertIn(grant_id, [g["id"] for g in active_grants["grants"]])
        for entry in active_grants["grants"]:
            self.assertEqual(entry["grant_id"], entry["id"])

        checked_after, _ = self.call_tool_ok(
            bob, "clearlink_check_request", {"request_id": request_id}
        )
        self.assertEqual(checked_after["status"], "PARTIAL")
        after_by_res = {it["resource_id"]: it for it in checked_after["items"]}
        self.assertEqual(after_by_res["amber-q3-budget"]["grant_id"], grant_id)

        # 协议级错误：服务不得崩溃，且仍能继续响应
        bob.send_raw("{not valid json")
        parse_error = bob.read_message()
        self.assertEqual(parse_error["id"], None)
        self.assertEqual(parse_error["error"]["code"], -32700)

        _, unknown_method = bob.request("does/not/exist", {})
        self.assertEqual(unknown_method["error"]["code"], -32601)

        bob.send_json(
            {"jsonrpc": "2.0", "id": 9001, "method": "tools/call", "params": {"arguments": {}}}
        )
        invalid_params = bob.read_message()
        self.assertEqual(invalid_params["id"], 9001)
        self.assertEqual(invalid_params["error"]["code"], -32602)

        bob.send_json(
            {"jsonrpc": "2.0", "id": 9002, "method": "tools/call", "params": []}
        )
        invalid_params_type = bob.read_message()
        self.assertEqual(invalid_params_type["id"], 9002)
        self.assertEqual(invalid_params_type["error"]["code"], -32602)

        unknown_tool = bob.call_tool("clearlink_unknown_tool", {})
        self.assertEqual(unknown_tool["error"]["code"], -32602)

        self.call_tool_error(bob, "clearlink_get_wiki", {}, "VALIDATION_ERROR")
        self.call_tool_error(
            bob,
            "clearlink_get_wiki",
            {"resource_id": "no-such-resource"},
            "NOT_FOUND",
        )

        _, pong = bob.request("ping")
        self.assertEqual(pong["result"], {})
        still_ok, _ = self.call_tool_ok(bob, "clearlink_whoami")
        self.assertEqual(still_ok["id"], "bob")

        self.assert_stdout_lines_are_json(alice)
        self.assert_stdout_lines_are_json(bob)


class RunStdioUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_mcp_io_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.db_path = self.tmpdir / "clearlink.db"
        _seed_db(self.db_path)
        self.store = Store(self.db_path)
        self.addCleanup(self.store.close)
        self.bob = ClearLinkService(self.store, "bob")

    def test_server_version_tracks_package_version(self) -> None:
        self.assertEqual(SERVER_VERSION, PACKAGE_VERSION)

    def test_default_protocol_version_notifications_and_error_codes(self) -> None:
        lines = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            json.dumps({"jsonrpc": "2.0", "id": 99, "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "clearlink_whoami"},
                }
            ),
            "{bad json",
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "unknown/method"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"arguments": {}},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": "clearlink_get_wiki", "arguments": {}},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {
                        "name": "clearlink_get_wiki",
                        "arguments": {"resource_id": "missing"},
                    },
                }
            ),
        ]
        out = io.StringIO()
        code = run_stdio(self.bob, io.StringIO("\n".join(lines) + "\n"), out)
        self.assertEqual(code, 0)
        messages = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        # notifications/initialized 不产生响应，其余 9 条均有响应
        self.assertEqual(len(messages), 9)

        init = messages[0]
        self.assertEqual(init["id"], 1)
        self.assertEqual(init["result"]["protocolVersion"], DEFAULT_PROTOCOL_VERSION)
        self.assertIs(init["result"]["capabilities"]["tools"]["listChanged"], False)
        self.assertEqual(
            init["result"]["serverInfo"], {"name": "clearlink", "version": PACKAGE_VERSION}
        )
        self.assertEqual(messages[1]["id"], 2)
        self.assertEqual(messages[1]["result"], {})
        self.assertEqual(messages[2]["id"], 3)
        self.assertEqual(
            [tool["name"] for tool in messages[2]["result"]["tools"]], R10_TOOL_NAMES
        )
        self.assertEqual(messages[3]["id"], 4)
        self.assertIs(messages[3]["result"]["isError"], False)
        who = json.loads(messages[3]["result"]["content"][0]["text"])
        self.assertEqual(who["id"], "bob")

        self.assertIsNone(messages[4]["id"])
        self.assertEqual(messages[4]["error"]["code"], -32700)
        self.assertEqual(messages[5]["id"], 5)
        self.assertEqual(messages[5]["error"]["code"], -32601)
        self.assertEqual(messages[6]["id"], 6)
        self.assertEqual(messages[6]["error"]["code"], -32602)

        self.assertEqual(messages[7]["id"], 7)
        self.assertIs(messages[7]["result"]["isError"], True)
        error7 = json.loads(messages[7]["result"]["content"][0]["text"])["error"]
        self.assertEqual(error7["code"], "VALIDATION_ERROR")

        self.assertEqual(messages[8]["id"], 8)
        self.assertIs(messages[8]["result"]["isError"], True)
        error8 = json.loads(messages[8]["result"]["content"][0]["text"])["error"]
        self.assertEqual(error8["code"], "NOT_FOUND")

    def test_eof_and_blank_lines_exit_zero_without_output(self) -> None:
        out = io.StringIO()
        self.assertEqual(run_stdio(self.bob, io.StringIO(""), out), 0)
        self.assertEqual(out.getvalue(), "")

        out2 = io.StringIO()
        self.assertEqual(run_stdio(self.bob, io.StringIO("\n  \n\n"), out2), 0)
        self.assertEqual(out2.getvalue(), "")

    def test_unexpected_exception_returns_safe_internal_error(self) -> None:
        class _BoomService:
            def whoami(self):
                raise RuntimeError("内部细节泄露测试 sk-demo-1234567890abcdef")

        lines = [
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "clearlink_whoami"},
                }
            ),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        ]
        out = io.StringIO()
        stderr_capture = io.StringIO()
        with contextlib.redirect_stderr(stderr_capture):
            code = run_stdio(_BoomService(), io.StringIO("\n".join(lines) + "\n"), out)
        self.assertEqual(code, 0)
        messages = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(messages), 2)
        result = messages[0]["result"]
        self.assertIs(result["isError"], True)
        text = result["content"][0]["text"]
        payload = json.loads(text)
        self.assertEqual(payload["error"]["code"], "INTERNAL_ERROR")
        self.assertNotIn("sk-demo-1234567890abcdef", text)
        self.assertNotIn("内部细节泄露测试", text)
        self.assertNotIn("RuntimeError", text)
        self.assertEqual(messages[1]["result"], {})


if __name__ == "__main__":
    unittest.main()
