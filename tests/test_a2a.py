import _bootstrap  # noqa: F401

import contextlib
import io
import json
import threading
import unittest
import urllib.error
import urllib.request
from typing import Any, Dict, Optional, Tuple

from clearlink import __version__, a2a
from clearlink.errors import AuthenticationError, ValidationError
from helpers import DemoTestCase

# 种子数据里的原文敏感值（虚构演示数据）；任何 A2A 响应/错误都不得包含
RAW_SECRETS = [
    "zhangwei@example.com",
    "13800138000",
    "11010519491231002X",
    "6222020200112233446",
    "sk-demo-1234567890abcdef",
    "8.5 折",
    "lina@vendor-example.com",
    "13900139000",
    "15 万元",
    "13700137000",
    "zhaomin@example.com",
    "80 万元",
    "25k",
    "张伟",
    "李娜",
    "王强",
    "赵敏",
    "深蓝智能科技有限公司",
    "2.4 亿元",
]


class A2ATestCase(DemoTestCase):
    """A2A 最小桥测试基类：起线程 + port=0，自动清理。"""

    def _start_server(self, user_id: str = "bob", base_url: Optional[str] = None):
        server = a2a.make_server(self.store, user_id, host="127.0.0.1", port=0, base_url=base_url)
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
            name=f"a2a-test-{user_id}",
        )
        thread.start()

        def cleanup() -> None:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()

        self.addCleanup(cleanup)
        port = server.server_address[1]
        return server, thread, f"http://127.0.0.1:{port}"

    def _http(
        self,
        method: str,
        url: str,
        payload: Optional[Dict[str, Any]] = None,
        raw_body: Optional[Any] = None,
    ) -> Tuple[int, Any, str, str]:
        data: Optional[bytes] = None
        if raw_body is not None:
            data = raw_body if isinstance(raw_body, bytes) else raw_body.encode("utf-8")
        elif payload is not None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(url, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        # 显式禁用代理，避免访问本地测试服务时被系统代理劫持
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=10) as resp:
                body = resp.read().decode("utf-8")
                return resp.status, json.loads(body), body, resp.headers.get("Content-Type", "")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(body)
            except ValueError:
                parsed = None
            return exc.code, parsed, body, exc.headers.get("Content-Type", "")

    def _rpc(self, base_url: str, payload: Dict[str, Any]) -> Tuple[int, Any, str, str]:
        return self._http("POST", base_url + "/", payload=payload)

    def _assert_no_secrets(self, raw: str) -> None:
        for secret in RAW_SECRETS:
            self.assertNotIn(secret, raw, msg=f"A2A 响应泄露敏感值: {secret}")

    def _send_data_message(
        self,
        base_url: str,
        body: Dict[str, Any],
        *,
        request_id: str = "rpc-1",
        message_id: str = "msg-1",
    ) -> Tuple[int, Any, str, str]:
        payload = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "message/send",
            "params": {
                "message": {
                    "messageId": message_id,
                    "role": "ROLE_USER",
                    "parts": [{"data": body, "mediaType": "application/json"}],
                }
            },
        }
        return self._rpc(base_url, payload)

    def _create_request(self, base_url: str, purpose: str, items, request_id: str = "create-1") -> Tuple[Dict[str, Any], str]:
        body = {"action": "request_access", "purpose": purpose, "items": items}
        status, resp, raw, _ = self._send_data_message(base_url, body, request_id=request_id)
        self.assertEqual(status, 200)
        self.assertIn("result", resp, msg=f"unexpected response: {resp}")
        return resp["result"]["task"], raw

    def _get_task(self, base_url: str, task_id: Any, request_id: str = "get-1") -> Tuple[int, Any, str, str]:
        payload = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tasks/get",
            "params": {"taskId": task_id},
        }
        return self._rpc(base_url, payload)


class AgentCardTests(A2ATestCase):
    def test_agent_card_declares_v1_interface_and_extension(self):
        _server, _thread, base = self._start_server("bob")
        status, card, raw, content_type = self._http("GET", base + "/.well-known/agent-card.json")
        self.assertEqual(status, 200)
        self.assertIn("application/json", content_type)
        self.assertEqual(card["name"], "ClearLink")
        self.assertEqual(card["version"], __version__)
        self.assertTrue(card["description"])

        interfaces = card["supportedInterfaces"]
        self.assertEqual(len(interfaces), 1)
        iface = interfaces[0]
        self.assertEqual(iface["url"], base)
        self.assertEqual(iface["protocolBinding"], "JSONRPC")
        self.assertEqual(iface["protocolVersion"], "1.0")

        caps = card["capabilities"]
        self.assertFalse(caps["streaming"])
        self.assertFalse(caps["pushNotifications"])
        self.assertEqual(len(caps["extensions"]), 1)
        ext = caps["extensions"][0]
        self.assertEqual(ext["uri"], "https://clearlink.dev/extensions/data-governance/v1")
        self.assertEqual(ext["description"], "ClearLink 三区分类 + Wiki 摘要 + 批量审批扩展（草案）")
        self.assertFalse(ext["required"])
        self.assertEqual(
            ext["params"],
            {
                "zones": ["GREEN", "AMBER", "RED"],
                "releaseModes": ["summary", "excerpt", "redacted", "original"],
                "approval": "wiki_then_batch_owner_approval",
                "wiki": True,
            },
        )

        self.assertIn("application/json", card["defaultInputModes"])
        self.assertIn("application/json", card["defaultOutputModes"])
        skills = {skill["id"]: skill for skill in card["skills"]}
        self.assertIn("request_access", skills)
        self.assertEqual(skills["request_access"]["name"], "批量数据访问申请")
        self.assertTrue(skills["request_access"]["description"])
        self._assert_no_secrets(raw)

    def test_agent_card_uses_configured_base_url(self):
        _server, _thread, base = self._start_server("bob", base_url="http://clearlink.example:9000/")
        status, card, raw, _ = self._http("GET", base + "/.well-known/agent-card.json")
        self.assertEqual(status, 200)
        self.assertEqual(card["supportedInterfaces"][0]["url"], "http://clearlink.example:9000")
        self._assert_no_secrets(raw)

    def test_make_server_rejects_unknown_user(self):
        with self.assertRaises(AuthenticationError):
            a2a.make_server(self.store, "nobody", port=0)

    def test_non_loopback_host_rejected_without_explicit_opt_in(self) -> None:
        expected_phrase = "A2A 桥仅用于本地实验演示，未提供认证/TLS"
        for host in ("0.0.0.0", "192.168.1.10", "::", "example.com"):
            with self.subTest(host=host):
                with self.assertRaises(ValidationError) as ctx:
                    a2a.make_server(self.store, "bob", host=host, port=0)
                self.assertIn(expected_phrase, str(ctx.exception.message))
                self.assertIn("--allow-insecure-http", str(ctx.exception.message))

        # 显式传入 allow_insecure_http=True 后才允许非回环监听
        server = a2a.make_server(
            self.store, "bob", host="0.0.0.0", port=0, allow_insecure_http=True
        )
        try:
            self.assertGreater(int(server.server_address[1]), 0)
        finally:
            server.server_close()

        # CLI 入口同样拒绝，且给出清晰安全提示、返回非 0
        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            rc = a2a.main(
                [
                    "--user",
                    "bob",
                    "--host",
                    "0.0.0.0",
                    "--port",
                    "0",
                    "--db",
                    str(self.store.db_path),
                ]
            )
        self.assertEqual(rc, 1)
        self.assertIn(expected_phrase, stderr_buf.getvalue())
        self.assertIn("--allow-insecure-http", stderr_buf.getvalue())

    def test_unknown_routes_and_server_stops_cleanly(self):
        server, thread, base = self._start_server("bob")
        self.assertTrue(thread.is_alive())

        status, body, _raw, content_type = self._http("GET", base + "/nope")
        self.assertEqual(status, 404)
        self.assertEqual(body["error"], "not_found")
        self.assertIn("application/json", content_type)

        status, body, _raw, _ct = self._http(
            "POST",
            base + "/nope",
            payload={"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {}},
        )
        self.assertEqual(status, 404)
        self.assertEqual(body["error"], "not_found")

        # 显式停机后线程退出；addCleanup 中的重复 shutdown/close 是幂等的
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
        self.assertFalse(thread.is_alive())


class MessageSendTests(A2ATestCase):
    def test_data_part_creates_amber_batch_request(self):
        _server, _thread, base = self._start_server("bob")
        request_body = {
            "action": "request_access",
            "purpose": "Q3 项目联合风险评估",
            "question": "请提供预算科目与招聘计划的受控信息",
            "items": [
                {"resource_id": "amber-q3-budget", "requested_mode": "redacted", "reason": "需要预算科目用于评估"},
                {"resource_id": "amber-hiring-plan", "requested_mode": "summary", "reason": "了解招聘编制"},
            ],
        }
        payload = {
            "jsonrpc": "2.0",
            "id": "rpc-1",
            "method": "message/send",
            "params": {
                "message": {
                    "messageId": "msg-1",
                    "role": "ROLE_USER",
                    "parts": [{"data": request_body, "mediaType": "application/json"}],
                }
            },
        }
        status, resp, raw, content_type = self._rpc(base, payload)
        self.assertEqual(status, 200)
        self.assertIn("application/json", content_type)
        self.assertEqual(resp["jsonrpc"], "2.0")
        self.assertEqual(resp["id"], "rpc-1")
        self.assertNotIn("error", resp)

        task = resp["result"]["task"]
        self.assertEqual(task["status"]["state"], "TASK_STATE_INPUT_REQUIRED")
        self.assertTrue(task["id"].startswith("req_"))
        self.assertTrue(task["contextId"].startswith("ctx_"))
        self.assertIn("timestamp", task["status"])
        status_message = task["status"]["message"]
        self.assertEqual(status_message["role"], "ROLE_AGENT")
        self.assertEqual(status_message["parts"][0]["text"], "已创建批量审批请求，等待机主审批")

        artifact = task["artifacts"][0]
        self.assertEqual(artifact["artifactId"], "decision")
        self.assertEqual(artifact["parts"][0]["mediaType"], "application/json")
        data = artifact["parts"][0]["data"]
        self.assertEqual(data["requester_id"], "bob")
        self.assertEqual(data["non_approval_items"], [])
        self.assertEqual(len(data["requests"]), 1)
        request = data["requests"][0]
        self.assertEqual(request["request_id"], task["id"])
        self.assertEqual(request["requester_agent"], "a2a:clearlink")
        self.assertEqual(request["owner_id"], "alice")
        self.assertEqual(request["status"], "PENDING")
        self.assertEqual(
            {item["resource_id"] for item in request["items"]},
            {"amber-q3-budget", "amber-hiring-plan"},
        )
        self.assertEqual(len(request["items"]), 2)

        # 请求已落入核心存储，机主可以一次性审批该批次
        pending = self.alice.list_approvals("PENDING")
        self.assertEqual(pending["count"], 1)
        self.assertEqual(pending["requests"][0]["request_id"], task["id"])
        self.assertEqual(pending["requests"][0]["requester_agent"], "a2a:clearlink")
        self.assertEqual(pending["requests"][0]["purpose"], "Q3 项目联合风险评估")

        self._assert_no_secrets(raw)

    def test_data_part_takes_priority_over_text_part(self):
        _server, _thread, base = self._start_server("bob")
        text_body = {
            "action": "request_access",
            "purpose": "文本部分申请",
            "items": [{"resource_id": "red-ma-target", "requested_mode": "original"}],
        }
        data_body = {
            "action": "request_access",
            "purpose": "数据部分优先",
            "items": [{"resource_id": "amber-vendor-risk", "requested_mode": "summary"}],
        }
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "message/send",
            "params": {
                "message": {
                    "messageId": "msg-2",
                    "role": "ROLE_USER",
                    "parts": [
                        {"text": json.dumps(text_body, ensure_ascii=False)},
                        {"data": data_body, "mediaType": "application/json"},
                    ],
                }
            },
        }
        status, resp, raw, _ = self._rpc(base, payload)
        self.assertEqual(status, 200)
        self.assertEqual(resp["id"], 1)
        self.assertNotIn("error", resp)
        task = resp["result"]["task"]
        self.assertEqual(task["status"]["state"], "TASK_STATE_INPUT_REQUIRED")
        data = task["artifacts"][0]["parts"][0]["data"]
        self.assertEqual(data["purpose"], "数据部分优先")
        self.assertEqual(data["non_approval_items"], [])
        self.assertEqual(data["requests"][0]["items"][0]["resource_id"], "amber-vendor-risk")
        self._assert_no_secrets(raw)

    def test_text_part_json_and_top_level_data_compat(self):
        _server, _thread, base = self._start_server("bob")

        # text 部分承载 JSON 字符串
        body = {
            "action": "request_access",
            "purpose": "供应商风险评估",
            "items": [
                {
                    "resource_id": "amber-vendor-risk",
                    "requested_mode": "summary",
                    "reason": "先读摘要再评估",
                }
            ],
        }
        payload = {
            "jsonrpc": "2.0",
            "id": "text-1",
            "method": "message/send",
            "params": {
                "message": {
                    "messageId": "msg-3",
                    "role": "ROLE_USER",
                    "parts": [{"text": json.dumps(body, ensure_ascii=False), "mediaType": "application/json"}],
                }
            },
        }
        status, resp, raw, _ = self._rpc(base, payload)
        self.assertEqual(status, 200)
        self.assertEqual(resp["id"], "text-1")
        task = resp["result"]["task"]
        self.assertEqual(task["status"]["state"], "TASK_STATE_INPUT_REQUIRED")
        self.assertEqual(task["artifacts"][0]["parts"][0]["data"]["requests"][0]["request_id"], task["id"])
        self._assert_no_secrets(raw)

        # 顶层 params.data 直接放请求对象
        payload2 = {
            "jsonrpc": "2.0",
            "id": "data-1",
            "method": "message/send",
            "params": {
                "data": {
                    "action": "request_access",
                    "purpose": "招聘计划摘要",
                    "items": [
                        {
                            "resource_id": "amber-hiring-plan",
                            "requested_mode": "summary",
                            "reason": "了解岗位",
                        }
                    ],
                }
            },
        }
        status2, resp2, raw2, _ = self._rpc(base, payload2)
        self.assertEqual(status2, 200)
        self.assertEqual(resp2["result"]["task"]["status"]["state"], "TASK_STATE_INPUT_REQUIRED")
        data2 = resp2["result"]["task"]["artifacts"][0]["parts"][0]["data"]
        self.assertEqual(data2["requests"][0]["requester_agent"], "a2a:clearlink")
        self.assertEqual(data2["purpose"], "招聘计划摘要")
        self._assert_no_secrets(raw2)

        # 两次申请各成一批，均属于 alice
        self.assertEqual(self.alice.list_approvals("ALL")["count"], 2)

    def test_unparseable_text_part_returns_clearlink_error(self):
        _server, _thread, base = self._start_server("bob")
        payload = {
            "jsonrpc": "2.0",
            "id": "bad-text",
            "method": "message/send",
            "params": {
                "message": {
                    "messageId": "msg-4",
                    "role": "ROLE_USER",
                    "parts": [{"text": "这不是 JSON"}],
                }
            },
        }
        status, resp, raw, _ = self._rpc(base, payload)
        self.assertEqual(status, 200)
        self.assertNotIn("result", resp)
        self.assertEqual(resp["id"], "bad-text")
        self.assertEqual(resp["error"]["code"], -32000)
        self.assertEqual(resp["error"]["data"]["code"], "VALIDATION_ERROR")
        self.assertEqual(self.store.list_requests(), [])
        self._assert_no_secrets(raw)

    def test_red_only_request_completes_with_blocked_red_item(self):
        _server, _thread, base = self._start_server("bob")
        body = {
            "action": "request_access",
            "purpose": "并购资料尽调",
            "items": [
                {
                    "resource_id": "red-ma-target",
                    "requested_mode": "original",
                    "reason": "想直接查看原文",
                }
            ],
        }
        status, resp, raw, _ = self._send_data_message(base, body, request_id="red-1", message_id="msg-5")
        self.assertEqual(status, 200)
        self.assertEqual(resp["id"], "red-1")
        self.assertNotIn("error", resp)
        task = resp["result"]["task"]
        self.assertEqual(task["status"]["state"], "TASK_STATE_COMPLETED")
        self.assertTrue(task["id"].startswith("task_"))
        self.assertTrue(task["contextId"].startswith("ctx_"))
        self.assertEqual(task["status"]["message"]["role"], "ROLE_AGENT")

        data = task["artifacts"][0]["parts"][0]["data"]
        self.assertEqual(data["requests"], [])
        non_approval = data["non_approval_items"]
        self.assertEqual(len(non_approval), 1)
        self.assertEqual(non_approval[0]["resource_id"], "red-ma-target")
        self.assertEqual(non_approval[0]["status"], "BLOCKED_RED")
        self.assertTrue(non_approval[0]["company_approval_required"])

        # 不创建审批单、不释放红色区原文
        self.assertEqual(self.store.list_requests(), [])
        self.assertNotIn("收购比例", raw)
        self.assertNotIn("报价上限", raw)
        self._assert_no_secrets(raw)

    def test_mixed_zones_returns_pending_request_and_non_approval_items(self):
        _server, _thread, base = self._start_server("bob")
        body = {
            "action": "request_access",
            "purpose": "综合资料评估",
            "items": [
                {"resource_id": "green-team-handbook", "requested_mode": "summary"},
                {"resource_id": "amber-q3-budget", "requested_mode": "summary"},
                {"resource_id": "red-ma-target", "requested_mode": "summary"},
            ],
        }
        status, resp, raw, _ = self._send_data_message(base, body, request_id="mixed-1")
        self.assertEqual(status, 200)
        task = resp["result"]["task"]
        self.assertEqual(task["status"]["state"], "TASK_STATE_INPUT_REQUIRED")
        self.assertTrue(task["id"].startswith("req_"))
        data = task["artifacts"][0]["parts"][0]["data"]
        self.assertEqual(len(data["requests"]), 1)
        self.assertEqual(data["requests"][0]["request_id"], task["id"])
        self.assertEqual(
            [item["resource_id"] for item in data["requests"][0]["items"]],
            ["amber-q3-budget"],
        )
        statuses = {item["resource_id"]: item["status"] for item in data["non_approval_items"]}
        self.assertEqual(statuses, {"green-team-handbook": "FREE", "red-ma-target": "BLOCKED_RED"})
        self._assert_no_secrets(raw)


class TasksGetTests(A2ATestCase):
    def test_tasks_get_for_requester_and_owner_after_approval(self):
        _server, _thread, base_bob = self._start_server("bob")
        task, raw_create = self._create_request(
            base_bob,
            "Q3 预算评估",
            [
                {"resource_id": "amber-q3-budget", "requested_mode": "redacted", "reason": "评估预算"},
                {"resource_id": "amber-hiring-plan", "requested_mode": "summary", "reason": "了解编制"},
            ],
        )
        request_id = task["id"]
        self.assertTrue(request_id.startswith("req_"))
        self._assert_no_secrets(raw_create)

        # 请求方 Bob 查询
        status, resp, raw_get, _ = self._get_task(base_bob, request_id)
        self.assertEqual(status, 200)
        self.assertEqual(resp["id"], "get-1")
        self.assertNotIn("error", resp)
        got = resp["result"]["task"]
        self.assertEqual(got["id"], request_id)
        self.assertEqual(got["status"]["state"], "TASK_STATE_INPUT_REQUIRED")
        self.assertEqual(got["artifacts"][0]["artifactId"], "decision")
        detail = got["artifacts"][0]["parts"][0]["data"]
        self.assertEqual(detail["request_id"], request_id)
        self.assertEqual(detail["viewer"], "bob")
        self.assertEqual(detail["requester_id"], "bob")
        self.assertEqual(detail["owner_id"], "alice")
        self.assertEqual(detail["status"], "PENDING")
        self.assertEqual(detail["requester_agent"], "a2a:clearlink")
        self.assertEqual(
            {item["resource_id"] for item in detail["items"]},
            {"amber-q3-budget", "amber-hiring-plan"},
        )
        self._assert_no_secrets(raw_get)

        # 机主 Alice 也可查询（不同身份的 server 实例）
        _server_a, _thread_a, base_alice = self._start_server("alice")
        status_a, resp_a, raw_a, _ = self._get_task(base_alice, request_id)
        self.assertEqual(status_a, 200)
        self.assertNotIn("error", resp_a)
        detail_a = resp_a["result"]["task"]["artifacts"][0]["parts"][0]["data"]
        self.assertEqual(detail_a["viewer"], "alice")
        self.assertEqual(detail_a["request_id"], request_id)
        self._assert_no_secrets(raw_a)

        # 机主通过核心服务一次性审批整批（使用与核心测试一致的 approve_all）
        decided = self.approve_all(request_id)
        self.assertEqual(decided["status"], "APPROVED")

        # 审批后 Bob 再查：任务完成，逐项状态与授权可见，但仍不含原文敏感值
        status2, resp2, raw2, _ = self._get_task(base_bob, request_id, request_id="get-2")
        self.assertEqual(status2, 200)
        self.assertEqual(resp2["id"], "get-2")
        got2 = resp2["result"]["task"]
        self.assertEqual(got2["id"], request_id)
        self.assertEqual(got2["status"]["state"], "TASK_STATE_COMPLETED")
        detail2 = got2["artifacts"][0]["parts"][0]["data"]
        self.assertEqual(detail2["status"], "APPROVED")
        self.assertEqual(detail2["viewer"], "bob")
        self.assertEqual(len(detail2["items"]), 2)
        for item in detail2["items"]:
            self.assertEqual(item["status"], "APPROVED")
            self.assertTrue(item["grant_id"])
            self.assertEqual(item["grant_status"], "ACTIVE")
        self._assert_no_secrets(raw2)

    def test_tasks_get_errors_not_found_permission_denied_and_validation(self):
        _server, _thread, base_bob = self._start_server("bob")
        task, _raw = self._create_request(
            base_bob,
            "Q3 预算评估",
            [{"resource_id": "amber-q3-budget", "requested_mode": "summary", "reason": "摘要"}],
        )
        request_id = task["id"]

        # 不存在的 taskId → -32001（Task not found）
        status, resp, raw, _ = self._get_task(base_bob, "req_doesnotexist")
        self.assertEqual(status, 200)
        self.assertNotIn("result", resp)
        self.assertEqual(resp["error"]["code"], -32001)
        self.assertEqual(resp["error"]["data"]["code"], "NOT_FOUND")
        self._assert_no_secrets(raw)

        # 非 requester/owner（carol）查询 → -32603 权限不足，且不泄露请求内容
        _server_c, _thread_c, base_carol = self._start_server("carol")
        status_c, resp_c, raw_c, _ = self._get_task(base_carol, request_id)
        self.assertEqual(status_c, 200)
        self.assertNotIn("result", resp_c)
        self.assertEqual(resp_c["error"]["code"], -32603)
        self.assertEqual(resp_c["error"]["data"]["code"], "PERMISSION_DENIED")
        self.assertNotIn("Q3 预算评估", raw_c)
        self._assert_no_secrets(raw_c)

        # 缺少 taskId → -32000 VALIDATION_ERROR
        status_m, resp_m, raw_m, _ = self._rpc(
            base_bob, {"jsonrpc": "2.0", "id": "get-miss", "method": "tasks/get", "params": {}}
        )
        self.assertEqual(status_m, 200)
        self.assertEqual(resp_m["error"]["code"], -32000)
        self.assertEqual(resp_m["error"]["data"]["code"], "VALIDATION_ERROR")
        self._assert_no_secrets(raw_m)


class ErrorHandlingTests(A2ATestCase):
    def test_invalid_json_returns_parse_error(self):
        _server, _thread, base = self._start_server("bob")
        for raw_body in ("{not-json", "", b"\xff\xfe\x00"):
            status, resp, raw, _ = self._http("POST", base + "/", raw_body=raw_body)
            self.assertEqual(status, 200)
            self.assertIsNone(resp["id"])
            self.assertEqual(resp["error"]["code"], -32700)
            self.assertNotIn("result", resp)
            self._assert_no_secrets(raw)

    def test_invalid_jsonrpc_request_returns_32600(self):
        _server, _thread, base = self._start_server("bob")
        cases = [
            ([], None),
            ({"jsonrpc": "1.0", "id": 1, "method": "message/send", "params": {}}, 1),
            ({"jsonrpc": "2.0", "id": 5}, 5),
            ({"jsonrpc": "2.0", "id": True, "method": "message/send", "params": {}}, None),
        ]
        for payload, expected_id in cases:
            status, resp, raw, _ = self._rpc(base, payload)
            self.assertEqual(status, 200)
            self.assertEqual(resp["error"]["code"], -32600)
            self.assertEqual(resp["id"], expected_id)
            self.assertNotIn("result", resp)
            self._assert_no_secrets(raw)

    def test_unknown_method_returns_32601(self):
        _server, _thread, base = self._start_server("bob")
        payload = {"jsonrpc": "2.0", "id": "u-1", "method": "tasks/cancel", "params": {"taskId": "req_x"}}
        status, resp, raw, _ = self._rpc(base, payload)
        self.assertEqual(status, 200)
        self.assertEqual(resp["jsonrpc"], "2.0")
        self.assertEqual(resp["id"], "u-1")
        self.assertEqual(resp["error"]["code"], -32601)
        self.assertEqual(resp["error"]["data"]["supported"], ["message/send", "tasks/get"])
        self.assertNotIn("result", resp)
        self._assert_no_secrets(raw)

    def test_clearlink_errors_map_to_32000_without_leaking_details(self):
        _server, _thread, base = self._start_server("bob")
        cases = [
            (
                "missing-items",
                {"action": "request_access", "purpose": "缺少条目的申请"},
                "VALIDATION_ERROR",
            ),
            (
                "bad-action",
                {
                    "action": "export_all",
                    "purpose": "试图导出全部",
                    "items": [{"resource_id": "amber-q3-budget", "requested_mode": "original"}],
                },
                "VALIDATION_ERROR",
            ),
            (
                "unknown-resource",
                {
                    "action": "request_access",
                    "purpose": "未知资源申请",
                    "items": [{"resource_id": "no-such-resource", "requested_mode": "summary"}],
                },
                "NOT_FOUND",
            ),
            (
                "too-short-purpose",
                {
                    "action": "request_access",
                    "purpose": "x",
                    "items": [{"resource_id": "amber-q3-budget", "requested_mode": "summary"}],
                },
                "VALIDATION_ERROR",
            ),
        ]
        for request_id, body, expected_code in cases:
            status, resp, raw, _ = self._send_data_message(base, body, request_id=request_id)
            self.assertEqual(status, 200)
            self.assertEqual(resp["id"], request_id)
            self.assertNotIn("result", resp)
            error = resp["error"]
            self.assertEqual(error["code"], -32000)
            self.assertEqual(error["data"]["code"], expected_code)
            self.assertIsInstance(error["message"], str)
            self.assertTrue(error["message"])
            self.assertIsInstance(error["data"]["details"], dict)
            self._assert_no_secrets(raw)
        # 所有失败场景都不得创建审批请求
        self.assertEqual(self.store.list_requests(), [])


class CliParserTests(unittest.TestCase):
    def test_arg_parser_supports_required_flags(self):
        parser = a2a.build_arg_parser()
        args = parser.parse_args(
            ["--user", "alice", "--host", "127.0.0.1", "--port", "9001", "--db", "custom.db", "--home", "run"]
        )
        self.assertEqual(args.user, "alice")
        self.assertEqual(args.host, "127.0.0.1")
        self.assertEqual(args.port, 9001)
        self.assertEqual(args.db, "custom.db")
        self.assertEqual(args.home, "run")

        defaults = parser.parse_args([])
        self.assertEqual(defaults.user, "bob")
        self.assertEqual(defaults.host, "127.0.0.1")
        self.assertEqual(defaults.port, 8080)
        self.assertIsNone(defaults.db)
        self.assertIsNone(defaults.home)
        self.assertFalse(defaults.allow_insecure_http)
        insecure = parser.parse_args(["--allow-insecure-http"])
        self.assertTrue(insecure.allow_insecure_http)


if __name__ == "__main__":
    unittest.main()
