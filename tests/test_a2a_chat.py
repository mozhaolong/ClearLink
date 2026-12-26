"""ClearLink A2A 实时聊天通道测试（无外部依赖、无 OpenCode 调用）。"""

import _bootstrap  # noqa: F401

import json
import os
import threading
import unittest
import urllib.error
import urllib.request

from clearlink.a2a_chat import (
    AGENT_CARD_PATH,
    CHAT_EXTENSION_URI,
    EXTENSION_URI,
    TASK_STATE_COMPLETED,
    TASK_STATE_FAILED,
    TASK_STATE_WORKING,
    A2AChatClient,
    A2AChatError,
    A2AChatPeer,
    AgentBrain,
    EchoBrain,
    OpenCodeBrain,
    _opencode_command,
    _start_peer_server,
    parse_opencode_json_lines,
    run_agent_dialogue,
)


class ScriptedBrain(AgentBrain):
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def reply(self, *, context_id, history, incoming, sender, user_id):
        self.calls.append(
            {"context_id": context_id, "history": history, "incoming": incoming, "sender": sender}
        )
        if not self.replies:
            return f"默认回复：{incoming}"
        value = self.replies.pop(0)
        if callable(value):
            return value(incoming, history, context_id)
        return value


class FailingBrain(AgentBrain):
    def reply(self, **kwargs):
        raise RuntimeError("模拟大脑异常")


class A2AChatProtocolTests(unittest.TestCase):
    def setUp(self):
        self._servers = []
        self._threads = []

    def tearDown(self):
        for server in self._servers:
            server.shutdown()
            server.server_close()
        for thread in self._threads:
            thread.join(timeout=5)

    def _start(self, peer):
        server, thread, base_url = _start_peer_server("127.0.0.1", 0, peer)
        self._servers.append(server)
        self._threads.append(thread)
        return server, base_url

    def _raw_post(self, base_url, payload, path="/"):
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            base_url + path, data=data, headers={"Content-Type": "application/json"}, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return resp.status, resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            return exc.code, body

    def test_agent_card_exposes_chat_streaming_and_extensions(self):
        peer = A2AChatPeer("alice", "Alice 的 Agent", "http://placeholder", EchoBrain("Alice"))
        _server, base_url = self._start(peer)
        self.assertTrue(peer.base_url.startswith("http://127.0.0.1:"))
        card = A2AChatClient(base_url).fetch_agent_card()
        self.assertIn("alice", card["name"])
        self.assertTrue(card["capabilities"]["streaming"])
        uris = [e["uri"] for e in card["capabilities"]["extensions"]]
        self.assertIn(CHAT_EXTENSION_URI, uris)
        self.assertIn(EXTENSION_URI, uris)
        self.assertEqual(card["skills"][0]["id"], "agent_chat")
        self.assertEqual(card["supportedInterfaces"][0]["protocolVersion"], "1.0")
        # 原始 HTTP GET 也可获取
        with urllib.request.urlopen(base_url + AGENT_CARD_PATH, timeout=15) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(json.loads(resp.read().decode("utf-8"))["name"], card["name"])
        with urllib.request.urlopen(base_url + "/healthz", timeout=15) as resp:
            self.assertEqual(json.loads(resp.read().decode("utf-8"))["user_id"], "alice")

    def test_message_send_and_context_memory(self):
        brain = ScriptedBrain(["第一轮回复", "第二轮回复"])
        peer = A2AChatPeer("alice", "Alice 的 Agent", "http://placeholder", brain)
        _server, base_url = self._start(peer)
        client = A2AChatClient(base_url)
        first = client.send_message("你好 Alice，我是 Bob 的 Agent")
        self.assertEqual(first["text"], "第一轮回复")
        self.assertTrue(first["context_id"].startswith("ctx_"))
        self.assertEqual(first["sender"], "alice")
        second = client.send_message("收到，谢谢", context_id=first["context_id"])
        self.assertEqual(second["text"], "第二轮回复")
        self.assertEqual(second["context_id"], first["context_id"])
        # 第二次调用时大脑看到了历史（第一条用户 + 第一条助手）
        self.assertEqual(len(brain.calls), 2)
        self.assertEqual(brain.calls[0]["history"], [])
        self.assertEqual([x["role"] for x in brain.calls[1]["history"]], ["user", "assistant"])
        self.assertEqual(brain.calls[1]["history"][0]["text"], "你好 Alice，我是 Bob 的 Agent")
        # 服务端记忆 4 条（2 用户 + 2 助手）
        self.assertEqual(len(peer.memory.history(first["context_id"])), 4)

    def test_message_stream_sse_events_and_reply(self):
        peer = A2AChatPeer("alice", "Alice 的 Agent", "http://placeholder", ScriptedBrain(["流式回复内容"]))
        _server, base_url = self._start(peer)
        client = A2AChatClient(base_url)
        seen = []
        result = client.stream_message("请审批", context_id="ctx_fixed", on_event=seen.append)
        self.assertEqual(result["text"], "流式回复内容")
        self.assertEqual(result["context_id"], "ctx_fixed")
        self.assertEqual(result["final_state"], TASK_STATE_COMPLETED)
        self.assertTrue(result["message_id"])
        self.assertEqual(len(seen), 3)
        self.assertIn("statusUpdate", seen[0])
        self.assertEqual(seen[0]["statusUpdate"]["status"]["state"], TASK_STATE_WORKING)
        self.assertIn("artifactUpdate", seen[1])
        artifact = seen[1]["artifactUpdate"]["artifact"]
        self.assertEqual(artifact["parts"][0]["text"], "流式回复内容")
        self.assertTrue(seen[1]["artifactUpdate"]["lastChunk"])
        self.assertEqual(seen[2]["statusUpdate"]["status"]["state"], TASK_STATE_COMPLETED)
        self.assertEqual(seen[0]["statusUpdate"]["taskId"], seen[2]["statusUpdate"]["taskId"])

    def test_stream_failure_reports_error_event(self):
        peer = A2AChatPeer("alice", "Alice 的 Agent", "http://placeholder", FailingBrain())
        _server, base_url = self._start(peer)
        client = A2AChatClient(base_url)
        seen = []
        with self.assertRaises(A2AChatError):
            client.stream_message("hi", on_event=seen.append)
        self.assertTrue(seen)
        self.assertIn("statusUpdate", seen[-1])
        self.assertEqual(seen[-1]["statusUpdate"]["status"]["state"], TASK_STATE_FAILED)

    def test_protocol_errors(self):
        peer = A2AChatPeer("alice", "Alice 的 Agent", "http://placeholder", EchoBrain("Alice"))
        _server, base_url = self._start(peer)
        # 非法 JSON -> -32700
        _status, body = self._raw_post(base_url, b"{not-json")
        payload = json.loads(body)
        self.assertEqual(payload["error"]["code"], -32700)
        # 未知方法 -> -32601
        _status, body = self._raw_post(base_url, {"jsonrpc": "2.0", "id": 1, "method": "nope", "params": {}})
        self.assertEqual(json.loads(body)["error"]["code"], -32601)
        # 空消息 -> -32602
        _status, body = self._raw_post(
            base_url,
            {"jsonrpc": "2.0", "id": 2, "method": "message/send", "params": {"message": {"parts": []}}},
        )
        self.assertEqual(json.loads(body)["error"]["code"], -32602)
        # 非 http 路径 -> 404
        status, _body = self._raw_post(base_url, {"jsonrpc": "2.0", "id": 3, "method": "x"}, path="/nope")
        self.assertEqual(status, 404)
        # 大脑异常 -> message/send 返回 -32603，且不泄露内部异常细节
        bad_peer = A2AChatPeer("bad", "Bad", "http://placeholder", FailingBrain())
        _s2, bad_url = self._start(bad_peer)
        _status, body = self._raw_post(
            bad_url,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "message/send",
                "params": {"message": {"parts": [{"text": "hello"}]}},
            },
        )
        err = json.loads(body)["error"]
        self.assertEqual(err["code"], -32603)
        self.assertNotIn("模拟大脑异常", err["message"])

    def test_empty_or_invalid_message_rejected_before_sse(self):
        peer = A2AChatPeer("alice", "Alice 的 Agent", "http://placeholder", EchoBrain("Alice"))
        _server, base_url = self._start(peer)
        _status, body = self._raw_post(
            base_url,
            {"jsonrpc": "2.0", "id": 1, "method": "message/stream", "params": {"message": {"parts": []}}},
        )
        self.assertEqual(json.loads(body)["error"]["code"], -32602)


class A2ADialogueTests(unittest.TestCase):
    def setUp(self):
        self._servers = []
        self._threads = []

    def tearDown(self):
        for server in self._servers:
            server.shutdown()
            server.server_close()
        for thread in self._threads:
            thread.join(timeout=5)

    def test_two_peers_direct_dialogue_rounds_and_history(self):
        bob_brain = ScriptedBrain(["Bob1：请审批预算和供应商风险", "Bob2：已兑换并汇报"])
        alice_brain = ScriptedBrain(["Alice1：已批准，grant_id=grt_demo_1/2", "Alice2：收到，感谢配合"])
        bob = A2AChatPeer("bob", "Bob 的 Agent", "http://placeholder", bob_brain)
        alice = A2AChatPeer("alice", "Alice 的 Agent", "http://placeholder", alice_brain)
        bob_server, bob_thread, bob_url = _start_peer_server("127.0.0.1", 0, bob)
        sa, ta, alice_url = _start_peer_server("127.0.0.1", 0, alice)
        self._servers.extend([bob_server, sa])
        self._threads.extend([bob_thread, ta])
        messages = []
        events = []
        result = run_agent_dialogue(
            bob,
            alice_url,
            "请完成联合风险评估并申请数据",
            context_id="ctx_dialogue",
            rounds=2,
            on_message=messages.append,
            on_event=events.append,
        )
        self.assertEqual(result["context_id"], "ctx_dialogue")
        self.assertEqual(len(result["messages"]), 4)
        self.assertEqual([m["from"] for m in result["messages"]], ["bob", "alice", "bob", "alice"])
        self.assertEqual(messages[0]["text"], "Bob1：请审批预算和供应商风险")
        self.assertEqual(messages[1]["text"], "Alice1：已批准，grant_id=grt_demo_1/2")
        self.assertEqual(messages[2]["text"], "Bob2：已兑换并汇报")
        self.assertEqual(messages[3]["text"], "Alice2：收到，感谢配合")
        # 两次流式调用各含 working/artifact/completed => 6 个事件
        self.assertEqual(len(events), 6)
        self.assertEqual(len(bob_brain.calls), 2)
        self.assertEqual(len(alice_brain.calls), 2)
        # Bob 第二轮：对方新消息是 Alice 的第一条回复，history 包含第一轮对话
        self.assertEqual(bob_brain.calls[1]["incoming"], "Alice1：已批准，grant_id=grt_demo_1/2")
        bob_hist2 = bob_brain.calls[1]["history"]
        self.assertTrue(any("Bob1：请审批" in h["text"] for h in bob_hist2))
        # Alice 第二轮：对方新消息是 Bob 第二条汇报，history 包含首轮申请与 Alice 自己的首轮批准
        self.assertEqual(alice_brain.calls[1]["incoming"], "Bob2：已兑换并汇报")
        alice_hist2 = alice_brain.calls[1]["history"]
        self.assertTrue(any("Bob1：请审批" in h["text"] for h in alice_hist2))
        self.assertTrue(any("Alice1：已批准" in h["text"] for h in alice_hist2))
        # 两端记忆都保留了完整 context
        self.assertEqual(len(bob.memory.history("ctx_dialogue")), 4)
        self.assertEqual(len(alice.memory.history("ctx_dialogue")), 4)
        # Bob peer 也可作为 A2A 服务访问（双向端点都可用）
        card = A2AChatClient(bob_url).fetch_agent_card()
        self.assertIn("bob", card["name"])

    def test_dialogue_timeout_or_wrong_url_raises(self):
        bob = A2AChatPeer("bob", "Bob", "http://placeholder", ScriptedBrain(["hi"]))
        with self.assertRaises(A2AChatError):
            run_agent_dialogue(bob, "http://127.0.0.1:1", "goal", rounds=1, timeout=1.0)


class OpenCodeBrainHelperTests(unittest.TestCase):
    def test_parse_opencode_json_lines(self):
        stdout = "\n".join(
            [
                json.dumps({"type": "step_start", "part": {}}),
                json.dumps({"type": "text", "part": {"text": "OK"}}),
                "not-json noise",
                json.dumps({"type": "step_finish", "part": {}}),
            ]
        )
        self.assertEqual(parse_opencode_json_lines(stdout), "OK")
        multi = "\n".join(
            [
                json.dumps({"type": "text", "part": {"text": "第一段"}}),
                json.dumps({"type": "text", "part": {"text": "\x1b[31m第二段\x1b[0m"}}),
                json.dumps({"type": "other", "part": {"text": "忽略"}}),
            ]
        )
        self.assertEqual(parse_opencode_json_lines(multi), "第一段\n第二段")
        self.assertEqual(parse_opencode_json_lines(""), "")

    def test_opencode_command_and_prompt(self):
        cmd = _opencode_command("C:\\tools\\opencode.cmd", ["run", "--help"])
        if os.name == "nt":
            self.assertEqual(cmd[0].lower(), "cmd.exe")
            self.assertIn("/c", cmd)
            self.assertEqual(cmd[2], "C:\\tools\\opencode.cmd")
        else:
            self.assertEqual(cmd, ["C:\\tools\\opencode.cmd", "run", "--help"])
        brain = OpenCodeBrain(
            user_id="bob",
            display_name="Bob 的 Agent",
            project_dir=".",
            opencode_bin="opencode",
            instructions="你是 Bob 的 Agent，先看 Wiki。",
            env={},
        )
        prompt = brain.build_prompt(
            history=[{"role": "user", "text": "请开始"}, {"role": "assistant", "text": "好的", "sender": "bob"}],
            incoming="请审批",
        )
        self.assertIn("Bob 的 Agent", prompt)
        self.assertIn("先看 Wiki", prompt)
        self.assertIn("请开始", prompt)
        self.assertIn("请审批", prompt)
        self.assertIn("【输出要求】", prompt)

    def test_echo_brain(self):
        brain = EchoBrain("Alice")
        out = brain.reply(context_id="c", history=[], incoming="你好", sender="bob", user_id="alice")
        self.assertIn("你好", out)
        self.assertIn("Alice", out)


if __name__ == "__main__":
    unittest.main()
