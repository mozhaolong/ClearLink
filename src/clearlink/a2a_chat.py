"""ClearLink A2A 实时聊天通道（A2A v1.0 风格 JSON-RPC + SSE 最小子集）。

用途：让两个独立的 Agent peer（例如 Bob 的 Agent 与 Alice 的 Agent）通过 A2A HTTP
端点直接收发聊天消息，不再依赖人类在中间转述。

实现范围（最小子集，未跑官方 A2A TCK）：
- `GET /.well-known/agent-card.json`：Agent Card，声明 streaming=true 与扩展 URI；
- `POST /`：
  - JSON-RPC `message/send`：同步返回 A2A `Message` 回复；
  - JSON-RPC `message/stream`：SSE 流式返回 `statusUpdate(WORKING)` → `artifactUpdate` → `statusUpdate(COMPLETED)`。

Agent 的“大脑”可插拔：
- `OpenCodeBrain`：调用本机 OpenCode CLI（headless，`--format json`）作为 Agent 推理核心，
  可自动使用 ClearLink MCP 工具完成数据申请/审批/授权兑换；
- `EchoBrain`：无外部依赖的演示/自检用回声大脑；
- 测试可注入自定义 `AgentBrain` 子类，完全离线。

只作为本地 demo：默认只监听 127.0.0.1，不提供生产级认证、TLS、限流或持久化会话。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib import error as urlerror
from urllib import request as urlrequest
from urllib.parse import urlsplit

from . import __version__, models
from .a2a import (
    AGENT_CARD_PATH,
    A2A_PROTOCOL_VERSION,
    EXTENSION_URI,
    JSONRPC_PATH,
    MAX_REQUEST_BYTES,
    RPC_INTERNAL_ERROR,
    RPC_INVALID_REQUEST,
    RPC_METHOD_NOT_FOUND,
    RPC_PARSE_ERROR,
)
from .errors import ClearLinkError, ValidationError

CHAT_EXTENSION_URI = "https://clearlink.dev/extensions/a2a-chat/v1"
MAX_CHAT_TEXT = 8000
DEFAULT_TIMEOUT = 300.0

TASK_STATE_WORKING = "TASK_STATE_WORKING"
TASK_STATE_COMPLETED = "TASK_STATE_COMPLETED"
TASK_STATE_FAILED = "TASK_STATE_FAILED"

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


class A2AChatError(ClearLinkError):
    code = "A2A_CHAT_ERROR"
    http_status = 502


# ---------------------------------------------------------------- 聊天记忆


class ChatMemory:
    """按 contextId 保存对话历史（内存；仅本次 peer 进程生命周期内有效）。"""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._contexts: Dict[str, List[Dict[str, Any]]] = {}

    def history(self, context_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self._contexts.get(context_id, [])]

    def append(
        self,
        context_id: str,
        role: str,
        text: str,
        *,
        sender: str = "",
        message_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        entry = {
            "role": role,
            "text": text,
            "sender": sender,
            "messageId": message_id or models.new_id("msg"),
            "seq": 0,
        }
        with self._lock:
            bucket = self._contexts.setdefault(context_id, [])
            entry["seq"] = len(bucket) + 1
            bucket.append(entry)
        return dict(entry)

    def contexts(self) -> List[str]:
        with self._lock:
            return list(self._contexts.keys())


# ---------------------------------------------------------------- 大脑接口


class AgentBrain:
    """Agent 大脑接口：输入对话历史与对方新消息，返回要发给对方 Agent 的文本。"""

    def reply(
        self,
        *,
        context_id: str,
        history: List[Dict[str, Any]],
        incoming: str,
        sender: str,
        user_id: str,
    ) -> str:  # pragma: no cover - 接口
        raise NotImplementedError


class EchoBrain(AgentBrain):
    """无外部依赖的回声大脑，用于手工验证 A2A 通道是否连通。"""

    def __init__(self, label: str = "agent") -> None:
        self.label = label

    def reply(self, *, context_id, history, incoming, sender, user_id) -> str:
        return f"[{self.label}] 收到（第 {len(history) + 1} 条）：{incoming}"


def parse_opencode_json_lines(stdout: str) -> str:
    """从 `opencode run --format json` 的 JSONL 输出中拼接文本回复。"""
    texts: List[str] = []
    for raw in (stdout or "").splitlines():
        line = raw.strip()
        if not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict) or event.get("type") != "text":
            continue
        part = event.get("part")
        if isinstance(part, dict) and isinstance(part.get("text"), str):
            text = _ANSI_RE.sub("", part["text"]).strip()
            if text:
                texts.append(text)
    return "\n".join(texts).strip()


def resolve_opencode_executable(opencode_bin: str) -> str:
    """在 Windows 上把 npm 的 .cmd/.bat shim 解析为真实可执行文件，避免经 cmd.exe 处理多行 prompt。"""
    path = Path(opencode_bin)
    if path.suffix.lower() in (".cmd", ".bat", ".ps1"):
        candidates = [
            path.parent.parent / "opencode-ai" / "bin" / "opencode.exe",
            path.parent / "node_modules" / "opencode-ai" / "bin" / "opencode.exe",
            path.with_suffix(".exe"),
        ]
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)
    return str(opencode_bin)


def _opencode_command(opencode_bin: str, args: Sequence[str]) -> List[str]:
    path = str(opencode_bin)
    if os.name == "nt" and path.lower().endswith((".cmd", ".bat")):
        return ["cmd.exe", "/c", path, *args]
    return [path, *args]


class OpenCodeBrain(AgentBrain):
    """用本机 OpenCode CLI headless 运行一个真实 Agent 作为聊天大脑。

    - 工作目录为每个身份独立的 OpenCode 项目（内含 `opencode.json`，配置 ClearLink MCP 工具）；
    - 每轮把对话历史 + 对方消息 + 角色指令拼成 prompt，调用 `opencode run --pure --auto --format json`；
    - 子进程 stdout 只解析 JSON 事件文本；stderr 不打印，避免泄露凭据。
    """

    def __init__(
        self,
        *,
        user_id: str,
        display_name: str,
        project_dir: str | Path,
        opencode_bin: str,
        instructions: str,
        env: Optional[Dict[str, str]] = None,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self.user_id = user_id
        self.display_name = display_name
        self.project_dir = str(Path(project_dir))
        self.opencode_bin = resolve_opencode_executable(opencode_bin)
        self.instructions = instructions.strip()
        self.env = dict(env or os.environ)
        self.timeout = float(timeout)

    def build_prompt(
        self, *, history: List[Dict[str, Any]], incoming: str, sender: str = "remote"
    ) -> str:
        lines: List[str] = []
        lines.append("你正在通过 A2A 实时聊天通道与另一位用户的 Agent 直接对话。")
        lines.append(f"你的身份：{self.display_name}（user_id={self.user_id}）。")
        if sender in ("local-user", "local_user"):
            source_label = "本地用户（你的委托人，不是对方 Agent）"
        elif sender in ("alice", "bob"):
            source_label = f"对方 Agent（{sender}）"
        else:
            source_label = "对方 Agent"
        lines.append(f"【本轮消息来源】{source_label}")
        if self.instructions:
            lines.append("【角色与任务规则】")
            lines.append(self.instructions)
        lines.append("【此前对话】")
        if history:
            for item in history[-20:]:
                who = "对方/用户" if item.get("role") == "user" else "你"
                if item.get("sender"):
                    who += f"({item['sender']})"
                lines.append(f"{who}：{str(item.get('text', '')).strip()}")
        else:
            lines.append("（暂无）")
        lines.append("【本轮收到的消息】")
        lines.append(incoming.strip())
        lines.append(
            "【输出要求】请直接输出要发给对方 Agent 的自然语言回复（像同事聊天，简洁中文），"
            "不要输出 JSON、工具调用说明或内部推理。需要操作数据时，必须先实际调用你可用的 ClearLink MCP 工具"
            "（OpenCode 中通常显示为 clearlink_clearlink_*，例如 clearlink_clearlink_request_access），"
            "再给出最终回复；严禁在回复中泄露联系人、账户、身份证、银行卡或密钥等敏感原文。"
        )
        return "\n".join(lines)

    def reply(self, *, context_id, history, incoming, sender, user_id) -> str:
        prompt = self.build_prompt(history=history, incoming=incoming, sender=sender)
        args = ["run", "--pure", "--auto", "--format", "json", prompt]
        cmd = _opencode_command(self.opencode_bin, args)
        try:
            proc = subprocess.run(
                cmd,
                cwd=self.project_dir,
                env=self.env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise A2AChatError(f"OpenCode 大脑调用超时（>{self.timeout:.0f}s）") from exc
        except OSError as exc:
            raise A2AChatError(f"无法启动 OpenCode CLI：{exc}") from exc
        if proc.returncode != 0:
            stderr_tail = _ANSI_RE.sub("", (proc.stderr or "")).strip()[-300:]
            raise A2AChatError(
                f"OpenCode 大脑调用失败（退出码 {proc.returncode}）：{stderr_tail or '无 stderr 输出'}"
            )
        reply = parse_opencode_json_lines(proc.stdout or "")
        if not reply:
            raise A2AChatError("OpenCode 大脑未返回文本回复（stdout 无 text 事件）")
        return reply


# ---------------------------------------------------------------- Agent Peer


def build_chat_agent_card(base_url: str, user_id: str, display_name: str) -> Dict[str, Any]:
    url = (base_url or "").strip().rstrip("/") or "http://127.0.0.1:9102"
    return {
        "name": f"ClearLink Chat Agent ({user_id})",
        "description": f"{display_name} 的 ClearLink A2A 实时聊天 Agent（JSON-RPC + SSE 最小子集）。",
        "version": __version__,
        "supportedInterfaces": [
            {
                "url": url,
                "protocolBinding": "JSONRPC",
                "protocolVersion": A2A_PROTOCOL_VERSION,
            }
        ],
        "capabilities": {
            "streaming": True,
            "pushNotifications": False,
            "extensions": [
                {
                    "uri": CHAT_EXTENSION_URI,
                    "description": "ClearLink A2A 实时聊天通道扩展（message/send + message/stream SSE）",
                    "required": False,
                    "params": {
                        "methods": ["message/send", "message/stream"],
                        "streaming": "sse",
                        "contextMemory": True,
                    },
                },
                {
                    "uri": EXTENSION_URI,
                    "description": "ClearLink 三区分类 + Wiki 摘要 + 批量审批扩展（草案）",
                    "required": False,
                    "params": {
                        "zones": list(models.ZONES),
                        "releaseModes": list(models.RELEASE_MODES),
                        "approval": "wiki_then_batch_owner_approval",
                        "wiki": True,
                    },
                },
            ],
        },
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [
            {
                "id": "agent_chat",
                "name": "A2A 实时聊天",
                "description": (
                    "与其他用户的 Agent 直接收发自然语言消息；支持 message/send 同步回复与 "
                    "message/stream SSE 流式回复（statusUpdate / artifactUpdate）。"
                ),
                "tags": ["chat", "a2a", "realtime", "streaming"],
                "examples": ["Bob 的 Agent：Alice，我看了你的 Wiki 摘要，需要预算与供应商风险资料，请审批。"],
            }
        ],
    }


@dataclass
class ParsedMessage:
    text: str
    context_id: str
    message_id: str
    metadata: Dict[str, Any]


class A2AChatPeer:
    """一个可被 A2A 调用的聊天 Agent peer（身份 + 大脑 + 上下文记忆）。"""

    def __init__(
        self,
        user_id: str,
        display_name: str,
        base_url: str,
        brain: AgentBrain,
    ) -> None:
        self.user_id = user_id
        self.display_name = display_name
        self.base_url = (base_url or "").rstrip("/")
        self.brain = brain
        self.memory = ChatMemory()
        self._generation_lock = threading.RLock()

    def agent_card(self) -> Dict[str, Any]:
        return build_chat_agent_card(self.base_url, self.user_id, self.display_name)

    @staticmethod
    def parse_message_params(params: Any) -> ParsedMessage:
        if not isinstance(params, dict):
            raise ValidationError("params 必须是对象")
        message = params.get("message")
        if message is None and "parts" in params:
            message = params
        if not isinstance(message, dict):
            raise ValidationError("缺少 message 对象")
        parts = message.get("parts")
        if not isinstance(parts, list) or not parts:
            raise ValidationError("message.parts 必须是非空数组")
        texts: List[str] = []
        for idx, part in enumerate(parts):
            if not isinstance(part, dict):
                raise ValidationError(f"message.parts[{idx}] 必须是对象")
            if isinstance(part.get("text"), str):
                texts.append(part["text"])
        text = "\n".join(t for t in texts if t).strip()
        if not text:
            raise ValidationError("消息缺少 text 内容")
        if len(text) > MAX_CHAT_TEXT:
            raise ValidationError(f"消息太长（最多 {MAX_CHAT_TEXT} 字符）")
        context_id = message.get("contextId") or params.get("contextId")
        if context_id is None:
            context_id = models.new_id("ctx")
        if not isinstance(context_id, str) or not context_id.strip() or len(context_id.strip()) > 128:
            raise ValidationError("contextId 非法（应为 1~128 字符字符串）")
        message_id = message.get("messageId")
        if message_id is None:
            message_id = models.new_id("msg")
        if not isinstance(message_id, str) or not message_id.strip() or len(message_id.strip()) > 128:
            raise ValidationError("messageId 非法（应为 1~128 字符字符串）")
        metadata = message.get("metadata") if isinstance(message.get("metadata"), dict) else {}
        return ParsedMessage(
            text=text,
            context_id=context_id.strip(),
            message_id=message_id.strip(),
            metadata=dict(metadata),
        )

    def generate_reply(
        self,
        context_id: str,
        incoming_text: str,
        *,
        sender: str = "remote",
        incoming_message_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """把对方消息记入记忆、调用大脑、记录回复，返回回复对象（不含 A2A 包装）。"""
        with self._generation_lock:
            history = self.memory.history(context_id)
            self.memory.append(
                context_id,
                "user",
                incoming_text,
                sender=sender,
                message_id=incoming_message_id,
            )
            reply = self.brain.reply(
                context_id=context_id,
                history=history,
                incoming=incoming_text,
                sender=sender,
                user_id=self.user_id,
            )
            if not isinstance(reply, str) or not reply.strip():
                raise A2AChatError("Agent 大脑返回空回复")
            reply_text = reply.strip()
            reply_id = models.new_id("msg")
            self.memory.append(
                context_id,
                "assistant",
                reply_text,
                sender=self.user_id,
                message_id=reply_id,
            )
            return {
                "context_id": context_id,
                "message_id": reply_id,
                "text": reply_text,
                "in_reply_to": incoming_message_id,
            }

    def make_response_message(
        self,
        reply: Dict[str, Any],
        *,
        incoming_message_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        base_meta: Dict[str, Any] = {
            "sender": self.user_id,
            "senderName": self.display_name,
            "inReplyTo": incoming_message_id or reply.get("in_reply_to"),
            "channel": "a2a-chat",
        }
        if metadata:
            base_meta.update({k: v for k, v in metadata.items() if k not in ("sender", "senderName")})
        return {
            "messageId": reply["message_id"],
            "contextId": reply["context_id"],
            "role": "ROLE_AGENT",
            "parts": [{"text": reply["text"], "mediaType": "text/plain"}],
            "metadata": base_meta,
        }


# ---------------------------------------------------------------- HTTP 服务


def _jsonrpc_error(request_id: Any, code: int, message: str, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    error: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def _safe_exception_message(exc: Exception) -> str:
    if isinstance(exc, ClearLinkError):
        return str(exc.message)
    return "Agent 处理失败（内部错误，已隐藏细节）"


class A2AChatHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: Tuple[str, int], peer: A2AChatPeer):
        self.peer = peer
        super().__init__(server_address, A2AChatRequestHandler)


class A2AChatRequestHandler(BaseHTTPRequestHandler):
    server: A2AChatHTTPServer
    server_version = "ClearLinkA2AChat/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _send_rpc_error(self, request_id: Any, code: int, message: str, data: Optional[Dict[str, Any]] = None) -> None:
        self._send_json(200, _jsonrpc_error(request_id, code, message, data))

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path == AGENT_CARD_PATH:
            self._send_json(200, self.server.peer.agent_card())
            return
        if parsed.path == "/healthz":
            self._send_json(200, {"status": "ok", "user_id": self.server.peer.user_id})
            return
        self._send_json(404, {"error": {"code": "NOT_FOUND", "message": "路径不存在"}})

    def _read_body(self) -> Optional[bytes]:
        raw_length = self.headers.get("Content-Length")
        try:
            length = int(raw_length) if raw_length is not None else 0
        except (TypeError, ValueError):
            raise ValidationError("Content-Length 非法")
        if length < 0:
            raise ValidationError("Content-Length 非法")
        if length > MAX_REQUEST_BYTES:
            raise ValidationError(f"请求体过大（最大 {MAX_REQUEST_BYTES} 字节）")
        return self.rfile.read(length) if length else b""

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path != JSONRPC_PATH:
            self._send_json(404, {"error": {"code": "NOT_FOUND", "message": "路径不存在"}})
            return
        request_id: Any = None
        try:
            body = self._read_body() or b""
        except ValidationError as exc:
            self._send_rpc_error(None, -32602, str(exc))
            return
        try:
            request = json.loads(body.decode("utf-8", errors="replace"))
        except ValueError:
            self._send_rpc_error(None, RPC_PARSE_ERROR, "JSON 解析失败")
            return
        if not isinstance(request, dict):
            self._send_rpc_error(None, RPC_INVALID_REQUEST, "JSON-RPC 请求必须是对象")
            return
        request_id = request.get("id")
        if request.get("jsonrpc") not in (None, "2.0") or not isinstance(request.get("method"), str):
            self._send_rpc_error(request_id, RPC_INVALID_REQUEST, "JSON-RPC 请求格式非法")
            return
        method = request["method"]
        params = request.get("params") if isinstance(request.get("params"), dict) else {}
        if method == "message/send":
            self._handle_send(request_id, params)
            return
        if method == "message/stream":
            self._handle_stream(request_id, params)
            return
        self._send_rpc_error(request_id, RPC_METHOD_NOT_FOUND, f"未知方法: {method}")

    def _handle_send(self, request_id: Any, params: Dict[str, Any]) -> None:
        try:
            parsed = self.server.peer.parse_message_params(params)
            reply = self.server.peer.generate_reply(
                parsed.context_id,
                parsed.text,
                sender=str(parsed.metadata.get("sender") or "remote"),
                incoming_message_id=parsed.message_id,
            )
            message = self.server.peer.make_response_message(
                reply, incoming_message_id=parsed.message_id, metadata=parsed.metadata
            )
            self._send_json(200, {"jsonrpc": "2.0", "id": request_id, "result": {"message": message}})
        except ValidationError as exc:
            self._send_rpc_error(request_id, -32602, str(exc))
        except ClearLinkError as exc:
            self._send_rpc_error(request_id, -32000, _safe_exception_message(exc), {"code": exc.code})
        except Exception as exc:  # pragma: no cover - 防御性
            self._send_rpc_error(request_id, RPC_INTERNAL_ERROR, _safe_exception_message(exc))

    def _write_sse(self, payload: Dict[str, Any]) -> None:
        data = "data: " + json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n\n"
        self.wfile.write(data.encode("utf-8"))
        self.wfile.flush()

    def _handle_stream(self, request_id: Any, params: Dict[str, Any]) -> None:
        try:
            parsed = self.server.peer.parse_message_params(params)
        except ValidationError as exc:
            self._send_rpc_error(request_id, -32602, str(exc))
            return
        # 校验通过后才切到 SSE；之后错误通过 statusUpdate(FAILED) 发送
        task_id = models.new_id("task")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self._write_sse(
                {
                    "statusUpdate": {
                        "taskId": task_id,
                        "contextId": parsed.context_id,
                        "status": {"state": TASK_STATE_WORKING, "timestamp": models.iso()},
                    }
                }
            )
            reply = self.server.peer.generate_reply(
                parsed.context_id,
                parsed.text,
                sender=str(parsed.metadata.get("sender") or "remote"),
                incoming_message_id=parsed.message_id,
            )
            message = self.server.peer.make_response_message(
                reply, incoming_message_id=parsed.message_id, metadata=parsed.metadata
            )
            self._write_sse(
                {
                    "artifactUpdate": {
                        "taskId": task_id,
                        "contextId": parsed.context_id,
                        "artifact": {
                            "artifactId": "art_" + reply["message_id"],
                            "name": "chat-reply",
                            "description": "A2A 实时聊天回复",
                            "parts": [{"text": reply["text"], "mediaType": "text/plain"}],
                            "metadata": {
                                "sender": self.server.peer.user_id,
                                "senderName": self.server.peer.display_name,
                                "messageId": message["messageId"],
                                "inReplyTo": parsed.message_id,
                                "channel": "a2a-chat",
                            },
                        },
                        "append": False,
                        "lastChunk": True,
                    }
                }
            )
            self._write_sse(
                {
                    "statusUpdate": {
                        "taskId": task_id,
                        "contextId": parsed.context_id,
                        "status": {
                            "state": TASK_STATE_COMPLETED,
                            "timestamp": models.iso(),
                            "message": {
                                "messageId": message["messageId"],
                                "role": "ROLE_AGENT",
                                "parts": [{"text": reply["text"], "mediaType": "text/plain"}],
                            },
                        },
                    }
                }
            )
        except Exception as exc:
            try:
                self._write_sse(
                    {
                        "statusUpdate": {
                            "taskId": task_id,
                            "contextId": parsed.context_id,
                            "status": {
                                "state": TASK_STATE_FAILED,
                                "timestamp": models.iso(),
                                "message": {
                                    "role": "ROLE_AGENT",
                                    "parts": [{"text": _safe_exception_message(exc), "mediaType": "text/plain"}],
                                },
                            },
                        }
                    }
                )
            except OSError:
                pass
        finally:
            self.close_connection = True


def make_chat_server(host: str, port: int, peer: A2AChatPeer) -> A2AChatHTTPServer:
    return A2AChatHTTPServer((host, int(port)), peer)


def _start_peer_server(host: str, port: int, peer: A2AChatPeer) -> Tuple[A2AChatHTTPServer, threading.Thread, str]:
    server = make_chat_server(host, port, peer)
    actual_port = int(server.server_address[1])
    display_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    base_url = f"http://{display_host}:{actual_port}"
    peer.base_url = base_url
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return server, thread, base_url


# ---------------------------------------------------------------- 客户端


class A2AChatClient:
    """A2A 聊天客户端：直接向远端 peer 的 A2A HTTP 端点发消息（支持 SSE 流式）。"""

    def __init__(self, base_url: str, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = float(timeout)

    def fetch_agent_card(self, timeout: float = 15.0) -> Dict[str, Any]:
        req = urlrequest.Request(self.base_url + AGENT_CARD_PATH, method="GET")
        try:
            with urlrequest.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urlerror.HTTPError as exc:
            raise A2AChatError(f"获取 Agent Card 失败：HTTP {exc.code}") from exc
        except urlerror.URLError as exc:
            raise A2AChatError(f"无法连接远端 A2A peer：{exc.reason}") from exc

    def _rpc_request(self, method: str, params: Dict[str, Any], *, accept: str = "application/json") -> urlrequest.Request:
        payload = {"jsonrpc": "2.0", "id": models.new_id("rpc"), "method": method, "params": params}
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        return urlrequest.Request(
            self.base_url + JSONRPC_PATH,
            data=data,
            headers={"Content-Type": "application/json", "Accept": accept},
            method="POST",
        )

    @staticmethod
    def _message_payload(
        text: str,
        context_id: Optional[str] = None,
        message_id: Optional[str] = None,
        sender: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not isinstance(text, str) or not text.strip():
            raise ValidationError("聊天消息不能为空")
        msg: Dict[str, Any] = {
            "messageId": message_id or models.new_id("msg"),
            "role": "ROLE_USER",
            "parts": [{"text": text.strip(), "mediaType": "text/plain"}],
        }
        if context_id:
            msg["contextId"] = context_id
        if sender:
            msg["metadata"] = {"sender": sender}
        return msg

    def send_message(
        self,
        text: str,
        *,
        context_id: Optional[str] = None,
        message_id: Optional[str] = None,
        sender: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        req = self._rpc_request(
            "message/send", {"message": self._message_payload(text, context_id, message_id, sender)}
        )
        try:
            with urlrequest.urlopen(req, timeout=timeout or self.timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except urlerror.HTTPError as exc:
            raise A2AChatError(f"A2A message/send 失败：HTTP {exc.code}") from exc
        except urlerror.URLError as exc:
            raise A2AChatError(f"无法连接远端 A2A peer：{exc.reason}") from exc
        if "error" in payload:
            err = payload.get("error") or {}
            raise A2AChatError(f"远端 A2A 错误 {err.get('code')}: {err.get('message')}")
        message = ((payload.get("result") or {}).get("message")) or {}
        parts = message.get("parts") or []
        reply_text = "\n".join(
            str(p.get("text", "")) for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)
        ).strip()
        meta = message.get("metadata") if isinstance(message.get("metadata"), dict) else {}
        return {
            "text": reply_text,
            "message_id": message.get("messageId", ""),
            "context_id": message.get("contextId") or context_id or "",
            "sender": meta.get("sender", ""),
            "raw": message,
        }

    def stream_message(
        self,
        text: str,
        *,
        context_id: Optional[str] = None,
        message_id: Optional[str] = None,
        sender: Optional[str] = None,
        on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        req = self._rpc_request(
            "message/stream",
            {"message": self._message_payload(text, context_id, message_id, sender)},
            accept="text/event-stream",
        )
        events: List[Dict[str, Any]] = []
        reply_text = ""
        reply_id = ""
        resolved_context = context_id or ""
        final_state = ""
        try:
            resp = urlrequest.urlopen(req, timeout=timeout or self.timeout)
        except urlerror.HTTPError as exc:
            try:
                body = exc.read().decode("utf-8", errors="replace")
                payload = json.loads(body)
                err = payload.get("error") or {}
                raise A2AChatError(f"远端 A2A 错误 {err.get('code')}: {err.get('message')}") from exc
            except ValueError:
                raise A2AChatError(f"A2A message/stream 失败：HTTP {exc.code}") from exc
        except urlerror.URLError as exc:
            raise A2AChatError(f"无法连接远端 A2A peer：{exc.reason}") from exc
        try:
            with resp:
                for raw in resp:
                    line = raw.decode("utf-8", errors="replace").strip()
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if not data:
                        continue
                    try:
                        event = json.loads(data)
                    except ValueError:
                        continue
                    if not isinstance(event, dict):
                        continue
                    events.append(event)
                    if on_event is not None:
                        on_event(event)
                    if isinstance(event.get("artifactUpdate"), dict):
                        art = event["artifactUpdate"].get("artifact") or {}
                        parts = art.get("parts") or []
                        text_value = "\n".join(
                            str(p.get("text", ""))
                            for p in parts
                            if isinstance(p, dict) and isinstance(p.get("text"), str)
                        ).strip()
                        if text_value:
                            reply_text = text_value
                        meta = art.get("metadata") if isinstance(art.get("metadata"), dict) else {}
                        reply_id = str(meta.get("messageId") or art.get("artifactId") or "")
                        resolved_context = event["artifactUpdate"].get("contextId") or resolved_context
                    if isinstance(event.get("statusUpdate"), dict):
                        status = event["statusUpdate"].get("status") or {}
                        state = str(status.get("state") or "")
                        if state:
                            final_state = state
                        if state == TASK_STATE_FAILED:
                            msg = status.get("message") or {}
                            parts = msg.get("parts") or []
                            err_text = "\n".join(
                                str(p.get("text", ""))
                                for p in parts
                                if isinstance(p, dict) and isinstance(p.get("text"), str)
                            )
                            raise A2AChatError(f"远端 Agent 处理失败：{err_text or '未知错误'}")
        except GeneratorExit:
            raise
        if not reply_text:
            raise A2AChatError("A2A 流式响应结束但未收到任何文本 artifact")
        return {
            "text": reply_text,
            "message_id": reply_id,
            "context_id": resolved_context,
            "final_state": final_state,
            "events": events,
        }


# ---------------------------------------------------------------- 双 Agent 对话驱动


def run_agent_dialogue(
    bob_peer: A2AChatPeer,
    alice_url: str,
    initial_goal: str,
    *,
    context_id: Optional[str] = None,
    rounds: int = 2,
    on_message: Optional[Callable[[Dict[str, Any]], None]] = None,
    on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> Dict[str, Any]:
    """驱动两个 Agent 通过 A2A 直接对话。

    - Bob peer 先根据 initial_goal 生成第一条消息，通过 A2A `message/stream` 发给 Alice peer；
    - Alice peer 在自己的 A2A 服务里生成回复，通过 SSE 流返回给 Bob；
    - 每轮：Bob 收到 Alice 回复 → Bob 大脑生成下一条 → A2A 发给 Alice → Alice 回复；
    - 默认 rounds=2（4 条聊天消息：Bob 申请 → Alice 审批 → Bob 汇报 → Alice 确认）。
    """
    if rounds < 1:
        raise ValidationError("rounds 必须 >= 1")
    if not initial_goal or not initial_goal.strip():
        raise ValidationError("initial_goal 不能为空")
    client = A2AChatClient(alice_url, timeout=timeout)
    context = context_id or models.new_id("ctx")
    messages: List[Dict[str, Any]] = []
    all_events: List[Dict[str, Any]] = []

    def record(speaker: str, listener: str, text: str, message_id: str = "", phase: str = "message") -> None:
        item = {
            "ts": models.iso(),
            "from": speaker,
            "to": listener,
            "text": text,
            "messageId": message_id,
            "phase": phase,
        }
        messages.append(item)
        if on_message is not None:
            on_message(item)

    bob_incoming = initial_goal.strip()
    bob_sender = "local-user"
    alice_last_text = ""
    for round_idx in range(rounds):
        bob_reply = bob_peer.generate_reply(
            context, bob_incoming, sender=bob_sender, incoming_message_id=None
        )
        record("bob", "alice", bob_reply["text"], bob_reply["message_id"])

        def _event_sink(event: Dict[str, Any], _round: int = round_idx) -> None:
            wrapped = {"round": _round + 1, "event": event}
            all_events.append(wrapped)
            if on_event is not None:
                on_event(wrapped)

        stream_result = client.stream_message(
            bob_reply["text"],
            context_id=context,
            message_id=bob_reply["message_id"],
            sender="bob",
            on_event=_event_sink,
            timeout=timeout,
        )
        alice_text = stream_result["text"].strip()
        alice_msg_id = stream_result.get("message_id", "")
        record("alice", "bob", alice_text, alice_msg_id, phase=f"reply-{round_idx + 1}")
        alice_last_text = alice_text
        bob_incoming = alice_text
        bob_sender = "alice"

    return {
        "context_id": context,
        "messages": messages,
        "events": all_events,
        "last_reply": alice_last_text,
    }


# ---------------------------------------------------------------- 手工运行入口


def main(argv: Optional[Sequence[str]] = None) -> int:  # pragma: no cover - 手工入口
    parser = argparse.ArgumentParser(description="运行一个最小 A2A 聊天 peer（默认 Echo 大脑，手工验证通道）")
    parser.add_argument("--user", default="alice", help="peer 身份 user_id")
    parser.add_argument("--name", default=None, help="展示名称")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址")
    parser.add_argument("--port", type=int, default=9102, help="监听端口")
    args = parser.parse_args(list(argv) if argv is not None else None)
    display = args.name or f"{args.user} 的 Agent"
    peer = A2AChatPeer(args.user, display, f"http://{args.host}:{args.port}", EchoBrain(display))
    server, _thread, base_url = _start_peer_server(args.host, args.port, peer)
    print(f"ClearLink A2A Chat peer 已启动：{base_url}（user={args.user}, 大脑=Echo）", flush=True)
    print(f"Agent Card：{base_url}{AGENT_CARD_PATH}", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
