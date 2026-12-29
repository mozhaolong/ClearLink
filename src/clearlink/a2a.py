"""ClearLink A2A 数据治理扩展的最小 HTTP 桥。

重要边界（请先读）：
- 本模块是 **最小子集**，只用于演示与测试「A2A v1.0 风格 Agent Card + JSON-RPC 2.0
  message/send + tasks/get」以及 ClearLink 数据治理扩展声明；
  **未运行官方 A2A TCK，不是完整的 A2A v1.0 实现**。
- 不实现流式（SSE）、推送通知、任务列表/取消/订阅、gRPC/REST 绑定、Agent Card 签名、
  认证鉴权与多租户等完整协议能力；默认只监听 127.0.0.1，仅作本地演示。
- 只调用 ``ClearLinkService`` 的公开方法；不修改核心状态机，不在响应或日志中写入原文敏感值。
- 扩展规范草案见 ``docs/specs/02-a2a-data-governance-extension.md``。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from . import __version__, config, models
from .errors import (
    ClearLinkError,
    NotFoundError,
    PermissionDeniedError,
    ValidationError,
)
from .service import ClearLinkService
from .store import Store

# ---------------------------------------------------------------- 常量

EXTENSION_URI = "https://clearlink.dev/extensions/data-governance/v1"
AGENT_CARD_PATH = "/.well-known/agent-card.json"
JSONRPC_PATH = "/"
A2A_PROTOCOL_VERSION = "1.0"
MAX_REQUEST_BYTES = 1_048_576
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "[::1]"})
_INSECURE_BIND_MESSAGE = (
    "A2A 桥仅用于本地实验演示，未提供认证/TLS；"
    "拒绝在非回环地址 {host!r} 上启动。"
    "若确需在可信内网明文监听，请显式传入 --allow-insecure-http"
)

# A2A v1.0 TaskState 取值（本桥只用到其中一小部分）
TASK_STATE_INPUT_REQUIRED = "TASK_STATE_INPUT_REQUIRED"
TASK_STATE_COMPLETED = "TASK_STATE_COMPLETED"
TASK_STATE_FAILED = "TASK_STATE_FAILED"

# JSON-RPC 2.0 错误码
RPC_PARSE_ERROR = -32700
RPC_INVALID_REQUEST = -32600
RPC_METHOD_NOT_FOUND = -32601
RPC_INTERNAL_ERROR = -32603
RPC_CLEARLINK_ERROR = -32000
RPC_TASK_NOT_FOUND = -32001

# 仅接受常见主机名/IPv4/IPv6 + 端口的 Host 头，防止把控制字符拼进 Agent Card
_HOST_HEADER_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]]{1,255}$")

_JSONRPC_METHODS = ["message/send", "tasks/get"]


# ---------------------------------------------------------------- Agent Card


def build_agent_card(base_url: str) -> Dict[str, Any]:
    """构造 A2A v1.0 风格的 Agent Card（含 ClearLink 数据治理扩展声明）。"""
    url = (base_url or "").strip().rstrip("/") or "http://127.0.0.1:8080"
    return {
        "name": "ClearLink",
        "description": (
            "ClearLink 密级感知的 Agent 协作审批层（A2A 数据治理扩展草案的最小桥）："
            "支持绿色自由区、黄色机主审批区（Wiki 摘要 + 批量审批）与红色企业审批区占位阻断。"
        ),
        "version": __version__,
        "supportedInterfaces": [
            {
                "url": url,
                "protocolBinding": "JSONRPC",
                "protocolVersion": A2A_PROTOCOL_VERSION,
            }
        ],
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "extensions": [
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
                }
            ],
        },
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json", "text/plain"],
        "skills": [
            {
                "id": "request_access",
                "name": "批量数据访问申请",
                "description": (
                    "先阅读黄色区资源的 Wiki 摘要，再一次性提交一组资源的访问申请（items 批量）；"
                    "黄色区由机主批量审批并发放哈希绑定授权，绿色区自由读取，红色区需公司系统审批、本地桥只阻断。"
                ),
                "tags": ["data-governance", "approval", "wiki", "a2a-extension"],
                "examples": [
                    json.dumps(
                        {
                            "action": "request_access",
                            "purpose": "Q3 项目联合风险评估",
                            "question": "请提供预算科目与招聘计划的受控信息",
                            "items": [
                                {
                                    "resource_id": "amber-q3-budget",
                                    "requested_mode": "redacted",
                                    "reason": "需要预算科目用于评估",
                                }
                            ],
                        },
                        ensure_ascii=False,
                    )
                ],
            }
        ],
    }


# ---------------------------------------------------------------- JSON-RPC 辅助


def _jsonrpc_error(
    request_id: Any, code: int, message: str, data: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    error: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def _clearlink_error_payload(exc: ClearLinkError) -> Dict[str, Any]:
    """只暴露 core 约定的安全 message/code/details（core 保证不含敏感原文）。"""
    return {"code": exc.code, "details": exc.details}


def _extract_object(value: Any, field: str) -> Dict[str, Any]:
    """把 data/text/params.data 的值规范化为 JSON 对象。"""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            raise ValidationError(f"{field} 不是合法的 JSON")
    if not isinstance(value, dict):
        raise ValidationError(f"{field} 必须是 JSON 对象")
    return value


def _extract_request_payload(params: Any) -> Dict[str, Any]:
    """从 message/send 的 params 中提取 request_access 请求体。

    优先级：message.parts 中的 data 部分（优先）→ text 部分（按 JSON 解析）→ 顶层 params.data。
    """
    if not isinstance(params, dict):
        raise ValidationError("params 必须是对象")

    message = params.get("message")
    if message is not None:
        if not isinstance(message, dict):
            raise ValidationError("params.message 必须是对象")
        parts = message.get("parts")
        if parts is not None and not isinstance(parts, list):
            raise ValidationError("params.message.parts 必须是数组")
        data_parts: List[Any] = []
        text_parts: List[str] = []
        for part in parts or []:
            if not isinstance(part, dict):
                continue
            if "data" in part:
                data_parts.append(part["data"])
            elif isinstance(part.get("text"), str):
                text_parts.append(part["text"])
        if data_parts:
            return _extract_object(data_parts[0], "params.message.parts 的 data 部分")
        last_error: Optional[ValidationError] = None
        for text in text_parts:
            try:
                parsed = json.loads(text)
            except (TypeError, ValueError):
                continue
            if isinstance(parsed, dict):
                return parsed
            last_error = ValidationError("params.message.parts 的 text 部分解析后必须是 JSON 对象")
        if last_error is not None:
            raise last_error

    if "data" in params:
        return _extract_object(params["data"], "params.data")

    if message is not None:
        raise ValidationError("params.message.parts 中没有可解析的 data 或 JSON text 部分")
    raise ValidationError("缺少 params.message 或 params.data")


# ---------------------------------------------------------------- 方法处理


def _handle_message_send(service: ClearLinkService, params: Any) -> Dict[str, Any]:
    """处理 message/send：提取 request_access JSON → 调用核心服务 → 包装为 A2A Task。"""
    body = _extract_request_payload(params)
    action = body.get("action", "request_access")
    if action != "request_access":
        raise ValidationError("不支持的 action，仅支持 request_access")

    result = service.request_access(
        purpose=body.get("purpose"),
        items=body.get("items"),
        question=body.get("question", ""),
        agent="a2a:clearlink",
    )

    requests = result.get("requests") or []
    pending = any(
        isinstance(req, dict) and req.get("status") == models.REQUEST_PENDING
        for req in requests
    )
    if pending:
        state = TASK_STATE_INPUT_REQUIRED
        status_text = "已创建批量审批请求，等待机主审批"
    else:
        state = TASK_STATE_COMPLETED
        status_text = "未创建待审批请求；请查看 decision 产物中的 non_approval_items"

    first = requests[0] if requests else None
    if isinstance(first, dict) and isinstance(first.get("request_id"), str) and first["request_id"]:
        task_id = first["request_id"]
    else:
        task_id = models.new_id("task")

    task = {
        "id": task_id,
        "contextId": models.new_id("ctx"),
        "status": {
            "state": state,
            "timestamp": models.iso(),
            "message": {
                "messageId": models.new_id("msg"),
                "role": "ROLE_AGENT",
                "parts": [{"text": status_text}],
            },
        },
        "artifacts": [
            {
                "artifactId": "decision",
                "parts": [{"data": result, "mediaType": "application/json"}],
            }
        ],
    }
    return {"task": task}


def _handle_tasks_get(service: ClearLinkService, params: Any) -> Dict[str, Any]:
    """处理 tasks/get：taskId 即审批 request_id，返回 check_request 安全结果。"""
    if not isinstance(params, dict):
        raise ValidationError("params 必须是对象")
    task_id = models.clean_str(params.get("taskId"), "taskId", required=True, max_len=100)
    detail = service.check_request(task_id)
    status = detail.get("status")
    if status == models.REQUEST_PENDING:
        state = TASK_STATE_INPUT_REQUIRED
        status_text = "审批请求仍在等待机主审批"
    elif status in (models.REQUEST_APPROVED, models.REQUEST_PARTIAL, models.REQUEST_DENIED):
        state = TASK_STATE_COMPLETED
        status_text = "机主已完成审批；请查看 decision 产物中的逐项决定与授权状态"
    elif status == models.REQUEST_EXPIRED:
        state = TASK_STATE_FAILED
        status_text = "审批请求已过期，需重新提交申请"
    else:
        state = TASK_STATE_COMPLETED
        status_text = "已获取任务状态"

    task = {
        "id": detail.get("request_id") or task_id,
        "contextId": models.new_id("ctx"),
        "status": {
            "state": state,
            "timestamp": models.iso(),
            "message": {
                "messageId": models.new_id("msg"),
                "role": "ROLE_AGENT",
                "parts": [{"text": status_text}],
            },
        },
        "artifacts": [
            {
                "artifactId": "decision",
                "parts": [{"data": detail, "mediaType": "application/json"}],
            }
        ],
    }
    return {"task": task}


def handle_jsonrpc(service: ClearLinkService, payload: Any) -> Dict[str, Any]:
    """处理已解析的 JSON-RPC 2.0 请求对象，返回 JSON-RPC 响应字典。"""
    if not isinstance(payload, dict):
        return _jsonrpc_error(None, RPC_INVALID_REQUEST, "无效的 JSON-RPC 请求：必须是 JSON 对象")
    request_id = payload.get("id")
    if isinstance(request_id, bool) or not isinstance(request_id, (str, int, type(None))):
        return _jsonrpc_error(None, RPC_INVALID_REQUEST, "无效的 JSON-RPC 请求：id 必须为字符串或整数")
    if payload.get("jsonrpc") != "2.0":
        return _jsonrpc_error(request_id, RPC_INVALID_REQUEST, '无效的 JSON-RPC 请求：jsonrpc 必须为 "2.0"')
    method = payload.get("method")
    if not isinstance(method, str) or not method.strip():
        return _jsonrpc_error(request_id, RPC_INVALID_REQUEST, "无效的 JSON-RPC 请求：缺少 method")
    params = payload.get("params", {})
    if params is None:
        params = {}

    if method == "message/send":
        try:
            result = _handle_message_send(service, params)
        except ClearLinkError as exc:
            return _jsonrpc_error(request_id, RPC_CLEARLINK_ERROR, exc.message, _clearlink_error_payload(exc))
        except Exception:  # noqa: BLE001 - 不向调用方泄露内部细节
            return _jsonrpc_error(request_id, RPC_INTERNAL_ERROR, "内部错误：处理请求失败")
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    if method == "tasks/get":
        try:
            result = _handle_tasks_get(service, params)
        except NotFoundError as exc:
            return _jsonrpc_error(request_id, RPC_TASK_NOT_FOUND, exc.message, _clearlink_error_payload(exc))
        except PermissionDeniedError as exc:
            # 非 requester/owner 无权查看该任务：按 tasks/get 错误约定返回 -32603，且不泄露任务内容
            return _jsonrpc_error(request_id, RPC_INTERNAL_ERROR, exc.message, _clearlink_error_payload(exc))
        except ClearLinkError as exc:
            return _jsonrpc_error(request_id, RPC_CLEARLINK_ERROR, exc.message, _clearlink_error_payload(exc))
        except Exception:  # noqa: BLE001 - 不向调用方泄露内部细节
            return _jsonrpc_error(request_id, RPC_INTERNAL_ERROR, "内部错误：处理请求失败")
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    return _jsonrpc_error(
        request_id,
        RPC_METHOD_NOT_FOUND,
        "未知方法",
        {"method": method.strip()[:80], "supported": list(_JSONRPC_METHODS)},
    )


# ---------------------------------------------------------------- HTTP 服务


class ClearLinkA2AServer(ThreadingHTTPServer):
    """绑定 ClearLinkService 的最小 A2A HTTP 服务（仅供本地演示/测试）。"""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        RequestHandlerClass: type,
        *,
        store: Store,
        user_id: str,
        base_url: Optional[str] = None,
    ) -> None:
        # 先构造服务以校验用户存在；失败时不会占用端口
        self.store = store
        self.user_id = user_id
        self.service = ClearLinkService(store, user_id)
        if isinstance(base_url, str) and base_url.strip():
            self.base_url: Optional[str] = base_url.strip().rstrip("/")
        else:
            self.base_url = None
        super().__init__(server_address, RequestHandlerClass)


class ClearLinkA2AHandler(BaseHTTPRequestHandler):
    """最小 A2A HTTP 处理器：GET Agent Card + POST JSON-RPC。"""

    server_version = "ClearLinkA2A/" + __version__
    protocol_version = "HTTP/1.1"

    # 不打印请求日志，避免路径/主机等信息进入日志，也保持测试输出干净
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    # ---- 响应/请求体工具

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        self.close_connection = True

    def _read_body(self) -> Optional[bytes]:
        """读取 Content-Length 指定的请求体；长度非法或超限返回 None。"""
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return b""
        try:
            length = int(str(raw_length).strip())
        except (TypeError, ValueError):
            return None
        if length < 0 or length > MAX_REQUEST_BYTES:
            return None
        chunks: List[bytes] = []
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _base_url(self) -> str:
        server = self.server
        assert isinstance(server, ClearLinkA2AServer)
        if server.base_url:
            return server.base_url
        host_header = (self.headers.get("Host") or "").strip()
        if host_header and _HOST_HEADER_RE.match(host_header):
            return f"http://{host_header}"
        addr_host, addr_port = server.server_address[0], server.server_address[1]
        return f"http://{addr_host}:{addr_port}"

    # ---- 路由

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == AGENT_CARD_PATH:
            self._send_json(200, build_agent_card(self._base_url()))
            return
        self._send_json(
            404,
            {
                "error": "not_found",
                "message": f"未找到资源；仅支持 GET {AGENT_CARD_PATH} 与 POST {JSONRPC_PATH}",
            },
        )

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path not in (JSONRPC_PATH, ""):
            self._send_json(
                404,
                {
                    "error": "not_found",
                    "message": f"JSON-RPC 端点仅支持 POST {JSONRPC_PATH}",
                },
            )
            return
        body = self._read_body()
        if body is None:
            self._send_json(
                200,
                _jsonrpc_error(
                    None,
                    RPC_INVALID_REQUEST,
                    f"无效的请求体：Content-Length 非法或请求体超过 {MAX_REQUEST_BYTES} 字节上限",
                ),
            )
            return
        if not body:
            self._send_json(200, _jsonrpc_error(None, RPC_PARSE_ERROR, "解析错误：请求体为空"))
            return
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._send_json(200, _jsonrpc_error(None, RPC_PARSE_ERROR, "解析错误：请求体不是合法的 UTF-8 JSON"))
            return

        server = self.server
        assert isinstance(server, ClearLinkA2AServer)
        try:
            response = handle_jsonrpc(server.service, payload)
        except Exception:  # noqa: BLE001 - 兜底：绝不返回堆栈/内部细节
            request_id = payload.get("id") if isinstance(payload, dict) else None
            if isinstance(request_id, bool) or not isinstance(request_id, (str, int, type(None))):
                request_id = None
            response = _jsonrpc_error(request_id, RPC_INTERNAL_ERROR, "内部错误：处理请求失败")
        self._send_json(200, response)

    def _method_not_allowed(self) -> None:
        self._send_json(
            405,
            {
                "error": "method_not_allowed",
                "message": f"仅支持 GET {AGENT_CARD_PATH} 与 POST {JSONRPC_PATH}",
            },
        )

    do_PUT = _method_not_allowed  # noqa: N815
    do_DELETE = _method_not_allowed  # noqa: N815
    do_PATCH = _method_not_allowed  # noqa: N815


# ---------------------------------------------------------------- 工厂 / 启动 / CLI


def _validate_bind_host(host: str, allow_insecure_http: bool = False) -> None:
    """非回环监听必须显式 opt-in：A2A 桥无认证/TLS，仅用于本地实验演示。"""
    normalized = str(host or "").strip().lower()
    if normalized in LOOPBACK_HOSTS or allow_insecure_http:
        return
    raise ValidationError(_INSECURE_BIND_MESSAGE.format(host=host))


def make_server(
    store: Store,
    user_id: str,
    host: str = "127.0.0.1",
    port: int = 8080,
    *,
    base_url: Optional[str] = None,
    allow_insecure_http: bool = False,
) -> ThreadingHTTPServer:
    """创建（但不启动）A2A 最小桥 HTTP 服务；port=0 时由系统分配端口。"""
    _validate_bind_host(host, allow_insecure_http)
    return ClearLinkA2AServer(
        (host, int(port)),
        ClearLinkA2AHandler,
        store=store,
        user_id=user_id,
        base_url=base_url,
    )


def run_server(
    store: Store,
    user_id: str,
    host: str = "127.0.0.1",
    port: int = 8080,
    *,
    base_url: Optional[str] = None,
    allow_insecure_http: bool = False,
) -> None:
    """创建并阻塞运行 A2A 最小桥；KeyboardInterrupt 时安全关闭。"""
    server = make_server(
        store,
        user_id,
        host=host,
        port=port,
        base_url=base_url,
        allow_insecure_http=allow_insecure_http,
    )
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m clearlink.a2a",
        description=(
            "ClearLink A2A 数据治理扩展最小 HTTP 桥"
            "（最小子集，未跑官方 A2A TCK，不是完整 A2A 实现）"
        ),
    )
    parser.add_argument("--user", default="bob", help="以哪个本地用户身份运行（默认 bob；请先 init-demo）")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1；演示请勿暴露公网）")
    parser.add_argument("--port", type=int, default=8080, help="监听端口（默认 8080；0 表示随机端口）")
    parser.add_argument("--db", default=None, help="SQLite 数据库路径（默认按 --home / CLEARLINK_HOME 解析）")
    parser.add_argument("--home", default=None, help="运行数据目录（默认项目 var/）")
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        default=False,
        help="显式允许在非回环地址上明文监听（A2A 桥无认证/TLS，仅限本地实验演示或可信内网）",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        _validate_bind_host(args.host, args.allow_insecure_http)
    except ValidationError as exc:
        print(f"启动失败: {exc.message}", file=sys.stderr)
        return 1
    db_path = config.get_db_path(home=args.home, db_path=args.db)
    try:
        store = Store(db_path)
    except Exception as exc:  # noqa: BLE001 - 启动失败只报类型，不打印内部细节
        print(f"无法打开数据库: {db_path}（{type(exc).__name__}）", file=sys.stderr)
        return 1
    try:
        try:
            server = make_server(
                store,
                args.user,
                host=args.host,
                port=args.port,
                allow_insecure_http=args.allow_insecure_http,
            )
        except ClearLinkError as exc:
            print(f"启动失败: {exc.message}", file=sys.stderr)
            return 1
        except OSError as exc:
            print(
                f"无法绑定 {args.host}:{args.port}（{exc.strerror or type(exc).__name__}）",
                file=sys.stderr,
            )
            return 1
        host, port = server.server_address[0], server.server_address[1]
        print(f"ClearLink A2A 最小桥已启动：http://{host}:{port}", flush=True)
        print(f"Agent Card：http://{host}:{port}{AGENT_CARD_PATH}", flush=True)
        print("注意：最小子集，未跑官方 A2A TCK，不是完整 A2A 实现；按 Ctrl+C 停止。", flush=True)
        try:
            server.serve_forever(poll_interval=0.2)
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())
