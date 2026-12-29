"""ClearLink 远程 MCP HTTP/HTTPS 网关（零第三方依赖）。

仅使用 Python 标准库 `http.server.ThreadingHTTPServer` 与可选 `ssl.SSLContext`：
- 远程合作方通过一次性配对码兑换个人访问 Token（Bearer）；
- `/mcp` 复用 `mcp_server._handle_message` 处理 JSON-RPC 2.0，每次请求按需打开/关闭
  独立 SQLite 连接，确保与本地 Web 审批台、本地 MCP 实时共享同一数据库；
- 安全护栏：请求体上限、滑动窗口限流、安全响应头、无敏感访问日志、安全 500 JSON。
"""

from __future__ import annotations

import argparse
import base64
import datetime as _dt
import hmac
import ipaddress
import json
import os
import re
import secrets
import ssl
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import __version__, models, portal
from .config import get_db_path
from .errors import (
    AuthenticationError,
    ClearLinkError,
    GrantInvalidError,
    NotFoundError,
    PermissionDeniedError,
    ValidationError,
)
from .mcp_server import _handle_message
from .remote_auth import RemoteAuthStore, decode_invite
from .service import ClearLinkService
from .store import Store

SERVICE_NAME = "clearlink-gateway"
GATEWAY_VERSION = __version__
MAX_REQUEST_BYTES = 1_048_576  # 1 MiB
DEFAULT_PAIR_RATE_LIMIT = 10  # 每 IP 每分钟最多发起 10 次建联/配对写操作
DEFAULT_STATUS_RATE_LIMIT = 60  # 每 IP 每分钟最多 60 次状态轮询/领取（支持 2 秒轮询）
DEFAULT_AUTH_FAILURE_LIMIT = 20  # 每 IP 每分钟最多 20 次鉴权失败
DEFAULT_WHOAMI_RATE_LIMIT = 60  # 每 Token 每分钟最多 60 次 /api/whoami
DEFAULT_MCP_RATE_LIMIT = 120  # 每 Token 每分钟最多 120 次 /mcp
DEFAULT_MAX_CONCURRENT_REQUESTS = 64  # 网关有界并发处理上限
DEFAULT_RATE_WINDOW_SECONDS = 60.0
TRUSTED_PROXIES_ENV = "CLEARLINK_TRUSTED_PROXIES"
TRUSTED_PROXY_HEADER_ENV = "CLEARLINK_TRUSTED_PROXY_HEADER"
TLS_HANDSHAKE_TIMEOUT_SECONDS = 15.0  # 工作线程内 TLS 握手超时
REQUEST_READ_TIMEOUT_SECONDS = 30.0  # 请求处理器连接读超时
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
_INSECURE_HTTP_MESSAGE = (
    "非本机监听默认要求启用 TLS（--tls-cert/--tls-key）；"
    "若在可信局域网临时使用明文 HTTP，请显式传入 --allow-insecure-http"
)

_JSON_CT = "application/json; charset=utf-8"

# ---------------------------------------------------------------- 访客协作门户常量
PORTAL_TOKEN_COOKIE = "clearlink_portal_token"
PORTAL_CSRF_COOKIE = "clearlink_portal_csrf"
PORTAL_KNOCK_ID_COOKIE = "clearlink_knock_id"
PORTAL_KNOCK_SECRET_COOKIE = "clearlink_knock_secret"
PORTAL_KNOCKS_COOKIE = "clearlink_knocks"
_PORTAL_COOKIE_PATH = "/portal"
# 仅允许 URL-safe 字符，避免 Set-Cookie 响应头注入或非法 Cookie 值
_SAFE_COOKIE_VALUE_RE = re.compile(r"^[A-Za-z0-9._~-]{1,256}$")
_KNOCK_RECORD_VALUE_RE = re.compile(r"^[A-Za-z0-9._~-]{1,512}$")
MAX_PORTAL_KNOCK_RECORDS = 3
MAX_PORTAL_KNOCKS_COOKIE_LEN = 1800
_SESSION_EXPIRED_NOTICE = "登录会话已过期或已退出，请重新通过配对码或敲门加入"
_KNOCK_CANCELLED_MESSAGE = "已放弃当前等待，可重新提交建联申请。"
_GRANT_ID_RE = re.compile(r"^[A-Za-z0-9._~-]{1,128}$")
_PORTAL_POST_PATHS = (
    "/portal/claim",
    "/portal/login",
    "/portal/knock",
    "/portal/knock-claim",
    "/portal/knock-cancel",
    "/portal/request-access",
    "/portal/redeem",
    "/portal/logout",
)
_PORTAL_PAIR_LIMITED_PATHS = (
    "/portal/claim",
    "/portal/knock",
)
_PORTAL_STATUS_LIMITED_PATHS = ("/portal/knock-claim",)


def _looks_like_safe_cookie_value(value: Any) -> bool:
    """校验 Cookie 值是否为受控 URL-safe 字符（用于复用已有 CSRF 令牌）。"""
    return isinstance(value, str) and bool(_SAFE_COOKIE_VALUE_RE.fullmatch(value))


def _canonical_ip(value: Any) -> Optional[str]:
    """把合法 IP 字符串规范化为标准文本（IPv4 映射地址归一为 IPv4）；非法值返回 None。"""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


def _is_loopback_ip(value: str) -> bool:
    """判断已规范化 IP 是否为本机回环地址（127.0.0.0/8、::1 及其 IPv4 映射）。"""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return bool(address.is_loopback)


def _parse_trusted_proxies(
    raw: Optional[str],
) -> Optional[Tuple[Any, ...]]:
    """解析逗号分隔的受信反代 IP/CIDR；未设置返回 None（沿用仅信任回环的兼容行为）。"""
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    networks: List[Any] = []
    for part in text.split(","):
        item = part.strip()
        if not item:
            continue
        try:
            if "/" in item:
                network = ipaddress.ip_network(item, strict=False)
            else:
                network = ipaddress.ip_network(ipaddress.ip_address(item))
        except ValueError:
            # 非法项安全忽略，不因单个笔误信任任意来源
            continue
        networks.append(network)
    return tuple(networks)


def _normalize_trusted_proxy_header(raw: Optional[str]) -> str:
    """规范化受信客户端 IP 头配置：默认 auto（规范 XFF 右向左优先）。"""
    if raw is None:
        return "auto"
    text = str(raw).strip().lower().replace("_", "-")
    if not text or text in ("auto", "xff", "x-forwarded-for", "forwarded-for"):
        return "auto"
    if text in ("cf", "cf-connecting-ip", "cf-connecting"):
        return "cf-connecting-ip"
    if text in ("x-real-ip", "x-real", "real-ip"):
        return "x-real-ip"
    return "auto"


def _new_request_id() -> str:
    """生成请求追踪 ID：req_ + 12 位 hex。"""
    return "req_" + secrets.token_hex(6)


_ACCESS_LOG_SECRET_RE = re.compile(r"(cltok_|clpair_|clsec_)[A-Za-z0-9._~-]*")


def _sanitize_access_path(raw_path: Any) -> str:
    """去除 query 与疑似凭据片段，并清理控制字符，防止访问日志注入/泄漏。"""
    text = str(raw_path or "")
    try:
        text = urllib.parse.urlsplit(text).path
    except ValueError:
        text = ""
    text = _ACCESS_LOG_SECRET_RE.sub(
        lambda match: match.group(1) + "[REDACTED]", text
    )
    cleaned_chars = []
    for ch in text:
        code = ord(ch)
        if 0x21 <= code <= 0x7E and ch not in '"<>\\':
            cleaned_chars.append(ch)
        else:
            cleaned_chars.append("_")
    cleaned = "".join(cleaned_chars)
    return (cleaned or "/")[:512]


def _redacted_access_log_line(
    *,
    request_id: str,
    client_ip: str,
    method: Any,
    path: str,
    status: Any,
    duration_ms: float,
) -> str:
    """构造单行结构化脱敏访问日志（含 key=value 摘要，绝不含凭据/头/正文）。"""
    timestamp = (
        _dt.datetime.now(_dt.timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
        + "Z"
    )
    try:
        status_code = int(status)
    except (TypeError, ValueError):
        status_code = 0
    safe_method = re.sub(r"[^A-Za-z]", "", str(method or ""))[:16].upper() or "-"
    safe_ip = re.sub(r"[^A-Za-z0-9.:_-]", "_", str(client_ip or "unknown"))[:64]
    safe_path = _sanitize_access_path(path)
    duration = round(max(0.0, float(duration_ms)), 3)
    summary = (
        f"timestamp={timestamp} event=gateway_access request_id={request_id} "
        f"client_ip={safe_ip} method={safe_method} path={safe_path} "
        f"status={status_code} duration_ms={duration}"
    )
    payload = {
        "timestamp": timestamp,
        "event": "gateway_access",
        "request_id": request_id,
        "client_ip": safe_ip,
        "method": safe_method,
        "path": safe_path,
        "status": status_code,
        "duration_ms": duration,
        "summary": summary,
    }
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def _redacted_error_log_line(
    request_id: str, method: Any, path: str, exc: BaseException
) -> str:
    """构造脱敏单行结构化 500 日志（仅包含 ID/方法/去 query 路径/异常类名）。"""
    payload = {
        "level": "error",
        "event": "gateway_internal_error",
        "request_id": request_id,
        "method": str(method or "").upper()[:16],
        "path": _sanitize_access_path(path),
        "error": type(exc).__name__,
    }
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def _download_content_disposition(title: Any, resource_id: Any, grant_id: Any) -> str:
    """构造防头注入/路径穿越的附件下载 Content-Disposition（纯 ASCII 头值）。"""
    raw_name = str(title or resource_id or grant_id or "clearlink-file").strip()
    # 仅保留文件名主体，剔除路径分隔符、控制字符与引号/尖括号等头注入字符
    raw_name = raw_name.replace("\\", "/").split("/")[-1]
    raw_name = re.sub(r"[\x00-\x1f\x7f\"'<>|:*?]", "", raw_name).strip().lstrip(".")
    if not raw_name:
        raw_name = "clearlink-" + re.sub(r"[^A-Za-z0-9._-]", "_", str(grant_id or "file"))
    raw_name = raw_name[:80]
    if not re.search(r"\.[A-Za-z0-9]{1,8}$", raw_name):
        raw_name += ".txt"
    # ASCII filename 优先保留有意义的 ASCII 主体；纯中文等无有效 ASCII 字母数字时
    # 使用语义化回退 clearlink-<safe_resource_id>.txt，避免退化成无意义的 txt.txt。
    ascii_raw = raw_name.encode("ascii", "ignore").decode("ascii")
    ascii_clean = re.sub(r"[^A-Za-z0-9._-]", "_", ascii_raw)
    ext_match = re.search(r"(\.[A-Za-z0-9]{1,8})$", ascii_clean)
    ext = ext_match.group(1) if ext_match else ""
    stem_raw = ascii_clean[: -len(ext)] if ext else ascii_clean
    stem = re.sub(r"[^A-Za-z0-9]+", "-", stem_raw).strip("-._")
    if stem and re.search(r"[A-Za-z0-9]", stem):
        ascii_name = f"{stem[:64]}{ext or '.txt'}"
    else:
        def _safe_identifier(value: Any) -> str:
            text = re.sub(
                r"[^A-Za-z0-9._-]", "_", str(value or "").strip()
            ).strip("._-")
            return text[:64]

        safe_resource = _safe_identifier(resource_id)
        if not re.search(r"[A-Za-z0-9]", safe_resource):
            safe_resource = _safe_identifier(grant_id)
        if not re.search(r"[A-Za-z0-9]", safe_resource):
            safe_resource = "file"
        ascii_name = f"clearlink-{safe_resource}.txt"
    if not re.search(r"\.[A-Za-z0-9]{1,8}$", ascii_name):
        ascii_name += ".txt"
    utf8_name = urllib.parse.quote(raw_name, safe="")
    return f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{utf8_name}'


class _RateLimiter:
    """线程安全的内存滑动窗口限流器（按 key 如客户端 IP 计数）。"""

    def __init__(
        self,
        limit: int = DEFAULT_PAIR_RATE_LIMIT,
        window_seconds: float = DEFAULT_RATE_WINDOW_SECONDS,
        *,
        window: Optional[float] = None,
    ) -> None:
        self.limit = int(limit)
        self.window_seconds = float(window_seconds if window is None else window)
        self._lock = threading.Lock()
        self._hits: Dict[str, List[float]] = {}

    def allow(self, key: str, *, now: Optional[float] = None) -> bool:
        """尝试占用一次配额；超限返回 False。limit <= 0 表示不限流。"""
        if self.limit <= 0:
            return True
        current = time.monotonic() if now is None else float(now)
        cutoff = current - self.window_seconds
        with self._lock:
            hits = [ts for ts in self._hits.get(key, []) if ts > cutoff]
            if len(hits) >= self.limit:
                self._hits[key] = hits
                return False
            hits.append(current)
            self._hits[key] = hits
            # 顺手清理已空的历史 key，避免长期运行内存无界增长
            if len(self._hits) > 1024:
                stale_keys = [
                    k for k, v in self._hits.items() if not v or max(v) <= cutoff
                ]
                for stale in stale_keys:
                    self._hits.pop(stale, None)
            return True

    def is_limited(self, key: str, *, now: Optional[float] = None) -> bool:
        """非消费式预检：该 key 在当前窗口内是否已达到上限（同时清理过期时间戳）。"""
        if self.limit <= 0:
            return False
        current = time.monotonic() if now is None else float(now)
        cutoff = current - self.window_seconds
        with self._lock:
            hits = [ts for ts in self._hits.get(key, []) if ts > cutoff]
            if hits:
                self._hits[key] = hits
            else:
                self._hits.pop(key, None)
            return len(hits) >= self.limit

    def reset(self, key: Optional[str] = None) -> None:
        with self._lock:
            if key is None:
                self._hits.clear()
            else:
                self._hits.pop(key, None)


class _RequestError(Exception):
    """HTTP 路由层的安全错误（仅携带可公开的状态码/错误码/消息）。"""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = int(status)
        self.code = str(code)
        self.message = str(message)


class ClearLinkGatewayServer(ThreadingHTTPServer):
    """多线程 HTTP(S) 网关服务；每个请求独立打开/关闭 SQLite 连接。"""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_class: type,
        *,
        db_path: str,
        home: Optional[str],
        clock: Optional[Callable[[], Any]] = None,
        pair_rate_limit: int = DEFAULT_PAIR_RATE_LIMIT,
        status_rate_limit: int = DEFAULT_STATUS_RATE_LIMIT,
        auth_failure_limit: int = DEFAULT_AUTH_FAILURE_LIMIT,
        whoami_rate_limit: int = DEFAULT_WHOAMI_RATE_LIMIT,
        mcp_rate_limit: int = DEFAULT_MCP_RATE_LIMIT,
        max_concurrent_requests: int = DEFAULT_MAX_CONCURRENT_REQUESTS,
        rate_window_seconds: float = DEFAULT_RATE_WINDOW_SECONDS,
        tls_enabled: bool = False,
        trusted_proxy_networks: Optional[Tuple[Any, ...]] = None,
        trusted_proxy_header: str = "auto",
        access_log: bool = True,
    ) -> None:
        self.db_path = str(db_path)
        self.home = str(home) if home is not None else None
        self.clock = clock
        self.tls_enabled = bool(tls_enabled)
        self.access_log = bool(access_log)
        self.pair_limiter = _RateLimiter(pair_rate_limit, rate_window_seconds)
        self.status_limiter = _RateLimiter(status_rate_limit, rate_window_seconds)
        self.auth_failure_limiter = _RateLimiter(auth_failure_limit, rate_window_seconds)
        self.whoami_limiter = _RateLimiter(whoami_rate_limit, rate_window_seconds)
        self.mcp_limiter = _RateLimiter(mcp_rate_limit, rate_window_seconds)
        self.trusted_proxy_networks = trusted_proxy_networks
        self.trusted_proxy_header = _normalize_trusted_proxy_header(
            trusted_proxy_header
        )
        self.max_concurrent_requests = max(1, int(max_concurrent_requests))
        self._concurrency_semaphore = threading.BoundedSemaphore(
            self.max_concurrent_requests
        )
        super().__init__(server_address, handler_class)

    def handle_error(self, request: Any, client_address: Any) -> None:
        """吞掉未预期异常（含 TLS 握手异常），避免把堆栈或凭证信息打印到终端。"""
        return

    def _reject_overloaded(self, request: Any) -> None:
        """并发已达上限时同步快速返回 503 + Retry-After，避免继续派生线程。"""
        request_id = _new_request_id()
        body = json.dumps(
            {
                "error": {
                    "code": "OVERLOADED",
                    "message": "网关繁忙，请稍后再试",
                    "request_id": request_id,
                }
            },
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        response = (
            "HTTP/1.1 503 Service Unavailable\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Retry-After: 1\r\n"
            "X-Request-Id: {}\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).format(request_id).encode("ascii") + body
        try:
            request.settimeout(1.0)
            request.sendall(response)
            # Windows 下若直接 close 尚有未读请求数据会触发 RST，客户端读不到 503；
            # 短暂排空已到达的请求字节后再关闭连接。
            deadline = time.monotonic() + 0.2
            while time.monotonic() < deadline:
                try:
                    request.settimeout(max(0.01, deadline - time.monotonic()))
                    chunk = request.recv(4096)
                except OSError:
                    break
                if not chunk:
                    break
        except OSError:
            pass
        finally:
            try:
                request.close()
            except OSError:
                pass

    def process_request(self, request: Any, client_address: Any) -> None:
        """在派发工作线程前非阻塞占用并发信号量，超载立即返回 503。"""
        if not self._concurrency_semaphore.acquire(blocking=False):
            self._reject_overloaded(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._concurrency_semaphore.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        """在工作线程内完成 TLS 握手，避免慢连接阻塞主 accept() 循环。"""
        try:
            try:
                request.settimeout(TLS_HANDSHAKE_TIMEOUT_SECONDS)
                if isinstance(request, ssl.SSLSocket):
                    request.do_handshake()
            except (ssl.SSLError, TimeoutError, OSError):
                try:
                    request.close()
                except OSError:
                    pass
                return
            super().process_request_thread(request, client_address)
        finally:
            self._concurrency_semaphore.release()


class ClearLinkGatewayRequestHandler(BaseHTTPRequestHandler):
    server: ClearLinkGatewayServer
    server_version = "ClearLinkGateway/" + __version__
    sys_version = ""
    timeout = REQUEST_READ_TIMEOUT_SECONDS

    def parse_request(self) -> bool:
        self._request_started_at = time.monotonic()
        return super().parse_request()

    # 绝不输出默认访问日志（可能带查询串/路径）；改由结构化脱敏访问日志替代
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def log_request(self, code: Any = "-", size: Any = "-") -> None:
        """每次响应写一行结构化脱敏访问日志（可通过 server.access_log=False 静音）。"""
        try:
            server = getattr(self, "server", None)
            if server is not None and not getattr(server, "access_log", True):
                return
            try:
                status_code = int(code)
            except (TypeError, ValueError):
                status_code = 0
            started = getattr(self, "_request_started_at", None)
            if isinstance(started, (int, float)):
                duration_ms = (time.monotonic() - float(started)) * 1000.0
            else:
                duration_ms = 0.0
            try:
                client_ip = self._extract_client_ip()
            except Exception:
                client_ip = "unknown"
            line = _redacted_access_log_line(
                request_id=self._ensure_request_id(),
                client_ip=client_ip,
                method=getattr(self, "command", ""),
                path=self._path() or "/",
                status=status_code,
                duration_ms=duration_ms,
            )
            print(line, file=sys.stderr, flush=True)
        except Exception:
            return

    def log_error(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    # ------------------------------------------------------------ 通用响应

    def _ensure_request_id(self) -> str:
        """惰性生成当前请求的追踪 ID（每个响应都会附带 X-Request-Id）。"""
        request_id = getattr(self, "_request_id", None)
        if not isinstance(request_id, str) or not request_id:
            request_id = _new_request_id()
            self._request_id = request_id
        return request_id

    def _send_json(
        self,
        status: int,
        payload: Dict[str, Any],
        *,
        headers: Optional[List[Tuple[str, str]]] = None,
    ) -> None:
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", _JSON_CT)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Request-Id", self._ensure_request_id())
        extra_headers = list(headers or [])
        has_retry_after = any(
            str(key).lower() == "retry-after" for key, _ in extra_headers
        )
        if not has_retry_after:
            if status == 429:
                self.send_header("Retry-After", "60")
            elif status == 503:
                self.send_header("Retry-After", "1")
        for key, value in extra_headers:
            self.send_header(key, value)
        self.send_header("Connection", "close")
        self.end_headers()
        if getattr(self, "command", None) != "HEAD":
            self.wfile.write(data)

    def _send_error_json(
        self,
        status: int,
        code: str,
        message: str,
        *,
        include_request_id: bool = False,
    ) -> None:
        error: Dict[str, Any] = {"code": code, "message": message}
        if include_request_id:
            error["request_id"] = self._ensure_request_id()
        self._send_json(status, {"error": error})

    def send_error(
        self, code: int, message: Optional[str] = None, explain: Optional[str] = None
    ) -> None:
        """覆盖默认 HTML 错误页：统一返回安全 JSON，不泄露内部说明。"""
        self.close_connection = True
        try:
            self._send_error_json(int(code), "HTTP_ERROR", "请求无法处理")
        except Exception:
            pass

    # ------------------------------------------------------------ 调度与安全包装

    def _dispatch(self, route_fn: Callable[[], None]) -> None:
        self._body_consumed = False
        self._request_id = _new_request_id()
        try:
            route_fn()
        except _RequestError as exc:
            self._drain_unconsumed_body()
            self._send_error_json(exc.status, exc.code, exc.message)
        except ClearLinkError as exc:
            self._drain_unconsumed_body()
            status = int(getattr(exc, "http_status", 400) or 400)
            if status < 400 or status > 599:
                status = 400
            payload = exc.to_dict()
            self._send_json(status, payload)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return
        except Exception as exc:  # noqa: BLE001 - 统一转为安全 500，不泄露堆栈/Token/原文
            try:
                self._drain_unconsumed_body()
                request_id = self._ensure_request_id()
                log_line = _redacted_error_log_line(
                    request_id,
                    getattr(self, "command", ""),
                    self._path(),
                    exc,
                )
                try:
                    print(log_line, file=sys.stderr, flush=True)
                except Exception:
                    pass
                self._send_error_json(
                    500,
                    "INTERNAL_ERROR",
                    "服务内部错误",
                    include_request_id=True,
                )
            except Exception:
                pass

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler 约定命名
        self._dispatch(self._route_get)

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler 约定命名
        self._dispatch(self._route_post)

    # ------------------------------------------------------------ 请求解析辅助

    def _path(self) -> str:
        try:
            return urllib.parse.urlsplit(self.path or "").path
        except ValueError:
            return ""

    def _is_trusted_proxy_ip(self, ip_value: str) -> bool:
        """判断已规范化 IP 是否属于受信反代（未配置列表时兼容仅信任回环）。"""
        networks = getattr(self.server, "trusted_proxy_networks", None)
        if networks is None:
            return _is_loopback_ip(ip_value)
        try:
            address = ipaddress.ip_address(ip_value)
        except ValueError:
            return False
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        for network in networks:
            try:
                if address.version == network.version and address in network:
                    return True
            except TypeError:
                continue
        return False

    def _peer_is_trusted_proxy(self, peer_ip: str) -> bool:
        """判断 TCP 对端是否为可信反代（未配置可信列表时兼容仅信任回环）。"""
        return self._is_trusted_proxy_ip(peer_ip)

    def _single_header_ip(self, header_name: str) -> Optional[str]:
        """读取单值转发头中的合法 IP（非法/缺失返回 None）。"""
        raw = self.headers.get(header_name)
        if not isinstance(raw, str) or not raw.strip():
            return None
        candidate_text = raw.strip().split(",")[0].strip()
        return _canonical_ip(candidate_text)

    def _forwarded_xff_ip(self) -> Optional[str]:
        """按规范从右向左解析 X-Forwarded-For，跳过受信代理地址取最近客户端。"""
        raw = self.headers.get("X-Forwarded-For")
        if not isinstance(raw, str) or not raw.strip():
            return None
        for piece in reversed(raw.split(",")):
            candidate = _canonical_ip(piece)
            if candidate is None:
                continue
            if self._is_trusted_proxy_ip(candidate):
                continue
            return candidate
        return None

    def _client_ip(self) -> str:
        """解析用于限流分桶的客户端 IP。

        - 仅当底层 TCP 对端匹配受信反代列表（环境变量 CLEARLINK_TRUSTED_PROXIES；
          未设置时兼容仅信任本机回环 cloudflared/tailscale/Nginx 反代）时，
          才信任转发头；
        - 默认以规范 X-Forwarded-For 从右向左解析：跳过属于受信代理网络的地址，
          取第一个非受信地址，阻断客户端在 XFF 左侧伪造多段地址绕过分桶；
        - 无有效 XFF 时再回退 X-Real-IP / CF-Connecting-IP；如显式配置
          CLEARLINK_TRUSTED_PROXY_HEADER=cf-connecting-ip/x-real-ip 则优先该头；
        - 非受信来源绝不信任客户端可伪造的转发头，直接使用对端 IP；
        - 非法反代头值被忽略，安全回落到其他头或对端 IP。
        """
        try:
            peer_raw = str(self.client_address[0])
        except Exception:
            return "unknown"
        peer_ip = _canonical_ip(peer_raw)
        if peer_ip is None:
            return peer_raw or "unknown"
        if not self._peer_is_trusted_proxy(peer_ip):
            return peer_ip

        pref = getattr(self.server, "trusted_proxy_header", "auto")
        if pref == "cf-connecting-ip":
            for header_name in ("CF-Connecting-IP", "X-Real-IP"):
                candidate = self._single_header_ip(header_name)
                if candidate is not None:
                    return candidate
            xff_candidate = self._forwarded_xff_ip()
            return xff_candidate if xff_candidate is not None else peer_ip
        if pref == "x-real-ip":
            for header_name in ("X-Real-IP", "CF-Connecting-IP"):
                candidate = self._single_header_ip(header_name)
                if candidate is not None:
                    return candidate
            xff_candidate = self._forwarded_xff_ip()
            return xff_candidate if xff_candidate is not None else peer_ip

        # 默认 auto：规范 XFF 右向左链优先，无有效 XFF 时再回退单值头
        xff_candidate = self._forwarded_xff_ip()
        if xff_candidate is not None:
            return xff_candidate
        for header_name in ("X-Real-IP", "CF-Connecting-IP"):
            candidate = self._single_header_ip(header_name)
            if candidate is not None:
                return candidate
        return peer_ip

    def _extract_client_ip(self) -> str:
        """访问日志使用的客户端 IP 解析入口（复用受信反代 _client_ip 规则）。"""
        return self._client_ip()

    def _content_length(self) -> int:
        raw = self.headers.get("Content-Length")
        if raw is None:
            return 0
        try:
            length = int(str(raw).strip())
        except (TypeError, ValueError):
            raise _RequestError(400, "VALIDATION_ERROR", "Content-Length 非法")
        if length < 0:
            raise _RequestError(400, "VALIDATION_ERROR", "Content-Length 非法")
        return length

    def _discard_body(self, length: int) -> None:
        """丢弃请求体的有限前缀，尽量让客户端正常收到错误响应而非连接重置。"""
        self._body_consumed = True
        remaining = min(max(int(length), 0), MAX_REQUEST_BYTES * 4)
        try:
            while remaining > 0:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
        except Exception:
            pass

    def _drain_unconsumed_body(self) -> None:
        """在提前拒绝 POST 请求（如 401/403/404/429）前排空有界未读请求体，避免 Windows TCP RST。"""
        if getattr(self, "command", None) != "POST":
            return
        if getattr(self, "_body_consumed", False):
            return
        try:
            length = self._content_length()
            if length > 0:
                self._discard_body(min(length, MAX_REQUEST_BYTES))
            else:
                self._body_consumed = True
        except Exception:
            self._body_consumed = True

    def _reject_if_oversize(self, length: int) -> None:
        if length > MAX_REQUEST_BYTES:
            self._discard_body(length)
            self.close_connection = True
            raise _RequestError(413, "PAYLOAD_TOO_LARGE", "请求体超过大小限制")

    def _read_body(self, length: int) -> bytes:
        if str(self.headers.get("Transfer-Encoding", "") or "").strip():
            raise _RequestError(400, "VALIDATION_ERROR", "暂不支持分块传输")
        self._body_consumed = True
        if length <= 0:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            raise _RequestError(400, "VALIDATION_ERROR", "请求体读取不完整")
        return data

    def _read_json(self, length: int) -> Any:
        raw = self._read_body(length)
        if not raw:
            raise _RequestError(400, "VALIDATION_ERROR", "请求体不能为空")
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise _RequestError(400, "VALIDATION_ERROR", "请求体不是合法 JSON")

    def _bearer_token(self) -> Optional[str]:
        header = self.headers.get("Authorization")
        if not isinstance(header, str) or not header.strip():
            return None
        parts = header.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        token = parts[1].strip()
        if not token or any(ch.isspace() for ch in token):
            return None
        return token

    def _record_auth_failure(self) -> None:
        if not self.server.auth_failure_limiter.allow(self._client_ip()):
            raise _RequestError(429, "RATE_LIMITED", "鉴权失败次数过多，请稍后再试")

    def _require_auth(self) -> Dict[str, Any]:
        token = self._bearer_token()
        if not token:
            self._record_auth_failure()
            raise _RequestError(401, "UNAUTHENTICATED", "缺少或非法的 Bearer Token")
        store = Store(self.server.db_path)
        try:
            auth = RemoteAuthStore(store, clock=self.server.clock)
            try:
                info = auth.authenticate_token(token)
            except AuthenticationError as exc:
                self._record_auth_failure()
                raise _RequestError(401, "UNAUTHENTICATED", exc.message or "Token 无效或已过期")
            return info
        finally:
            store.close()

    # ------------------------------------------------------------ 访客门户安全与响应辅助

    def _cookies(self) -> Dict[str, str]:
        """解析请求 Cookie（支持多条 Cookie 请求头），畸形内容静默忽略。"""
        raw_values: List[str] = []
        try:
            raw_values = list(self.headers.get_all("Cookie") or [])
        except Exception:
            raw_values = []
        if not raw_values:
            single = self.headers.get("Cookie")
            if isinstance(single, str) and single:
                raw_values = [single]
        raw = "; ".join(str(value) for value in raw_values if value)
        return portal.parse_cookies(raw)

    def _query_params(self) -> Dict[str, List[str]]:
        """解析当前路径的查询参数（保留空值）。"""
        try:
            raw = urllib.parse.urlsplit(self.path or "").query
            return urllib.parse.parse_qs(raw, keep_blank_values=True)
        except ValueError:
            return {}

    @staticmethod
    def _first_value(mapping: Dict[str, List[str]], key: str, default: str = "") -> str:
        values = mapping.get(key)
        if not values:
            return default
        first = values[0]
        return first if isinstance(first, str) else default

    def _is_https_request(self) -> bool:
        """检测当前请求是否应视为 HTTPS（原生 TLS 或反代 X-Forwarded-Proto）。"""
        if bool(getattr(self.server, "tls_enabled", False)):
            return True
        try:
            if isinstance(self.connection, ssl.SSLSocket):
                return True
        except Exception:
            pass
        proto_header = self.headers.get("X-Forwarded-Proto")
        if isinstance(proto_header, str) and proto_header.strip():
            first = proto_header.split(",")[0].strip().lower()
            if first == "https":
                return True
        return False

    def _set_cookie_header(
        self, name: str, value: str, *, https: Optional[bool] = None
    ) -> str:
        secure = self._is_https_request() if https is None else bool(https)
        return portal.build_cookie(
            name,
            value,
            http_only=True,
            secure=secure,
            same_site="Strict",
            path=_PORTAL_COOKIE_PATH,
        )

    def _clear_cookie_header(
        self, name: str, *, https: Optional[bool] = None
    ) -> str:
        secure = self._is_https_request() if https is None else bool(https)
        return portal.clear_cookie(name, path=_PORTAL_COOKIE_PATH, secure=secure)

    def _send_portal_html(
        self,
        status: int,
        html_text: str,
        *,
        set_cookies: Optional[List[str]] = None,
        retry_after: Optional[str] = None,
    ) -> None:
        """发送门户 HTML 响应：统一安全头（CSP/禁止缓存/禁止嗅探/无 Referrer）。"""
        data = str(html_text).encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", portal.PORTAL_CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Request-Id", self._ensure_request_id())
        if retry_after is not None:
            self.send_header("Retry-After", str(retry_after))
        for cookie_header in set_cookies or []:
            self.send_header("Set-Cookie", cookie_header)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        if getattr(self, "command", None) != "HEAD":
            self.wfile.write(data)

    def _send_redirect(
        self,
        location: str,
        *,
        status: int = 303,
        set_cookies: Optional[List[str]] = None,
    ) -> None:
        self.send_response(int(status))
        self.send_header("Location", location)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Request-Id", self._ensure_request_id())
        for cookie_header in set_cookies or []:
            self.send_header("Set-Cookie", cookie_header)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    def _send_portal_redirect(
        self,
        location: str,
        *,
        status: int = 303,
        set_cookies: Optional[List[Tuple[str, str]]] = None,
        clear_cookies: Optional[List[str]] = None,
    ) -> None:
        https = self._is_https_request()
        headers: List[str] = []
        for name in clear_cookies or []:
            headers.append(self._clear_cookie_header(name, https=https))
        for name, value in set_cookies or []:
            headers.append(self._set_cookie_header(name, value, https=https))
        self._send_redirect(location, status=status, set_cookies=headers)

    def _send_portal_page(
        self,
        status: int,
        render: Callable[[str], str],
        *,
        cookies: Optional[Dict[str, str]] = None,
        set_cookies: Optional[List[Tuple[str, str]]] = None,
        clear_cookies: Optional[List[str]] = None,
        retry_after: Optional[str] = None,
    ) -> None:
        """渲染门户页面：确保下发 CSRF Cookie，并附带安全 Cookie 变更。"""
        current_cookies = self._cookies() if cookies is None else cookies
        https = self._is_https_request()
        csrf_token = current_cookies.get(PORTAL_CSRF_COOKIE, "")
        cookie_headers: List[str] = []
        if not _looks_like_safe_cookie_value(csrf_token):
            csrf_token = secrets.token_urlsafe(24)
            cookie_headers.append(
                self._set_cookie_header(PORTAL_CSRF_COOKIE, csrf_token, https=https)
            )
        for name in clear_cookies or []:
            cookie_headers.append(self._clear_cookie_header(name, https=https))
        for name, value in set_cookies or []:
            cookie_headers.append(self._set_cookie_header(name, value, https=https))
        html_text = render(csrf_token)
        self._send_portal_html(
            int(status), html_text, set_cookies=cookie_headers, retry_after=retry_after
        )

    def _send_portal_login(
        self,
        cookies: Dict[str, str],
        *,
        message: str = "",
        error: str = "",
        status: int = 200,
        clear_cookies: Optional[List[str]] = None,
        set_cookies: Optional[List[Tuple[str, str]]] = None,
        notice: str = "",
        invite_code: str = "",
        claim_label: str = "",
        knock_values: Optional[Dict[str, Any]] = None,
    ) -> None:
        self._send_portal_page(
            status,
            lambda csrf: portal.render_portal_login(
                csrf_token=csrf,
                message=message,
                error=error,
                notice=notice,
                invite_code=invite_code,
                claim_label=claim_label,
                knock_values=knock_values,
            ),
            cookies=cookies,
            set_cookies=set_cookies,
            clear_cookies=clear_cookies,
        )

    def _send_portal_error(
        self,
        status: int,
        code: str,
        message: str,
        *,
        back_href: str = "/portal",
        cookies: Optional[Dict[str, str]] = None,
        clear_cookies: Optional[List[str]] = None,
        retry_after: Optional[str] = None,
    ) -> None:
        self._send_portal_page(
            status,
            lambda csrf: portal.render_portal_error(
                status, code, message, back_href=back_href
            ),
            cookies=cookies,
            clear_cookies=clear_cookies,
            retry_after=retry_after,
        )

    @staticmethod
    def _portal_http_status(exc: Exception) -> int:
        status = int(getattr(exc, "http_status", 400) or 400)
        if status < 400 or status > 599:
            status = 400
        return status

    @staticmethod
    def _portal_grant_error_message(exc: Exception) -> str:
        """把授权兑换失败转换为清晰且不泄露原文的中文错误提示。"""
        raw = str(getattr(exc, "message", "") or "").strip()
        if isinstance(exc, GrantInvalidError):
            upper = raw.upper()
            if "REVOKED" in upper:
                return "授权已被机主吊销，无法读取原文。" + (f"（{raw}）" if raw else "")
            if "EXPIRED" in upper:
                return "授权已过期，无法读取原文，请重新申请审批。" + (
                    f"（{raw}）" if raw else ""
                )
            if "USED" in upper:
                return "授权已使用完毕，无法继续读取。" + (f"（{raw}）" if raw else "")
            return raw or "授权当前不可用，无法读取原文。"
        return raw or "无法读取原文。"

    def _same_origin_ok(self) -> bool:
        """校验 Origin/Referer 与当前 Host（含反向代理转发 Host）同源。

        规则：允许与 Host 或 X-Forwarded-Host 匹配的 http/https 来源；
        `Origin: null` 在无跨站 Referer 时放行；明确跨站 Origin/Referer 一律拒绝。
        """
        allowed_hosts = set()
        for header_name in ("Host", "X-Forwarded-Host"):
            raw = self.headers.get(header_name)
            if isinstance(raw, str) and raw.strip():
                first = raw.split(",")[0].strip().lower()
                if first:
                    allowed_hosts.add(first)

        def host_matches(scheme: str, netloc: str) -> bool:
            scheme_norm = scheme.lower()
            netloc_norm = netloc.strip().lower()
            if scheme_norm not in ("http", "https") or not netloc_norm:
                return False
            candidates = {netloc_norm}
            if scheme_norm == "https" and netloc_norm.endswith(":443"):
                candidates.add(netloc_norm[:-4])
            if scheme_norm == "http" and netloc_norm.endswith(":80"):
                candidates.add(netloc_norm[:-3])
            for allowed in allowed_hosts:
                variants = {allowed}
                if allowed.endswith(":443"):
                    variants.add(allowed[:-4])
                if allowed.endswith(":80"):
                    variants.add(allowed[:-3])
                if candidates & variants:
                    return True
            return False

        origin = self.headers.get("Origin")
        if isinstance(origin, str) and origin.strip():
            origin_text = origin.strip()
            if origin_text.lower() != "null":
                try:
                    parsed_origin = urllib.parse.urlsplit(origin_text)
                except ValueError:
                    return False
                if not host_matches(parsed_origin.scheme, parsed_origin.netloc):
                    return False
        referer = self.headers.get("Referer")
        if isinstance(referer, str) and referer.strip():
            try:
                parsed_ref = urllib.parse.urlsplit(referer.strip())
            except ValueError:
                return False
            if parsed_ref.scheme or parsed_ref.netloc:
                if not host_matches(parsed_ref.scheme, parsed_ref.netloc):
                    return False
        return True

    @staticmethod
    def _csrf_ok(
        cookies: Dict[str, str], form: Dict[str, List[str]]
    ) -> bool:
        """Double-Submit CSRF 校验：Cookie 与表单 csrf_token 常量时间比对。"""
        cookie_token = cookies.get(PORTAL_CSRF_COOKIE, "")
        form_values = form.get("csrf_token") or []
        form_token = form_values[0] if form_values and isinstance(form_values[0], str) else ""
        if not cookie_token or not form_token:
            return False
        try:
            return hmac.compare_digest(
                cookie_token.encode("utf-8"), form_token.encode("utf-8")
            )
        except Exception:
            return False

    def _read_form(self, length: int) -> Dict[str, List[str]]:
        """读取 x-www-form-urlencoded 表单（1 MiB 上限已在路由层校验）。"""
        raw = self._read_body(length)
        if not raw:
            return {}
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise _RequestError(400, "VALIDATION_ERROR", "表单不是合法 UTF-8")
        try:
            return urllib.parse.parse_qs(text, keep_blank_values=True)
        except ValueError:
            raise _RequestError(400, "VALIDATION_ERROR", "表单解析失败")

    # ------------------------------------------------------------ 门户会话

    def _portal_session(
        self, cookies: Dict[str, str]
    ) -> Tuple[Optional[Store], Optional[Dict[str, Any]]]:
        """用门户 Cookie 中的 Bearer Token 认证。

        无 Cookie 返回 (None, None)；凭证无效抛 AuthenticationError；
        调用方负责关闭非 None 的 Store。
        """
        raw_token = cookies.get(PORTAL_TOKEN_COOKIE)
        token = raw_token.strip() if isinstance(raw_token, str) else ""
        if not token:
            return None, None
        store = Store(self.server.db_path)
        try:
            auth = RemoteAuthStore(store, clock=self.server.clock)
            info = auth.authenticate_token(token)
        except Exception:
            store.close()
            raise
        return store, info

    def _portal_session_or_redirect(
        self, cookies: Dict[str, str]
    ) -> Tuple[Optional[Store], Optional[Dict[str, Any]]]:
        """POST/受限 GET 强制有效会话：失败则 303 回登录页并提示会话已过期。"""
        try:
            store, info = self._portal_session(cookies)
        except AuthenticationError:
            self._send_portal_redirect(
                "/portal?notice=session_expired",
                clear_cookies=[PORTAL_TOKEN_COOKIE],
            )
            return None, None
        if info is None:
            self._send_portal_redirect("/portal?notice=session_expired")
            return None, None
        return store, info

    # ------------------------------------------------------------ 多敲门记录 Cookie 辅助

    def _knock_records_from_cookies(
        self, cookies: Dict[str, str]
    ) -> List[Tuple[str, str]]:
        """读取最近 3 条敲门记录；兼容旧版单值 id/secret Cookie。"""
        raw = cookies.get(PORTAL_KNOCKS_COOKIE, "")
        records: List[Tuple[str, str]] = []
        if isinstance(raw, str) and raw and len(raw) <= MAX_PORTAL_KNOCKS_COOKIE_LEN:
            try:
                padded = raw + "=" * (-len(raw) % 4)
                decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
                parsed = json.loads(decoded.decode("utf-8"))
            except Exception:
                parsed = None
            if isinstance(parsed, list):
                for entry in parsed:
                    if not isinstance(entry, (list, tuple)) or len(entry) != 2:
                        continue
                    rec_id, rec_secret = entry[0], entry[1]
                    if not (
                        isinstance(rec_id, str)
                        and isinstance(rec_secret, str)
                        and _KNOCK_RECORD_VALUE_RE.fullmatch(rec_id)
                        and _KNOCK_RECORD_VALUE_RE.fullmatch(rec_secret)
                    ):
                        continue
                    pair = (rec_id, rec_secret)
                    if pair not in records:
                        records.append(pair)
                    if len(records) >= MAX_PORTAL_KNOCK_RECORDS:
                        break
        if records:
            return records
        legacy_id = (cookies.get(PORTAL_KNOCK_ID_COOKIE) or "").strip()
        legacy_secret = (cookies.get(PORTAL_KNOCK_SECRET_COOKIE) or "").strip()
        if (
            legacy_id
            and legacy_secret
            and _KNOCK_RECORD_VALUE_RE.fullmatch(legacy_id)
            and _KNOCK_RECORD_VALUE_RE.fullmatch(legacy_secret)
        ):
            return [(legacy_id, legacy_secret)]
        return []

    @staticmethod
    def _encode_knocks_cookie(records: List[Tuple[str, str]]) -> str:
        payload = [[rec_id, rec_secret] for rec_id, rec_secret in records]
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    def _knock_cookie_updates(
        self, records: List[Tuple[str, str]]
    ) -> Tuple[List[Tuple[str, str]], List[str]]:
        """把敲门记录列表转换为 Cookie 设置/清除列表（含长度上限与旧 Cookie 兼容）。"""
        bounded: List[Tuple[str, str]] = []
        for pair in records:
            if pair[0] and pair[1] and pair not in bounded:
                bounded.append(pair)
            if len(bounded) >= MAX_PORTAL_KNOCK_RECORDS:
                break
        encoded = self._encode_knocks_cookie(bounded) if bounded else ""
        while bounded and len(encoded) > MAX_PORTAL_KNOCKS_COOKIE_LEN:
            bounded = bounded[:-1]
            encoded = self._encode_knocks_cookie(bounded) if bounded else ""
        if not bounded:
            return [], [
                PORTAL_KNOCKS_COOKIE,
                PORTAL_KNOCK_ID_COOKIE,
                PORTAL_KNOCK_SECRET_COOKIE,
            ]
        latest_id, latest_secret = bounded[0]
        set_cookies = [
            (PORTAL_KNOCKS_COOKIE, encoded),
            (PORTAL_KNOCK_ID_COOKIE, latest_id),
            (PORTAL_KNOCK_SECRET_COOKIE, latest_secret),
        ]
        return set_cookies, []

    def _render_workspace(
        self,
        store: Store,
        info: Dict[str, Any],
        cookies: Dict[str, str],
        *,
        query: str = "",
        message: str = "",
        error: str = "",
        status: int = 200,
        form_purpose: str = "",
        form_question: str = "",
        checked_ids: Optional[List[str]] = None,
    ) -> None:
        service = ClearLinkService(
            store, info["user_id"], clock=self.server.clock
        )
        catalog = service.search_catalog(query=query)
        catalog_items = catalog.get("items") if isinstance(catalog, dict) else []
        pending_count = len(
            store.list_requests(
                requester_id=info["user_id"], status=models.REQUEST_PENDING
            )
        )
        self._send_portal_page(
            status,
            lambda csrf: portal.render_portal_workspace(
                user=info["user"],
                catalog_items=(
                    catalog_items if isinstance(catalog_items, list) else []
                ),
                csrf_token=csrf,
                query=query,
                message=message,
                error=error,
                pending_requests_count=pending_count,
                form_purpose=form_purpose,
                form_question=form_question,
                checked_ids=checked_ids,
            ),
            cookies=cookies,
        )

    # ------------------------------------------------------------ GET 路由

    def _route_get(self) -> None:
        path = self._path()
        if path == "/healthz":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": SERVICE_NAME,
                    "version": GATEWAY_VERSION,
                    "protocol": "mcp-http-jsonrpc",
                },
            )
            return
        if path == "/api/whoami":
            info = self._require_auth()
            token_key = str(info.get("token_id") or "")
            if not self.server.whoami_limiter.allow(token_key):
                raise _RequestError(
                    429, "RATE_LIMITED", "身份查询请求过于频繁，请稍后再试"
                )
            payload: Dict[str, Any] = dict(info["user"])
            payload["token_id"] = info["token_id"]
            payload["token_prefix"] = info["token_prefix"]
            payload["token_label"] = info["label"]
            self._send_json(200, payload)
            return
        if path == "/":
            self._send_redirect("/portal", status=303)
            return
        if path == "/portal":
            self._handle_portal_home()
            return
        if path == "/portal/knock-status":
            self._handle_portal_knock_status()
            return
        if path == "/portal/resource":
            self._handle_portal_resource()
            return
        if path == "/portal/requests":
            self._handle_portal_requests()
            return
        if path.startswith("/portal/read/"):
            self._handle_portal_read(path[len("/portal/read/") :])
            return
        if path.startswith("/portal/download/"):
            self._handle_portal_download(path[len("/portal/download/") :])
            return
        raise _RequestError(404, "NOT_FOUND", "接口不存在")

    # ------------------------------------------------------------ 门户 GET 处理器

    def _handle_portal_home(self) -> None:
        cookies = self._cookies()
        params = self._query_params()
        try:
            store, info = self._portal_session(cookies)
        except AuthenticationError:
            self._send_portal_login(
                cookies,
                error="会话已失效或访问凭证已被机主吊销，请重新加入",
                clear_cookies=[PORTAL_TOKEN_COOKIE],
            )
            return
        if info is None:
            notice = ""
            if self._first_value(params, "notice", "").strip().lower() == "session_expired":
                notice = _SESSION_EXPIRED_NOTICE
            message = ""
            if self._first_value(params, "msg", "").strip().lower() == "knock_cancelled":
                message = _KNOCK_CANCELLED_MESSAGE
            invite_code = self._first_value(params, "invite", "").strip()
            if len(invite_code) > 512:
                invite_code = invite_code[:512]
            self._send_portal_login(
                cookies,
                notice=notice,
                message=message,
                invite_code=invite_code,
            )
            return
        try:
            query = self._first_value(params, "q", "").strip()
            try:
                self._render_workspace(store, info, cookies, query=query)
            except ClearLinkError as exc:
                self._send_portal_error(
                    self._portal_http_status(exc),
                    exc.code,
                    exc.message,
                    cookies=cookies,
                )
        finally:
            store.close()

    def _handle_portal_knock_status(self) -> None:
        cookies = self._cookies()
        records = self._knock_records_from_cookies(cookies)
        if not records:
            self._send_portal_redirect("/portal")
            return
        params = self._query_params()
        requested = self._first_value(params, "request_id", "").strip()
        msg_key = self._first_value(params, "msg", "").strip().lower()
        message = ""
        if msg_key == "cancelled":
            message = _KNOCK_CANCELLED_MESSAGE
        elif msg_key == "knock_invalid":
            message = "已移除失效的敲门申请凭证，其余申请仍可继续查看。"
        selected_id = (
            requested
            if any(rec_id == requested for rec_id, _secret in records)
            else records[0][0]
        )
        store = Store(self.server.db_path)
        try:
            auth = RemoteAuthStore(store, clock=self.server.clock)
            status_by_id: Dict[str, Dict[str, Any]] = {}
            for rec_id, rec_secret in records:
                try:
                    status_by_id[rec_id] = auth.check_and_claim_join_request(
                        rec_id, rec_secret, claim=False
                    )
                except AuthenticationError:
                    if len(records) == 1:
                        try:
                            self._record_auth_failure()
                        except _RequestError as exc:
                            self._send_portal_error(
                                exc.status,
                                exc.code,
                                exc.message,
                                cookies=cookies,
                                retry_after="60" if exc.status == 429 else None,
                            )
                            return
                        clear_names = [
                            PORTAL_KNOCKS_COOKIE,
                            PORTAL_KNOCK_ID_COOKIE,
                            PORTAL_KNOCK_SECRET_COOKIE,
                        ]
                        self._send_portal_login(
                            cookies,
                            error="建联申请凭证无效或已失效，请重新发起主动敲门申请。",
                            status=401,
                            clear_cookies=clear_names,
                        )
                        return
                    continue
                except ClearLinkError as exc:
                    if rec_id == selected_id and len(records) == 1:
                        self._send_portal_error(
                            self._portal_http_status(exc),
                            exc.code,
                            exc.message,
                            cookies=cookies,
                        )
                        return
            if not status_by_id:
                self._send_portal_redirect("/portal")
                return
            if selected_id not in status_by_id:
                selected_id = next(iter(status_by_id))
            status_data = status_by_id[selected_id]
            history_records: List[Dict[str, Any]] = []
            for rec_id, _secret in records:
                entry = status_by_id.get(rec_id)
                if entry is None:
                    history_records.append(
                        {
                            "request_id": rec_id,
                            "status": "INVALID",
                            "requester_name": "凭证已失效的申请",
                            "purpose": "",
                        }
                    )
                else:
                    history_records.append(
                        {
                            "request_id": rec_id,
                            "status": entry.get("status"),
                            "requester_name": entry.get("requester_name"),
                            "purpose": entry.get("purpose"),
                        }
                    )
            self._send_portal_page(
                200,
                lambda csrf: portal.render_knock_status(
                    status_data,
                    csrf_token=csrf,
                    message=message,
                    knock_records=history_records,
                ),
                cookies=cookies,
            )
        finally:
            store.close()

    def _handle_portal_resource(self) -> None:
        cookies = self._cookies()
        store, info = self._portal_session_or_redirect(cookies)
        if store is None or info is None:
            return
        try:
            resource_id = self._first_value(
                self._query_params(), "id", ""
            ).strip()
            if not resource_id:
                self._send_portal_error(
                    400,
                    "VALIDATION_ERROR",
                    "缺少资源编号 id，无法读取正文。",
                    cookies=cookies,
                )
                return
            service = ClearLinkService(
                store, info["user_id"], clock=self.server.clock
            )
            try:
                resource_data = service.read_resource(resource_id)
            except ClearLinkError as exc:
                self._send_portal_error(
                    self._portal_http_status(exc),
                    exc.code,
                    exc.message,
                    cookies=cookies,
                )
                return
            self._send_portal_page(
                200,
                lambda csrf: portal.render_portal_resource(
                    user=info["user"],
                    resource_data=resource_data,
                    csrf_token=csrf,
                    from_grant=False,
                ),
                cookies=cookies,
            )
        finally:
            store.close()

    def _handle_portal_requests(self) -> None:
        cookies = self._cookies()
        store, info = self._portal_session_or_redirect(cookies)
        if store is None or info is None:
            return
        try:
            service = ClearLinkService(
                store, info["user_id"], clock=self.server.clock
            )
            raw_requests = store.list_requests(requester_id=info["user_id"])
            requests_list: List[Dict[str, Any]] = []
            for req in raw_requests:
                try:
                    requests_list.append(service.check_request(req["id"]))
                except ClearLinkError:
                    continue
            grants_payload = service.list_grants(scope="received")
            grants_list = (
                grants_payload.get("grants")
                if isinstance(grants_payload, dict)
                else []
            )
            msg_key = self._first_value(
                self._query_params(), "msg", ""
            ).strip().lower()
            message = ""
            if msg_key == "submitted":
                message = "批量申请已提交，请等待机主审批；批准后可在此页凭授权读取原文。"
            self._send_portal_page(
                200,
                lambda csrf: portal.render_portal_requests(
                    user=info["user"],
                    requests_list=requests_list,
                    grants_list=(
                        grants_list if isinstance(grants_list, list) else []
                    ),
                    csrf_token=csrf,
                    message=message,
                ),
                cookies=cookies,
            )
        finally:
            store.close()

    def _enrich_portal_grant(
        self, store: Store, payload: Dict[str, Any]
    ) -> Dict[str, Any]:
        """为授权释放结果补充标题/媒体类型/有效期/分区标签等展示元数据。"""
        enriched = dict(payload) if isinstance(payload, dict) else {}
        resource_id = str(enriched.get("resource_id") or "").strip()
        resource = store.get_resource(resource_id) if resource_id else None
        if resource is not None:
            enriched["title"] = resource.get("title") or resource_id
            enriched["resource_title"] = resource.get("title") or resource_id
            enriched["media_type"] = resource.get("media_type") or "text/plain"
            if not enriched.get("zone"):
                enriched["zone"] = resource.get("zone")
            enriched["zone_label"] = models.ZONE_LABELS.get(
                str(resource.get("zone") or ""), ""
            )
        else:
            enriched.setdefault("title", resource_id or "授权文件")
        grant_id = str(enriched.get("grant_id") or "").strip()
        if grant_id:
            grant = store.get_grant(grant_id)
            if grant is not None:
                if not enriched.get("expires_at"):
                    enriched["expires_at"] = grant.get("expires_at")
                if not enriched.get("grant_expires_at"):
                    enriched["grant_expires_at"] = grant.get("expires_at")
        return enriched

    def _remaining_time_text(self, expires_at_iso: str) -> str:
        """根据服务端时钟计算授权剩余时间中文展示文本。"""
        text = str(expires_at_iso or "").strip()
        if not text:
            return ""
        try:
            expires_at = models.parse_iso(text)
        except Exception:
            return ""
        now_value: Any
        if self.server.clock is not None:
            now_value = self.server.clock()
        else:
            now_value = _dt.datetime.now(_dt.timezone.utc)
        if isinstance(now_value, str):
            try:
                now_value = models.parse_iso(now_value)
            except Exception:
                now_value = _dt.datetime.now(_dt.timezone.utc)
        if isinstance(now_value, _dt.datetime) and now_value.tzinfo is None:
            now_value = now_value.replace(tzinfo=_dt.timezone.utc)
        try:
            remaining = (expires_at - now_value).total_seconds()
        except Exception:
            return ""
        if remaining <= 0:
            return "已过期"
        total_seconds = int(remaining)
        days = total_seconds // 86400
        hours = (total_seconds % 86400) // 3600
        minutes = (total_seconds % 3600) // 60
        if days > 0:
            return f"剩余 {days} 天 {hours} 小时"
        if hours > 0:
            return f"剩余 {hours} 小时 {minutes} 分钟"
        return f"剩余 {max(1, minutes)} 分钟"

    def _parse_portal_grant_id(self, raw_segment: str) -> str:
        try:
            decoded = urllib.parse.unquote(str(raw_segment or ""))
        except Exception:
            return ""
        return decoded if _GRANT_ID_RE.fullmatch(decoded) else ""

    def _portal_now_dt(self) -> _dt.datetime:
        """读取当前 UTC 时间（优先使用服务端注入时钟）。"""
        now_value: Any
        if self.server.clock is not None:
            now_value = self.server.clock()
        else:
            now_value = _dt.datetime.now(_dt.timezone.utc)
        if isinstance(now_value, str):
            try:
                now_value = models.parse_iso(now_value)
            except Exception:
                now_value = _dt.datetime.now(_dt.timezone.utc)
        if not isinstance(now_value, _dt.datetime):
            now_value = _dt.datetime.now(_dt.timezone.utc)
        if now_value.tzinfo is None:
            now_value = now_value.replace(tzinfo=_dt.timezone.utc)
        return now_value

    def _validate_portal_grant_readonly(
        self, store: Store, info: Dict[str, Any], grant_id: str
    ) -> None:
        """POST redeem 的只读预校验：不消耗次数、不写审计、不取正文。"""
        grant = store.get_grant(grant_id)
        if grant is None:
            raise NotFoundError(f"授权不存在: {grant_id}")
        if str(grant.get("recipient_id") or "") != str(info.get("user_id") or ""):
            raise PermissionDeniedError("只有被授权人本人可以兑换该授权")
        status = str(grant.get("status") or "")
        if status != models.GRANT_ACTIVE:
            raise GrantInvalidError(f"授权不可用（状态：{status}）")
        try:
            expires_at = models.parse_iso(str(grant.get("expires_at") or ""))
        except Exception:
            raise GrantInvalidError("授权有效期非法")
        if expires_at <= self._portal_now_dt():
            raise GrantInvalidError("授权已过期，请重新申请（EXPIRED）")
        if int(grant.get("uses_left") or 0) == 0:
            raise GrantInvalidError("授权已使用完毕（USED）")

    def _handle_portal_read(self, raw_grant_id: str) -> None:
        cookies = self._cookies()
        store, info = self._portal_session_or_redirect(cookies)
        if store is None or info is None:
            return
        try:
            grant_id = self._parse_portal_grant_id(raw_grant_id)
            if not grant_id:
                self._send_portal_error(
                    400,
                    "VALIDATION_ERROR",
                    "缺少或非法的授权编号，无法读取原文。",
                    back_href="/portal/requests",
                    cookies=cookies,
                )
                return
            service = ClearLinkService(
                store, info["user_id"], clock=self.server.clock
            )
            try:
                # 每次 GET 阅读页都实时复核授权（吊销/过期/单次授权均即时生效）
                payload = service.fetch_grant(grant_id)
            except ClearLinkError as exc:
                self._send_portal_error(
                    self._portal_http_status(exc),
                    exc.code,
                    self._portal_grant_error_message(exc),
                    back_href="/portal/requests",
                    cookies=cookies,
                )
                return
            enriched = self._enrich_portal_grant(store, payload)
            view = self._first_value(self._query_params(), "view", "").strip()
            remaining_text = self._remaining_time_text(
                str(enriched.get("expires_at") or "")
            )
            self._send_portal_page(
                200,
                lambda csrf: portal.render_portal_reading(
                    user=info["user"],
                    resource_data=enriched,
                    csrf_token=csrf,
                    grant_id=grant_id,
                    view=view,
                    remaining_text=remaining_text,
                ),
                cookies=cookies,
            )
        finally:
            store.close()

    def _handle_portal_download(self, raw_grant_id: str) -> None:
        cookies = self._cookies()
        store, info = self._portal_session_or_redirect(cookies)
        if store is None or info is None:
            return
        try:
            grant_id = self._parse_portal_grant_id(raw_grant_id)
            if not grant_id:
                self._send_portal_error(
                    400,
                    "VALIDATION_ERROR",
                    "缺少或非法的授权编号，无法下载原文。",
                    back_href="/portal/requests",
                    cookies=cookies,
                )
                return
            service = ClearLinkService(
                store, info["user_id"], clock=self.server.clock
            )
            try:
                # 下载同样 0 缓存实时复核授权，绝不吐出已吊销/已过期内容
                payload = service.fetch_grant(grant_id)
            except ClearLinkError as exc:
                self._send_portal_error(
                    self._portal_http_status(exc),
                    exc.code,
                    self._portal_grant_error_message(exc),
                    back_href="/portal/requests",
                    cookies=cookies,
                )
                return
            enriched = self._enrich_portal_grant(store, payload)
            content = enriched.get("content")
            if content is None:
                content = ""
            if not isinstance(content, str):
                content = str(content)
            data = content.encode("utf-8")
            disposition = _download_content_disposition(
                enriched.get("title") or "",
                enriched.get("resource_id") or "",
                grant_id,
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", disposition)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'")
            self.send_header("X-Request-Id", self._ensure_request_id())
            self.send_header("Connection", "close")
            self.end_headers()
            if getattr(self, "command", None) != "HEAD":
                self.wfile.write(data)
        finally:
            store.close()

    # ------------------------------------------------------------ POST 路由

    def _route_post(self) -> None:
        path = self._path()
        if path in (
            "/pair/claim",
            "/pair/request",
            "/pair/status",
            "/pair/cancel",
            "/mcp",
        ):
            length = self._content_length()
            self._reject_if_oversize(length)
            if path == "/pair/claim":
                self._handle_pair_claim(length)
            elif path == "/pair/request":
                self._handle_pair_request(length)
            elif path == "/pair/status":
                self._handle_pair_status(length)
            elif path == "/pair/cancel":
                self._handle_pair_cancel(length)
            else:
                self._handle_mcp(length)
            return
        if path in _PORTAL_POST_PATHS:
            length = self._content_length()
            self._reject_if_oversize(length)
            self._handle_portal_post(path, length)
            return
        # Windows 下在返回 404 并关闭连接前先排空有界请求体，避免客户端收到 TCP RST（WinError 10053）
        try:
            unknown_len = self._content_length()
            if unknown_len > 0:
                self._discard_body(min(unknown_len, MAX_REQUEST_BYTES))
        except Exception:
            pass
        raise _RequestError(404, "NOT_FOUND", "接口不存在")

    # ------------------------------------------------------------ 门户 JSON 敲门 API

    def _handle_pair_request(self, length: int) -> None:
        if not self.server.pair_limiter.allow(self._client_ip()):
            raise _RequestError(429, "RATE_LIMITED", "配对请求过于频繁，请稍后再试")
        body = self._read_json(length)
        if not isinstance(body, dict):
            raise _RequestError(400, "VALIDATION_ERROR", "请求体必须是 JSON 对象")
        requester_name = body.get("requester_name")
        purpose = body.get("purpose")
        if not isinstance(requester_name, str) or not requester_name.strip():
            raise _RequestError(400, "VALIDATION_ERROR", "缺少称呼 requester_name")
        if not isinstance(purpose, str) or not purpose.strip():
            raise _RequestError(400, "VALIDATION_ERROR", "缺少协作目的 purpose")
        requested_user_id = body.get("requested_user_id", "")
        org = body.get("org", "remote-collab")
        label = body.get("label", "")
        if requested_user_id is None:
            requested_user_id = ""
        if org is None:
            org = "remote-collab"
        if label is None:
            label = ""
        if not isinstance(requested_user_id, str):
            raise _RequestError(400, "VALIDATION_ERROR", "requested_user_id 必须是字符串")
        if not isinstance(org, str):
            raise _RequestError(400, "VALIDATION_ERROR", "org 必须是字符串")
        if not isinstance(label, str):
            raise _RequestError(400, "VALIDATION_ERROR", "label 必须是字符串")
        store = Store(self.server.db_path)
        try:
            auth = RemoteAuthStore(store, clock=self.server.clock)
            result = auth.create_join_request(
                requester_name,
                purpose,
                requested_user_id=requested_user_id,
                org=org,
                label=label,
            )
        finally:
            store.close()
        self._send_json(200, result)

    def _handle_pair_status(self, length: int) -> None:
        if not self.server.status_limiter.allow(self._client_ip()):
            raise _RequestError(429, "RATE_LIMITED", "状态查询请求过于频繁，请稍后再试")
        body = self._read_json(length)
        if not isinstance(body, dict):
            raise _RequestError(400, "VALIDATION_ERROR", "请求体必须是 JSON 对象")
        request_id = body.get("request_id")
        claim_secret = body.get("claim_secret")
        if not isinstance(request_id, str) or not request_id.strip():
            raise _RequestError(400, "VALIDATION_ERROR", "缺少申请编号 request_id")
        if not isinstance(claim_secret, str) or not claim_secret.strip():
            raise _RequestError(400, "VALIDATION_ERROR", "缺少申请凭证 claim_secret")
        claim = body.get("claim", True)
        if not isinstance(claim, bool):
            raise _RequestError(400, "VALIDATION_ERROR", "claim 必须是布尔值")
        label = body.get("label", "")
        if label is None:
            label = ""
        if not isinstance(label, str):
            raise _RequestError(400, "VALIDATION_ERROR", "label 必须是字符串")
        store = Store(self.server.db_path)
        try:
            auth = RemoteAuthStore(store, clock=self.server.clock)
            try:
                result = auth.check_and_claim_join_request(
                    request_id.strip(),
                    claim_secret.strip(),
                    claim=claim,
                    label=label,
                )
            except AuthenticationError as exc:
                self._record_auth_failure()
                raise _RequestError(
                    401, "UNAUTHENTICATED", exc.message or "建联申请凭证无效"
                )
        finally:
            store.close()
        self._send_json(200, result)

    def _handle_pair_cancel(self, length: int) -> None:
        """访客凭 claim_secret 取消仍处于 PENDING 的敲门建联申请。"""
        if not self.server.status_limiter.allow(self._client_ip()):
            raise _RequestError(429, "RATE_LIMITED", "取消请求过于频繁，请稍后再试")
        body = self._read_json(length)
        if not isinstance(body, dict):
            raise _RequestError(400, "VALIDATION_ERROR", "请求体必须是 JSON 对象")
        request_id = body.get("request_id")
        claim_secret = body.get("claim_secret")
        if not isinstance(request_id, str) or not request_id.strip():
            raise _RequestError(400, "VALIDATION_ERROR", "缺少申请编号 request_id")
        if not isinstance(claim_secret, str) or not claim_secret.strip():
            raise _RequestError(400, "VALIDATION_ERROR", "缺少申请凭证 claim_secret")
        store = Store(self.server.db_path)
        try:
            auth = RemoteAuthStore(store, clock=self.server.clock)
            try:
                result = auth.cancel_join_request(
                    request_id.strip(), claim_secret.strip()
                )
            except AuthenticationError as exc:
                self._record_auth_failure()
                raise _RequestError(
                    401, "UNAUTHENTICATED", exc.message or "建联申请凭证无效"
                )
        finally:
            store.close()
        self._send_json(200, result)

    # ------------------------------------------------------------ 门户 POST 处理器

    def _handle_portal_post(self, path: str, length: int) -> None:
        """门户 POST 统一入口：先校验 Origin/Referer，再限流、解析表单并校验 CSRF。"""
        try:
            if not self._same_origin_ok():
                self._drain_unconsumed_body()
                self._send_portal_error(
                    403,
                    "CROSS_ORIGIN_REJECTED",
                    "跨站请求被拒绝：Origin/Referer 与当前门户不同源。",
                )
                return
            cookies = self._cookies()
            if path in _PORTAL_PAIR_LIMITED_PATHS:
                limiter = self.server.pair_limiter
            elif path in _PORTAL_STATUS_LIMITED_PATHS:
                limiter = self.server.status_limiter
            else:
                limiter = None
            if limiter is not None and not limiter.allow(self._client_ip()):
                self._drain_unconsumed_body()
                self._send_portal_error(
                    429,
                    "RATE_LIMITED",
                    "请求过于频繁，请稍后再试。",
                    cookies=cookies,
                    retry_after="60",
                )
                return
            form = self._read_form(length)
            if not self._csrf_ok(cookies, form):
                self._send_portal_error(
                    403,
                    "CSRF_VALIDATION_FAILED",
                    "CSRF 校验失败：请返回门户刷新页面后重试。",
                    cookies=cookies,
                )
                return
            if path == "/portal/claim":
                self._handle_portal_claim(cookies, form)
            elif path == "/portal/login":
                self._handle_portal_login(cookies, form)
            elif path == "/portal/knock":
                self._handle_portal_knock(cookies, form)
            elif path == "/portal/knock-claim":
                self._handle_portal_knock_claim(cookies, form)
            elif path == "/portal/knock-cancel":
                self._handle_portal_knock_cancel(cookies, form)
            elif path == "/portal/request-access":
                self._handle_portal_request_access(cookies, form)
            elif path == "/portal/redeem":
                self._handle_portal_redeem(cookies, form)
            else:  # /portal/logout
                self._send_portal_redirect(
                    "/portal", clear_cookies=[PORTAL_TOKEN_COOKIE]
                )
        except _RequestError as exc:
            try:
                self._send_portal_error(
                    exc.status,
                    exc.code,
                    exc.message,
                    retry_after="60" if exc.status == 429 else None,
                )
            except Exception:
                pass
        except ClearLinkError as exc:
            try:
                self._send_portal_error(
                    self._portal_http_status(exc), exc.code, exc.message
                )
            except Exception:
                pass

    def _handle_portal_claim(
        self, cookies: Dict[str, str], form: Dict[str, List[str]]
    ) -> None:
        raw_code = self._first_value(form, "code", "").strip()
        label = self._first_value(form, "label", "").strip()
        if not raw_code:
            self._send_portal_login(
                cookies,
                error="请输入配对邀请码或完整邀请链接。",
                status=400,
                claim_label=label,
            )
            return
        code = raw_code
        if raw_code.startswith("clearlink-invite://"):
            try:
                _public_url, extracted = decode_invite(raw_code)
            except ValidationError as exc:
                self._send_portal_login(
                    cookies,
                    error=exc.message or "邀请链接格式无效",
                    status=400,
                    claim_label=label,
                )
                return
            code = extracted
        store = Store(self.server.db_path)
        try:
            auth = RemoteAuthStore(store, clock=self.server.clock)
            try:
                result = auth.claim_invite(code, label=label)
            except AuthenticationError:
                self._send_portal_login(
                    cookies,
                    error="配对邀请码无效、已被使用或已过期，请向机主索取新的邀请。",
                    status=401,
                    claim_label=label,
                )
                return
            except ClearLinkError as exc:
                self._send_portal_login(
                    cookies,
                    error=exc.message,
                    status=self._portal_http_status(exc),
                    claim_label=label,
                )
                return
        finally:
            store.close()
        raw_token = result.get("token") if isinstance(result, dict) else None
        if not isinstance(raw_token, str) or not raw_token:
            self._send_portal_error(
                500,
                "INTERNAL_ERROR",
                "配对兑换未返回有效访问凭证，请稍后重试。",
                cookies=cookies,
            )
            return
        self._send_portal_redirect(
            "/portal",
            set_cookies=[(PORTAL_TOKEN_COOKIE, raw_token)],
        )

    def _handle_portal_login(
        self, cookies: Dict[str, str], form: Dict[str, List[str]]
    ) -> None:
        """已有个人访问令牌（Token）直接登录：CSRF + 鉴权失败限流 + 不回填明文。"""
        # 前置非消费式限流检查：已超限的攻击者即使持有正确 Token 也直接 429，
        # 绝不进入 authenticate_token（防止限速后仍可当猜测 oracle 或放大 SQLite 事务）。
        if self.server.auth_failure_limiter.is_limited(self._client_ip()):
            raise _RequestError(
                429, "RATE_LIMITED", "鉴权失败次数过多，请稍后再试"
            )
        token = self._first_value(form, "token", "").strip()
        if not token:
            self._send_portal_login(
                cookies,
                error="请输入机主签发的个人访问令牌（Token）。",
                status=400,
            )
            return
        store = Store(self.server.db_path)
        try:
            auth = RemoteAuthStore(store, clock=self.server.clock)
            try:
                info = auth.authenticate_token(token)
            except AuthenticationError:
                # 计入独立鉴权失败限流；超限时抛 429 由外层统一渲染安全错误页
                self._record_auth_failure()
                self._send_portal_login(
                    cookies,
                    error=(
                        "访问令牌（Token）无效、已过期或已被机主吊销，"
                        "请核对后重试，或向机主索取新的个人访问令牌。"
                    ),
                    status=200,
                )
                return
        finally:
            store.close()
        if not isinstance(info, dict) or not info.get("user_id"):
            self._send_portal_login(
                cookies,
                error="访问令牌（Token）无效，请重新核对后重试。",
                status=200,
            )
            return
        self._send_portal_redirect(
            "/portal",
            set_cookies=[(PORTAL_TOKEN_COOKIE, token)],
        )

    def _handle_portal_knock(
        self, cookies: Dict[str, str], form: Dict[str, List[str]]
    ) -> None:
        requester_name = self._first_value(form, "requester_name", "").strip()
        requested_user_id = self._first_value(
            form, "requested_user_id", ""
        ).strip()
        org_input = self._first_value(form, "org", "").strip()
        org = org_input or "remote-collab"
        purpose = self._first_value(form, "purpose", "").strip()
        label = self._first_value(form, "label", "").strip()
        knock_values = {
            "requester_name": requester_name,
            "requested_user_id": requested_user_id,
            "org": org_input,
            "purpose": purpose,
        }
        store = Store(self.server.db_path)
        try:
            auth = RemoteAuthStore(store, clock=self.server.clock)
            try:
                result = auth.create_join_request(
                    requester_name,
                    purpose,
                    requested_user_id=requested_user_id,
                    org=org,
                    label=label,
                )
            except ClearLinkError as exc:
                self._send_portal_login(
                    cookies,
                    error=exc.message,
                    status=self._portal_http_status(exc),
                    knock_values=knock_values,
                )
                return
        finally:
            store.close()
        request_id = (
            str(result.get("request_id") or "").strip()
            if isinstance(result, dict)
            else ""
        )
        claim_secret = (
            str(result.get("claim_secret") or "").strip()
            if isinstance(result, dict)
            else ""
        )
        if not request_id or not claim_secret:
            self._send_portal_error(
                500,
                "INTERNAL_ERROR",
                "建联申请创建失败，请稍后重试。",
                cookies=cookies,
            )
            return
        existing = self._knock_records_from_cookies(cookies)
        merged: List[Tuple[str, str]] = [(request_id, claim_secret)]
        for pair in existing:
            if pair[0] != request_id and pair not in merged:
                merged.append(pair)
        set_cookies, clear_cookies = self._knock_cookie_updates(merged)
        self._send_portal_redirect(
            "/portal/knock-status",
            set_cookies=set_cookies,
            clear_cookies=clear_cookies,
        )

    def _handle_portal_knock_claim(
        self, cookies: Dict[str, str], form: Dict[str, List[str]]
    ) -> None:
        records = self._knock_records_from_cookies(cookies)
        if not records:
            self._send_portal_redirect("/portal")
            return
        requested_id = self._first_value(form, "request_id", "").strip()
        selected_id = requested_id
        if not any(rec_id == selected_id for rec_id, _secret in records):
            selected_id = records[0][0]
        selected_secret = next(
            secret for rec_id, secret in records if rec_id == selected_id
        )
        label = self._first_value(form, "label", "").strip()
        store = Store(self.server.db_path)
        try:
            auth = RemoteAuthStore(store, clock=self.server.clock)
            try:
                result = auth.check_and_claim_join_request(
                    selected_id, selected_secret, claim=True, label=label
                )
            except AuthenticationError:
                self._record_auth_failure()
                remaining = [
                    pair for pair in records if pair[0] != selected_id
                ]
                if remaining:
                    set_cookies, clear_cookies = self._knock_cookie_updates(
                        remaining
                    )
                    self._send_portal_redirect(
                        "/portal/knock-status?msg=knock_invalid",
                        set_cookies=set_cookies,
                        clear_cookies=clear_cookies,
                    )
                    return
                self._send_portal_login(
                    cookies,
                    error="建联申请凭证无效或已失效，请重新发起主动敲门申请。",
                    status=401,
                    clear_cookies=[
                        PORTAL_KNOCKS_COOKIE,
                        PORTAL_KNOCK_ID_COOKIE,
                        PORTAL_KNOCK_SECRET_COOKIE,
                    ],
                )
                return
            except ClearLinkError as exc:
                self._send_portal_error(
                    self._portal_http_status(exc),
                    exc.code,
                    exc.message,
                    cookies=cookies,
                )
                return
        finally:
            store.close()
        status_text = (
            str(result.get("status") or "").strip().upper()
            if isinstance(result, dict)
            else ""
        )
        raw_token = (
            str(result.get("token") or "").strip()
            if isinstance(result, dict)
            else ""
        )
        if status_text == "CLAIMED" and raw_token:
            remaining = [pair for pair in records if pair[0] != selected_id]
            set_cookies, clear_cookies = self._knock_cookie_updates(remaining)
            set_cookies = [(PORTAL_TOKEN_COOKIE, raw_token)] + set_cookies
            self._send_portal_redirect(
                "/portal",
                set_cookies=set_cookies,
                clear_cookies=clear_cookies,
            )
            return
        self._send_portal_redirect("/portal/knock-status")

    def _handle_portal_knock_cancel(
        self, cookies: Dict[str, str], form: Dict[str, List[str]]
    ) -> None:
        """放弃敲门：先服务端真取消 PENDING 申请，再清理本地 Cookie（失败优雅降级）。"""
        records = self._knock_records_from_cookies(cookies)
        request_id = self._first_value(form, "request_id", "").strip()
        selected_pair: Optional[Tuple[str, str]] = None
        if records:
            if not any(rec_id == request_id for rec_id, _secret in records):
                request_id = records[0][0]
            selected_pair = next(
                (pair for pair in records if pair[0] == request_id), None
            )
            remaining = [pair for pair in records if pair[0] != request_id]
        else:
            remaining = []
        if selected_pair is not None:
            store = Store(self.server.db_path)
            try:
                auth = RemoteAuthStore(store, clock=self.server.clock)
                try:
                    auth.cancel_join_request(selected_pair[0], selected_pair[1])
                except ClearLinkError:
                    # 已过期/已取消/找不到等场景继续清理本地 Cookie，不返回 500
                    pass
            finally:
                store.close()
        set_cookies, clear_cookies = self._knock_cookie_updates(remaining)
        location = (
            "/portal/knock-status?msg=cancelled"
            if remaining
            else "/portal?msg=knock_cancelled"
        )
        self._send_portal_redirect(
            location,
            set_cookies=set_cookies,
            clear_cookies=clear_cookies,
        )

    def _handle_portal_request_access(
        self, cookies: Dict[str, str], form: Dict[str, List[str]]
    ) -> None:
        store, info = self._portal_session_or_redirect(cookies)
        if store is None or info is None:
            return
        try:
            raw_ids = form.get("resource_id") or []
            resource_ids: List[str] = []
            seen = set()
            for raw_id in raw_ids:
                rid = str(raw_id or "").strip()
                if rid and rid not in seen:
                    seen.add(rid)
                    resource_ids.append(rid)
            purpose = self._first_value(form, "purpose", "").strip()
            question = self._first_value(form, "question", "").strip()
            if not resource_ids:
                self._render_workspace(
                    store,
                    info,
                    cookies,
                    error="请至少勾选一份需要申请的资料后再提交批量申请。",
                    status=400,
                    form_purpose=purpose,
                    form_question=question,
                    checked_ids=resource_ids,
                )
                return
            service = ClearLinkService(
                store, info["user_id"], clock=self.server.clock
            )
            items = [
                {"resource_id": rid, "requested_mode": "original"}
                for rid in resource_ids
            ]
            try:
                service.request_access(
                    purpose=purpose,
                    question=question,
                    items=items,
                    agent="portal:web",
                )
            except ClearLinkError as exc:
                try:
                    self._render_workspace(
                        store,
                        info,
                        cookies,
                        error=exc.message,
                        status=self._portal_http_status(exc),
                        form_purpose=purpose,
                        form_question=question,
                        checked_ids=resource_ids,
                    )
                except ClearLinkError as render_exc:
                    self._send_portal_error(
                        self._portal_http_status(render_exc),
                        render_exc.code,
                        render_exc.message,
                        cookies=cookies,
                    )
                return
        finally:
            store.close()
        self._send_portal_redirect("/portal/requests?msg=submitted")

    def _handle_portal_redeem(
        self, cookies: Dict[str, str], form: Dict[str, List[str]]
    ) -> None:
        """POST redeem 改为 PRG：仅做只读有效性预检，不消耗授权也不缓存正文。"""
        store, info = self._portal_session_or_redirect(cookies)
        if store is None or info is None:
            return
        try:
            grant_id = self._first_value(form, "grant_id", "").strip()
            if not grant_id or not _GRANT_ID_RE.fullmatch(grant_id):
                self._send_portal_error(
                    400,
                    "VALIDATION_ERROR",
                    "缺少或非法的授权编号，无法读取原文。",
                    back_href="/portal/requests",
                    cookies=cookies,
                )
                return
            try:
                self._validate_portal_grant_readonly(store, info, grant_id)
            except ClearLinkError as exc:
                self._send_portal_error(
                    self._portal_http_status(exc),
                    exc.code,
                    self._portal_grant_error_message(exc),
                    back_href="/portal/requests",
                    cookies=cookies,
                )
                return
            self._send_portal_redirect(
                "/portal/read/" + urllib.parse.quote(grant_id, safe="")
            )
        finally:
            store.close()

    def _handle_pair_claim(self, length: int) -> None:
        if not self.server.pair_limiter.allow(self._client_ip()):
            raise _RequestError(429, "RATE_LIMITED", "配对兑换请求过于频繁，请稍后再试")
        body = self._read_json(length)
        if not isinstance(body, dict):
            raise _RequestError(400, "VALIDATION_ERROR", "请求体必须是 JSON 对象")
        code = body.get("code")
        label = body.get("label", "")
        if not isinstance(code, str) or not code.strip():
            raise _RequestError(400, "VALIDATION_ERROR", "缺少配对码 code")
        if label is None:
            label = ""
        if not isinstance(label, str):
            raise _RequestError(400, "VALIDATION_ERROR", "label 必须是字符串")
        store = Store(self.server.db_path)
        try:
            auth = RemoteAuthStore(store, clock=self.server.clock)
            result = auth.claim_invite(code.strip(), label=label)
        finally:
            store.close()
        self._send_json(200, result)

    def _handle_mcp(self, length: int) -> None:
        info = self._require_auth()
        token_key = str(info.get("token_id") or "")
        if not self.server.mcp_limiter.allow(token_key):
            raise _RequestError(429, "RATE_LIMITED", "MCP 调用过于频繁，请稍后再试")
        payload = self._read_json(length)
        user_id = info["user_id"]
        db_path = self.server.db_path
        clock = self.server.clock

        def service_factory() -> ClearLinkService:
            store = Store(db_path)
            try:
                return ClearLinkService(store, user_id, clock=clock)
            except Exception:
                store.close()
                raise

        response = _handle_message(payload, service_factory)
        if response is None:
            self._send_json(202, {"accepted": True})
            return
        self._send_json(200, response)


# ---------------------------------------------------------------- 对外入口


def make_gateway_server(
    host: str = "127.0.0.1",
    port: int = 8790,
    *,
    db_path: Optional[str] = None,
    home: Optional[str] = None,
    tls_cert: Optional[str] = None,
    tls_key: Optional[str] = None,
    pair_rate_limit: int = DEFAULT_PAIR_RATE_LIMIT,
    status_rate_limit: int = DEFAULT_STATUS_RATE_LIMIT,
    clock: Optional[Callable[[], Any]] = None,
    auth_failure_limit: int = DEFAULT_AUTH_FAILURE_LIMIT,
    whoami_rate_limit: int = DEFAULT_WHOAMI_RATE_LIMIT,
    mcp_rate_limit: int = DEFAULT_MCP_RATE_LIMIT,
    max_concurrent_requests: int = DEFAULT_MAX_CONCURRENT_REQUESTS,
    rate_window_seconds: float = DEFAULT_RATE_WINDOW_SECONDS,
    allow_insecure_http: bool = False,
    trusted_proxies: Optional[str] = None,
    trusted_proxy_header: Optional[str] = None,
    access_log: bool = True,
) -> ThreadingHTTPServer:
    """创建远程 MCP 网关服务（port=0 可用于测试随机端口；传入证书即启用原生 HTTPS）。

    安全约束：非回环地址默认必须启用 TLS；明文 HTTP 需显式 allow_insecure_http=True。
    受信反代优先级：显式 trusted_proxies 参数 > 环境变量 CLEARLINK_TRUSTED_PROXIES >
    未配置时沿用仅信任回环地址的兼容行为。转发头默认按规范 XFF 右向左解析，
    可用 CLEARLINK_TRUSTED_PROXY_HEADER 显式指定 cf-connecting-ip / x-real-ip。
    """
    if bool(tls_cert) != bool(tls_key):
        raise ValueError("tls_cert 与 tls_key 必须同时提供")
    normalized_host = str(host or "").strip().lower()
    has_tls = bool(tls_cert and tls_key)
    if (
        normalized_host not in LOOPBACK_HOSTS
        and not has_tls
        and not allow_insecure_http
    ):
        raise ValidationError(_INSECURE_HTTP_MESSAGE)
    resolved_db = get_db_path(home=home, db_path=db_path)
    # 确保数据库与远程身份表已初始化（首次启动不因缺库缺表失败）
    store = Store(resolved_db)
    try:
        RemoteAuthStore(store, clock=clock)
    finally:
        store.close()

    proxy_raw = (
        trusted_proxies
        if trusted_proxies is not None
        else os.environ.get(TRUSTED_PROXIES_ENV)
    )
    trusted_proxy_networks = _parse_trusted_proxies(proxy_raw)
    header_raw = (
        trusted_proxy_header
        if trusted_proxy_header is not None
        else os.environ.get(TRUSTED_PROXY_HEADER_ENV)
    )
    trusted_proxy_header_norm = _normalize_trusted_proxy_header(header_raw)

    tls_enabled = bool(tls_cert and tls_key)
    server = ClearLinkGatewayServer(
        (host, int(port)),
        ClearLinkGatewayRequestHandler,
        db_path=str(resolved_db),
        home=str(home) if home is not None else None,
        clock=clock,
        pair_rate_limit=pair_rate_limit,
        status_rate_limit=status_rate_limit,
        auth_failure_limit=auth_failure_limit,
        whoami_rate_limit=whoami_rate_limit,
        mcp_rate_limit=mcp_rate_limit,
        max_concurrent_requests=max_concurrent_requests,
        rate_window_seconds=rate_window_seconds,
        tls_enabled=tls_enabled,
        trusted_proxy_networks=trusted_proxy_networks,
        trusted_proxy_header=trusted_proxy_header_norm,
        access_log=access_log,
    )
    if tls_enabled:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile=str(tls_cert), keyfile=str(tls_key))
        # 不在 accept() 主循环内握手：延迟到工作线程执行，避免单连接挂死网关
        server.socket = context.wrap_socket(
            server.socket, server_side=True, do_handshake_on_connect=False
        )
    return server


def run_gateway(
    host: str = "127.0.0.1",
    port: int = 8790,
    *,
    db_path: Optional[str] = None,
    home: Optional[str] = None,
    tls_cert: Optional[str] = None,
    tls_key: Optional[str] = None,
    pair_rate_limit: int = DEFAULT_PAIR_RATE_LIMIT,
    whoami_rate_limit: int = DEFAULT_WHOAMI_RATE_LIMIT,
    mcp_rate_limit: int = DEFAULT_MCP_RATE_LIMIT,
    max_concurrent_requests: int = DEFAULT_MAX_CONCURRENT_REQUESTS,
    clock: Optional[Callable[[], Any]] = None,
    allow_insecure_http: bool = False,
    access_log: bool = True,
) -> None:
    """阻塞运行远程 MCP 网关，并在终端打印不含任何凭证的监听地址。"""
    server = make_gateway_server(
        host,
        port,
        db_path=db_path,
        home=home,
        tls_cert=tls_cert,
        tls_key=tls_key,
        pair_rate_limit=pair_rate_limit,
        whoami_rate_limit=whoami_rate_limit,
        mcp_rate_limit=mcp_rate_limit,
        max_concurrent_requests=max_concurrent_requests,
        clock=clock,
        allow_insecure_http=allow_insecure_http,
        access_log=access_log,
    )
    bound_port = int(server.server_address[1])
    display_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    scheme = "https" if server.tls_enabled else "http"
    print(
        f"ClearLink 远程 MCP 网关已启动：{scheme}://{display_host}:{bound_port} "
        f"（MCP 路径 /mcp，健康检查 /healthz）",
        flush=True,
    )
    print("配对码与 Token 仅通过配对流程传递，本服务不会打印任何凭证；按 Ctrl+C 停止。", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="clearlink-gateway",
        description="ClearLink 远程 MCP HTTP/HTTPS 网关（零第三方依赖）",
    )
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1；对外协作可用 0.0.0.0）")
    parser.add_argument("--port", type=int, default=8790, help="监听端口（默认 8790；0 表示随机端口）")
    parser.add_argument("--db", default=None, help="SQLite 数据库路径（默认 <home>/clearlink.db）")
    parser.add_argument("--home", default=None, help="运行数据目录（默认 var/）")
    parser.add_argument("--tls-cert", default=None, help="TLS 证书链 PEM 文件路径（启用 HTTPS）")
    parser.add_argument("--tls-key", default=None, help="TLS 私钥 PEM 文件路径（启用 HTTPS）")
    parser.add_argument(
        "--pair-rate-limit",
        type=int,
        default=DEFAULT_PAIR_RATE_LIMIT,
        help="每个 IP 每分钟允许的 /pair/claim 请求数（默认 10；0 表示不限流）",
    )
    parser.add_argument(
        "--whoami-rate-limit",
        type=int,
        default=DEFAULT_WHOAMI_RATE_LIMIT,
        help="每个 Token 每分钟允许的 /api/whoami 请求数（默认 60；0 表示不限流）",
    )
    parser.add_argument(
        "--mcp-rate-limit",
        type=int,
        default=DEFAULT_MCP_RATE_LIMIT,
        help="每个 Token 每分钟允许的 /mcp 请求数（默认 120；0 表示不限流）",
    )
    parser.add_argument(
        "--max-concurrent-requests",
        type=int,
        default=DEFAULT_MAX_CONCURRENT_REQUESTS,
        help="网关最大并发处理请求数（默认 64；超载快速返回 503）",
    )
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        default=False,
        help="显式允许在非回环地址上使用明文 HTTP（仅建议可信局域网临时使用）",
    )
    args = parser.parse_args(argv)
    run_gateway(
        args.host,
        args.port,
        db_path=args.db,
        home=args.home,
        tls_cert=args.tls_cert,
        tls_key=args.tls_key,
        pair_rate_limit=args.pair_rate_limit,
        whoami_rate_limit=args.whoami_rate_limit,
        mcp_rate_limit=args.mcp_rate_limit,
        max_concurrent_requests=args.max_concurrent_requests,
        allow_insecure_http=args.allow_insecure_http,
    )
    return 0


__all__ = [
    "ClearLinkGatewayRequestHandler",
    "ClearLinkGatewayServer",
    "DEFAULT_AUTH_FAILURE_LIMIT",
    "DEFAULT_MAX_CONCURRENT_REQUESTS",
    "DEFAULT_MCP_RATE_LIMIT",
    "DEFAULT_PAIR_RATE_LIMIT",
    "DEFAULT_STATUS_RATE_LIMIT",
    "DEFAULT_WHOAMI_RATE_LIMIT",
    "GATEWAY_VERSION",
    "MAX_REQUEST_BYTES",
    "SERVICE_NAME",
    "TRUSTED_PROXIES_ENV",
    "TRUSTED_PROXY_HEADER_ENV",
    "_RateLimiter",
    "_normalize_trusted_proxy_header",
    "_parse_trusted_proxies",
    "main",
    "make_gateway_server",
    "run_gateway",
]


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
