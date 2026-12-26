"""ClearLink 远程 MCP HTTP/HTTPS 网关（零第三方依赖）。

仅使用 Python 标准库 `http.server.ThreadingHTTPServer` 与可选 `ssl.SSLContext`：
- 远程合作方通过一次性配对码兑换个人访问 Token（Bearer）；
- `/mcp` 复用 `mcp_server._handle_message` 处理 JSON-RPC 2.0，每次请求按需打开/关闭
  独立 SQLite 连接，确保与本地 Web 审批台、本地 MCP 实时共享同一数据库；
- 安全护栏：请求体上限、滑动窗口限流、安全响应头、无敏感访问日志、安全 500 JSON。
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import re
import secrets
import ssl
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import models, portal
from .config import get_db_path
from .errors import (
    AuthenticationError,
    ClearLinkError,
    GrantInvalidError,
    ValidationError,
)
from .mcp_server import _handle_message
from .remote_auth import RemoteAuthStore, decode_invite
from .service import ClearLinkService
from .store import Store

SERVICE_NAME = "clearlink-gateway"
GATEWAY_VERSION = "1.0.0"
MAX_REQUEST_BYTES = 1_048_576  # 1 MiB
DEFAULT_PAIR_RATE_LIMIT = 10  # 每 IP 每分钟最多发起 10 次建联/配对写操作
DEFAULT_STATUS_RATE_LIMIT = 60  # 每 IP 每分钟最多 60 次状态轮询/领取（支持 2 秒轮询）
DEFAULT_AUTH_FAILURE_LIMIT = 20  # 每 IP 每分钟最多 20 次鉴权失败
DEFAULT_RATE_WINDOW_SECONDS = 60.0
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
_PORTAL_COOKIE_PATH = "/portal"
# 仅允许 URL-safe 字符，避免 Set-Cookie 响应头注入或非法 Cookie 值
_SAFE_COOKIE_VALUE_RE = re.compile(r"^[A-Za-z0-9._~-]{1,256}$")
_PORTAL_POST_PATHS = (
    "/portal/claim",
    "/portal/knock",
    "/portal/knock-claim",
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
        rate_window_seconds: float = DEFAULT_RATE_WINDOW_SECONDS,
        tls_enabled: bool = False,
    ) -> None:
        self.db_path = str(db_path)
        self.home = str(home) if home is not None else None
        self.clock = clock
        self.tls_enabled = bool(tls_enabled)
        self.pair_limiter = _RateLimiter(pair_rate_limit, rate_window_seconds)
        self.status_limiter = _RateLimiter(status_rate_limit, rate_window_seconds)
        self.auth_failure_limiter = _RateLimiter(auth_failure_limit, rate_window_seconds)
        super().__init__(server_address, handler_class)

    def handle_error(self, request: Any, client_address: Any) -> None:
        """吞掉未预期异常（含 TLS 握手异常），避免把堆栈或凭证信息打印到终端。"""
        return

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        """在工作线程内完成 TLS 握手，避免慢连接阻塞主 accept() 循环。"""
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


class ClearLinkGatewayRequestHandler(BaseHTTPRequestHandler):
    server: ClearLinkGatewayServer
    server_version = "ClearLinkGateway/1.0.0"
    sys_version = ""
    timeout = REQUEST_READ_TIMEOUT_SECONDS

    # 绝不输出访问日志（避免查询参数、路径或潜在凭证泄漏到终端）
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def log_request(self, code: Any = "-", size: Any = "-") -> None:
        return

    def log_error(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    # ------------------------------------------------------------ 通用响应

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
        if status == 429:
            self.send_header("Retry-After", "60")
        for key, value in headers or []:
            self.send_header(key, value)
        self.send_header("Connection", "close")
        self.end_headers()
        if getattr(self, "command", None) != "HEAD":
            self.wfile.write(data)

    def _send_error_json(self, status: int, code: str, message: str) -> None:
        self._send_json(status, {"error": {"code": code, "message": message}})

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
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:  # noqa: BLE001 - 统一转为安全 500，不泄露堆栈/Token/原文
            try:
                self._drain_unconsumed_body()
                self._send_error_json(500, "INTERNAL_ERROR", "服务内部错误")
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

    def _client_ip(self) -> str:
        """解析用于限流分桶的客户端 IP。

        - 仅当底层 TCP 对端是本机回环（本机 cloudflared/tailscale/Nginx 反代）时，
          才信任反代头：CF-Connecting-IP → X-Real-IP → X-Forwarded-For 第一段；
        - 非回环直连（公网/局域网）绝不信任客户端可伪造的转发头，直接使用对端 IP；
        - 非法反代头值被忽略，安全回落到对端 IP。
        """
        try:
            peer_raw = str(self.client_address[0])
        except Exception:
            return "unknown"
        peer_ip = _canonical_ip(peer_raw)
        if peer_ip is None:
            return peer_raw or "unknown"
        if not _is_loopback_ip(peer_ip):
            return peer_ip
        for header_name in ("CF-Connecting-IP", "X-Real-IP", "X-Forwarded-For"):
            raw = self.headers.get(header_name)
            if not isinstance(raw, str) or not raw.strip():
                continue
            candidate_text = raw.strip()
            if header_name == "X-Forwarded-For":
                candidate_text = candidate_text.split(",")[0].strip()
            candidate = _canonical_ip(candidate_text)
            if candidate is not None:
                return candidate
        return peer_ip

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
    ) -> None:
        self._send_portal_page(
            status,
            lambda csrf: portal.render_portal_login(
                csrf_token=csrf, message=message, error=error
            ),
            cookies=cookies,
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
        """POST 场景强制有效会话：失败则 303 回 /portal（并清除失效 Cookie）。"""
        try:
            store, info = self._portal_session(cookies)
        except AuthenticationError:
            self._send_portal_redirect(
                "/portal", clear_cookies=[PORTAL_TOKEN_COOKIE]
            )
            return None, None
        if info is None:
            self._send_portal_redirect("/portal")
            return None, None
        return store, info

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
        raise _RequestError(404, "NOT_FOUND", "接口不存在")

    # ------------------------------------------------------------ 门户 GET 处理器

    def _handle_portal_home(self) -> None:
        cookies = self._cookies()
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
            self._send_portal_login(cookies)
            return
        try:
            query = self._first_value(self._query_params(), "q", "").strip()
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
        request_id = (cookies.get(PORTAL_KNOCK_ID_COOKIE) or "").strip()
        claim_secret = (cookies.get(PORTAL_KNOCK_SECRET_COOKIE) or "").strip()
        if not request_id or not claim_secret:
            self._send_portal_redirect("/portal")
            return
        store = Store(self.server.db_path)
        try:
            auth = RemoteAuthStore(store, clock=self.server.clock)
            try:
                status_data = auth.check_and_claim_join_request(
                    request_id, claim_secret, claim=False
                )
            except AuthenticationError:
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
                self._send_portal_login(
                    cookies,
                    error="建联申请凭证无效或已失效，请重新发起主动敲门申请。",
                    status=401,
                    clear_cookies=[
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
            self._send_portal_page(
                200,
                lambda csrf: portal.render_knock_status(
                    status_data, csrf_token=csrf
                ),
                cookies=cookies,
            )
        finally:
            store.close()

    def _handle_portal_resource(self) -> None:
        cookies = self._cookies()
        try:
            store, info = self._portal_session(cookies)
        except AuthenticationError:
            self._send_portal_redirect(
                "/portal", clear_cookies=[PORTAL_TOKEN_COOKIE]
            )
            return
        if info is None:
            self._send_portal_redirect("/portal")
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
        try:
            store, info = self._portal_session(cookies)
        except AuthenticationError:
            self._send_portal_redirect(
                "/portal", clear_cookies=[PORTAL_TOKEN_COOKIE]
            )
            return
        if info is None:
            self._send_portal_redirect("/portal")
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

    # ------------------------------------------------------------ POST 路由

    def _route_post(self) -> None:
        path = self._path()
        if path in ("/pair/claim", "/pair/request", "/pair/status", "/mcp"):
            length = self._content_length()
            self._reject_if_oversize(length)
            if path == "/pair/claim":
                self._handle_pair_claim(length)
            elif path == "/pair/request":
                self._handle_pair_request(length)
            elif path == "/pair/status":
                self._handle_pair_status(length)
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
            elif path == "/portal/knock":
                self._handle_portal_knock(cookies, form)
            elif path == "/portal/knock-claim":
                self._handle_portal_knock_claim(cookies, form)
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
                cookies, error="请输入配对邀请码或完整邀请链接。", status=400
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
                )
                return
            except ClearLinkError as exc:
                self._send_portal_login(
                    cookies,
                    error=exc.message,
                    status=self._portal_http_status(exc),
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

    def _handle_portal_knock(
        self, cookies: Dict[str, str], form: Dict[str, List[str]]
    ) -> None:
        requester_name = self._first_value(form, "requester_name", "").strip()
        requested_user_id = self._first_value(
            form, "requested_user_id", ""
        ).strip()
        org = self._first_value(form, "org", "").strip() or "remote-collab"
        purpose = self._first_value(form, "purpose", "").strip()
        label = self._first_value(form, "label", "").strip()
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
        self._send_portal_redirect(
            "/portal/knock-status",
            set_cookies=[
                (PORTAL_KNOCK_ID_COOKIE, request_id),
                (PORTAL_KNOCK_SECRET_COOKIE, claim_secret),
            ],
        )

    def _handle_portal_knock_claim(
        self, cookies: Dict[str, str], form: Dict[str, List[str]]
    ) -> None:
        request_id = (cookies.get(PORTAL_KNOCK_ID_COOKIE) or "").strip()
        claim_secret = (cookies.get(PORTAL_KNOCK_SECRET_COOKIE) or "").strip()
        if not request_id or not claim_secret:
            self._send_portal_redirect("/portal")
            return
        label = self._first_value(form, "label", "").strip()
        store = Store(self.server.db_path)
        try:
            auth = RemoteAuthStore(store, clock=self.server.clock)
            try:
                result = auth.check_and_claim_join_request(
                    request_id, claim_secret, claim=True, label=label
                )
            except AuthenticationError:
                self._record_auth_failure()
                self._send_portal_login(
                    cookies,
                    error="建联申请凭证无效或已失效，请重新发起主动敲门申请。",
                    status=401,
                    clear_cookies=[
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
            self._send_portal_redirect(
                "/portal",
                set_cookies=[(PORTAL_TOKEN_COOKIE, raw_token)],
                clear_cookies=[
                    PORTAL_KNOCK_ID_COOKIE,
                    PORTAL_KNOCK_SECRET_COOKIE,
                ],
            )
            return
        self._send_portal_redirect("/portal/knock-status")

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
        store, info = self._portal_session_or_redirect(cookies)
        if store is None or info is None:
            return
        try:
            grant_id = self._first_value(form, "grant_id", "").strip()
            if not grant_id:
                self._send_portal_error(
                    400,
                    "VALIDATION_ERROR",
                    "缺少授权编号 grant_id，无法读取原文。",
                    back_href="/portal/requests",
                    cookies=cookies,
                )
                return
            service = ClearLinkService(
                store, info["user_id"], clock=self.server.clock
            )
            try:
                fetched = service.fetch_grant(grant_id)
            except ClearLinkError as exc:
                self._send_portal_error(
                    self._portal_http_status(exc),
                    exc.code,
                    self._portal_grant_error_message(exc),
                    back_href="/portal/requests",
                    cookies=cookies,
                )
                return
            self._send_portal_page(
                200,
                lambda csrf: portal.render_portal_resource(
                    user=info["user"],
                    resource_data=fetched,
                    csrf_token=csrf,
                    from_grant=True,
                ),
                cookies=cookies,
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
    rate_window_seconds: float = DEFAULT_RATE_WINDOW_SECONDS,
    allow_insecure_http: bool = False,
) -> ThreadingHTTPServer:
    """创建远程 MCP 网关服务（port=0 可用于测试随机端口；传入证书即启用原生 HTTPS）。

    安全约束：非回环地址默认必须启用 TLS；明文 HTTP 需显式 allow_insecure_http=True。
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
        rate_window_seconds=rate_window_seconds,
        tls_enabled=tls_enabled,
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
    clock: Optional[Callable[[], Any]] = None,
    allow_insecure_http: bool = False,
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
        clock=clock,
        allow_insecure_http=allow_insecure_http,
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
        allow_insecure_http=args.allow_insecure_http,
    )
    return 0


__all__ = [
    "ClearLinkGatewayRequestHandler",
    "ClearLinkGatewayServer",
    "DEFAULT_AUTH_FAILURE_LIMIT",
    "DEFAULT_PAIR_RATE_LIMIT",
    "DEFAULT_STATUS_RATE_LIMIT",
    "GATEWAY_VERSION",
    "MAX_REQUEST_BYTES",
    "SERVICE_NAME",
    "_RateLimiter",
    "main",
    "make_gateway_server",
    "run_gateway",
]


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
