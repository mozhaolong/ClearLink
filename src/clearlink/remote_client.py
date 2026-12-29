"""ClearLink 跨网络协作：远程网关 HTTP/HTTPS 客户端与 MCP stdio↔HTTPS 透明代理桥。

设计约束（与 docs/specs/04-remote-collaboration.md 对齐）：
- 仅使用 Python 3.10+ 标准库，零第三方依赖；
- 远程网关默认要求 HTTPS（本机回环地址除外）；可信局域网临时测试必须显式传入 allow_insecure_http；
- 严禁自动跟随 3xx 重定向，避免 Authorization 头或配对凭据泄露到跨源地址；
- 任何异常、日志、配置生成与 Profile 列表摘要中都不得出现明文 Token；
- 本模块只实现客户端 / 本地 Profile 存储 / stdio 代理 / 配置与隧道辅助，不实现网关服务端。
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import shutil
import socket
import ssl
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, IO, List, Optional, Sequence, Tuple, Union
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit, urlunsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

from . import __version__, config
from .errors import (
    AuthenticationError,
    ClearLinkError,
    NotFoundError,
    PermissionDeniedError,
    ValidationError,
)

__all__ = [
    "DEFAULT_TIMEOUT_SECONDS",
    "GATEWAY_DEFAULT_PORT",
    "INVITE_SCHEME",
    "INVITE_VERSION",
    "LOCAL_HOSTS",
    "MAX_RESPONSE_BYTES",
    "PROFILE_DIR_NAME",
    "PROFILE_NAME_MAX_LENGTH",
    "RemoteAuthError",
    "RemoteClearLinkClient",
    "RemoteClientError",
    "RemotePermissionError",
    "RemoteProtocolError",
    "RemoteRateLimitError",
    "RemoteRedirectError",
    "RemoteRequestError",
    "RemoteUnavailableError",
    "build_opencode_remote_config",
    "build_workbuddy_remote_config",
    "detect_network_hints",
    "list_profiles",
    "load_profile",
    "make_client_from_profile",
    "normalize_profile_name",
    "parse_invite",
    "run_remote_mcp_stdio",
    "save_profile",
    "validate_gateway_url",
]

INVITE_SCHEME = "clearlink-invite"
INVITE_VERSION = "v1"
LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
GATEWAY_DEFAULT_PORT = 8790
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
PROFILE_DIR_NAME = "remote-profiles"
PROFILE_NAME_MAX_LENGTH = 64
USER_AGENT = f"clearlink-remote-client/{__version__}"

# JSON-RPC 代理错误码（服务端错误段 -32000..-32099）
PROXY_ERR_AUTH = -32001
PROXY_ERR_UNAVAILABLE = -32002

_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_PAIR_CODE_RE = re.compile(r"^clpair_[A-Za-z0-9_-]{1,200}$")
_CLAIM_SECRET_RE = re.compile(r"^clsec_[A-Za-z0-9_-]{1,512}$")
_SERVER_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
# 错误体/日志中可能被恶意网关回显的 Token、配对码或建联领取凭据形态（即使客户端此时尚未持有该凭据也脱敏）
_SENSITIVE_CREDENTIAL_RE = re.compile(r"(?:cltok|clpair|clsec)_[A-Za-z0-9_-]+")
_WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


# ---------------------------------------------------------------- 异常类型


class RemoteClientError(ClearLinkError):
    """远程网关调用失败（消息必须可安全展示，不含明文 Token）。"""

    code = "REMOTE_GATEWAY_ERROR"
    http_status = 502


class RemoteAuthError(AuthenticationError):
    """远程网关 401：Token 缺失、无效、过期或已吊销。"""

    code = "UNAUTHENTICATED"
    http_status = 401


class RemotePermissionError(PermissionDeniedError):
    """远程网关 403：当前身份或 Token 无权执行该操作。"""

    code = "PERMISSION_DENIED"
    http_status = 403


class RemoteRateLimitError(RemoteClientError):
    """远程网关 429：触发限流。"""

    code = "RATE_LIMITED"
    http_status = 429


class RemoteUnavailableError(RemoteClientError):
    """远程网关不可达、超时或 5xx。"""

    code = "GATEWAY_UNAVAILABLE"
    http_status = 503


class RemoteRedirectError(RemoteClientError):
    """远程网关返回 3xx；客户端拒绝自动跟随。"""

    code = "UNSAFE_REDIRECT"
    http_status = 502


class RemoteProtocolError(RemoteClientError):
    """远程网关响应不符合契约（非 JSON、过大、空响应等）。"""

    code = "BAD_GATEWAY_RESPONSE"
    http_status = 502


class RemoteRequestError(RemoteClientError):
    """远程网关返回其他 4xx（配对码无效、参数错误等）。"""

    code = "REMOTE_REQUEST_FAILED"
    http_status = 400


# ---------------------------------------------------------------- 公共辅助


def _has_whitespace_or_control(text: str) -> bool:
    return any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _scrub_secrets(text: str, secrets: Sequence[Optional[str]]) -> str:
    """把文本中可能出现的明文密钥替换为占位符（纵深防御，不依赖上游自觉）。"""
    clean = str(text)
    for secret in secrets:
        if isinstance(secret, str) and secret:
            clean = clean.replace(secret, "[REDACTED]")
    # 兜底：即使调用方尚未持有 Token（如匿名 /pair/claim 错误体），也按凭据前缀形态脱敏
    return _SENSITIVE_CREDENTIAL_RE.sub("[REDACTED]", clean)


def _single_line(text: str, limit: int = 300) -> str:
    clean = "".join(ch if (ch >= " " and ch != "\x7f") else " " for ch in str(text))
    clean = " ".join(clean.split())
    if len(clean) > limit:
        clean = clean[:limit] + "…"
    return clean


def _derive_token_prefix(token: Any, length: int = 12) -> str:
    """从 Token 派生可展示前缀；绝不返回完整明文 Token（即使 Token 很短）。"""
    if not isinstance(token, str) or not token:
        return ""
    if len(token) <= length + 4:
        return token[: max(4, len(token) // 3)] + "…"
    return token[:length]


def _validate_pair_code(code: Any) -> str:
    if not isinstance(code, str):
        raise ValidationError("配对码必须是字符串")
    if not _PAIR_CODE_RE.fullmatch(code):
        raise ValidationError(
            "配对码格式非法：应以 clpair_ 开头，且仅包含字母、数字、下划线和连字符"
        )
    return code


def _clean_join_text(
    value: Any, field_label: str, *, required: bool = False, max_len: int = 200
) -> str:
    """校验并清理建联（敲门）字段；错误消息绝不回显字段原值。"""
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValidationError(f"{field_label}必须是字符串")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValidationError(f"{field_label}不能包含控制字符")
    clean = value.strip()
    if required and not clean:
        raise ValidationError(f"{field_label}不能为空")
    if len(clean) > max_len:
        raise ValidationError(f"{field_label}过长（最多 {max_len} 字符）")
    return clean


def _clean_device_label(label: Any) -> str:
    """校验并清理设备标签（≤120 字符、无控制字符）。"""
    if label is None:
        return ""
    if not isinstance(label, str):
        raise ValidationError("设备标签必须是字符串")
    clean_label = label.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in clean_label):
        raise ValidationError("设备标签不能包含控制字符")
    if len(clean_label) > 120:
        raise ValidationError("设备标签过长（最多 120 字符）")
    return clean_label


def _validate_claim_secret(secret: Any) -> str:
    """校验建联领取凭据格式；错误消息绝不回显凭据内容。"""
    if not isinstance(secret, str):
        raise ValidationError("领取凭据必须是字符串")
    if not _CLAIM_SECRET_RE.fullmatch(secret):
        raise ValidationError(
            "领取凭据格式非法：应以 clsec_ 开头，且仅包含字母、数字、下划线和连字符"
        )
    return secret


# ---------------------------------------------------------------- URL 与邀请


def validate_gateway_url(url: str, *, allow_insecure_http: bool = False) -> str:
    """校验并规范化网关基础 URL。

    规则：
    - 只允许 https:// 或 http://；
    - 拒绝嵌入用户名/密码（user:pass@host）、空白/控制字符、反斜杠、查询串与片段；
    - 非本机地址（127.0.0.1 / localhost / ::1 之外）使用 http:// 时默认拒绝，
      除非调用方显式传入 allow_insecure_http=True；
    - 规范化去除末尾斜杠，保留路径前缀（便于反向代理子路径部署）。
    """
    if not isinstance(url, str):
        raise ValidationError("网关 URL 必须是字符串")
    if not url:
        raise ValidationError("网关 URL 非法：不能为空")
    if _has_whitespace_or_control(url):
        raise ValidationError("网关 URL 非法：不能包含空白字符或控制字符")
    if "\\" in url:
        raise ValidationError("网关 URL 非法：不允许反斜杠")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise ValidationError("网关 URL 非法：无法解析") from None
    scheme = parts.scheme.lower()
    if scheme not in ("https", "http"):
        raise ValidationError("网关 URL 必须使用 https:// 或 http:// 协议")
    if not parts.netloc or not parts.hostname:
        raise ValidationError("网关 URL 非法：缺少主机名")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValidationError("网关 URL 非法：禁止在 URL 中嵌入用户名或密码")
    if parts.query or parts.fragment or "?" in url or "#" in url:
        raise ValidationError("网关 URL 非法：基础地址不应包含查询串或片段")
    try:
        host = parts.hostname.lower()
        port = parts.port
    except ValueError:
        raise ValidationError("网关 URL 非法：端口无效") from None
    if any(ch in '<>"{}|^`%' for ch in host):
        raise ValidationError("网关 URL 非法：主机名包含不允许的字符")
    if port is not None and not (1 <= port <= 65535):
        raise ValidationError("网关 URL 非法：端口必须在 1~65535 之间")
    if scheme == "http" and host not in LOCAL_HOSTS and not allow_insecure_http:
        raise ValidationError(
            "远程网关默认要求使用 HTTPS；若在可信局域网内临时测试请显式传 --allow-insecure-http"
        )
    path = parts.path or ""
    path = path.rstrip("/")
    if ".." in path.split("/"):
        raise ValidationError("网关 URL 非法：路径中不允许 '..'")
    return urlunsplit((scheme, parts.netloc, path, "", ""))


def parse_invite(
    invite_str: str, *, allow_insecure_http: bool = False
) -> Tuple[str, str]:
    """解析 `clearlink-invite://v1?url=<encoded>&code=<clpair_...>`。

    返回 `(base_url, code)`；格式非法或 URL 不满足传输安全要求时抛 ValidationError。
    """
    if not isinstance(invite_str, str):
        raise ValidationError("邀请链接必须是字符串")
    text = invite_str.strip()
    if not text:
        raise ValidationError("邀请链接格式非法：不能为空")
    if _has_whitespace_or_control(text):
        raise ValidationError("邀请链接格式非法：不能包含空白字符或控制字符")
    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise ValidationError("邀请链接格式非法：无法解析 URI") from None
    if parts.scheme.lower() != INVITE_SCHEME or parts.netloc.lower() != INVITE_VERSION:
        raise ValidationError(
            "邀请链接格式非法：应为 clearlink-invite://v1?url=...&code=clpair_..."
        )
    if parts.path not in ("", "/"):
        raise ValidationError("邀请链接格式非法：v1 之后不应包含路径")
    if parts.fragment:
        raise ValidationError("邀请链接格式非法：不应包含 # 片段")
    try:
        params = parse_qs(parts.query, keep_blank_values=True, strict_parsing=True)
    except ValueError as exc:
        raise ValidationError("邀请链接格式非法：查询参数无法解析") from None
    if set(params) - {"url", "code"}:
        raise ValidationError("邀请链接格式非法：包含未知查询参数")
    if len(params.get("url", [])) != 1 or len(params.get("code", [])) != 1:
        raise ValidationError("邀请链接格式非法：必须且只能包含一个 url 与一个 code 参数")
    raw_url = params["url"][0]
    code = params["code"][0]
    if not raw_url:
        raise ValidationError("邀请链接格式非法：缺少网关 URL")
    base_url = validate_gateway_url(raw_url, allow_insecure_http=allow_insecure_http)
    normalized_code = _validate_pair_code(code)
    return base_url, normalized_code


# ---------------------------------------------------------------- 远程客户端


class _NoRedirectHandler(HTTPRedirectHandler):
    """拒绝任何 3xx 自动重定向（返回 None 让 urllib 抛出 HTTPError）。"""

    def redirect_request(
        self,
        req: Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


class RemoteClearLinkClient:
    """远程 ClearLink 网关的零依赖 HTTP/HTTPS 客户端。

    安全要点：
    - 默认校验证书（ssl.create_default_context），可通过 ca_bundle 指定私有 CA；
    - 关闭环境代理（ProxyHandler({})），避免明文 Authority 头经 HTTP 代理外泄；
    - 拒绝自动跟随重定向；
    - 错误消息/对象 repr 永不包含明文 Token；
    - 默认超时 30 秒，响应体上限 16 MiB。
    """

    def __init__(
        self,
        base_url: str,
        token: Optional[str] = None,
        *,
        allow_insecure_http: bool = False,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        ca_bundle: Optional[Union[str, os.PathLike]] = None,
        token_id: Optional[str] = None,
    ) -> None:
        self.base_url = validate_gateway_url(
            base_url, allow_insecure_http=allow_insecure_http
        )
        clean_token: Optional[str] = None
        if token is not None:
            if not isinstance(token, str):
                raise ValidationError("远程网关访问令牌必须是字符串")
            candidate = token.strip()
            if candidate:
                if _has_whitespace_or_control(candidate):
                    raise ValidationError("远程网关访问令牌格式非法（不能包含空白或控制字符）")
                if len(candidate) > 4096:
                    raise ValidationError("远程网关访问令牌过长")
                clean_token = candidate
        self._token = clean_token
        self.token_id = token_id if isinstance(token_id, str) and token_id else None
        if isinstance(timeout, bool):
            raise ValidationError("timeout 必须是正数（秒）")
        try:
            timeout_value = float(timeout)
        except (TypeError, ValueError):
            raise ValidationError("timeout 必须是正数（秒）") from None
        if not math.isfinite(timeout_value) or timeout_value <= 0:
            raise ValidationError("timeout 必须是大于 0 的有限秒数")
        self.timeout = timeout_value
        self.allow_insecure_http = bool(allow_insecure_http)
        self.ca_bundle: Optional[str] = None
        if ca_bundle is not None:
            bundle_text = os.fspath(ca_bundle)
            if not isinstance(bundle_text, str) or not bundle_text.strip():
                raise ValidationError("ca_bundle 路径不能为空")
            self.ca_bundle = bundle_text
        self._opener = self._build_opener()

    # ------------------------------------------------------------ 属性与安全展示

    @property
    def token(self) -> Optional[str]:
        """返回当前访问令牌（仅供发起请求使用；调用方不得打印或写入配置）。"""
        return self._token

    @property
    def token_prefix(self) -> Optional[str]:
        return _derive_token_prefix(self._token) if self._token else None

    def __repr__(self) -> str:
        prefix = self.token_prefix
        token_desc = f"<已配置:{prefix}…>" if prefix else "<未配置>"
        return (
            f"RemoteClearLinkClient(base_url={self.base_url!r}, "
            f"token={token_desc}, timeout={self.timeout:g})"
        )

    __str__ = __repr__

    # ------------------------------------------------------------ 内部实现

    def _build_opener(self) -> Any:
        handlers: List[Any] = [ProxyHandler({}), _NoRedirectHandler()]
        if self.base_url.lower().startswith("https://"):
            try:
                context = ssl.create_default_context(cafile=self.ca_bundle)
            except FileNotFoundError:
                raise ValidationError(
                    "CA 证书文件不存在，无法建立 HTTPS 连接（请检查 --ca-bundle 路径）"
                ) from None
            except (ssl.SSLError, OSError, ValueError):
                raise ValidationError(
                    "无法加载 CA 证书文件，请检查 --ca-bundle 路径与证书格式"
                ) from None
            handlers.append(HTTPSHandler(context=context))
        return build_opener(*handlers)

    def _scrub(self, text: str) -> str:
        return _scrub_secrets(text, [self._token])

    def _safe_detail(self, raw: bytes) -> str:
        """从网关错误响应中提取可安全展示的提示（绝不回显明文 Token/HTML/堆栈）。"""
        if not raw:
            return ""
        try:
            data = json.loads(raw.decode("utf-8", errors="replace"))
        except (TypeError, ValueError):
            return ""
        if not isinstance(data, dict):
            return ""
        message: Optional[str] = None
        error = data.get("error")
        if isinstance(error, dict) and isinstance(error.get("message"), str):
            message = error["message"]
        elif isinstance(data.get("message"), str):
            message = data["message"]
        if not isinstance(message, str):
            return ""
        clean = _single_line(message, limit=160)
        clean = self._scrub(clean)
        if not clean:
            return ""
        return f"（网关提示：{clean}）"

    def _error_for_status(
        self,
        status: int,
        raw: bytes,
        *,
        auth_error_message: Optional[str] = None,
    ) -> RemoteClientError:
        detail = self._safe_detail(raw)
        if 300 <= status < 400:
            return RemoteRedirectError(
                f"远程网关返回重定向（HTTP {status}），客户端拒绝自动跟随以防止凭据泄露或 SSRF；"
                "请直接配置最终网关地址"
            )
        if status == 401:
            if auth_error_message:
                # 配对兑换（/pair/claim）的 401 语义是邀请码问题，不应误报为已有 Token 失效
                message = f"{auth_error_message}{detail}"
            else:
                message = (
                    "远程网关鉴权失败（HTTP 401）：Token 无效、已过期或已吊销，"
                    f"请重新配对/加入或检查本地 Profile。{detail}"
                )
            return RemoteAuthError(self._scrub(message))
        if status == 403:
            message = (
                f"远程网关拒绝访问（HTTP 403）：当前 Token 或用户无权执行该操作。{detail}"
            )
            return RemotePermissionError(self._scrub(message))
        if status == 429:
            message = f"远程网关限流（HTTP 429）：请求过于频繁，请稍后重试。{detail}"
            return RemoteRateLimitError(self._scrub(message))
        if status >= 500:
            message = (
                f"远程网关暂时不可用（HTTP {status}），请稍后重试或检查网关/隧道状态。{detail}"
            )
            return RemoteUnavailableError(self._scrub(message))
        if 400 <= status < 500:
            message = f"远程网关拒绝请求（HTTP {status}）。{detail}"
            return RemoteRequestError(self._scrub(message))
        message = f"远程网关返回异常状态（HTTP {status}）。{detail}"
        return RemoteProtocolError(self._scrub(message))

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        *,
        auth: bool,
        empty_statuses: Tuple[int, ...] = (),
        auth_error_message: Optional[str] = None,
    ) -> Tuple[int, Optional[Dict[str, Any]]]:
        body: Optional[bytes] = None
        if payload is not None:
            try:
                body = json.dumps(
                    payload, ensure_ascii=False, separators=(",", ":")
                ).encode("utf-8")
            except (TypeError, ValueError):
                raise ValidationError("远程网关请求体无法序列化为 JSON") from None
        headers: Dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        if body is not None:
            headers["Content-Type"] = "application/json; charset=utf-8"
        if auth:
            if not self._token:
                raise AuthenticationError(
                    "未配置远程网关访问令牌：请先完成配对/加入并加载本地 Profile"
                )
            headers["Authorization"] = f"Bearer {self._token}"
        request = Request(
            f"{self.base_url}{path}", data=body, headers=headers, method=method
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                status = int(getattr(response, "status", response.getcode()))
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        except HTTPError as exc:
            status = int(exc.code)
            try:
                raw_error = exc.read(4096)
            except Exception:
                raw_error = b""
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            raise self._error_for_status(
                status, raw_error, auth_error_message=auth_error_message
            ) from None
        except URLError as exc:
            reason = exc.reason
            if isinstance(reason, (TimeoutError, socket.timeout)):
                raise RemoteUnavailableError(
                    self._scrub(
                        f"连接远程网关超时（{self.base_url}，timeout={self.timeout:g} 秒），"
                        "请检查网络或隧道状态"
                    )
                ) from None
            if isinstance(reason, ssl.SSLError):
                raise RemoteUnavailableError(
                    f"远程网关 TLS 握手或证书校验失败（{self.base_url}）；"
                    "请检查网关证书与 --ca-bundle 配置"
                ) from None
            raise RemoteUnavailableError(
                self._scrub(
                    f"无法连接远程网关（{self.base_url}）：请检查地址、网络、防火墙或隧道状态"
                    f"（{type(reason).__name__}）"
                )
            ) from None
        except (TimeoutError, socket.timeout):
            raise RemoteUnavailableError(
                self._scrub(
                    f"连接远程网关超时（{self.base_url}，timeout={self.timeout:g} 秒）"
                )
            ) from None
        except ssl.SSLError:
            raise RemoteUnavailableError(
                f"远程网关 TLS 握手或证书校验失败（{self.base_url}）"
            ) from None
        except OSError as exc:
            raise RemoteUnavailableError(
                self._scrub(
                    f"远程网关连接失败（{self.base_url}）：{type(exc).__name__}"
                )
            ) from None
        except ClearLinkError:
            raise
        except Exception as exc:
            raise RemoteProtocolError(
                self._scrub(f"远程网关请求异常（{type(exc).__name__}）")
            ) from None

        if len(raw) > MAX_RESPONSE_BYTES:
            raise RemoteProtocolError("远程网关响应超过大小上限（16 MiB），已拒绝读取")
        if status in empty_statuses:
            return status, None
        if status not in (200, 201):
            raise self._error_for_status(
                status, raw, auth_error_message=auth_error_message
            )
        text = raw.decode("utf-8", errors="replace").strip()
        if not text:
            raise RemoteProtocolError(f"远程网关返回空响应体（HTTP {status}）")
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError):
            raise RemoteProtocolError(
                f"远程网关响应不是合法 JSON（HTTP {status}）"
            ) from None
        if not isinstance(parsed, dict):
            raise RemoteProtocolError("远程网关响应不是 JSON 对象")
        return status, parsed

    # ------------------------------------------------------------ 网关端点

    def healthz(self) -> Dict[str, Any]:
        """健康检查：GET /healthz（无需鉴权）。"""
        _status, data = self._request("GET", "/healthz", auth=False)
        if data is None:
            raise RemoteProtocolError("远程网关 /healthz 未返回 JSON 对象")
        return data

    def whoami(self) -> Dict[str, Any]:
        """当前令牌身份：GET /api/whoami（Bearer 鉴权）。"""
        _status, data = self._request("GET", "/api/whoami", auth=True)
        if data is None:
            raise RemoteProtocolError("远程网关 /api/whoami 未返回 JSON 对象")
        return data

    def claim_invite(self, code: str, label: str = "") -> Dict[str, Any]:
        """兑换一次性配对邀请：POST /pair/claim，返回 token 元数据。"""
        pair_code = _validate_pair_code(code)
        if not isinstance(label, str):
            raise ValidationError("设备标签必须是字符串")
        clean_label = label.strip()
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in clean_label):
            raise ValidationError("设备标签不能包含控制字符")
        if len(clean_label) > 120:
            raise ValidationError("设备标签过长（最多 120 字符）")
        _status, data = self._request(
            "POST",
            "/pair/claim",
            {"code": pair_code, "label": clean_label},
            auth=False,
            auth_error_message=(
                "远程网关配对失败（HTTP 401）：配对邀请码无效、已使用或已过期，"
                "请向数据机主索取新的配对邀请。"
            ),
        )
        if data is None:
            raise RemoteProtocolError("远程网关 /pair/claim 未返回 JSON 对象")
        token = data.get("token")
        if token is not None and not isinstance(token, str):
            raise RemoteProtocolError("远程网关 /pair/claim 返回的 token 字段格式非法")
        return data

    def request_join(
        self,
        requester_name: str,
        purpose: str,
        *,
        requested_user_id: str = "",
        org: str = "remote-collab",
        label: str = "",
    ) -> Dict[str, Any]:
        """向机主发起建联/敲门申请：POST /pair/request（无需鉴权）。

        返回 `{"request_id", "claim_secret", "status", ...}`；任何异常消息
        都经过脱敏，绝不回显 `claim_secret` 等凭据。
        """
        name_clean = _clean_join_text(
            requester_name, "称呼", required=True, max_len=80
        )
        purpose_clean = _clean_join_text(
            purpose, "协作目的与说明", required=True, max_len=500
        )
        requested_user_clean = _clean_join_text(
            requested_user_id, "希望使用的账号 ID", required=False, max_len=64
        )
        org_clean = _clean_join_text(
            org, "团队/单位", required=False, max_len=80
        ) or "remote-collab"
        label_clean = _clean_device_label(label)
        _status, data = self._request(
            "POST",
            "/pair/request",
            {
                "requester_name": name_clean,
                "purpose": purpose_clean,
                "requested_user_id": requested_user_clean,
                "org": org_clean,
                "label": label_clean,
            },
            auth=False,
            auth_error_message=(
                "远程网关拒绝建联申请（HTTP 401）：请检查填写信息，或稍后重试/联系机主。"
            ),
        )
        if data is None:
            raise RemoteProtocolError("远程网关 /pair/request 未返回 JSON 对象")
        request_id = data.get("request_id")
        if not isinstance(request_id, str) or not request_id.strip():
            raise RemoteProtocolError("远程网关 /pair/request 未返回合法的 request_id")
        claim_secret = data.get("claim_secret")
        if not isinstance(claim_secret, str) or not claim_secret:
            raise RemoteProtocolError("远程网关 /pair/request 未返回合法的 claim_secret")
        return data

    def check_or_claim_join(
        self,
        request_id: str,
        claim_secret: str,
        *,
        claim: bool = True,
        label: str = "",
    ) -> Dict[str, Any]:
        """查询建联申请状态，并在 claim=True 且机主已批准时领取访问令牌。

        POST /pair/status（无需鉴权）：
        - 发送 `{"request_id", "claim_secret", "claim", "label"}`；
        - 返回网关状态载荷；已批准且领取成功时返回含 `token` 的建联结果；
        - 绝不向错误消息回显 `claim_secret`（含 401 情况）。
        """
        if not isinstance(request_id, str) or not request_id.strip():
            raise ValidationError("建联申请编号不能为空")
        clean_request_id = request_id.strip()
        if _has_whitespace_or_control(clean_request_id) or len(clean_request_id) > 200:
            raise ValidationError("建联申请编号格式非法")
        secret = _validate_claim_secret(claim_secret)
        if not isinstance(claim, bool):
            raise ValidationError("claim 必须是布尔值")
        label_clean = _clean_device_label(label)
        try:
            _status, data = self._request(
                "POST",
                "/pair/status",
                {
                    "request_id": clean_request_id,
                    "claim_secret": secret,
                    "claim": claim,
                    "label": label_clean,
                },
                auth=False,
                auth_error_message=(
                    "远程网关校验建联申请失败（HTTP 401）：申请编号或领取凭据无效，"
                    "请重新提交建联申请。"
                ),
            )
        except ClearLinkError as exc:
            # 纵深防御：即使网关错误体恶意回显 claim_secret，也必须脱敏后再抛出
            if isinstance(exc, RemoteClientError):
                scrubbed = _scrub_secrets(
                    exc.message, [secret, self._token]
                )
                if scrubbed != exc.message:
                    raise type(exc)(
                        scrubbed,
                        code=exc.code,
                        http_status=exc.http_status,
                        details=dict(getattr(exc, "details", {}) or {}),
                    ) from None
            raise
        if data is None:
            raise RemoteProtocolError("远程网关 /pair/status 未返回 JSON 对象")
        token = data.get("token")
        if token is not None and not isinstance(token, str):
            raise RemoteProtocolError("远程网关 /pair/status 返回的 token 字段格式非法")
        return data

    def mcp_call(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """转发 JSON-RPC 消息：POST /mcp；HTTP 202/204 返回 None（通知类无响应体）。"""
        if not isinstance(message, dict):
            raise ValidationError("JSON-RPC 消息必须是对象")
        _status, data = self._request(
            "POST",
            "/mcp",
            message,
            auth=True,
            empty_statuses=(202, 204),
        )
        return data


# ---------------------------------------------------------------- Profile 存储


def normalize_profile_name(name: str) -> str:
    """规范并校验本地 Profile 别名：仅 `[A-Za-z0-9._-]`、≤64 字符，严防路径穿越。"""
    if not isinstance(name, str):
        raise ValidationError("Profile 名称必须是字符串")
    if not name or name != name.strip():
        raise ValidationError("Profile 名称不能为空或包含首尾空白")
    if len(name) > PROFILE_NAME_MAX_LENGTH:
        raise ValidationError(
            f"Profile 名称过长（最多 {PROFILE_NAME_MAX_LENGTH} 字符）"
        )
    if not _PROFILE_NAME_RE.fullmatch(name):
        raise ValidationError(
            "Profile 名称仅允许字母、数字、点、下划线和连字符（[A-Za-z0-9._-]）"
        )
    if name.startswith(".") or name.endswith(".") or ".." in name:
        raise ValidationError("Profile 名称非法：禁止点号开头/结尾、'..' 或路径穿越片段")
    base = name.split(".", 1)[0].upper()
    if base in _WINDOWS_RESERVED_NAMES:
        raise ValidationError("Profile 名称不能使用 Windows 保留设备名")
    return name


def _get_home_dir(home: Optional[Union[str, Path]] = None) -> Path:
    get_home = getattr(config, "get_home", None)
    if callable(get_home):
        try:
            return Path(get_home(home))
        except TypeError:
            return Path(get_home(home=home))
    return Path(config.resolve_home(home))


def _profiles_dir(home: Optional[Union[str, Path]] = None) -> Path:
    return _get_home_dir(home) / PROFILE_DIR_NAME


def _looks_like_explicit_path(value: str) -> bool:
    if "/" in value or "\\" in value:
        return True
    if re.match(r"^[A-Za-z]:", value):
        return True
    return value.lower().endswith(".json")


def _locate_profile(
    name_or_path: Union[str, os.PathLike], *, home: Optional[Union[str, Path]] = None
) -> Tuple[Path, Optional[str]]:
    """返回 (profile 文件路径, 别名或 None)。别名经严格规范化，路径模式仅按字面访问。"""
    if isinstance(name_or_path, os.PathLike):
        candidate = Path(name_or_path).expanduser()
        if ".." in candidate.parts:
            raise ValidationError("Profile 路径非法：不允许 '..' 路径穿越")
        return candidate, None
    if not isinstance(name_or_path, str):
        raise ValidationError("Profile 名称或路径必须是字符串或路径对象")
    if not name_or_path:
        raise ValidationError("Profile 名称不能为空")
    if _looks_like_explicit_path(name_or_path):
        candidate = Path(name_or_path).expanduser()
        if ".." in candidate.parts:
            raise ValidationError("Profile 路径非法：不允许 '..' 路径穿越")
        if candidate.exists():
            return candidate, None
        # 兼容仅写 "<name>.json" 且文件位于本地 profile 目录的情况
        if (
            "/" not in name_or_path
            and "\\" not in name_or_path
            and name_or_path.lower().endswith(".json")
        ):
            try:
                alt_name = normalize_profile_name(name_or_path)
            except ValidationError:
                alt_name = None
            if alt_name is not None:
                alt = _profiles_dir(home) / alt_name
                if alt.exists():
                    return alt, None
        return candidate, None
    alias = normalize_profile_name(name_or_path)
    return _profiles_dir(home) / f"{alias}.json", alias


def _read_profile_file(path: Path, *, alias: Optional[str]) -> Dict[str, Any]:
    display = alias if alias is not None else str(path)
    if not path.exists():
        if alias is not None:
            raise NotFoundError(
                f"未找到本地 Profile：{alias}（请先完成配对/加入，或检查 Profile 名称）"
            )
        raise NotFoundError(f"未找到 Profile 文件：{path}")
    if not path.is_file():
        raise ValidationError(f"Profile 路径不是文件：{display}")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValidationError(
            f"无法读取 Profile 文件（{display}）：{type(exc).__name__}"
        ) from None
    try:
        data = json.loads(raw_text)
    except (TypeError, ValueError):
        raise ValidationError(f"Profile 文件不是合法 JSON：{display}") from None
    if not isinstance(data, dict):
        raise ValidationError(f"Profile 文件内容必须是 JSON 对象：{display}")
    return data


def save_profile(name: str, data: Dict[str, Any], *, home: Optional[Union[str, Path]] = None) -> Path:
    """把 Profile 保存到 `<home>/remote-profiles/<name>.json`（原子写入，尽力 0600）。"""
    alias = normalize_profile_name(name)
    if not isinstance(data, dict):
        raise ValidationError("Profile 数据必须是 JSON 对象（dict）")
    try:
        record = json.loads(json.dumps(data, ensure_ascii=False))
    except (TypeError, ValueError):
        raise ValidationError("Profile 数据包含无法序列化为 JSON 的值") from None
    if not isinstance(record, dict):
        raise ValidationError("Profile 数据必须是 JSON 对象（dict）")
    token = record.get("token")
    if token is not None and not isinstance(token, str):
        raise ValidationError("Profile 中的 token 字段必须是字符串")
    if isinstance(token, str) and token:
        prefix = record.get("token_prefix")
        if not isinstance(prefix, str) or not prefix or prefix == token:
            record["token_prefix"] = _derive_token_prefix(token)
    if not isinstance(record.get("saved_at"), str) or not record.get("saved_at"):
        record["saved_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    directory = _profiles_dir(home)
    try:
        directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
    except OSError as exc:
        raise ClearLinkError(
            f"无法创建 Profile 目录：{type(exc).__name__}"
        ) from None

    target = directory / f"{alias}.json"
    try:
        if target.resolve().parent != directory.resolve():
            raise ValidationError("Profile 路径越界，已拒绝写入")
    except OSError:
        raise ClearLinkError("无法校验 Profile 目标路径") from None

    fd = -1
    tmp_path: Optional[Path] = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=".tmp-profile-", suffix=".json", dir=str(directory)
        )
        tmp_path = Path(tmp_name)
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            fd = -1
            json.dump(record, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        os.replace(tmp_path, target)
        tmp_path = None
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    except OSError as exc:
        raise ClearLinkError(
            f"无法写入本地 Profile（{alias}）：{type(exc).__name__}"
        ) from None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
    return target


def load_profile(
    name_or_path: Union[str, os.PathLike], *, home: Optional[Union[str, Path]] = None
) -> Dict[str, Any]:
    """按别名或显式文件路径加载本地 Profile；错误消息不回显文件内容。"""
    path, alias = _locate_profile(name_or_path, home=home)
    data = _read_profile_file(path, alias=alias)
    token = data.get("token")
    if token is not None and not isinstance(token, str):
        raise ValidationError("Profile 中的 token 字段必须是字符串")
    return data


def list_profiles(*, home: Optional[Union[str, Path]] = None) -> List[Dict[str, Any]]:
    """列出本地 Profile 摘要（按名称排序）。

    返回项仅含安全元数据：`name`、`path`、`url`、`user_id`、`token_prefix`、`saved_at`；
    绝不返回明文 `token`。
    """
    directory = _profiles_dir(home)
    try:
        if not directory.is_dir():
            return []
        entries = sorted(directory.iterdir(), key=lambda p: p.name.casefold())
    except OSError:
        return []
    summaries: List[Dict[str, Any]] = []
    for entry in entries:
        filename = entry.name
        if filename.startswith(".") or not filename.lower().endswith(".json"):
            continue
        try:
            if not entry.is_file():
                continue
            alias = normalize_profile_name(filename[:-5])
            data = _read_profile_file(entry, alias=alias)
            token = data.get("token")
            prefix = data.get("token_prefix")
            if (
                not isinstance(prefix, str)
                or not prefix
                or (isinstance(token, str) and token and prefix == token)
            ):
                prefix = _derive_token_prefix(token)
            user = data.get("user") if isinstance(data.get("user"), dict) else {}
            user_id = data.get("user_id")
            if not isinstance(user_id, str) or not user_id:
                user_id = user.get("id") if isinstance(user.get("id"), str) else ""
            url = data.get("url")
            if not isinstance(url, str) or not url:
                alt_url = data.get("base_url")
                url = alt_url if isinstance(alt_url, str) else ""
            saved_at = data.get("saved_at")
            if not isinstance(saved_at, str) or not saved_at:
                try:
                    saved_at = datetime.fromtimestamp(
                        entry.stat().st_mtime, timezone.utc
                    ).isoformat(timespec="seconds")
                except OSError:
                    saved_at = ""
        except (ClearLinkError, OSError):
            continue
        summaries.append(
            {
                "name": alias,
                "path": str(entry),
                "url": url,
                "user_id": user_id,
                "token_prefix": prefix,
                "saved_at": saved_at,
            }
        )
    return summaries


def make_client_from_profile(
    profile_or_name: Union[str, os.PathLike, Dict[str, Any]],
    *,
    home: Optional[Union[str, Path]] = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ca_bundle: Optional[Union[str, os.PathLike]] = None,
    allow_insecure_http: Optional[bool] = None,
) -> RemoteClearLinkClient:
    """从内存 Profile 字典或本地 Profile 构造 RemoteClearLinkClient。"""
    if isinstance(profile_or_name, dict):
        profile = profile_or_name
    else:
        profile = load_profile(profile_or_name, home=home)
    url = profile.get("url")
    if not isinstance(url, str) or not url:
        url = profile.get("base_url")
    if not isinstance(url, str) or not url.strip():
        raise ValidationError("Profile 缺少网关 URL（url），请重新配对/加入")
    token = profile.get("token")
    if token is not None and not isinstance(token, str):
        raise ValidationError("Profile 中的 token 字段必须是字符串")
    if allow_insecure_http is None:
        effective_allow = profile.get("allow_insecure_http") is True
    else:
        effective_allow = bool(allow_insecure_http)
    effective_ca: Any = ca_bundle if ca_bundle is not None else profile.get("ca_bundle")
    if effective_ca is not None and not isinstance(effective_ca, (str, os.PathLike)):
        raise ValidationError("Profile 中的 ca_bundle 必须是路径字符串")
    token_id = profile.get("token_id")
    return RemoteClearLinkClient(
        url,
        token,
        allow_insecure_http=effective_allow,
        timeout=timeout,
        ca_bundle=effective_ca,
        token_id=token_id if isinstance(token_id, str) else None,
    )


# ---------------------------------------------------------------- MCP stdio 透明代理


def _error_response(req_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _write_json_line(stream: IO[str], payload: Dict[str, Any]) -> None:
    line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    stream.write(line + "\n")
    try:
        stream.flush()
    except (AttributeError, ValueError, OSError):
        pass


def _safe_reconfigure(stream: Any, **kwargs: Any) -> None:
    try:
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(**kwargs)
    except Exception:
        pass


def _write_proxy_log(stream: IO[str], text: str, client: Any) -> None:
    token: Optional[str] = None
    try:
        candidate = getattr(client, "token", None)
        if isinstance(candidate, str):
            token = candidate
    except Exception:
        token = None
    safe = _single_line(_scrub_secrets(text, [token]), limit=400)
    try:
        stream.write(f"[clearlink-remote-proxy] {safe}\n")
        stream.flush()
    except Exception:
        pass


def _describe_proxy_error(client: Any, exc: BaseException) -> Tuple[int, str]:
    token: Optional[str] = None
    try:
        candidate = getattr(client, "token", None)
        if isinstance(candidate, str):
            token = candidate
    except Exception:
        token = None
    if isinstance(exc, (AuthenticationError, PermissionDeniedError)):
        code = PROXY_ERR_AUTH
        default_message = (
            "远程网关鉴权失败或权限不足（HTTP 401/403）：请重新配对/加入，"
            "或检查 Token 是否已被吊销"
        )
    else:
        code = PROXY_ERR_UNAVAILABLE
        default_message = (
            "远程网关不可用或响应异常：请检查网络、隧道状态、网关地址与本地 Profile"
        )
    raw_message: str = default_message
    if isinstance(exc, ClearLinkError):
        candidate_message = getattr(exc, "message", None)
        if isinstance(candidate_message, str) and candidate_message.strip():
            raw_message = candidate_message
    safe = _single_line(_scrub_secrets(raw_message, [token]), limit=300)
    return code, safe or default_message


def run_remote_mcp_stdio(
    client: Any,
    stdin: Optional[IO[str]] = None,
    stdout: Optional[IO[str]] = None,
    *,
    stderr: Optional[IO[str]] = None,
) -> int:
    """远程 MCP stdio↔HTTPS 透明代理主循环。

    - 按行读取 stdin 的 JSON-RPC 2.0 消息，转发到 `client.mcp_call(message)`；
    - 非法 JSON → `-32700 Parse error`；非法结构 → `-32600 Invalid Request`；
    - `notifications/initialized` 等无 id 通知：照常转发，但绝不向 stdout 写响应；
    - 远端 401/403 → JSON-RPC error `-32001`；网络/5xx/429/重定向/协议异常 → `-32002`；
    - 任何错误与日志都不包含明文 Token；异常不会让循环崩溃；stdin EOF 时返回 0。
    """
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr
    if stdin is None:
        _safe_reconfigure(sys.stdin, encoding="utf-8", errors="replace")
    if stdout is None:
        _safe_reconfigure(sys.stdout, encoding="utf-8", errors="replace", newline="\n")

    while True:
        try:
            line = in_stream.readline()
        except KeyboardInterrupt:
            return 130
        except (OSError, ValueError):
            return 1
        if not line:
            return 0
        text = line.strip()
        if not text:
            continue
        try:
            message = json.loads(text)
        except (TypeError, ValueError):
            _write_json_line(out_stream, _error_response(None, -32700, "Parse error"))
            continue
        if not isinstance(message, dict):
            _write_json_line(out_stream, _error_response(None, -32600, "Invalid Request"))
            continue
        has_id = "id" in message
        req_id = message.get("id")
        method = message.get("method")
        if not isinstance(method, str) or not method.strip():
            if has_id:
                _write_json_line(out_stream, _error_response(req_id, -32600, "Invalid Request"))
            continue
        is_notification = not has_id
        try:
            response = client.mcp_call(message)
        except Exception as exc:  # noqa: BLE001 - 代理循环必须保持存活
            code, safe_message = _describe_proxy_error(client, exc)
            _write_proxy_log(
                err_stream, f"{method} 转发失败（{code}）：{safe_message}", client
            )
            if not is_notification:
                _write_json_line(
                    out_stream, _error_response(req_id, code, safe_message)
                )
            continue
        if is_notification:
            # JSON-RPC 通知不产生 stdout 响应；即使网关误回 200 也不回写
            continue
        if response is None:
            _write_json_line(
                out_stream,
                _error_response(
                    req_id, PROXY_ERR_UNAVAILABLE, "远程网关未返回 JSON-RPC 响应"
                ),
            )
            continue
        if not isinstance(response, dict):
            _write_json_line(
                out_stream,
                _error_response(
                    req_id, PROXY_ERR_UNAVAILABLE, "远程网关返回了非法 JSON-RPC 响应"
                ),
            )
            continue
        _write_json_line(out_stream, response)


# ---------------------------------------------------------------- 配置生成与隧道辅助


def _resolve_script_path(script_path: Optional[Union[str, os.PathLike]]) -> str:
    if script_path is None:
        path = (config.PROJECT_ROOT / "scripts" / "run_mcp.py").resolve()
    else:
        path = Path(script_path).expanduser()
        if not path.is_absolute():
            path = config.PROJECT_ROOT / path
        path = path.resolve()
    return str(path)


def _profile_selector_and_data(
    profile_name_or_path: Union[str, os.PathLike],
    *,
    home: Optional[Union[str, Path]],
) -> Tuple[List[str], Dict[str, Any]]:
    if isinstance(profile_name_or_path, os.PathLike) or (
        isinstance(profile_name_or_path, str)
        and _looks_like_explicit_path(profile_name_or_path)
    ):
        path, _unused_alias = _locate_profile(profile_name_or_path, home=home)
        data = _read_profile_file(path, alias=None)
        return ["--token-file", str(path.resolve())], data
    alias = normalize_profile_name(profile_name_or_path)  # type: ignore[arg-type]
    path = _profiles_dir(home) / f"{alias}.json"
    data = _read_profile_file(path, alias=alias)
    return ["--profile", alias], data


def _resolve_executable(python_executable: Optional[str]) -> str:
    if python_executable is None:
        return sys.executable or "python"
    if not isinstance(python_executable, str) or not python_executable.strip():
        raise ValidationError("python_executable 不能为空")
    return python_executable


def _validate_server_name(server_name: str) -> str:
    if not isinstance(server_name, str) or not _SERVER_NAME_RE.fullmatch(server_name):
        raise ValidationError(
            "MCP 服务名称仅允许字母、数字、点、下划线和连字符（1~64 字符）"
        )
    return server_name


def build_opencode_remote_config(
    profile_name_or_path: Union[str, os.PathLike],
    *,
    script_path: Optional[Union[str, os.PathLike]] = None,
    home: Optional[Union[str, Path]] = None,
    python_executable: Optional[str] = None,
    server_name: str = "clearlink",
) -> Dict[str, Any]:
    """生成 OpenCode 远程 MCP stdio 桥接配置（仅 `--profile <alias>` 或 `--token-file <path>`）。

    配置中绝不写入明文 Token；`--profile` 模式通过 `CLEARLINK_HOME` 指向同一 Profile 目录。
    """
    name = _validate_server_name(server_name)
    selector, _profile = _profile_selector_and_data(profile_name_or_path, home=home)
    script = _resolve_script_path(script_path)
    executable = _resolve_executable(python_executable)
    home_dir = str(_get_home_dir(home).resolve())
    return {
        "$schema": "https://opencode.ai/config.json",
        "mcp": {
            name: {
                "type": "local",
                "command": [executable, script, *selector],
                "enabled": True,
                "environment": {"CLEARLINK_HOME": home_dir},
            }
        },
    }


def build_workbuddy_remote_config(
    profile_name_or_path: Union[str, os.PathLike],
    *,
    script_path: Optional[Union[str, os.PathLike]] = None,
    home: Optional[Union[str, Path]] = None,
    python_executable: Optional[str] = None,
    server_name: str = "clearlink",
) -> Dict[str, Any]:
    """生成 WorkBuddy `mcpServers` 远程 MCP stdio 桥接配置（绝不含明文 Token）。"""
    name = _validate_server_name(server_name)
    selector, _profile = _profile_selector_and_data(profile_name_or_path, home=home)
    script = _resolve_script_path(script_path)
    executable = _resolve_executable(python_executable)
    home_dir = str(_get_home_dir(home).resolve())
    return {
        "mcpServers": {
            name: {
                "command": executable,
                "args": [script, *selector],
                "env": {"CLEARLINK_HOME": home_dir},
                "cwd": str(config.PROJECT_ROOT.resolve()),
            }
        }
    }


def _normalize_port(port: Any) -> int:
    if isinstance(port, bool):
        raise ValidationError("端口必须是 1~65535 的整数")
    if isinstance(port, int):
        value = port
    elif isinstance(port, str) and port.strip().isdigit():
        value = int(port.strip())
    else:
        raise ValidationError("端口必须是 1~65535 的整数")
    if not (1 <= value <= 65535):
        raise ValidationError("端口必须是 1~65535 的整数")
    return value


def _safe_which(program: str) -> Optional[str]:
    try:
        path = shutil.which(program)
    except Exception:
        return None
    return path if isinstance(path, str) and path else None


def _detect_lan_ipv4_addresses() -> List[str]:
    """只读探测本机私有 IPv4 地址（不发外网包，所有失败静默降级为空列表）。"""
    found: set = set()
    hostname = ""
    try:
        hostname = socket.gethostname()
    except OSError:
        hostname = ""
    if hostname:
        try:
            for info in socket.getaddrinfo(
                hostname, None, socket.AF_INET, socket.SOCK_STREAM
            ):
                if info and len(info) >= 5 and isinstance(info[4], tuple) and info[4]:
                    found.add(str(info[4][0]))
        except OSError:
            pass
        try:
            _name, _aliases, addresses = socket.gethostbyname_ex(hostname)
            for addr in addresses:
                found.add(str(addr))
        except OSError:
            pass
    # UDP connect 只查询本机路由表选出源地址，不发送任何数据包
    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.1)
        sock.connect(("10.255.255.255", 1))
        found.add(str(sock.getsockname()[0]))
    except OSError:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    lan: List[str] = []
    for raw in found:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if ip.version != 4:
            continue
        if ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast:
            continue
        if not ip.is_private:
            continue
        lan.append(str(ip))
    return sorted(set(lan))


def detect_network_hints(port: int = GATEWAY_DEFAULT_PORT) -> Dict[str, Any]:
    """探测本机局域网 IPv4 与 cloudflared / tailscale，返回可直接复制执行的隧道命令与提示。

    约束：零第三方依赖、不发外网包、任何探测失败都不抛异常（端口参数非法除外）。
    """
    normalized_port = _normalize_port(port)
    local_url = f"http://127.0.0.1:{normalized_port}"
    lan_ips = _detect_lan_ipv4_addresses()
    lan_urls = [f"http://{ip}:{normalized_port}" for ip in lan_ips]
    cloudflared_path = _safe_which("cloudflared")
    tailscale_path = _safe_which("tailscale")
    cloudflared_command = f"cloudflared tunnel --url {local_url}"
    tailscale_command = f"tailscale serve --bg {local_url}"

    hints: List[str] = [
        f"本机回环地址：{local_url}（适合配合 cloudflared/tailscale 隧道，仅本机可访问）"
    ]
    if lan_urls:
        hints.append(
            "同局域网直连地址："
            + "、".join(lan_urls)
            + "（需 serve-gateway 绑定 0.0.0.0；纯 HTTP 仅限可信局域网并显式 "
            "--allow-insecure-http，推荐用 --tls-cert/--tls-key 或 tailscale serve 升级为 HTTPS）"
        )
    else:
        hints.append(
            f"未探测到本机私有局域网 IPv4；若需局域网直连，请在 serve-gateway 绑定 "
            f"0.0.0.0:{normalized_port} 并确认防火墙放行该端口"
        )
    if cloudflared_path:
        hints.append(
            f"检测到 cloudflared（{cloudflared_path}）：运行 `{cloudflared_command}`，"
            "将终端输出的 https://xxx.trycloudflare.com 作为网关 URL 创建邀请"
        )
    else:
        hints.append(
            f"未检测到 cloudflared：安装后运行 `{cloudflared_command}`，"
            "可免费获得临时 https://xxx.trycloudflare.com 公网地址"
        )
    if tailscale_path:
        hints.append(
            f"检测到 tailscale（{tailscale_path}）：双方加入同一 tailnet 后运行 "
            f"`{tailscale_command}`，用 tailscale HTTPS 域名作为网关 URL"
        )
    else:
        hints.append(
            f"未检测到 tailscale：安装并 tailscale up 后运行 `{tailscale_command}`，"
            "可在 tailnet 内提供 HTTPS 网关"
        )
    return {
        "port": normalized_port,
        "local_url": local_url,
        "lan_ipv4": lan_ips,
        "lan_urls": lan_urls,
        "cloudflared": {
            "available": bool(cloudflared_path),
            "path": cloudflared_path,
            "command": cloudflared_command,
        },
        "tailscale": {
            "available": bool(tailscale_path),
            "path": tailscale_path,
            "command": tailscale_command,
        },
        "hints": hints,
    }
