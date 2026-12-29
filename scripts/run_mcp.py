"""ClearLink MCP stdio 入口包装：无需安装包或手动设置 PYTHONPATH。

用法（本地模式，保持既有行为）：
    python scripts/run_mcp.py --user bob
    python scripts/run_mcp.py --user alice --db var/clearlink.db

用法（远程 MCP stdio↔HTTPS 代理模式）：
    python scripts/run_mcp.py --profile bob-remote
    python scripts/run_mcp.py --token-file E:\\certs\\bob-remote.json
    CLEARLINK_REMOTE_TOKEN=... python scripts/run_mcp.py --remote https://xxx.trycloudflare.com

安全约束：
- 远程模式不接受命令行明文 `--token`，只从本地 Profile 或环境变量读取 Token；
- stdout 只输出 JSON-RPC 协议行，日志与错误信息一律写入 stderr 且不含明文 Token。
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import List, Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

_REMOTE_VALUE_FLAGS = ("--profile", "--token-file", "--remote")

_HELP_TEXT = """ClearLink MCP stdio 入口（本地模式 / 远程代理模式）

用法：
  python scripts/run_mcp.py --user <USER> [--db <PATH>] [--home <PATH>]
  python scripts/run_mcp.py --profile <PROFILE> [--home <PATH>] [--timeout <SECONDS>]
  python scripts/run_mcp.py --token-file <PROFILE_JSON> [--timeout <SECONDS>]
  CLEARLINK_REMOTE_TOKEN=<TOKEN> python scripts/run_mcp.py --remote <URL> [--timeout <SECONDS>]

本地模式参数（MCP stdio JSON-RPC，直接访问本地 SQLite 数据库）：
  --user USER         当前 MCP 会话绑定的 ClearLink 用户（默认读取 CLEARLINK_USER，否则 bob）
  --db DB             SQLite 数据库文件路径（默认 <home>/clearlink.db）
  --home HOME         运行数据目录（默认 var/ 或 CLEARLINK_HOME；远程模式用于定位 Profile）

远程代理模式参数（MCP stdio ↔ 远程网关 HTTPS 透明代理，不接受命令行明文 --token）：
  --profile PROFILE   本地 Profile 别名（定位 <home>/remote-profiles/<profile>.json）
  --remote URL        远程网关基础 URL（Token 通过环境变量 CLEARLINK_REMOTE_TOKEN 提供）
  --token-file PATH   本地 Profile JSON 文件路径（与 --profile 二选一）
  --ca-bundle PATH    私有 CA 证书 PEM 路径（用于 HTTPS 证书校验）
  --allow-insecure-http
                      显式允许非本机明文 HTTP（仅限可信局域网/虚拟内网）
  --timeout SECONDS   单次远程请求超时秒数（正数，默认 30）

用法示例（远程接入）：
  # OpenCode（opencode.json 的 mcp.clearlink）
  python scripts/run_mcp.py --profile bob-remote --home /path/to/clearlink-home

  # WorkBuddy（~/.workbuddy/mcp.json 的 mcpServers.clearlink）
  python scripts/run_mcp.py --profile bob-remote --home "C:\\path\\to\\clearlink-home"

  # Claude Code（项目根目录 .mcp.json 的 mcpServers.clearlink）
  python scripts/run_mcp.py --token-file "C:\\certs\\bob-remote.json" --ca-bundle "C:\\certs\\private-ca.pem"

  # 临时公网隧道地址 + 环境变量 Token（不落盘 Profile）
  CLEARLINK_REMOTE_TOKEN=cltok_xxx python scripts/run_mcp.py --remote https://xxx.trycloudflare.com --timeout 45
"""


def _build_help_text() -> str:
    return _HELP_TEXT


def _has_remote_intent(argv: Sequence[str]) -> bool:
    """判断命令行参数或环境变量是否要求进入远程 MCP 代理模式。"""
    for item in argv:
        if item in _REMOTE_VALUE_FLAGS:
            return True
        if any(item.startswith(flag + "=") for flag in _REMOTE_VALUE_FLAGS):
            return True
    if (os.environ.get("CLEARLINK_REMOTE_PROFILE") or "").strip():
        return True
    if (os.environ.get("CLEARLINK_REMOTE_URL") or "").strip():
        return True
    return False


def _configure_stdio_utf8() -> None:
    """与 clearlink.mcp_server._configure_stdio_utf8() 保持一致的 UTF-8 stdio 配置。"""
    try:
        from clearlink.mcp_server import _configure_stdio_utf8 as _mcp_configure

        _mcp_configure()
        return
    except Exception:
        pass
    # 兜底：mcp_server 不可用时，直接按相同逻辑配置 stdin/stdout
    try:
        stdin_reconfigure = getattr(sys.stdin, "reconfigure", None)
        if stdin_reconfigure is not None:
            stdin_reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    try:
        stdout_reconfigure = getattr(sys.stdout, "reconfigure", None)
        if stdout_reconfigure is not None:
            stdout_reconfigure(encoding="utf-8", errors="replace", newline="\n")
    except Exception:
        pass


def _build_remote_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="clearlink-mcp-remote",
        description="ClearLink 远程 MCP stdio↔HTTPS 透明代理（不接受命令行明文 Token）",
    )
    parser.add_argument(
        "--profile",
        default=None,
        help="本地 Profile 别名（可被环境变量 CLEARLINK_REMOTE_PROFILE 兜底）",
    )
    parser.add_argument(
        "--token-file",
        default=None,
        help="本地 Profile JSON 文件路径（与 --profile 二选一）",
    )
    parser.add_argument(
        "--remote",
        default=None,
        help="远程网关基础 URL（Token 通过环境变量 CLEARLINK_REMOTE_TOKEN 提供）",
    )
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help="显式允许非本机明文 HTTP（仅限可信局域网/虚拟内网）",
    )
    parser.add_argument(
        "--ca-bundle",
        default=None,
        help="私有 CA 证书 PEM 路径（用于 HTTPS 证书校验）",
    )
    parser.add_argument(
        "--home",
        default=None,
        help="运行数据目录（定位 <home>/remote-profiles/<profile>.json）",
    )
    parser.add_argument(
        "--timeout",
        default=None,
        type=float,
        help="单次远程请求超时秒数（正数，默认 30）",
    )
    return parser


def _build_remote_client(args: argparse.Namespace):
    """按 --profile / --token-file / --remote（及环境变量兜底）构造远程客户端。"""
    from clearlink import remote_client
    from clearlink.errors import ValidationError

    allow_override = True if bool(args.allow_insecure_http) else None
    profile = (args.profile or "").strip() or None
    token_file = (args.token_file or "").strip() or None
    remote_url = (args.remote or "").strip() or None
    env_profile = (os.environ.get("CLEARLINK_REMOTE_PROFILE") or "").strip() or None
    env_url = (os.environ.get("CLEARLINK_REMOTE_URL") or "").strip() or None
    timeout_kwargs = {}
    if getattr(args, "timeout", None) is not None:
        timeout_kwargs["timeout"] = args.timeout

    if profile:
        return remote_client.make_client_from_profile(
            profile,
            home=args.home,
            allow_insecure_http=allow_override,
            ca_bundle=args.ca_bundle,
            **timeout_kwargs,
        )
    if token_file:
        return remote_client.make_client_from_profile(
            token_file,
            home=args.home,
            allow_insecure_http=allow_override,
            ca_bundle=args.ca_bundle,
            **timeout_kwargs,
        )
    chosen_url = remote_url or env_url
    if chosen_url:
        env_token = (os.environ.get("CLEARLINK_REMOTE_TOKEN") or "").strip()
        # 先构造客户端以校验 URL（含非本机明文 HTTP 拒绝），再检查 Token 是否提供
        client = remote_client.RemoteClearLinkClient(
            chosen_url,
            env_token or None,
            allow_insecure_http=bool(allow_override),
            ca_bundle=args.ca_bundle,
            **timeout_kwargs,
        )
        if not env_token:
            raise ValidationError(
                "使用 --remote / CLEARLINK_REMOTE_URL 时必须通过环境变量 CLEARLINK_REMOTE_TOKEN "
                "提供 Token（不接受命令行明文 Token）"
            )
        return client
    if env_profile:
        return remote_client.make_client_from_profile(
            env_profile,
            home=args.home,
            allow_insecure_http=allow_override,
            ca_bundle=args.ca_bundle,
            **timeout_kwargs,
        )
    raise ValidationError(
        "未指定远程代理来源：请提供 --profile、--token-file、--remote 或对应环境变量"
    )


def _run_remote(argv: Sequence[str]) -> int:
    """运行远程 MCP stdio↔HTTPS 透明代理模式。"""
    from clearlink import remote_client
    from clearlink.errors import ClearLinkError

    _configure_stdio_utf8()
    parser = _build_remote_parser()
    args = parser.parse_args(list(argv))
    try:
        client = _build_remote_client(args)
    except ClearLinkError as exc:
        code = getattr(exc, "code", "ERROR")
        message = getattr(exc, "message", str(exc))
        print(f"[ERROR] {code}: {message}", file=sys.stderr)
        return 1
    except Exception as exc:  # 兜底：错误信息不回显任何明文 Token
        print(f"[ERROR] 启动远程 MCP 代理失败：{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return remote_client.run_remote_mcp_stdio(client)


def main(argv: Optional[List[str]] = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if any(item in ("-h", "--help") for item in raw):
        # 统一输出本地模式 + 远程代理模式完整帮助，避免只打印本地参数造成误导
        _configure_stdio_utf8()
        sys.stdout.write(_build_help_text())
        sys.stdout.flush()
        return 0
    if _has_remote_intent(raw):
        return _run_remote(raw)
    # 未指定任何远程参数时，完全沿用原有本地 MCP stdio 入口行为
    from clearlink.mcp_server import main as local_mcp_main

    return local_mcp_main(raw)


if __name__ == "__main__":
    raise SystemExit(main())
