"""ClearLink 通知触达：申请提交后的安全、非阻塞通知（零第三方依赖）。

设计约束：
1. 通知内容只包含元数据（请求方、用途、资源标题等），严禁包含原文敏感值；
2. 默认不触发桌面通知（仅当显式开启或环境变量为 "1"/"true" 时）；
3. Webhook 仅接受 http/https，超时 2 秒，发送 JSON 元数据；
4. 所有外部触达失败均静默降级，绝不阻塞或导致审批申请失败。
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional

from . import dlp

_DESKTOP_TIMEOUT_HINT = 4000
_WEBHOOK_TIMEOUT_SECONDS = 2


def _redact_text(value: Any, max_len: int = 200) -> str:
    """转字符串并做 DLP 脱敏与长度截断，避免通知摘要夹带敏感值。"""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    text = text.strip()
    if not text:
        return ""
    try:
        redacted, _ = dlp.redact(text)
        text = redacted
    except Exception:
        # 脱敏失败时退化为截断原文（仍不包含资源正文）
        pass
    return text[:max_len]


def build_request_notification(request_detail: Dict[str, Any]) -> Dict[str, Any]:
    """根据审批请求详情构造不含原文敏感值的通知摘要。"""
    detail = request_detail if isinstance(request_detail, dict) else {}
    owner_id = str(detail.get("owner_id") or "").strip()
    request_id = str(detail.get("request_id") or "").strip()
    requester_id = str(detail.get("requester_id") or "").strip()
    purpose = _redact_text(detail.get("purpose"), 120)
    raw_items = detail.get("items")
    items = raw_items if isinstance(raw_items, list) else []
    item_count = len(items)
    titles = []
    for item in items[:3]:
        if not isinstance(item, dict):
            continue
        title = _redact_text(item.get("resource_title") or item.get("resource_id"), 60)
        if title:
            titles.append(title)

    title_text = f"ClearLink 待审批：{item_count} 项资源申请"
    parts = [f"{requester_id or '未知请求方'} 提交了 {item_count} 项资源访问申请"]
    if purpose:
        parts.append(f"用途：{purpose}")
    if titles:
        suffix = " 等" if item_count > len(titles) else ""
        parts.append("资源：" + "、".join(titles) + suffix)
    summary = "；".join(parts)[:500]
    return {
        "recipient_id": owner_id,
        "request_id": request_id,
        "kind": "approval_requested",
        "title": title_text,
        "summary": summary,
    }


def _desktop_allowed(desktop_enabled: Optional[bool]) -> bool:
    if desktop_enabled is None:
        raw = os.environ.get("CLEARLINK_NOTIFY_DESKTOP", "")
        return raw.strip().lower() in ("1", "true")
    return bool(desktop_enabled)


def _send_desktop(notification: Dict[str, Any]) -> bool:
    """Windows 下以非阻塞后台 PowerShell 弹出系统气泡通知；其他平台安全 no-op。"""
    if not sys.platform.startswith("win"):
        return False
    title = _redact_text(notification.get("title"), 120) or "ClearLink 通知"
    summary = _redact_text(notification.get("summary"), 400) or "您有新的 ClearLink 待审批事项"
    title_b64 = base64.b64encode(title.encode("utf-8")).decode("ascii")
    summary_b64 = base64.b64encode(summary.encode("utf-8")).decode("ascii")
    script = (
        "Add-Type -AssemblyName System.Windows.Forms;"
        "Add-Type -AssemblyName System.Drawing;"
        f"$title=[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{title_b64}'));"
        f"$text=[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{summary_b64}'));"
        "$n=New-Object System.Windows.Forms.NotifyIcon;"
        "$n.Icon=[System.Drawing.SystemIcons]::Information;"
        "$n.Visible=$true;"
        f"$n.ShowBalloonTip({_DESKTOP_TIMEOUT_HINT},$title,$text,[System.Windows.Forms.ToolTipIcon]::Info);"
        f"Start-Sleep -Milliseconds {_DESKTOP_TIMEOUT_HINT + 500};"
        "$n.Dispose();"
    )
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    subprocess.Popen(
        [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            script,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creation_flags,
    )
    return True


def _resolve_webhook_url(webhook_url: Optional[str]) -> str:
    raw = webhook_url if webhook_url is not None else os.environ.get("CLEARLINK_NOTIFY_WEBHOOK", "")
    if not isinstance(raw, str):
        return ""
    candidate = raw.strip()
    if not candidate:
        return ""
    try:
        parsed = urllib.parse.urlparse(candidate)
    except ValueError:
        return ""
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return ""
    return candidate


def _send_webhook(url: str, notification: Dict[str, Any]) -> Dict[str, Any]:
    """POST 仅含元数据的 JSON；任何异常都不外抛。"""
    meta = {
        "id": notification.get("id"),
        "recipient_id": notification.get("recipient_id"),
        "request_id": notification.get("request_id"),
        "kind": notification.get("kind") or "approval_requested",
        "title": _redact_text(notification.get("title"), 120),
        "summary": _redact_text(notification.get("summary"), 500),
        "created_at": notification.get("created_at"),
    }
    body = json.dumps(
        {"event": "clearlink.notification", "notification": meta},
        ensure_ascii=False,
    ).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "ClearLink-Notify/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=_WEBHOOK_TIMEOUT_SECONDS) as resp:
            code = getattr(resp, "status", None)
            if code is None:
                getcode = getattr(resp, "getcode", None)
                code = getcode() if callable(getcode) else None
            try:
                status_code = int(code) if code is not None else 0
            except (TypeError, ValueError):
                status_code = 0
            return {
                "delivered": 200 <= status_code < 300,
                "status": status_code or None,
            }
    except Exception as exc:  # noqa: BLE001 - 通知失败必须静默降级
        code = getattr(exc, "code", None)
        try:
            status_code = int(code) if code is not None else None
        except (TypeError, ValueError):
            status_code = None
        return {
            "delivered": False,
            "status": status_code,
            "error": type(exc).__name__,
        }


def dispatch_notification(
    notification: Dict[str, Any],
    *,
    desktop_enabled: Optional[bool] = None,
    webhook_url: Optional[str] = None,
) -> Dict[str, Any]:
    """分发通知（桌面气泡 / Webhook），返回仅含元数据的分发状态，绝不抛出异常。"""
    notif = notification if isinstance(notification, dict) else {}
    status: Dict[str, Any] = {
        "request_id": notif.get("request_id"),
        "recipient_id": notif.get("recipient_id"),
        "kind": notif.get("kind") or "approval_requested",
        "desktop": {"enabled": False, "attempted": False, "delivered": False},
        "webhook": {
            "enabled": False,
            "attempted": False,
            "delivered": False,
            "status": None,
        },
    }
    try:
        desktop = _desktop_allowed(desktop_enabled)
        status["desktop"]["enabled"] = desktop
        if desktop:
            status["desktop"]["attempted"] = True
            try:
                status["desktop"]["delivered"] = bool(_send_desktop(notif))
            except Exception as exc:  # noqa: BLE001
                status["desktop"]["delivered"] = False
                status["desktop"]["error"] = type(exc).__name__
    except Exception as exc:  # noqa: BLE001
        status["desktop"]["error"] = type(exc).__name__

    try:
        url = _resolve_webhook_url(webhook_url)
        if url:
            status["webhook"]["enabled"] = True
            status["webhook"]["attempted"] = True
            result = _send_webhook(url, notif)
            status["webhook"]["delivered"] = bool(result.get("delivered"))
            status["webhook"]["status"] = result.get("status")
            if result.get("error"):
                status["webhook"]["error"] = result["error"]
    except Exception as exc:  # noqa: BLE001
        status["webhook"]["enabled"] = True
        status["webhook"]["attempted"] = True
        status["webhook"]["delivered"] = False
        status["webhook"]["error"] = type(exc).__name__
    return status


__all__ = ["build_request_notification", "dispatch_notification"]
