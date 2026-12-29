"""ClearLink 本地 Web 审批台（零第三方依赖，标准库 http.server + SQLite）。

用途：数据机主在浏览器中查看黄色区（AMBER）批量申请、阅读 Wiki 摘要与 DLP 风险徽标，
通过本机只读预览抽屉核对正文与敏感点，逐项选择批准/拒绝、释放形态、一次性/锁版本选项，
在汇总确认后一次提交整批决定；同时提供访问策略自动过期、远程协作原生二维码邀请、
数据目录分区治理与 Wiki 发布、审计证据包导出和持久化会话令牌。

安全说明：
- 默认仅绑定 127.0.0.1；
- 所有动态文本均经 html.escape 转义，不信任任何请求参数；
- 页面列表不输出资源原文或敏感值；正文预览仅经机主令牌鉴权的只读接口返回（no-store），
  前端使用 textContent 安全渲染，审计仅记录元数据；
- 不依赖外部 CDN / JS / 字体，样式内联并支持深色模式。
"""

from __future__ import annotations

import argparse
import hmac
import html
import json
import os
import secrets
import stat
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit, urlunsplit

try:  # 作为包导入（测试 / python -m clearlink.web）
    from .config import get_db_path, resolve_home
    from .errors import ClearLinkError, ValidationError
    from .models import (
        AMBER_MODE_APPROVAL,
        AMBER_MODE_LABELS,
        AMBER_MODE_PASSTHROUGH,
        AMBER_MODES,
        DEFAULT_GRANT_TTL_SECONDS,
        GRANT_TTL_OPTIONS,
        MODE_LABELS,
        MODE_RANK,
        RED_MODE_COMPANY,
        RED_MODE_LABELS,
        RED_MODE_MANUAL,
        RED_MODE_PASSTHROUGH,
        RED_MODES,
        RELEASE_MODES,
        ROLE_ADMIN,
        ROLE_OWNER,
        ZONE_LABELS,
        parse_iso,
    )
    from .qrcode_svg import render_qr_svg
    from .remote_auth import JOIN_PENDING, RemoteAuthStore
    from .service import ClearLinkService
    from .store import Store
except ImportError:  # pragma: no cover - 支持直接运行 python src/clearlink/web.py
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from clearlink.config import get_db_path, resolve_home
    from clearlink.errors import ClearLinkError, ValidationError
    from clearlink.models import (
        AMBER_MODE_APPROVAL,
        AMBER_MODE_LABELS,
        AMBER_MODE_PASSTHROUGH,
        AMBER_MODES,
        DEFAULT_GRANT_TTL_SECONDS,
        GRANT_TTL_OPTIONS,
        MODE_LABELS,
        MODE_RANK,
        RED_MODE_COMPANY,
        RED_MODE_LABELS,
        RED_MODE_MANUAL,
        RED_MODE_PASSTHROUGH,
        RED_MODES,
        RELEASE_MODES,
        ROLE_ADMIN,
        ROLE_OWNER,
        ZONE_LABELS,
        parse_iso,
    )
    from clearlink.qrcode_svg import render_qr_svg
    from clearlink.remote_auth import JOIN_PENDING, RemoteAuthStore
    from clearlink.service import ClearLinkService
    from clearlink.store import Store

_MAX_FORM_BYTES = 1_000_000
_OWNER_ROLES = (ROLE_OWNER, ROLE_ADMIN)
_ZONE_SHORT = {
    "GREEN": "绿色区 GREEN",
    "AMBER": "黄色区 AMBER",
    "RED": "红色区 RED",
}
_STATUS_CSS = {
    "PENDING": "st-PENDING",
    "APPROVED": "st-APPROVED",
    "PARTIAL": "st-PARTIAL",
    "DENIED": "st-DENIED",
    "EXPIRED": "st-EXPIRED",
    "STALE": "st-STALE",
    "ACTIVE": "st-ACTIVE",
    "CLAIMED": "st-APPROVED",
    "REVOKED": "st-REVOKED",
    "USED": "st-USED",
}
# 状态中英双显，保持英文枚举值在前便于脚本与既有测试断言
_STATUS_TEXT = {
    "PENDING": "待审批",
    "APPROVED": "已批准",
    "PARTIAL": "部分批准",
    "DENIED": "已拒绝",
    "EXPIRED": "已过期",
    "STALE": "已失效",
    "ACTIVE": "有效",
    "CLAIMED": "已领取",
    "REVOKED": "已吊销",
    "USED": "已使用",
    "MUTED": "无状态",
}
_DLP_TYPE_LABELS = {
    "private_key": "私钥",
    "api_key": "API 密钥",
    "id_card": "身份证号",
    "bank_card": "银行卡号",
    "phone": "手机号",
    "ssn_us": "美国社保号",
    "email": "电子邮箱",
    "ipv4": "IP 地址",
    "person": "姓名",
    "location": "地点",
    "organization": "机构",
}
_POLICY_EXPIRY_OPTIONS = [
    ("3600", "1 小时"),
    ("14400", "4 小时"),
    ("86400", "24 小时"),
    ("0", "手动关闭"),
]
_SESSION_COOKIE_MAX_AGE = 2592000
_CLEARANCE_OPTIONS = [
    ("GREEN", "绿色区 GREEN（仅可读绿色区）"),
    ("AMBER", "黄色区 AMBER（默认，可读绿/黄区）"),
    ("RED", "红色区 RED（可读全部区域）"),
]

_CSS = """
*, *::before, *::after { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC",
    "Microsoft YaHei", "Noto Sans CJK SC", Arial, sans-serif;
  background: #f3f5fa;
  color: #1f2937;
  line-height: 1.55;
  font-size: 15px;
}
a { color: #4338ca; }
code, .mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
}
.topbar {
  background: linear-gradient(120deg, #0f172a 0%, #1e293b 70%, #312e81 100%);
  color: #f8fafc;
  padding: 14px 24px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  font-weight: 700;
  font-size: 18px;
  letter-spacing: 0.02em;
  color: #fff;
  text-decoration: none;
}
.brand-dot {
  width: 12px;
  height: 12px;
  border-radius: 50%;
  background: #34d399;
  box-shadow: 0 0 0 4px rgba(52, 211, 153, 0.18);
  display: inline-block;
}
.brand-sub { font-size: 12px; font-weight: 400; color: #cbd5e1; margin-left: 4px; }
.nav { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.nav a {
  color: #cbd5e1;
  text-decoration: none;
  padding: 6px 12px;
  border-radius: 8px;
  font-size: 14px;
}
.nav a:hover { background: rgba(255, 255, 255, 0.10); color: #fff; }
.nav a.active { background: rgba(255, 255, 255, 0.16); color: #fff; font-weight: 600; }
.who { color: #e2e8f0; font-size: 13px; margin-left: 8px; padding-left: 12px; border-left: 1px solid rgba(255,255,255,0.2); }
.who .role { color: #a5b4fc; }
.nav-badge {
  display: inline-block;
  min-width: 18px;
  padding: 1px 6px;
  margin-left: 4px;
  border-radius: 999px;
  background: #ef4444;
  color: #fff;
  font-size: 11px;
  font-weight: 700;
  text-align: center;
  line-height: 1.5;
}
.container { max-width: 1080px; margin: 0 auto; padding: 26px 20px 8px; }
.page-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
  margin-bottom: 16px;
}
.page-head h1 { margin: 0 0 4px 0; font-size: 24px; color: #0f172a; }
h2 { font-size: 18px; margin: 0; color: #0f172a; }
h3 { font-size: 15px; margin: 0 0 8px 0; color: #0f172a; }
.muted { color: #64748b; font-size: 13px; }
.card {
  background: #fff;
  border: 1px solid #e2e8f0;
  border-radius: 12px;
  padding: 20px;
  margin-bottom: 18px;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04), 0 8px 24px rgba(15, 23, 42, 0.04);
}
.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 10px;
}
.req-id {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12.5px;
  color: #475569;
  background: #f1f5f9;
  border: 1px solid #e2e8f0;
  padding: 2px 8px;
  border-radius: 6px;
}
.badge {
  display: inline-block;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
  border: 1px solid transparent;
  white-space: nowrap;
  vertical-align: middle;
}
.zone-GREEN { background: #e7f6ec; color: #166534; border-color: #b7e4c7; }
.zone-AMBER { background: #fff4d6; color: #92400e; border-color: #f6d58e; }
.zone-RED { background: #fde8e8; color: #991b1b; border-color: #f5b5b5; }
.zone-unknown { background: #f1f5f9; color: #475569; border-color: #cbd5e1; }
.st-PENDING { background: #e0f2fe; color: #075985; border-color: #bae6fd; }
.st-APPROVED { background: #dcfce7; color: #166534; border-color: #a7f3d0; }
.st-PARTIAL { background: #fef3c7; color: #92400e; border-color: #fcd34d; }
.st-DENIED { background: #fee2e2; color: #991b1b; border-color: #fca5a5; }
.st-EXPIRED { background: #e2e8f0; color: #475569; border-color: #cbd5e1; }
.st-STALE { background: #ffedd5; color: #9a3412; border-color: #fdba74; }
.st-MUTED { background: #f1f5f9; color: #475569; border-color: #cbd5e1; }
.st-ACTIVE { background: #dcfce7; color: #166534; border-color: #a7f3d0; }
.st-REVOKED { background: #fee2e2; color: #991b1b; border-color: #fca5a5; }
.st-USED { background: #e2e8f0; color: #475569; border-color: #cbd5e1; }
.pill {
  display: inline-block;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
  white-space: nowrap;
}
.pill-ok { background: #dcfce7; color: #166534; }
.pill-danger { background: #fee2e2; color: #991b1b; }
.pill-muted { background: #f1f5f9; color: #475569; }
.pill-info { background: #e0e7ff; color: #3730a3; }
.meta {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 8px 18px;
  margin: 10px 0;
  font-size: 14px;
}
.meta .k, .k {
  display: block;
  color: #64748b;
  font-size: 12px;
  font-weight: 600;
  letter-spacing: 0.03em;
}
.purpose-box {
  background: #f8fafc;
  border-left: 3px solid #6366f1;
  padding: 10px 14px;
  border-radius: 6px;
  margin: 12px 0;
  font-size: 14px;
}
.purpose, .question { white-space: pre-wrap; word-break: break-word; margin-top: 2px; color: #1e293b; }
.item {
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  padding: 14px;
  margin-top: 14px;
  background: #fcfdff;
  transition: background-color 0.18s ease, border-color 0.18s ease, box-shadow 0.18s ease, opacity 0.18s ease;
}
/* 未确认已阅条目偏暗提醒；勾选「确认已阅」后切为明亮高亮 */
.item[data-reviewed="false"] {
  background: #f1f5f9;
  border: 1px dashed #cbd5e1;
  opacity: 0.82;
}
.item[data-reviewed="false"] .item-title { color: #475569; }
.item[data-reviewed="true"] {
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-left: 4px solid #4f46e5;
  box-shadow: 0 6px 18px rgba(79, 70, 229, 0.12);
  opacity: 1;
}
.review-pill {
  display: inline-block;
  margin-left: 8px;
  padding: 1px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  background: #e2e8f0;
  color: #475569;
  vertical-align: middle;
}
.item[data-reviewed="true"] .review-pill { background: #dcfce7; color: #166534; }
.review-progress {
  margin: 10px 0 2px 0;
  padding: 7px 10px;
  border: 1px dashed #c7d2fe;
  border-radius: 7px;
  background: #eef2ff;
  color: #475569;
  font-size: 12.5px;
}
.review-progress strong { color: #3730a3; }
.mode-fixed {
  display: block;
  padding: 8px 10px;
  border: 1px solid #c7d2fe;
  border-radius: 7px;
  background: #eef2ff;
  color: #3730a3;
  font-size: 13px;
  font-weight: 600;
}
.notify-banner {
  background: #fff7ed;
  border: 1px solid #fed7aa;
  border-radius: 12px;
  padding: 14px 16px;
  margin-bottom: 16px;
  color: #7c2d12;
  font-size: 14px;
}
.notify-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  font-weight: 700;
}
.notify-list { list-style: none; padding: 0; margin: 8px 0; }
.notify-list li { padding: 5px 0; border-top: 1px dashed #fed7aa; }
.notify-list li:first-child { border-top: none; }
.notify-actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 6px; }
.inline-form { display: inline-block; margin: 0; }
.btn-row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
.tabs { display: flex; gap: 6px; flex-wrap: wrap; margin: 0 0 16px 0; }
.tabs a {
  padding: 6px 12px;
  border-radius: 999px;
  background: #fff;
  border: 1px solid #e2e8f0;
  color: #334155;
  text-decoration: none;
  font-size: 13px;
}
.tabs a:hover { border-color: #a5b4fc; color: #3730a3; }
.tabs a.active { background: #4f46e5; border-color: #4f46e5; color: #fff; font-weight: 600; }
[hidden] { display: none !important; }
.item-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 8px;
}
.item-title { font-weight: 700; color: #0f172a; font-size: 15px; }
.item-sub { color: #64748b; font-size: 12.5px; margin-left: 6px; }
.reason { font-size: 14px; color: #334155; margin-top: 8px; white-space: pre-wrap; word-break: break-word; }
.hash { font-size: 12px; color: #64748b; margin-top: 6px; word-break: break-all; }
.hash code { color: #475569; }
.wiki {
  background: #fffbeb;
  border: 1px solid #fde68a;
  border-radius: 8px;
  padding: 12px 14px;
  margin: 10px 0;
  font-size: 13.5px;
}
.wiki-missing { background: #f8fafc; border-color: #e2e8f0; color: #64748b; }
.wiki-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 6px; }
.wiki-head h4 {
  margin: 0;
  font-size: 12.5px;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  color: #92400e;
}
.wiki-abstract { margin: 0 0 8px 0; color: #451a03; white-space: pre-wrap; word-break: break-word; }
.wiki-row { display: flex; gap: 8px; align-items: flex-start; margin-top: 6px; }
.wiki-label { flex: 0 0 78px; color: #92400e; font-size: 12px; font-weight: 600; padding-top: 2px; }
.chips { display: flex; flex-wrap: wrap; gap: 6px; }
.chip {
  background: #fef3c7;
  color: #92400e;
  border-radius: 999px;
  padding: 2px 9px;
  font-size: 12px;
  border: 1px solid #fde68a;
}
.wiki-list { margin: 0; padding-left: 18px; color: #451a03; }
.wiki-list li { margin: 1px 0; }
.decision-row {
  display: grid;
  grid-template-columns: 170px 230px minmax(0, 1fr);
  gap: 10px;
  align-items: end;
  margin-top: 12px;
  padding: 12px;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  background: #f8fafc;
}
label { display: block; font-size: 12px; color: #475569; font-weight: 600; margin-bottom: 4px; }
input[type="text"], input[type="search"], select {
  width: 100%;
  padding: 8px 10px;
  border: 1px solid #cbd5e1;
  border-radius: 7px;
  font: inherit;
  font-size: 14px;
  background: #fff;
  color: #0f172a;
}
input[type="text"]:focus, input[type="search"]:focus, select:focus {
  outline: 2px solid #c7d2fe;
  border-color: #6366f1;
}
.actions {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
  margin-top: 14px;
}
.batch-note { flex: 1 1 320px; }
.btn {
  display: inline-block;
  background: #4f46e5;
  color: #fff;
  border: 1px solid #4f46e5;
  border-radius: 8px;
  padding: 9px 16px;
  font: inherit;
  font-weight: 600;
  font-size: 14px;
  cursor: pointer;
  text-decoration: none;
  white-space: nowrap;
}
.btn:hover { background: #4338ca; border-color: #4338ca; }
.btn-secondary { background: #fff; color: #334155; border-color: #cbd5e1; }
.btn-secondary:hover { background: #f8fafc; border-color: #94a3b8; }
.btn-danger { background: #dc2626; border-color: #dc2626; color: #fff; }
.btn-danger:hover { background: #b91c1c; border-color: #b91c1c; }
.btn-sm { padding: 4px 10px; font-size: 12px; }
.ttl-field { flex: 0 1 180px; }
.flash { display: none; }
.flash:target {
  display: block;
  background: #ecfdf5;
  border: 1px solid #a7f3d0;
  color: #065f46;
  padding: 10px 14px;
  border-radius: 8px;
  margin-bottom: 16px;
  font-size: 14px;
}
.tip-box {
  background: #eff6ff;
  border: 1px solid #bfdbfe;
  color: #1e3a8a;
  padding: 12px 14px;
  border-radius: 8px;
  margin-bottom: 16px;
  font-size: 14px;
}
.policy-option {
  display: flex;
  gap: 9px;
  align-items: flex-start;
  padding: 9px 12px;
  margin: 6px 0;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  background: #f8fafc;
  font-size: 14px;
  font-weight: 400;
  color: #1f2937;
  cursor: pointer;
}
.policy-option:hover { border-color: #a5b4fc; background: #eef2ff; }
.policy-option input[type="radio"] { margin-top: 4px; flex: 0 0 auto; }
.policy-option .policy-option-text { flex: 1 1 auto; }
.policy-option strong { font-size: 14px; color: #0f172a; }
.policy-section-title {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 16px 0 4px 0;
  font-size: 15px;
  color: #0f172a;
}
.policy-warning {
  background: #fff7ed;
  border: 1px solid #fed7aa;
  color: #9a3412;
  padding: 10px 14px;
  border-radius: 8px;
  margin: 10px 0 4px 0;
  font-size: 13px;
}
.pass-banner {
  background: #fef2f2;
  border: 1px solid #fecaca;
  border-left: 5px solid #dc2626;
  color: #7f1d1d;
  padding: 14px 16px;
  border-radius: 10px;
  margin-bottom: 16px;
  font-size: 14px;
}
.pass-banner strong { color: #991b1b; }
.pass-banner form { margin-top: 10px; }
.empty {
  text-align: center;
  color: #64748b;
  padding: 38px 20px;
  background: #fff;
  border: 1px dashed #cbd5e1;
  border-radius: 12px;
  font-size: 14px;
}
.table-wrap {
  overflow-x: auto;
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  background: #fff;
  margin-top: 12px;
}
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th {
  text-align: left;
  padding: 9px 10px;
  background: #f1f5f9;
  color: #334155;
  font-weight: 600;
  border-bottom: 1px solid #e2e8f0;
  white-space: nowrap;
}
td { padding: 9px 10px; border-bottom: 1px solid #eef2f7; vertical-align: top; }
tr:last-child td { border-bottom: none; }
.detail {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 11.5px;
  color: #475569;
  white-space: pre-wrap;
  word-break: break-all;
  max-width: 430px;
}
.chain-ok {
  background: #ecfdf5;
  border: 1px solid #a7f3d0;
  color: #065f46;
  padding: 12px 14px;
  border-radius: 8px;
  font-size: 14px;
  font-weight: 600;
  margin-bottom: 14px;
}
.chain-bad {
  background: #fef2f2;
  border: 1px solid #fecaca;
  color: #991b1b;
  padding: 12px 14px;
  border-radius: 8px;
  font-size: 14px;
  font-weight: 600;
  margin-bottom: 14px;
}
.search-form {
  display: flex;
  gap: 10px;
  align-items: flex-end;
  flex-wrap: wrap;
  background: #fff;
  border: 1px solid #e2e8f0;
  border-radius: 12px;
  padding: 14px;
  margin-bottom: 16px;
}
.search-form .grow { flex: 1 1 320px; }
.copy-field {
  width: 100%;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 13px;
  padding: 9px 10px;
  border: 1px solid #cbd5e1;
  border-radius: 7px;
  background: #f8fafc;
  color: #0f172a;
}
details.processed-joins { margin-top: 14px; }
details.processed-joins summary {
  cursor: pointer;
  font-weight: 600;
  color: #334155;
  padding: 6px 0;
}
.error-card { max-width: 680px; margin: 40px auto; border-left: 4px solid #dc2626; }
.error-code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 13px;
  color: #b91c1c;
  font-weight: 700;
  letter-spacing: 0.04em;
}
.error-card h1 { margin: 8px 0 10px 0; font-size: 22px; color: #0f172a; }
.error-msg { color: #334155; white-space: pre-wrap; word-break: break-word; font-size: 14px; }
.footer { text-align: center; color: #94a3b8; font-size: 12px; margin: 26px 0 34px; padding: 0 16px; }
@media (max-width: 760px) {
  .decision-row { grid-template-columns: 1fr; }
  .container { padding: 18px 12px 6px; }
  .card { padding: 16px; }
  .wiki-row { flex-direction: column; gap: 2px; }
  .wiki-label { flex: none; }
  .drawer-panel { width: 100%; max-width: none; }
}
/* ---------- T5-5：DLP 风险徽标、预览抽屉、汇总确认 Modal、防误触控件 ---------- */
.sr-only {
  position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
  overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
}
.poll-status {
  font-size: 12px; padding: 2px 8px; border-radius: 999px;
  background: rgba(255, 255, 255, 0.14); color: #fecaca;
}
.poll-status[hidden] { display: none !important; }
.nav-badge[hidden] { display: none !important; }
.dlp-badge { white-space: normal; line-height: 1.45; }
.dlp-ok { background: #dcfce7; color: #166534; border-color: #a7f3d0; }
.dlp-warn { background: #fff7ed; color: #9a3412; border-color: #fdba74; }
.dlp-high { background: #fee2e2; color: #991b1b; border-color: #fca5a5; font-weight: 700; }
.dlp-unknown { background: #f1f5f9; color: #475569; border-color: #cbd5e1; }
.high-risk-warn {
  margin-top: 8px; padding: 8px 10px; border-radius: 8px;
  background: #fef2f2; border: 1px solid #fca5a5; color: #991b1b;
  font-weight: 700; font-size: 13px;
}
.mode-hint { margin-top: 6px; font-size: 12px; color: #9a3412; }
.mode-hint.high { color: #b91c1c; font-weight: 600; }
.review-check {
  display: inline-flex; align-items: center; gap: 8px;
  min-height: 44px; padding: 8px 12px; margin: 0 0 8px 0;
  border: 1px solid #c7d2fe; border-radius: 8px; background: #eef2ff;
  color: #3730a3; font-size: 14px; font-weight: 600; cursor: pointer;
}
.review-check input[type="checkbox"] { width: 20px; height: 20px; flex: 0 0 auto; }
.review-check:focus-within { outline: 2px solid #6366f1; outline-offset: 2px; }
.review-options { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 8px; }
.review-options label {
  display: inline-flex; align-items: center; gap: 6px; min-height: 36px;
  margin: 0; padding: 6px 10px; border: 1px solid #e2e8f0; border-radius: 8px;
  background: #f8fafc; font-weight: 500; color: #334155; cursor: pointer;
}
.review-options input[type="checkbox"] { width: 18px; height: 18px; }
.batch-toolbar { margin: 10px 0 2px 0; }
.review-progress progress { width: 100%; height: 8px; margin-top: 6px; }
.badge-soft {
  display: inline-block; padding: 2px 8px; border-radius: 999px;
  font-size: 12px; border: 1px solid #cbd5e1; background: #f8fafc; color: #475569;
}
.drawer[hidden] { display: none !important; }
.drawer {
  position: fixed; inset: 0; z-index: 50;
  display: flex; justify-content: flex-end; background: rgba(15, 23, 42, 0.45);
}
.drawer-panel {
  width: min(620px, 100%); height: 100%; overflow: auto;
  background: #fff; color: #0f172a; border-left: 1px solid #cbd5e1;
  box-shadow: -12px 0 32px rgba(15, 23, 42, 0.25); padding: 18px;
}
.drawer-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
.drawer-meta { color: #64748b; font-size: 13px; margin: 8px 0 12px 0; }
.drawer-content {
  white-space: pre-wrap; word-break: break-word; font-size: 14px;
  background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px;
  padding: 14px; margin: 0; font-family: inherit;
}
.drawer-content mark.dlp-hit { background: #fecaca; color: #7f1d1d; padding: 1px 2px; border-radius: 3px; }
.modal-backdrop {
  position: fixed; inset: 0; z-index: 60; background: rgba(15, 23, 42, 0.55);
  display: flex; align-items: center; justify-content: center; padding: 16px;
}
.modal-backdrop[hidden] { display: none !important; }
.modal {
  width: min(560px, 100%); max-height: 88vh; overflow: auto;
  background: #fff; color: #0f172a; border-radius: 14px; padding: 20px;
  border: 1px solid #e2e8f0; box-shadow: 0 24px 60px rgba(15, 23, 42, 0.35);
}
.modal h2 { margin: 0 0 10px 0; font-size: 18px; }
.modal-summary { white-space: pre-wrap; line-height: 1.7; font-size: 14px; color: #1e293b; }
.modal-error { margin-top: 10px; color: #b91c1c; font-weight: 600; font-size: 13px; }
.policy-group {
  border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px 14px; margin: 12px 0;
  background: #fcfdff;
}
.policy-group h3 { margin: 0 0 6px 0; }
.policy-option-danger {
  border: 2px solid #dc2626 !important; background: #fef2f2 !important;
  color: #7f1d1d !important; box-shadow: 0 0 0 3px rgba(220, 38, 38, 0.10);
}
.policy-option-danger strong { color: #991b1b !important; }
.pass-banner .countdown { display: block; margin-top: 6px; font-weight: 700; }
.policy-danger-box {
  border: 2px solid #dc2626; border-radius: 10px; padding: 10px 12px;
  background: #fef2f2; margin: 10px 0;
}
.policy-danger-box h3 { color: #991b1b; margin: 0 0 6px 0; }
.warning-box {
  background: #fffbeb; border: 1px solid #fbbf24; color: #92400e;
  padding: 12px 14px; border-radius: 8px; margin: 12px 0; font-size: 14px;
}
.qr-box {
  margin: 14px 0; padding: 12px; background: #fff; border: 1px solid #e2e8f0;
  border-radius: 12px; width: fit-content; max-width: 100%;
}
.qr-box svg { display: block; max-width: 100%; height: auto; width: 240px; }
.invite-script {
  width: 100%; min-height: 150px; resize: vertical; font: inherit; font-size: 13px;
  padding: 9px 10px; border: 1px solid #cbd5e1; border-radius: 7px; background: #f8fafc;
}
textarea {
  width: 100%; padding: 8px 10px; border: 1px solid #cbd5e1; border-radius: 7px;
  font: inherit; font-size: 13.5px; background: #fff; color: #0f172a;
}
.ack-check {
  display: inline-flex; align-items: center; gap: 8px; min-height: 44px;
  padding: 8px 12px; margin: 12px 0; border: 1px solid #fbbf24; border-radius: 8px;
  background: #fffbeb; color: #92400e; font-weight: 600; cursor: pointer;
}
.ack-check input[type="checkbox"] { width: 20px; height: 20px; }
.catalog-ops { display: grid; gap: 10px; margin-top: 12px; }
.zone-form { display: flex; flex-wrap: wrap; gap: 8px; align-items: flex-end; padding: 10px; border: 1px solid #e2e8f0; border-radius: 8px; background: #f8fafc; }
.zone-form > div { flex: 1 1 160px; }
.zone-warn { flex: 1 1 100%; color: #b91c1c; font-weight: 700; font-size: 13px; background: #fef2f2; border: 1px solid #fca5a5; border-radius: 6px; padding: 8px 10px; }
.wiki-editor { margin-top: 10px; border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 12px; background: #fcfdff; }
.wiki-editor summary { cursor: pointer; font-weight: 600; color: #3730a3; }
.wiki-form { margin-top: 10px; display: grid; gap: 8px; }
.pagination { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin: 14px 0; font-size: 13px; }
.pagination a { padding: 4px 10px; border: 1px solid #cbd5e1; border-radius: 999px; background: #fff; text-decoration: none; }
.pagination .current { color: #334155; font-weight: 600; }
.unlock-form { max-width: 640px; margin: 32px auto; }
.unlock-form .btn { margin-top: 10px; }
.inline-note { color: #64748b; font-size: 12px; }
.confirm-msg-note { color: #92400e; font-size: 12px; margin-top: 6px; }
@media (prefers-color-scheme: dark) {
  body { background: #0b1220; color: #e2e8f0; }
  .topbar { background: linear-gradient(120deg, #020617 0%, #0f172a 70%, #1e1b4b 100%); }
  a { color: #a5b4fc; }
  .card, .empty, .table-wrap, .search-form, .item[data-reviewed="true"], .drawer-panel, .modal, .policy-group {
    background: #111827; color: #e2e8f0; border-color: #334155;
  }
  .item, .decision-row, .policy-option, .zone-form, .wiki-editor, .review-options label {
    background: #0f172a; border-color: #334155; color: #e2e8f0;
  }
  .item[data-reviewed="false"] { background: #0b1220; border-color: #334155; }
  .page-head h1, h2, h3, .item-title, .error-card h1 { color: #f1f5f9; }
  .muted, .k, .item-sub, .label, label, .footer, .drawer-meta, .inline-note { color: #94a3b8; }
  .purpose, .question, .reason, .wiki-abstract, .modal-summary, .error-msg { color: #e2e8f0; }
  input[type="text"], input[type="search"], select, textarea, .copy-field, .invite-script, .drawer-content {
    background: #0b1220; color: #e2e8f0; border-color: #475569;
  }
  th { background: #1e293b; color: #e2e8f0; border-bottom-color: #334155; }
  td { border-bottom-color: #1f2937; }
  .req-id, .detail, .hash code { color: #cbd5e1; }
  .req-id, .detail, .pill-muted, .badge-soft { background: #1e293b; border-color: #334155; }
  .wiki { background: #1c1917; border-color: #78350f; }
  .wiki-abstract, .wiki-list { color: #fde68a; }
  .tip-box { background: #172554; border-color: #1d4ed8; color: #dbeafe; }
  .notify-banner { background: #1c1917; border-color: #9a3412; color: #fed7aa; }
  .pass-banner { background: #1f1315; border-color: #7f1d1d; color: #fecaca; }
  .policy-option-danger { background: #3b1219 !important; color: #fecaca !important; }
  .warning-box, .ack-check, .confirm-msg-note { background: #27200a; border-color: #b45309; color: #fde68a; }
  .review-progress, .mode-fixed { background: #1e1b4b; border-color: #3730a3; color: #c7d2fe; }
  .review-check { background: #1e1b4b; border-color: #4f46e5; color: #c7d2fe; }
  .zone-warn, .high-risk-warn { background: #3b1219; border-color: #b91c1c; color: #fecaca; }
  .btn-secondary { background: #1e293b; color: #e2e8f0; border-color: #475569; }
  .drawer-content { background: #0b1220; }
  .qr-box { background: #fff; }
  .chain-ok { background: #052e16; border-color: #166534; color: #bbf7d0; }
  .chain-bad { background: #3b1219; border-color: #7f1d1d; color: #fecaca; }
}
"""


_REVIEW_SCRIPT = r"""
(function () {
  // 显式「确认已阅」复选框 + 已阅计数进度条（替换纯 hover 追踪）
  function updateCard(card) {
    var checks = card.querySelectorAll("[data-review-check]");
    var done = 0;
    for (var i = 0; i < checks.length; i++) {
      if (checks[i].checked) { done += 1; }
    }
    var counter = card.querySelector("[data-reviewed-count]");
    if (counter) { counter.textContent = String(done); }
    var bar = card.querySelector("[data-review-bar]");
    if (bar) { bar.value = done; }
  }
  var reviewChecks = document.querySelectorAll("[data-review-check]");
  for (var i = 0; i < reviewChecks.length; i++) {
    reviewChecks[i].addEventListener("change", function () {
      var item = this.closest ? this.closest("[data-item-card]") : null;
      if (item) {
        item.setAttribute("data-reviewed", this.checked ? "true" : "false");
        var pill = item.querySelector("[data-review-pill]");
        if (pill) { pill.textContent = this.checked ? "已确认已阅 ✓" : "未确认已阅"; }
        var card = item.closest ? item.closest(".card") : null;
        if (card) { updateCard(card); }
      }
    });
  }

  // 「全部批准 / 全部拒绝」批量填充工具栏
  var fillButtons = document.querySelectorAll("[data-batch-fill]");
  for (var b = 0; b < fillButtons.length; b++) {
    fillButtons[b].addEventListener("click", function () {
      var value = this.getAttribute("data-batch-fill") || "";
      var card = this.closest ? this.closest(".card") : document;
      var selects = card.querySelectorAll("select[data-decision-select]");
      for (var k = 0; k < selects.length; k++) { selects[k].value = value; }
    });
  }

  // 提交前汇总确认 Modal：显示批准/拒绝/原文/脱敏/未确认已阅/有效期
  var modal = document.getElementById("confirm-modal");
  var summaryEl = modal ? modal.querySelector("[data-confirm-summary]") : null;
  var errorEl = modal ? modal.querySelector("[data-confirm-error]") : null;
  var okBtn = modal ? modal.querySelector("[data-confirm-ok]") : null;
  var cancelBtn = modal ? modal.querySelector("[data-confirm-cancel]") : null;
  var pendingForm = null;

  function hideModal() {
    if (!modal) { return; }
    modal.setAttribute("hidden", "hidden");
    pendingForm = null;
  }
  function appendLine(container, text) {
    var div = document.createElement("div");
    div.textContent = text;
    container.appendChild(div);
  }
  function openConfirm(form) {
    if (!modal || !summaryEl) { form.submit(); return; }
    pendingForm = form;
    var approved = 0, denied = 0, missing = 0;
    var original = 0, redacted = 0, excerpt = 0, summary = 0;
    var unreviewed = 0, checked = 0, oneTime = 0, pinned = 0;
    var items = form.querySelectorAll("[data-item-card]");
    for (var i = 0; i < items.length; i++) {
      var item = items[i];
      var dec = item.querySelector("select[data-decision-select]");
      var value = dec ? dec.value : "";
      if (value === "approve") {
        approved += 1;
        var modeSel = item.querySelector("select[data-mode-select]");
        var mode = modeSel ? modeSel.value : "original";
        if (mode === "redacted") { redacted += 1; }
        else if (mode === "excerpt") { excerpt += 1; }
        else if (mode === "summary") { summary += 1; }
        else { original += 1; }
      } else if (value === "deny") {
        denied += 1;
      } else {
        missing += 1;
      }
      var review = item.querySelector("[data-review-check]");
      if (review && review.checked) { checked += 1; } else { unreviewed += 1; }
      var one = item.querySelector('input[type="checkbox"][data-one-time]');
      if (one && one.checked) { oneTime += 1; }
      var pin = item.querySelector('input[type="checkbox"][data-pin-hash]');
      if (pin && pin.checked) { pinned += 1; }
    }
    var reqInput = form.querySelector('input[name="request_id"]');
    var reqId = reqInput ? reqInput.value : "";
    var ttlSel = form.querySelector('select[name="grant_ttl_seconds"]');
    var ttlLabel = (ttlSel && ttlSel.options && ttlSel.selectedIndex >= 0)
      ? ttlSel.options[ttlSel.selectedIndex].textContent : "";
    while (summaryEl.firstChild) { summaryEl.removeChild(summaryEl.firstChild); }
    appendLine(summaryEl, "审批批次：" + reqId);
    appendLine(summaryEl, "批准 " + approved + " 项（原文 " + original + " 项 / 脱敏 " + redacted + " 项" +
      (excerpt ? " / 摘录 " + excerpt + " 项" : "") +
      (summary ? " / 摘要 " + summary + " 项" : "") + "）");
    appendLine(summaryEl, "拒绝 " + denied + " 项");
    if (unreviewed > 0) {
      appendLine(summaryEl, "提醒：有 " + unreviewed + " 项未勾选已阅（未勾选「确认已阅」；已勾选 " + checked + " / " + items.length + " 项），建议返回逐项预览正文与敏感点。");
    } else {
      appendLine(summaryEl, "已确认已阅 " + checked + " / " + items.length + " 项。");
    }
    appendLine(summaryEl, "授权有效期：" + ttlLabel);
    if (oneTime || pinned) {
      appendLine(summaryEl, "附加限制：仅本次有效 " + oneTime + " 项；锁定审批时版本 " + pinned + " 项。");
    }
    var errText = missing > 0 ? "还有 " + missing + " 项未选择决定（— 请选择 —），请先选择批准或拒绝。" : "";
    if (errorEl) {
      errorEl.textContent = errText;
      if (errText) { errorEl.removeAttribute("hidden"); } else { errorEl.setAttribute("hidden", "hidden"); }
    }
    if (okBtn) { okBtn.disabled = missing > 0; }
    modal.removeAttribute("hidden");
  }
  if (modal) {
    var decideForms = document.querySelectorAll('form[action="/decide"]');
    for (var f = 0; f < decideForms.length; f++) {
      decideForms[f].addEventListener("submit", function (ev) {
        ev.preventDefault();
        openConfirm(this);
      });
    }
    if (cancelBtn) { cancelBtn.addEventListener("click", hideModal); }
    if (okBtn) {
      okBtn.addEventListener("click", function () {
        if (!pendingForm || okBtn.disabled) { return; }
        var formToSend = pendingForm;
        hideModal();
        formToSend.submit();
      });
    }
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && modal && !modal.hasAttribute("hidden")) { hideModal(); }
    });
  }
})();
"""

_PREVIEW_SCRIPT = r"""
(function () {
  // 机主本机预览抽屉：所有正文与高亮位置仅通过 textContent 与 createElement 安全渲染
  var drawer = document.getElementById("preview-drawer");
  if (!drawer) { return; }
  var titleEl = drawer.querySelector("#preview-title");
  var metaEl = drawer.querySelector("#preview-meta");
  var contentEl = drawer.querySelector("#preview-content");

  function closeDrawer() {
    drawer.setAttribute("hidden", "hidden");
  }
  function setMeta(data) {
    if (!metaEl) { return; }
    var parts = [
      "分区 " + String(data.zone || "-"),
      "返回 " + String(data.returned_chars || 0) + "/" + String(data.total_chars || 0) + " 字符",
      data.truncated ? "已截断" : "完整正文",
      "高敏：" + (data.high_risk ? "是（请重点审阅）" : "否")
    ];
    metaEl.textContent = parts.join(" · ");
  }
  function renderContent(data) {
    if (!contentEl) { return; }
    while (contentEl.firstChild) { contentEl.removeChild(contentEl.firstChild); }
    var text = String(data.content || "");
    var rawHighlights = Array.isArray(data.highlights) ? data.highlights.slice() : [];
    rawHighlights.sort(function (a, b) { return Number(a.start || 0) - Number(b.start || 0); });
    var cursor = 0;
    for (var i = 0; i < rawHighlights.length; i++) {
      var h = rawHighlights[i] || {};
      var start = Number(h.start);
      var end = Number(h.end);
      if (!isFinite(start) || !isFinite(end)) { continue; }
      start = Math.max(0, Math.floor(start));
      end = Math.min(text.length, Math.floor(end));
      if (start < cursor || end <= start) { continue; }
      if (start > cursor) {
        contentEl.appendChild(document.createTextNode(text.slice(cursor, start)));
      }
      var mark = document.createElement("mark");
      mark.className = "dlp-hit";
      mark.textContent = text.slice(start, end);
      if (h.type) { mark.title = "敏感类型：" + String(h.type); }
      contentEl.appendChild(mark);
      cursor = end;
    }
    if (cursor < text.length) {
      contentEl.appendChild(document.createTextNode(text.slice(cursor)));
    }
    if (!text) {
      contentEl.appendChild(document.createTextNode("（正文为空）"));
    }
  }
  function openDrawer(resourceId) {
    if (titleEl) { titleEl.textContent = "正在加载预览…"; }
    if (metaEl) { metaEl.textContent = ""; }
    if (contentEl) {
      while (contentEl.firstChild) { contentEl.removeChild(contentEl.firstChild); }
      contentEl.appendChild(document.createTextNode("正在读取本机正文预览…"));
    }
    drawer.removeAttribute("hidden");
    fetch("/api/preview/" + encodeURIComponent(resourceId), {
      credentials: "same-origin",
      headers: { "Accept": "application/json" }
    })
      .then(function (resp) {
        if (!resp.ok) { throw new Error("HTTP " + resp.status); }
        return resp.json();
      })
      .then(function (data) {
        if (titleEl) { titleEl.textContent = String(data.title || data.resource_id || "正文预览"); }
        setMeta(data);
        renderContent(data);
      })
      .catch(function (err) {
        if (titleEl) { titleEl.textContent = "预览加载失败"; }
        if (contentEl) {
          while (contentEl.firstChild) { contentEl.removeChild(contentEl.firstChild); }
          contentEl.appendChild(document.createTextNode("无法读取正文预览（" + String(err && err.message ? err.message : "请求失败") + "）。请刷新页面或重新解锁后再试。"));
        }
      });
  }
  var buttons = document.querySelectorAll("[data-preview-btn]");
  for (var i = 0; i < buttons.length; i++) {
    buttons[i].addEventListener("click", function () {
      openDrawer(this.getAttribute("data-preview-id") || "");
    });
  }
  var closers = drawer.querySelectorAll("[data-drawer-close]");
  for (var c = 0; c < closers.length; c++) {
    closers[c].addEventListener("click", closeDrawer);
  }
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape" && !drawer.hasAttribute("hidden")) { closeDrawer(); }
  });
})();
"""

_NOTIFY_SCRIPT = r"""
(function () {
  var badge = document.getElementById("nav-pending-badge");
  var banner = document.getElementById("notify-banner");
  var listEl = document.getElementById("notify-list");
  var countEl = document.getElementById("notify-unread-count");
  var enableBtn = document.getElementById("enable-desktop-notify");
  var pollStatus = document.getElementById("poll-status");
  var baseTitle = document.title.replace(/^\[\d+ 待审批\]\s*/, "");
  var lastSeen = null;
  var lastUnread = null;
  var failCount = 0;

  function ensureBadge(id, link) {
    var el = document.getElementById(id);
    if (!el && link) {
      el = document.createElement("span");
      el.id = id;
      el.className = "nav-badge";
      link.appendChild(el);
      link.appendChild(document.createTextNode(" "));
    }
    return el;
  }
  function setPollStatus(text) {
    if (!pollStatus) { return; }
    if (text) {
      pollStatus.textContent = text;
      pollStatus.removeAttribute("hidden");
    } else {
      pollStatus.textContent = "";
      pollStatus.setAttribute("hidden", "hidden");
    }
  }
  function updateRemoteBadge(count) {
    var link = document.querySelector('.nav a[href="/remote"]');
    var remoteBadge = document.getElementById("nav-remote-badge");
    var value = Math.max(0, Number(count || 0));
    if (value > 0) {
      remoteBadge = ensureBadge("nav-remote-badge", link);
      if (remoteBadge) {
        remoteBadge.textContent = String(value);
        remoteBadge.removeAttribute("hidden");
      }
    } else if (remoteBadge) {
      remoteBadge.setAttribute("hidden", "hidden");
    }
  }

  function buildNote(n) {
    var li = document.createElement("li");
    var strong = document.createElement("strong");
    strong.textContent = String((n && n.title) || "新申请");
    li.appendChild(strong);
    if (n && n.summary) {
      var span = document.createElement("span");
      span.className = "muted";
      span.textContent = " " + String(n.summary);
      li.appendChild(span);
    }
    if (n && n.request_id) {
      var a = document.createElement("a");
      a.href = "#req-" + encodeURIComponent(String(n.request_id));
      a.textContent = " 查看申请";
      li.appendChild(a);
    }
    return li;
  }

  function render(data) {
    var pending = Number(data.pending_count || 0);
    if (badge) { badge.textContent = String(pending); }
    else if (pending > 0) {
      badge = ensureBadge("nav-pending-badge", document.querySelector('.nav a[href="/"]'));
      if (badge) { badge.textContent = String(pending); }
    }
    updateRemoteBadge(Number(data.pending_join_count || 0));
    document.title = pending > 0 ? "[" + pending + " 待审批] " + baseTitle : baseTitle;
    var notes = Array.isArray(data.notifications) ? data.notifications : [];
    var unread = Number(data.unread_count || 0);
    if (countEl) { countEl.textContent = String(unread); }
    if (banner) {
      if (notes.length > 0 || unread > 0) { banner.removeAttribute("hidden"); }
      else { banner.setAttribute("hidden", "hidden"); }
    }
    if (listEl) {
      while (listEl.firstChild) { listEl.removeChild(listEl.firstChild); }
      if (!notes.length) {
        var empty = document.createElement("li");
        empty.className = "muted";
        empty.textContent = "暂无未读通知";
        listEl.appendChild(empty);
      } else {
        for (var i = 0; i < notes.length; i++) { listEl.appendChild(buildNote(notes[i])); }
      }
    }
  }

  function notifyDesktop(notes) {
    if (!("Notification" in window) || Notification.permission !== "granted") { return; }
    for (var i = 0; i < notes.length; i++) {
      var n = notes[i] || {};
      try {
        new Notification(String(n.title || "ClearLink 待审批"), {
          body: String(n.summary || "您有新的待审批申请")
        });
      } catch (e) { /* 桌面通知失败时静默降级 */ }
    }
  }

  function poll() {
    fetch("/api/notifications", { credentials: "same-origin", headers: { "Accept": "application/json" } })
      .then(function (resp) {
        if (!resp.ok) { throw new Error("bad status"); }
        return resp.json();
      })
      .then(function (data) {
        failCount = 0;
        setPollStatus("");
        var unread = Number(data.unread_count || 0);
        var latest = data.latest_request_id ? String(data.latest_request_id) : "";
        var first = lastSeen === null;
        var prevUnread = lastUnread === null ? unread : lastUnread;
        var isNew = !first && ((latest && latest !== lastSeen) || unread > prevUnread);
        lastSeen = latest;
        lastUnread = unread;
        render(data);
        if (isNew && unread > 0) {
          var notes = Array.isArray(data.notifications) ? data.notifications : [];
          notifyDesktop(notes.slice(0, 3));
        }
      })
      .catch(function () {
        failCount += 1;
        if (failCount >= 3) {
          setPollStatus("连接已断开，请刷新");
        }
      });
  }

  if (enableBtn) {
    enableBtn.addEventListener("click", function () {
      if (!("Notification" in window)) {
        enableBtn.textContent = "当前浏览器不支持桌面通知";
        return;
      }
      if (Notification.permission === "granted") {
        enableBtn.textContent = "桌面通知已开启";
        return;
      }
      if (Notification.permission === "denied") {
        enableBtn.textContent = "浏览器已拒绝桌面通知";
        return;
      }
      try {
        var p = Notification.requestPermission(function (result) {
          enableBtn.textContent = result === "granted" ? "桌面通知已开启" : "桌面通知未授权";
        });
        if (p && typeof p.then === "function") {
          p.then(function (result) {
            enableBtn.textContent = result === "granted" ? "桌面通知已开启" : "桌面通知未授权";
          });
        }
      } catch (e) {
        enableBtn.textContent = "无法开启桌面通知";
      }
    });
  }

  poll();
  setInterval(poll, 5000);
})();
"""

_CONFIRM_SCRIPT = r"""
(function () {
  // 通用二次确认：带 data-confirm-message 的表单或提交按钮在提交前弹出确认
  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    if (!form || !form.getAttribute) { return; }
    var submitter = ev.submitter || null;
    var msg = (submitter && submitter.getAttribute && submitter.getAttribute("data-confirm-message")) ||
      form.getAttribute("data-confirm-message") || "";
    if (!msg) { return; }
    if (!window.confirm(msg)) {
      ev.preventDefault();
      ev.stopPropagation();
    }
  }, true);
})();
"""

_COUNTDOWN_SCRIPT = r"""
(function () {
  // 通行模式到期倒计时（仅展示层提示，实际权限仍由服务端按时间校验）
  var nodes = document.querySelectorAll("[data-countdown-to]");
  if (!nodes.length) { return; }
  function tick() {
    var now = Date.now();
    for (var i = 0; i < nodes.length; i++) {
      var node = nodes[i];
      var iso = node.getAttribute("data-countdown-to") || "";
      var target = Date.parse(iso);
      if (!isFinite(target)) { continue; }
      var remain = Math.max(0, Math.floor((target - now) / 1000));
      if (remain <= 0) {
        node.textContent = "已到期（自动恢复审批）";
        continue;
      }
      var h = Math.floor(remain / 3600);
      var m = Math.floor((remain % 3600) / 60);
      var s = remain % 60;
      node.textContent = "自动恢复审批剩余：" + (h > 0 ? h + " 小时 " : "") + m + " 分 " + s + " 秒";
    }
  }
  tick();
  setInterval(tick, 1000);
})();
"""

_INVITE_GUARD_SCRIPT = r"""
(function () {
  // 一次性明文凭证页：离开前提醒并支持「我已复制保存」确认
  var ack = document.querySelector("[data-invite-ack]");
  window.addEventListener("beforeunload", function (ev) {
    if (ack && ack.checked) { return; }
    ev.preventDefault();
    ev.returnValue = "";
    return "";
  });
})();
"""

_CATALOG_SCRIPT = r"""
(function () {
  // 目录治理：高敏资源移动到 GREEN 公开区前强制二次确认
  var forms = document.querySelectorAll("[data-catalog-zone-form]");
  for (var i = 0; i < forms.length; i++) {
    forms[i].addEventListener("submit", function (ev) {
      var form = this;
      var highRisk = form.getAttribute("data-high-risk") === "1";
      var select = form.querySelector('select[name="zone"]');
      var target = select ? select.value : "";
      if (highRisk && target === "GREEN") {
        var title = form.getAttribute("data-resource-title") || "";
        if (!window.confirm("高危确认：资源「" + title + "」命中高敏敏感信息，改为 GREEN 后将公开可读。确定仍要公开并撤销已有授权吗？")) {
          ev.preventDefault();
          ev.stopPropagation();
        }
      }
    });
  }
})();
"""

_GRANTS_SCRIPT = r"""
(function () {
  // 授权表全选复选框：仅勾选可吊销（未 disabled）的有效授权
  var all = document.getElementById("grants-select-all");
  if (!all) { return; }
  all.addEventListener("change", function () {
    var boxes = document.querySelectorAll('input[name="grant_id"][form="grants-bulk-form"]');
    for (var i = 0; i < boxes.length; i++) {
      if (!boxes[i].disabled) { boxes[i].checked = all.checked; }
    }
  });
})();
"""

_COPY_SCRIPT = r"""
(function () {
  var buttons = document.querySelectorAll("[data-copy-target]");
  for (var i = 0; i < buttons.length; i++) {
    (function (btn) {
      btn.addEventListener("click", function () {
        var target = document.getElementById(btn.getAttribute("data-copy-target") || "");
        if (!target) { return; }
        var text = target.value !== undefined ? target.value : (target.textContent || "");
        function done() {
          var old = btn.textContent;
          btn.textContent = "已复制 ✓";
          setTimeout(function () { btn.textContent = old; }, 1600);
        }
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done, function () {});
        } else if (target.select) {
          target.select();
          try { document.execCommand("copy"); done(); } catch (e) { /* 复制失败时保持原文可手动选择 */ }
        }
      });
    })(buttons[i]);
  }
})();
"""


# ---------------------------------------------------------------- 通用工具


def esc(value: Any) -> str:
    """HTML 转义（文本与属性通用）。"""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _first(params: Dict[str, List[str]], key: str, default: str = "") -> str:
    values = params.get(key)
    if not values:
        return default
    return values[0]


def _zone_badge(zone: Optional[str], *, short: bool = True) -> str:
    key = (zone or "").strip().upper()
    css = f"zone-{key}" if key in _ZONE_SHORT else "zone-unknown"
    label = _ZONE_SHORT.get(key, key or "未知分区")
    title = ZONE_LABELS.get(key, "")
    title_attr = f' title="{esc(title)}"' if title else ""
    text = label if short else (ZONE_LABELS.get(key) or label)
    return f'<span class="badge {css}"{title_attr}>{esc(text)}</span>'


def _status_badge(status: Optional[str]) -> str:
    key = (status or "").strip().upper()
    css = _STATUS_CSS.get(key, "st-MUTED")
    label = _STATUS_TEXT.get(key, "")
    text = f"{key} · {label}" if label else (key or "UNKNOWN")
    return f'<span class="badge {css}">{esc(text)}</span>'


def _dlp_counts_text(counts: Any) -> str:
    """把 DLP 命中类型计数格式化为可读中文标签（不含任何原始敏感值）。"""
    if not isinstance(counts, dict):
        return ""
    ordered = sorted(
        ((str(k), int(v)) for k, v in counts.items() if int(v or 0) > 0),
        key=lambda kv: (-kv[1], kv[0]),
    )
    parts: List[str] = []
    for kind, count in ordered:
        label = _DLP_TYPE_LABELS.get(kind, kind)
        parts.append(f"{label} {kind}×{count}")
    return "、".join(parts)


def _render_dlp_badge(summary: Optional[Dict[str, Any]]) -> str:
    """DLP 风险徽标：展示命中总数与类型计数，高敏命中使用红色警示。"""
    if not isinstance(summary, dict):
        return (
            '<span class="badge dlp-badge dlp-unknown" data-dlp-badge="unknown">'
            "DLP 预检：无结果</span>"
        )
    total = int(summary.get("total_hits") or 0)
    high = bool(summary.get("high_risk"))
    if total <= 0:
        return (
            '<span class="badge dlp-badge dlp-ok" data-dlp-badge="clean" '
            'data-high-risk="0">DLP 预检：未命中敏感信息</span>'
        )
    counts_text = _dlp_counts_text(summary.get("counts"))
    if high:
        cls = "dlp-high"
        prefix = "高敏警示："
    else:
        cls = "dlp-warn"
        prefix = ""
    return (
        f'<span class="badge dlp-badge {cls}" data-dlp-badge="hit" '
        f'data-high-risk="{1 if high else 0}">'
        f"{esc(prefix)}命中 {total} 处敏感信息（{esc(counts_text)}）</span>"
    )


def _is_valid_public_url(url: Optional[str]) -> bool:
    """严格判断对外网关地址是否为干净的 http(s) 基址。

    仅允许 http/https + 合法非空 hostname + 合法端口；拒绝 userinfo（用户名/密码）、
    非空 query/fragment、C0/C1 控制字符、DEL、空白及 HTML 注入字符。
    """
    if not isinstance(url, str):
        return False
    raw = url.strip()
    if not raw:
        return False
    for ch in raw:
        code = ord(ch)
        if ch.isspace():
            return False
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            return False
    if any(ch in raw for ch in ("<", ">", '"', "'", "\\", "`")):
        return False
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if not parsed.hostname:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.query or parsed.fragment:
        return False
    try:
        _port = parsed.port
    except ValueError:
        return False
    return True


def _normalize_public_url(url: Optional[str]) -> Optional[str]:
    """严格校验并规范化 public_url；空值返回 None，非法值抛 ValidationError。

    仅保留干净的 ``scheme://netloc/path``（去掉末尾 ``/`` 并丢弃空 query/fragment）。
    """
    if url is None:
        return None
    if not isinstance(url, str):
        raise ValidationError("public_url 必须是字符串")
    raw = url.strip()
    if not raw:
        return None
    if not _is_valid_public_url(raw):
        raise ValidationError(
            "public_url 不合法：仅支持干净的 http:// 或 https:// 地址，"
            "禁止 userinfo、query/fragment、控制字符、空白与引号/尖括号"
        )
    parsed = urlsplit(raw)
    clean_path = parsed.path.rstrip("/")
    return urlunsplit((parsed.scheme.lower(), parsed.netloc, clean_path, "", ""))


def _build_portal_url(public_base: str, query: str = "") -> str:
    """基于已规范化公网基址，用 urlunsplit 拼接公开 /portal 地址（可带 invite 查询串）。"""
    parsed = urlsplit(public_base)
    base_path = parsed.path.rstrip("/")
    portal_path = f"{base_path}/portal" if base_path else "/portal"
    return urlunsplit((parsed.scheme.lower(), parsed.netloc, portal_path, query, ""))


def _human_duration(seconds: int) -> str:
    seconds = max(0, int(seconds))
    hours, remainder = divmod(seconds, 3600)
    minutes, secs = divmod(remainder, 60)
    parts: List[str] = []
    if hours:
        parts.append(f"{hours} 小时")
    if minutes:
        parts.append(f"{minutes} 分")
    parts.append(f"{secs} 秒")
    return " ".join(parts)


def _parse_multi_values(raw: str) -> List[str]:
    """解析 Wiki 多行/逗号/JSON 数组文本为字符串列表。"""
    text = (raw or "").strip()
    if not text:
        return []
    if text.startswith("["):
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError):
            parsed = None
        if isinstance(parsed, list):
            return [str(item).strip() for item in parsed if str(item).strip()]
    lines = [line.strip() for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    lines = [line for line in lines if line]
    if len(lines) == 1:
        single = lines[0]
        if any(sep in single for sep in (",", "，", "；", ";")):
            normalized = single.replace("，", ",").replace("；", ";").replace(";", ",")
            return [part.strip() for part in normalized.split(",") if part.strip()]
    return lines


def _parse_positive_int(raw: Any, default: int, *, minimum: int = 1, maximum: int = 1000) -> int:
    try:
        value = int(str(raw).strip(), 10)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, value))


def _allowed_modes(requested_mode: str) -> List[str]:
    rank = MODE_RANK.get(requested_mode, 1)
    return [mode for mode in RELEASE_MODES if MODE_RANK[mode] <= rank]


def _requester_label(service: ClearLinkService, requester_id: str) -> str:
    user = service.store.get_user(requester_id)
    if user:
        return f'{user["display_name"]}（{requester_id}）'
    return requester_id


def _document(
    title: str,
    body_html: str,
    *,
    script_nonce: str = "",
    scripts: Sequence[str] = (),
) -> str:
    script_html = ""
    if scripts:
        nonce_attr = esc(script_nonce)
        script_html = "".join(
            f'<script nonce="{nonce_attr}">{script}</script>\n' for script in scripts
        )
    return (
        "<!doctype html>\n"
        '<html lang="zh-CN">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="color-scheme" content="light dark">\n'
        f"<title>{esc(title)}</title>\n"
        f"<style>{_CSS}</style>\n"
        "</head>\n<body>\n"
        f"{body_html}\n"
        f"{script_html}"
        "</body>\n</html>\n"
    )


def _topbar(
    *,
    user: Optional[str],
    active: str = "",
    is_owner: bool = False,
    pending_count: Optional[int] = None,
    remote_pending_count: Optional[int] = None,
) -> str:
    if is_owner:
        pending_badge = ""
        if pending_count is not None:
            pending_badge = (
                f' <span class="nav-badge" id="nav-pending-badge">{esc(pending_count)}</span>'
            )
        remote_badge = ""
        if remote_pending_count is not None:
            try:
                remote_pending_int = int(remote_pending_count)
            except (TypeError, ValueError):
                remote_pending_int = 0
            if remote_pending_int > 0:
                remote_badge = (
                    f' <span class="nav-badge" id="nav-remote-badge">'
                    f"{esc(remote_pending_int)}</span>"
                )
        links: List[Tuple[str, str, str, str]] = [
            ("/", "待审批", "home", pending_badge),
            ("/remote", "远程协作", "remote", remote_badge),
            ("/grants", "已发授权", "grants", ""),
            ("/history", "审批历史", "history", ""),
            ("/catalog", "数据目录", "catalog", ""),
            ("/audit", "审计日志", "audit", ""),
        ]
    else:
        links = [
            ("/", "我的申请", "home", ""),
            ("/grants", "我的授权", "grants", ""),
            ("/catalog", "数据目录", "catalog", ""),
        ]
    rendered_links: List[str] = []
    for path, label, key, suffix in links:
        css = ' class="active"' if key == active else ""
        rendered_links.append(f'<a{css} href="{esc(path)}">{esc(label)}{suffix}</a>')
    poll_status = (
        '<span id="poll-status" class="poll-status" role="status" hidden></span>'
        if is_owner
        else ""
    )
    return (
        '<header class="topbar">'
        '<a class="brand" href="/">'
        '<span class="brand-dot"></span>ClearLink'
        '<span class="brand-sub">本地审批台</span></a>'
        f'<nav class="nav">{"".join(rendered_links)}{poll_status}</nav>'
        "</header>"
    )


def _page(
    title: str,
    body_html: str,
    *,
    user: str,
    display_name: str,
    role: str,
    active: str,
    is_owner: bool,
    pending_count: Optional[int] = None,
    remote_pending_count: Optional[int] = None,
    title_prefix: Optional[str] = None,
    banner_html: str = "",
    script_nonce: str = "",
    scripts: Sequence[str] = (),
) -> str:
    topbar = _topbar(
        user=user,
        active=active,
        is_owner=is_owner,
        pending_count=pending_count if is_owner else None,
        remote_pending_count=remote_pending_count if is_owner else None,
    )
    who = (
        f'<span class="who">{esc(display_name)} '
        f'<span class="role">@{esc(user)} · {esc(role)}</span></span>'
    )
    topbar = topbar.replace("</header>", f"{who}</header>")
    footer = (
        '<footer class="footer">ClearLink 本地 Web 审批台 · 零第三方依赖 · '
        "仅监听本机回环地址；身份固定为服务端启动参数，页面与提交均经访问令牌、同源校验与 CSRF 防护。</footer>"
    )
    # 通知轮询、通用确认与倒计时脚本提升到全站公共模板，确保每个页面都能同步角标与断连状态
    all_scripts: List[str] = [_NOTIFY_SCRIPT, _CONFIRM_SCRIPT, _COUNTDOWN_SCRIPT]
    for script in scripts:
        if script and script not in all_scripts:
            all_scripts.append(script)
    banner_block = f"{banner_html}\n" if banner_html else ""
    return _document(
        title,
        f"{topbar}\n{banner_block}<main class=\"container\">\n{body_html}\n</main>\n{footer}",
        script_nonce=script_nonce,
        scripts=all_scripts,
    )


def _error_page(
    status: int,
    code: str,
    message: str,
    *,
    user: Optional[str] = None,
    script_nonce: str = "",
    csrf_token: str = "",
    next_path: str = "/",
    unlock_error: str = "",
) -> str:
    topbar = '<header class="topbar"><a class="brand" href="/">' \
             '<span class="brand-dot"></span>ClearLink' \
             '<span class="brand-sub">本地审批台</span></a></header>'
    alert_html = (
        f'<div class="error-msg" style="color:#b91c1c;font-weight:600">{esc(unlock_error)}</div>'
        if unlock_error
        else ""
    )
    if status == 401:
        # 打破 401 死循环：提供粘贴访问令牌或完整启动 URL 的解锁表单
        unlock_form = (
            '<form method="post" action="/unlock" class="unlock-form" autocomplete="off">'
            f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
            f'<input type="hidden" name="next" value="{esc(next_path)}">'
            '<label for="unlock-token">粘贴终端访问令牌或完整启动 URL 解锁</label>'
            '<input type="text" id="unlock-token" name="token_or_url" maxlength="800" '
            'placeholder="例如 http://127.0.0.1:8787/?token=... 或只粘贴 token" autofocus>'
            f"{alert_html}"
            '<p><button type="submit" class="btn">解锁并继续</button></p>'
            '<p class="muted">令牌来自启动 <code>serve-ui</code> 的终端输出；验证通过后仅写入本机 '
            "HttpOnly 会话 Cookie，跳回原路径且不会把令牌拼回 URL。</p>"
            "</form>"
        )
    else:
        back_href = f"/?{urlencode({'user': user})}" if user else "/"
        unlock_form = (
            f'<p><a class="btn btn-secondary" href="{esc(back_href)}">返回审批台</a></p>'
        )
    body = (
        '<main class="container">'
        '<section class="card error-card">'
        f'<div class="error-code">HTTP {esc(status)} · {esc(code)}</div>'
        "<h1>请求无法完成</h1>"
        f'<p class="error-msg">{esc(message)}</p>'
        f"{unlock_form}"
        "</section></main>"
    )
    return _document(f"{status} · ClearLink", f"{topbar}\n{body}", script_nonce=script_nonce)


def _nav_pending_count(service: ClearLinkService) -> Optional[int]:
    """机主导航待审批角标数量；普通成员返回 None。"""
    if service.user["role"] not in _OWNER_ROLES:
        return None
    try:
        return int(service.list_approvals("PENDING").get("count", 0))
    except ClearLinkError:
        return None


def _pending_join_count(service: ClearLinkService) -> int:
    """机主侧待审批远程敲门建联申请数量（惰性过期）；普通成员返回 0。"""
    if service.user["role"] not in _OWNER_ROLES:
        return 0
    try:
        return len(RemoteAuthStore(service.store).list_join_requests(status=JOIN_PENDING))
    except Exception:  # noqa: BLE001 - 角标统计失败不阻断页面渲染
        return 0


def _render_wiki(wiki: Optional[Dict[str, Any]]) -> str:
    if not isinstance(wiki, dict) or not wiki.get("abstract"):
        return '<div class="wiki wiki-missing">机主尚未发布 Wiki 摘要，暂不可申请。</div>'
    parts: List[str] = ['<div class="wiki">']
    parts.append(
        '<div class="wiki-head"><h4>Wiki 摘要</h4>'
        f'<span class="pill pill-muted">wiki v{esc(wiki.get("wiki_version", 0))}</span></div>'
    )
    parts.append(f'<p class="wiki-abstract">{esc(wiki.get("abstract"))}</p>')
    row_specs = (
        ("topics", "主题", "chips"),
        ("entities", "涉及实体", "chips"),
        ("highlights", "要点", "list"),
        ("suggested_questions", "可回答问题", "list"),
    )
    for key, label, kind in row_specs:
        values = wiki.get(key) or []
        if not isinstance(values, (list, tuple)) or not values:
            continue
        if kind == "chips":
            chips = "".join(f'<span class="chip">{esc(v)}</span>' for v in values)
            parts.append(
                f'<div class="wiki-row"><span class="wiki-label">{esc(label)}</span>'
                f'<div class="chips">{chips}</div></div>'
            )
        else:
            lis = "".join(f"<li>{esc(v)}</li>" for v in values)
            parts.append(
                f'<div class="wiki-row"><span class="wiki-label">{esc(label)}</span>'
                f'<ul class="wiki-list">{lis}</ul></div>'
            )
    parts.append("</div>")
    return "".join(parts)


def _hash_status(item: Dict[str, Any]) -> str:
    matches = item.get("hash_matches_snapshot")
    if matches is True:
        return '<span class="pill pill-ok">内容哈希匹配</span>'
    if matches is False:
        return '<span class="pill pill-danger">内容哈希已变化 · 批准将置为 STALE</span>'
    return '<span class="pill pill-danger">资源缺失 · 批准将置为 STALE</span>'


def _render_item_form(service: ClearLinkService, item: Dict[str, Any], index: int) -> str:
    item_id = str(item.get("item_id") or "")
    eid = esc(item_id)
    requested = str(item.get("requested_mode") or "summary")
    requested_label = item.get("requested_mode_label") or MODE_LABELS.get(requested, requested)
    zone = item.get("zone")
    resource_id = str(item.get("resource_id") or "")
    dlp_summary: Optional[Dict[str, Any]] = None
    if resource_id:
        try:
            dlp_summary = service.get_resource_dlp_summary(resource_id)
        except ClearLinkError:
            dlp_summary = None
    high_risk = bool(isinstance(dlp_summary, dict) and dlp_summary.get("high_risk"))
    total_hits = int(dlp_summary.get("total_hits") or 0) if isinstance(dlp_summary, dict) else 0
    if zone == "RED" and not isinstance(item.get("wiki"), dict):
        wiki_html = (
            '<div class="wiki wiki-missing">红色区（机主人工审批模式）：无需 Wiki 摘要，可直接审批。</div>'
        )
    else:
        wiki_html = _render_wiki(item.get("wiki"))
    reason = item.get("reason") or "（未填写）"
    snapshot_hash = item.get("content_hash") or ""
    title = item.get("resource_title") or item.get("resource_id") or ""
    wiki_version = item.get("wiki_version", 0)
    status = item.get("status")
    # 高敏项默认不预选 approve，强制机主显式选择；普通项保持低摩擦默认批准
    if high_risk:
        decision_options = (
            '<option value="" selected>— 请选择 —</option>'
            '<option value="approve">批准（approve）</option>'
            '<option value="deny">拒绝（deny）</option>'
        )
        high_risk_warn = (
            '<div class="high-risk-warn" data-high-risk-warn="1">'
            "命中高敏信息，请审阅后决定（默认不预选批准）。</div>"
        )
    else:
        decision_options = (
            '<option value="approve" selected>批准（approve）</option>'
            '<option value="deny">拒绝（deny）</option>'
        )
        high_risk_warn = ""
    mode_options: List[str] = []
    for mode in ("original", "redacted", "excerpt", "summary"):
        if mode == "original":
            label = "原文（original，默认）"
        elif mode == "redacted":
            label = "自动脱敏打码（redacted）" + (" · 推荐" if total_hits > 0 or high_risk else "")
        elif mode == "excerpt":
            label = "脱敏摘录（excerpt）"
        else:
            label = "受控摘要（summary）"
        selected = " selected" if mode == "original" else ""
        mode_options.append(f'<option value="{esc(mode)}"{selected}>{esc(label)}</option>')
    mode_hint = ""
    if total_hits > 0 or high_risk:
        hint_cls = "mode-hint high" if high_risk else "mode-hint"
        hint_text = (
            "命中高敏敏感信息，推荐选择「自动脱敏打码（redacted）」；释放前请先预览正文核对敏感点。"
            if high_risk
            else "命中敏感信息，建议选择「自动脱敏打码（redacted）」或「受控摘要（summary）」。"
        )
        mode_hint = f'<div class="{hint_cls}">{esc(hint_text)}</div>'
    return (
        '<div class="item" data-reviewed="false" data-item-card="1" '
        f'data-item-id="{eid}">'
        '<div class="item-head">'
        f'<div><span class="item-title">#{index} {esc(title)}</span>'
        f'<span class="review-pill" data-review-pill>未确认已阅</span>'
        f'<span class="item-sub mono">{esc(resource_id)}</span></div>'
        f"<div>{_zone_badge(zone)} {_status_badge(status)} {_hash_status(item)}</div>"
        "</div>"
        '<div class="meta">'
        f'<div><span class="k">请求释放形态</span><code>{esc(requested)}</code> '
        f'· {esc(requested_label)}</div>'
        f'<div><span class="k">Wiki 版本快照</span>v{esc(wiki_version)}</div>'
        f'<div><span class="k">DLP 风险徽标</span>{_render_dlp_badge(dlp_summary)}</div>'
        f'<div><span class="k">本机正文预览</span>'
        f'<button type="button" class="btn btn-secondary btn-sm" data-preview-btn '
        f'data-preview-id="{esc(resource_id)}">预览正文与敏感点</button></div>'
        "</div>"
        f"{high_risk_warn}"
        f"{wiki_html}"
        f'<div class="reason"><span class="k">申请理由</span>{esc(reason)}</div>'
        f'<div class="hash">申请时内容哈希：<code>{esc(snapshot_hash)}</code></div>'
        f'<label class="review-check" for="review__{eid}">'
        f'<input type="checkbox" id="review__{eid}" name="reviewed__{eid}" value="1" '
        'data-review-check><span>☐ 确认已阅</span></label>'
        '<div class="decision-row">'
        "<div>"
        f'<label for="decision__{eid}">决定</label>'
        f'<select id="decision__{eid}" name="decision__{eid}" data-decision-select>'
        f"{decision_options}"
        "</select>"
        "</div>"
        "<div>"
        f'<label for="mode__{eid}">批准释放形态（approved_mode）</label>'
        f'<select id="mode__{eid}" name="mode__{eid}" data-mode-select>'
        f'{"".join(mode_options)}'
        "</select>"
        f"{mode_hint}"
        "</div>"
        "<div>"
        f'<label for="note__{eid}">该项备注（可选）</label>'
        f'<input type="text" id="note__{eid}" name="note__{eid}" maxlength="300" '
        'placeholder="可选：说明批准范围或拒绝理由">'
        "</div>"
        "</div>"
        '<div class="review-options">'
        f'<label for="one_time__{eid}"><input type="checkbox" id="one_time__{eid}" '
        f'name="one_time__{eid}" value="1" data-one-time>仅本次有效（one_time）</label>'
        f'<label for="pin_hash__{eid}"><input type="checkbox" id="pin_hash__{eid}" '
        f'name="pin_content_hash__{eid}" value="1" data-pin-hash>'
        "锁定审批时版本（文件改动后授权自动失效）</label>"
        "</div>"
        "</div>"
    )


def _render_grant_ttl_options() -> str:
    options: List[str] = []
    for seconds, label in GRANT_TTL_OPTIONS:
        selected = " selected" if int(seconds) == DEFAULT_GRANT_TTL_SECONDS else ""
        options.append(
            f'<option value="{esc(seconds)}"{selected}>{esc(label)}</option>'
        )
    return "".join(options)


def _render_request_card(
    service: ClearLinkService, req: Dict[str, Any], viewer: str, csrf_token: str = ""
) -> str:
    request_id = str(req.get("request_id") or "")
    eid = esc(request_id)
    items = req.get("items") or []
    requester_label = _requester_label(service, str(req.get("requester_id") or ""))
    question = req.get("question") or ""
    question_html = (
        f'<span class="k" style="margin-top:8px">关注问题 question</span>'
        f'<div class="question">{esc(question)}</div>'
        if question
        else ""
    )
    requester_agent = req.get("requester_agent") or "-"
    items_html = "".join(
        _render_item_form(service, item, idx) for idx, item in enumerate(items, start=1)
    )
    item_count = len(items)
    ttl_options = _render_grant_ttl_options()
    return (
        f'<section class="card" id="req-{eid}" data-request-id="{eid}">'
        '<div class="card-head">'
        f'<div><h2>批量审批请求</h2><div class="req-id">{eid}</div></div>'
        f'<div>{_status_badge(req.get("status"))} '
        f'<span class="pill pill-muted">{esc(item_count)} 项</span></div>'
        "</div>"
        '<div class="meta">'
        f'<div><span class="k">请求方</span>{esc(requester_label)}</div>'
        f'<div><span class="k">请求 Agent</span>{esc(requester_agent)}</div>'
        f'<div><span class="k">创建时间 UTC</span>{esc(req.get("created_at"))}</div>'
        f'<div><span class="k">过期时间 UTC</span>{esc(req.get("expires_at"))}</div>'
        "</div>"
        '<div class="purpose-box">'
        '<span class="k">申请用途 purpose</span>'
        f'<div class="purpose">{esc(req.get("purpose"))}</div>'
        f"{question_html}"
        "</div>"
        '<form method="post" action="/decide" autocomplete="off" data-decide-form="1">'
        f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
        f'<input type="hidden" name="user" value="{esc(viewer)}">'
        f'<input type="hidden" name="request_id" value="{eid}">'
        '<div class="review-progress" data-review-progress '
        f'data-total="{esc(item_count)}">'
        f'已确认已阅 <strong data-reviewed-count>0</strong> / {esc(item_count)} 项'
        f'<progress data-review-bar max="{esc(item_count)}" value="0"></progress>'
        '<div class="muted">请逐项点击「预览正文与敏感点」并勾选 44px 高的「☐ 确认已阅」复选框；'
        "未确认项在提交前汇总 Modal 中会再次提醒。</div>"
        "</div>"
        '<div class="btn-row batch-toolbar">'
        '<button type="button" class="btn btn-secondary btn-sm" data-batch-fill="approve">全部批准</button>'
        '<button type="button" class="btn btn-secondary btn-sm" data-batch-fill="deny">全部拒绝</button>'
        "</div>"
        f"{items_html}"
        '<div class="actions">'
        '<div class="batch-note">'
        f'<label for="batch-note-{eid}">整批备注（可选，≤500 字）</label>'
        f'<input type="text" id="batch-note-{eid}" name="note" maxlength="500" '
        'placeholder="例如：本次仅提供脱敏版本，其余请走书面申请">'
        "</div>"
        f'<div class="ttl-field">'
        f'<label for="grant-ttl-{eid}">授权有效期</label>'
        f'<select id="grant-ttl-{eid}" name="grant_ttl_seconds">'
        f"{ttl_options}"
        "</select>"
        "</div>"
        '<button type="submit" class="btn">提交本批决定</button>'
        "</div>"
        "</form>"
        "</section>"
    )


def _render_confirm_modal() -> str:
    """首页提交审批前的汇总确认 Modal（单实例，所有批次共用）。"""
    return (
        '<div class="modal-backdrop" id="confirm-modal" data-confirm-modal hidden>'
        '<div class="modal" role="dialog" aria-modal="true" aria-labelledby="confirm-modal-title">'
        '<h2 id="confirm-modal-title">提交前汇总确认</h2>'
        '<div class="modal-summary" data-confirm-summary></div>'
        '<div class="modal-error" data-confirm-error hidden></div>'
        '<div class="btn-row" style="margin-top:14px;justify-content:flex-end">'
        '<button type="button" class="btn btn-secondary" data-confirm-cancel>返回修改</button>'
        '<button type="button" class="btn btn-danger" data-confirm-ok>确认提交</button>'
        "</div>"
        "</div>"
        "</div>"
    )


def _render_preview_drawer() -> str:
    """机主本机正文预览右侧抽屉骨架（内容由前端通过 textContent 安全填充）。"""
    return (
        '<div class="drawer" id="preview-drawer" hidden>'
        '<div class="drawer-overlay" data-drawer-close></div>'
        '<aside class="drawer-panel" role="dialog" aria-modal="true" aria-labelledby="preview-title">'
        '<div class="drawer-head">'
        '<h2 id="preview-title">正文预览</h2>'
        '<button type="button" class="btn btn-secondary btn-sm" data-drawer-close>关闭</button>'
        "</div>"
        '<div class="drawer-meta" id="preview-meta"></div>'
        '<pre class="drawer-content" id="preview-content"></pre>'
        '<p class="muted">预览仅在本机机主会话内展示，通过独立只读接口加载；敏感位置已标红，'
        "审计只记录预览元数据，不写入正文原文。</p>"
        "</aside>"
        "</div>"
    )


def _render_policy_card(service: ClearLinkService, csrf_token: str) -> str:
    """渲染机主自己的访问策略设置（黄色区：正常审批 / 通行；红色区：三选一）。"""
    policy = service.get_my_access_policy()
    amber_mode = str(policy.get("amber_mode") or AMBER_MODE_APPROVAL)
    red_mode = str(policy.get("red_mode") or RED_MODE_COMPANY)

    amber_info = {
        AMBER_MODE_APPROVAL: (
            "正常审批模式（默认）",
            "黄色区只公开 Wiki 摘要；合作方 Agent 提交批量申请后，由我在本审批台逐项审批，批准后按原文（原始文件）发放。",
        ),
        AMBER_MODE_PASSTHROUGH: (
            "通行模式（免审批）",
            "允许合作方的 Agent 直接读取我的黄色文件夹（原文，仍记录审计），无需审批。适用于任务紧急时。",
        ),
    }
    red_info = {
        RED_MODE_COMPANY: (
            "选项 1：公司/单位系统审批（默认）",
            "像以前一样走公司系统审批；本地网关阻断，不进入普通目录，也不创建审批单。",
        ),
        RED_MODE_MANUAL: (
            "选项 2：机主人工审批（像黄色文件夹一样）",
            "红色文件进入目录并可由合作方提交批量申请，由我手动审批，批准后按原文（原始文件）发放。",
        ),
        RED_MODE_PASSTHROUGH: (
            "选项 3：通行模式（免审批）",
            "允许合作方的 Agent 直接读取我的红色文件夹（原文，仍记录审计），无需审批。适用于任务特别着急时。",
        ),
    }

    def _radio(
        name: str, value: str, current: str, label: str, desc: str, *, danger: bool = False
    ) -> str:
        checked = " checked" if value == current else ""
        cls = "policy-option policy-option-danger" if danger else "policy-option"
        return (
            f'<label class="{cls}">'
            f'<input type="radio" name="{esc(name)}" value="{esc(value)}"{checked}>'
            '<span class="policy-option-text">'
            f"<strong>{esc(label)}</strong><br>"
            f'<span class="muted">{esc(desc)}</span>'
            "</span></label>"
        )

    amber_options = "".join(
        _radio(
            "amber_mode",
            mode,
            amber_mode,
            *amber_info[mode],
            danger=(mode == AMBER_MODE_PASSTHROUGH),
        )
        for mode in AMBER_MODES
    )
    red_options = "".join(
        _radio(
            "red_mode",
            mode,
            red_mode,
            *red_info[mode],
            danger=(mode == RED_MODE_PASSTHROUGH),
        )
        for mode in RED_MODES
    )
    amber_badge = (
        '<span class="pill pill-danger">黄色区：通行模式</span>'
        if amber_mode == AMBER_MODE_PASSTHROUGH
        else '<span class="pill pill-muted">黄色区：正常审批</span>'
    )
    if red_mode == RED_MODE_PASSTHROUGH:
        red_badge = '<span class="pill pill-danger">红色区：通行模式</span>'
    elif red_mode == RED_MODE_MANUAL:
        red_badge = '<span class="pill pill-info">红色区：机主人工审批</span>'
    else:
        red_badge = '<span class="pill pill-muted">红色区：公司系统审批</span>'
    updated_note = ""
    if policy.get("updated_at"):
        updated_note = (
            f'<span class="muted">最近更新：{esc(policy.get("updated_at"))}'
            f'（{esc(policy.get("updated_by") or "")}）</span>'
        )
    expiry_note = ""
    if policy.get("expires_at"):
        expiry_note = (
            f'<div class="muted">当前通行模式自动关闭时间 UTC：{esc(policy.get("expires_at"))}</div>'
        )
    flash = (
        '<div id="policy" class="flash">'
        "访问策略已保存，审计日志已记录 <code>access_policy_updated</code>。"
        "</div>"
    )
    expiry_options = "".join(
        f'<option value="{esc(value)}">{"自动关闭：" if value != "0" else ""}{esc(label)}</option>'
        for value, label in _POLICY_EXPIRY_OPTIONS
    )
    return (
        '<section class="card" id="policy-card">'
        '<div class="card-head">'
        "<div><h2>访问策略（正常审批 / 通行模式）</h2>"
        f'<div class="muted">以下设置只影响我（{esc(service.user_id)}）名下的文件；'
        f"合作方 Agent 每次读取都会记录审计。{updated_note}</div>"
        f"{expiry_note}</div>"
        f"<div>{amber_badge} {red_badge}</div>"
        "</div>"
        f"{flash}"
        '<div class="policy-warning">⚠️ 通行模式会让合作方的 Agent 无需审批直接读取原文，'
        "仅建议在任务特别紧急且信任对方时临时开启，并建议同时设置自动关闭时长；"
        "随时可以切回正常模式或公司系统审批。</div>"
        '<form method="post" action="/policy" autocomplete="off">'
        f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
        f'<input type="hidden" name="user" value="{esc(service.user_id)}">'
        '<div class="policy-group policy-group-amber">'
        '<h3>黄色区（AMBER）策略</h3>'
        f"{amber_options}"
        "</div>"
        '<div class="policy-group policy-group-red">'
        '<h3>红色区（RED）策略</h3>'
        f"{red_options}"
        '<div class="policy-danger-box">'
        "<h3>⚠️ 高危：通行模式（免审批直读原文）</h3>"
        '<div class="muted">红色区与黄色区的「通行模式」均为高危选项，开启后合作方无需审批即可读取原文；'
        "建议务必设置自动关闭时长并填写开启原因，便于审计追溯。</div>"
        "</div>"
        "</div>"
        '<div class="decision-row" style="grid-template-columns:repeat(auto-fit,minmax(220px,1fr))">'
        "<div>"
        '<label for="policy-expires">通行模式自动关闭时长</label>'
        f'<select id="policy-expires" name="expires_in_seconds">{expiry_options}</select>'
        '<div class="inline-note">选择「手动关闭」时不会自动回退，请务必用顶部警示横幅一键恢复审批。</div>'
        "</div>"
        "<div>"
        '<label for="policy-reason">开启原因（可选，≤300 字，写入审计）</label>'
        '<input type="text" id="policy-reason" name="reason" maxlength="300" '
        'placeholder="例如：紧急投标联合核验，4 小时后自动关闭">'
        "</div>"
        "</div>"
        '<div class="actions">'
        '<div class="muted">保存后立即生效；切换策略与开启原因都会写入审计哈希链。</div>'
        '<button type="submit" class="btn">保存访问策略</button>'
        "</div>"
        "</form>"
        "</section>"
    )


def _render_notify_banner(
    service: ClearLinkService,
    summary: Dict[str, Any],
    csrf_token: str,
) -> str:
    """机主首页未读新申请通知横幅：仅展示脱敏后的元数据摘要。"""
    notes = summary.get("notifications") or []
    unread = int(summary.get("unread_count") or 0)
    pending = int(summary.get("pending_count") or 0)
    items: List[str] = []
    for note in notes:
        if not isinstance(note, dict):
            continue
        title = note.get("title") or "新申请"
        note_summary = note.get("summary") or ""
        request_id = str(note.get("request_id") or "")
        link_html = (
            f' <a href="#req-{esc(request_id)}">查看申请</a>' if request_id else ""
        )
        items.append(
            f'<li><strong>{esc(title)}</strong>'
            f'<span class="muted"> {esc(note_summary)}</span>{link_html}</li>'
        )
    list_html = "".join(items) if items else '<li class="muted">暂无未读通知</li>'
    hidden_attr = "" if (notes or unread > 0) else " hidden"
    return (
        f'<section id="notify-banner" class="notify-banner" '
        f'data-pending-count="{esc(pending)}" data-unread-count="{esc(unread)}"{hidden_attr}>'
        '<div class="notify-head">'
        f'<span>新申请通知 · 未读 <span id="notify-unread-count">{esc(unread)}</span> 条</span>'
        '<span class="muted">每 5 秒同源轮询 · 仅展示元数据摘要，不含资源原文</span>'
        "</div>"
        f'<ul class="notify-list" id="notify-list">{list_html}</ul>'
        '<div class="notify-actions">'
        '<form method="post" action="/notifications/read" class="inline-form">'
        f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
        f'<input type="hidden" name="user" value="{esc(service.user_id)}">'
        '<button type="submit" class="btn btn-secondary btn-sm">全部标为已读</button>'
        "</form>"
        '<button type="button" id="enable-desktop-notify" class="btn btn-secondary btn-sm">'
        "开启桌面通知提醒</button>"
        "</div>"
        "</section>"
    )


def _render_owner_home(
    service: ClearLinkService, csrf_token: str = "", script_nonce: str = ""
) -> str:
    data = service.list_approvals("PENDING")
    requests = data.get("requests") or []
    summary = service.get_pending_summary()
    user = service.user
    pending_count = int(summary.get("pending_count") or len(requests))
    join_pending_count = _pending_join_count(service)
    join_banner = ""
    if join_pending_count > 0:
        join_banner = (
            '<section class="notify-banner" id="join-pending-banner" '
            'style="background:#eef2ff;border-color:#c7d2fe;color:#3730a3;">'
            f"<strong>有 {esc(join_pending_count)} 条远程建联申请待审批</strong> → "
            '<a href="/remote">前往远程协作页处理</a>'
            "</section>"
        )
    flash = (
        '<div id="decided" class="flash">'
        "审批结果已写入审计哈希链（<code>batch_decided</code>）。"
        "</div>"
        '<div id="notifications" class="flash">'
        "未读新申请通知已全部标为已读。"
        "</div>"
    )
    head = (
        '<div class="page-head">'
        "<div><h1>待审批批量申请</h1>"
        '<p class="muted">黄色区（AMBER）与已开启人工审批的红色区（RED）资源需机主逐项确认；'
        "每项展示 DLP 敏感命中徽标并可预览正文；高敏项默认不预选批准；"
        "可选择原文/自动脱敏/脱敏摘录/受控摘要、仅本次有效与锁定审批时版本；"
        "授权默认 7 天有效且不限次数，提交前会弹出汇总确认。</p></div>"
        f'<span class="pill pill-info">待审批 {esc(pending_count)} 批</span>'
        "</div>"
    )
    notify_banner = _render_notify_banner(service, summary, csrf_token)
    policy_card = _render_policy_card(service, csrf_token)
    policy = service.get_my_access_policy()
    banner_html = _render_passthrough_banner(service, csrf_token, policy)
    if not requests:
        body = (
            join_banner
            + flash
            + notify_banner
            + policy_card
            + head
            + '<div class="empty">当前没有待审批的批量申请。<br>'
            "请求方通过 <code>clearlink_request_access</code> 提交黄色区/红色区人工审批申请后，"
            "批次会出现在这里等待一次性审批。"
            '<div style="margin-top:12px"><a class="btn btn-secondary" href="/catalog">前往数据目录治理资源</a> '
            '<a class="btn btn-secondary" href="/remote">前往远程协作</a></div></div>'
        )
        extra_modals = ""
    else:
        cards = "".join(
            _render_request_card(service, req, service.user_id, csrf_token) for req in requests
        )
        body = join_banner + flash + notify_banner + policy_card + head + cards
        extra_modals = _render_confirm_modal() + _render_preview_drawer()
    scripts: List[str] = []
    if requests:
        scripts = [_REVIEW_SCRIPT, _PREVIEW_SCRIPT]
    title = (
        f"[{pending_count} 待审批] 待审批 · ClearLink"
        if pending_count > 0
        else "待审批 · ClearLink"
    )
    return _page(
        title,
        body + extra_modals,
        user=service.user_id,
        display_name=user["display_name"],
        role=user["role"],
        active="home",
        is_owner=True,
        pending_count=pending_count,
        remote_pending_count=join_pending_count,
        banner_html=banner_html,
        script_nonce=script_nonce,
        scripts=scripts,
    )


def _render_member_home(service: ClearLinkService, script_nonce: str = "") -> str:
    user = service.user
    raw_requests = service.store.list_requests(requester_id=service.user_id)
    details: List[Dict[str, Any]] = []
    for req in raw_requests:
        try:
            details.append(service.check_request(req["id"]))
        except ClearLinkError:
            continue
    catalog_href = "/catalog?" + urlencode({"user": service.user_id})
    tip = (
        '<div class="tip-box">'
        f'当前身份 <strong>{esc(user["display_name"])}</strong>（{esc(user["role"])}）是请求方，'
        "这里只显示由你发起的申请状态；黄色区审批表单仅对数据机主（owner/admin）展示。"
        f'你可以先到 <a href="{esc(catalog_href)}">数据目录</a> 浏览绿色区与黄色区 Wiki 摘要，'
        "再通过 Agent / MCP 工具 <code>clearlink_request_access</code> 提交批量申请。"
        "</div>"
    )
    head = (
        '<div class="page-head">'
        "<div><h1>我的审批申请</h1>"
        '<p class="muted">申请状态由机主在本地审批台处理并写入哈希链审计；'
        "获批条目会生成 7 天内有效、不限次数的授权（grant）。</p></div>"
        f'<span class="pill pill-info">共 {esc(len(details))} 条</span>'
        "</div>"
    )
    if not details:
        body = tip + head + (
            '<div class="empty">你还没有发起过批量申请。<br>'
            "请通过 Agent / MCP 的 <code>clearlink_request_access</code> "
            "选择黄色区资源并填写用途后提交。"
            f'<div style="margin-top:12px"><a class="btn btn-secondary" href="{esc(catalog_href)}">'
            "先浏览数据目录与 Wiki 摘要</a></div></div>"
        )
    else:
        cards = "".join(_render_member_request_card(detail) for detail in details)
        body = tip + head + cards
    return _page(
        "我的申请 · ClearLink",
        body,
        user=service.user_id,
        display_name=user["display_name"],
        role=user["role"],
        active="home",
        is_owner=False,
        script_nonce=script_nonce,
    )


def _render_member_request_card(detail: Dict[str, Any]) -> str:
    request_id = str(detail.get("request_id") or "")
    eid = esc(request_id)
    items = detail.get("items") or []
    question = detail.get("question") or ""
    question_html = (
        '<span class="k" style="margin-top:8px">关注问题 question</span>'
        f'<div class="question">{esc(question)}</div>'
        if question
        else ""
    )
    batch_note = detail.get("decision_note") or ""
    batch_note_html = (
        '<div class="purpose-box"><span class="k">整批审批备注</span>'
        f'<div class="purpose">{esc(batch_note)}</div></div>'
        if batch_note
        else ""
    )
    rows: List[str] = []
    for item in items:
        grant_id = item.get("grant_id")
        if grant_id:
            grant_bits = [f'<code>{esc(grant_id)}</code>']
            if item.get("grant_status"):
                grant_bits.append(_status_badge(str(item.get("grant_status"))))
            if item.get("grant_expires_at"):
                grant_bits.append(
                    f'<div class="muted">过期：{esc(item.get("grant_expires_at"))}</div>'
                )
            grant_html = " ".join(grant_bits)
        else:
            grant_html = '<span class="muted">-</span>'
        approved_mode = item.get("approved_mode")
        approved_html = (
            f"<code>{esc(approved_mode)}</code>" if approved_mode else '<span class="muted">-</span>'
        )
        decision_note = item.get("decision_note") or ""
        note_html = esc(decision_note) if decision_note else '<span class="muted">-</span>'
        rows.append(
            "<tr>"
            f'<td><strong>{esc(item.get("resource_title"))}</strong>'
            f'<div class="muted mono">{esc(item.get("resource_id"))}</div>'
            f'<div>{_zone_badge(item.get("zone"))}</div></td>'
            f'<td><code>{esc(item.get("requested_mode"))}</code>'
            f'<div class="muted">{esc(item.get("requested_mode_label") or "")}</div></td>'
            f'<td>{_status_badge(item.get("status"))}</td>'
            f"<td>{approved_html}</td>"
            f"<td>{grant_html}</td>"
            f"<td>{note_html}</td>"
            "</tr>"
        )
    decided_at = detail.get("decided_at") or "-"
    return (
        f'<section class="card" id="own-{eid}">'
        '<div class="card-head">'
        f'<div><h2>批量申请</h2><div class="req-id">{eid}</div></div>'
        f'<div>{_status_badge(detail.get("status"))} '
        f'<span class="pill pill-muted">{esc(len(items))} 项</span></div>'
        "</div>"
        '<div class="meta">'
        f'<div><span class="k">数据机主 owner</span>{esc(detail.get("owner_id"))}</div>'
        f'<div><span class="k">请求 Agent</span>{esc(detail.get("requester_agent") or "-")}</div>'
        f'<div><span class="k">创建时间 UTC</span>{esc(detail.get("created_at"))}</div>'
        f'<div><span class="k">过期时间 UTC</span>{esc(detail.get("expires_at"))}</div>'
        f'<div><span class="k">决定时间 UTC</span>{esc(decided_at)}</div>'
        "</div>"
        '<div class="purpose-box">'
        '<span class="k">申请用途 purpose</span>'
        f'<div class="purpose">{esc(detail.get("purpose"))}</div>'
        f"{question_html}"
        "</div>"
        f"{batch_note_html}"
        '<div class="table-wrap"><table><thead><tr>'
        "<th>资源</th><th>请求形态</th><th>状态</th><th>批准形态</th><th>授权</th><th>备注</th>"
        f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
        "</section>"
    )


_GRANT_STATUS_TABS = ("ALL", "ACTIVE", "REVOKED", "EXPIRED")
_HISTORY_STATUS_TABS = ("ALL", "APPROVED", "PARTIAL", "DENIED", "EXPIRED")


def _render_status_tabs(
    base_path: str, tabs: Sequence[str], current: str, extra: Optional[Dict[str, Any]] = None
) -> str:
    parts: List[str] = ['<nav class="tabs">']
    for tab in tabs:
        params: Dict[str, Any] = {"status": tab}
        if extra:
            for key, value in extra.items():
                if value not in (None, ""):
                    params[key] = value
        href = base_path + "?" + urlencode(params)
        css = ' class="active"' if tab == current else ""
        parts.append(f'<a{css} href="{esc(href)}">{esc(tab)}</a>')
    parts.append("</nav>")
    return "".join(parts)


def _render_pagination(base_path: str, params: Dict[str, Any], page: int, total_pages: int, total: int) -> str:
    """简单分页导航：保留筛选参数，仅输出上一页/下一页与当前页信息。"""
    def href_for(target_page: int) -> str:
        query = dict(params)
        query["page"] = target_page
        return base_path + "?" + urlencode(query)

    parts: List[str] = ['<nav class="pagination" aria-label="分页">']
    if page > 1:
        parts.append(f'<a href="{esc(href_for(page - 1))}">上一页</a>')
    parts.append(
        f'<span class="current">第 {esc(page)} / {esc(max(1, total_pages))} 页 · 共 {esc(total)} 条</span>'
    )
    if page < total_pages:
        parts.append(f'<a href="{esc(href_for(page + 1))}">下一页</a>')
    parts.append("</nav>")
    return "".join(parts)


def _paginate(items: Sequence[Any], page: int, per_page: int) -> Tuple[List[Any], int, int, int]:
    total = len(items)
    total_pages = max(1, (total + per_page - 1) // per_page)
    current = max(1, min(int(page or 1), total_pages))
    start = (current - 1) * per_page
    return list(items[start : start + per_page]), current, total_pages, total


def _render_passthrough_banner(
    service: ClearLinkService, csrf_token: str, policy: Dict[str, Any]
) -> str:
    """全站顶部通行模式警告横幅：展示剩余时间并支持一键立即恢复审批。"""
    amber_mode = str(policy.get("amber_mode") or AMBER_MODE_APPROVAL)
    red_mode = str(policy.get("red_mode") or RED_MODE_COMPANY)
    zones: List[str] = []
    hidden_fields: List[str] = []
    if amber_mode == AMBER_MODE_PASSTHROUGH:
        zones.append("黄色区 AMBER")
        hidden_fields.append('<input type="hidden" name="amber_mode" value="approval">')
    if red_mode == RED_MODE_PASSTHROUGH:
        zones.append("红色区 RED")
        hidden_fields.append('<input type="hidden" name="red_mode" value="company">')
    if not zones:
        return ""
    zones_text = "、".join(zones)
    expires_at = policy.get("expires_at")
    countdown_html = ""
    if expires_at:
        try:
            remaining = int(
                (parse_iso(str(expires_at)) - datetime.now(timezone.utc)).total_seconds()
            )
        except Exception:
            remaining = 0
        remaining = max(0, remaining)
        countdown_html = (
            f'<span class="countdown" data-countdown-to="{esc(expires_at)}">'
            f"自动关闭倒计时剩余：{esc(_human_duration(remaining))}"
            f"（到期时间 UTC {esc(expires_at)}）</span>"
        )
    return (
        '<section class="pass-banner" id="passthrough-warning">'
        f"<strong>⚠️ 当前处于通行模式（{esc(zones_text)}）：</strong>"
        "合作方 Agent 无需审批即可直接读取原文（仍记录审计）。"
        "吊销单条授权会立即拦住该资源的直读，一键吊销全部会自动同步关闭通行模式。"
        f"{countdown_html}"
        '<form method="post" action="/policy" autocomplete="off">'
        f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
        f'<input type="hidden" name="user" value="{esc(service.user_id)}">'
        f'{"".join(hidden_fields)}'
        '<button type="submit" class="btn btn-danger btn-sm">'
        "立即关闭通行模式（恢复审批）"
        '<span class="sr-only">立即恢复审批</span></button>'
        "</form>"
        "</section>"
    )


def _render_grants(
    service: ClearLinkService,
    status_filter: str = "ALL",
    *,
    query: str = "",
    csrf_token: str = "",
    script_nonce: str = "",
    revoked_count: Optional[int] = None,
    skipped_count: Optional[int] = None,
    policy_reset: Optional[bool] = None,
) -> str:
    """已发授权（机主）/ 我的授权（成员）页面：展示与手动吊销。"""
    user = service.user
    is_owner = user["role"] in _OWNER_ROLES
    scope = "issued" if is_owner else "received"
    status_norm = (status_filter or "ALL").strip().upper()
    if status_norm not in _GRANT_STATUS_TABS:
        status_norm = "ALL"
    status_arg = None if status_norm == "ALL" else status_norm
    data = service.list_grants(status=status_arg, scope=scope)
    grants = data.get("grants") or []
    query_norm = (query or "").strip()[:200]
    if query_norm:
        terms = [term.casefold() for term in query_norm.split() if term]
        filtered: List[Dict[str, Any]] = []
        for grant in grants:
            haystack = " ".join(
                str(grant.get(key) or "")
                for key in (
                    "id",
                    "resource_title",
                    "resource_id",
                    "recipient_display_name",
                    "recipient_id",
                    "revoke_reason",
                )
            ).casefold()
            if all(term in haystack for term in terms):
                filtered.append(grant)
        grants = filtered
    page_title = "已发授权" if is_owner else "我的授权"

    policy_banner = ""
    if is_owner:
        policy_banner = _render_passthrough_banner(
            service, csrf_token, service.get_my_access_policy()
        )

    flash = ""
    if revoked_count is not None:
        skipped_html = (
            f"（跳过 {esc(skipped_count)} 条已失效/非有效授权）"
            if skipped_count
            else ""
        )
        if policy_reset:
            flash = (
                '<div id="revoked" class="flash">'
                f"已吊销 {esc(revoked_count)} 项有效授权，"
                "并已自动关闭通行模式（恢复审批），对方无法再读取"
                f"{skipped_html}。审计日志已记录 "
                "<code>grant_revoked</code> / <code>grants_revoked_batch</code>。"
                "</div>"
            )
        else:
            flash = (
                '<div id="revoked" class="flash">'
                f"已吊销 {esc(revoked_count)} 项授权，"
                "已立即阻断对方对该资源的通行直读"
                f"{skipped_html}。审计日志已记录 "
                "<code>grant_revoked</code> / <code>grants_revoked_batch</code>。"
                "</div>"
            )

    head = (
        '<div class="page-head">'
        f"<div><h1>{esc(page_title)}</h1>"
        '<p class="muted">'
        + (
            "这里列出你作为机主签发的全部授权；仅 ACTIVE 授权可被吊销，"
            "吊销后立即生效并写入审计哈希链，已吊销/已过期授权仍然保留供追溯。"
            if is_owner
            else "这里只读展示由其他机主签发给你（当前身份）的授权；"
            "如需提前收回或延长，请联系对应数据机主。"
        )
        + "</p></div>"
        f'<span class="pill pill-info">共 {esc(len(grants))} 张</span>'
        "</div>"
    )

    search_form = (
        '<form class="search-form" method="get" action="/grants">'
        f'<input type="hidden" name="status" value="{esc(status_norm)}">'
        '<div class="grow">'
        '<label for="grant-q">按被授权人 / 资源标题搜索授权</label>'
        f'<input type="search" id="grant-q" name="q" maxlength="200" value="{esc(query_norm)}" '
        'placeholder="例如：Bob 或 预算草案">'
        "</div>"
        '<button type="submit" class="btn">搜索授权</button>'
        "</form>"
    )
    bulk_form = ""
    if is_owner:
        bulk_form = (
            '<section class="card">'
            '<div class="card-head">'
            "<div><h2>批量吊销有效授权</h2>"
            '<div class="muted">勾选表格中的有效授权后吊销，或一键吊销全部有效授权；'
            "一键吊销全部会同时自动关闭通行模式；"
            "操作经访问令牌 + 同源 Origin + CSRF + 固定身份校验，提交前会二次确认。</div></div>"
            "</div>"
            '<form id="grants-bulk-form" method="post" action="/grants/revoke" autocomplete="off">'
            f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
            f'<input type="hidden" name="user" value="{esc(service.user_id)}">'
            '<div class="actions">'
            '<div class="batch-note">'
            '<label for="grant-revoke-reason">吊销原因（可选，≤300 字，应用于所选/全部授权）</label>'
            '<input type="text" id="grant-revoke-reason" name="reason" maxlength="300" '
            'placeholder="例如：合作任务结束，收回授权">'
            "</div>"
            '<div class="btn-row">'
            '<button type="submit" name="action" value="selected" class="btn" '
            'data-confirm-message="确认吊销所选授权？将立即阻断所选被授权人的访问，此操作不可撤销。">吊销所选授权</button>'
            '<button type="submit" name="action" value="all_active" class="btn btn-danger" '
            'data-confirm-message="确认一键吊销全部有效授权？将吊销你名下所有 ACTIVE 授权，并同时自动关闭通行模式（恢复审批），此操作不可撤销。">'
            "一键吊销全部有效授权（同时自动关闭通行模式）</button>"
            "</div>"
            "</div>"
            "</form>"
            "</section>"
        )

    rows: List[str] = []
    for grant in grants:
        grant_id = str(grant.get("id") or "")
        status = str(grant.get("status") or "")
        is_active = status.upper() == "ACTIVE"
        checkbox_td = ""
        action_td = ""
        if is_owner:
            disabled_attr = "" if is_active else " disabled"
            checkbox_td = (
                '<td><input type="checkbox" name="grant_id" '
                f'value="{esc(grant_id)}" form="grants-bulk-form"{disabled_attr} '
                f'aria-label="选择授权 {esc(grant_id)}"></td>'
            )
            if is_active:
                recipient_name = str(
                    grant.get("recipient_display_name") or grant.get("recipient_id") or ""
                )
                recipient_id = str(grant.get("recipient_id") or "")
                resource_title = str(grant.get("resource_title") or grant.get("resource_id") or "")
                confirm_msg = (
                    f"确认吊销该授权？资源：{resource_title}；"
                    f"被授权人：{recipient_name}（{recipient_id}）；授权：{grant_id}。吊销后立即生效且不可撤销。"
                )
                action_td = (
                    "<td>"
                    f'<form method="post" action="/grants/revoke" class="inline-form" '
                    f'data-confirm-message="{esc(confirm_msg)}">'
                    f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
                    f'<input type="hidden" name="user" value="{esc(service.user_id)}">'
                    f'<input type="hidden" name="single_grant_id" value="{esc(grant_id)}">'
                    '<button type="submit" class="btn btn-danger btn-sm">吊销</button>'
                    "</form>"
                    "</td>"
                )
            else:
                action_td = '<td><span class="muted">-</span></td>'
        revoked_at = grant.get("revoked_at")
        revoke_reason = grant.get("revoke_reason") or ""
        if revoked_at or revoke_reason:
            revoked_html = (
                (f'<div>吊销时间：{esc(revoked_at)}</div>' if revoked_at else "")
                + (f'<div class="muted">原因：{esc(revoke_reason)}</div>' if revoke_reason else "")
            )
            revoked_td = f"<td>{revoked_html}</td>"
        else:
            revoked_td = '<td><span class="muted">-</span></td>'
        recipient_display = grant.get("recipient_display_name") or grant.get("recipient_id")
        recipient_id = str(grant.get("recipient_id") or "")
        redeem_count = int(grant.get("redeem_count") or 0)
        last_redeemed = grant.get("last_redeemed_at") or "-"
        rows.append(
            "<tr>"
            f"{checkbox_td}"
            f'<td><strong>{esc(grant.get("resource_title") or "（资源已删除）")}</strong>'
            f'<div class="muted mono">{esc(grant.get("resource_id"))}</div>'
            f'<div class="muted mono">授权 {esc(grant_id)}</div></td>'
            f'<td>{_zone_badge(grant.get("zone"))}</td>'
            f'<td>{esc(recipient_display)}<div class="muted mono">{esc(recipient_id)}</div></td>'
            f"<td>{_status_badge(status)}</td>"
            f'<td><div>签发：{esc(grant.get("issued_at"))}</div>'
            f'<div class="muted">过期：{esc(grant.get("expires_at"))}</div></td>'
            f'<td>{esc(redeem_count)} 次<div class="muted">最近：{esc(last_redeemed)}</div></td>'
            f"{revoked_td}"
            f"{action_td}"
            "</tr>"
        )
    if rows:
        head_cols = (
            '<th><input type="checkbox" id="grants-select-all" data-check-all="grant_id" '
            'aria-label="全选当前列出的有效授权" title="全选有效授权"></th>'
            if is_owner
            else ""
        )
        tail_cols = "<th>操作</th>" if is_owner else ""
        table_html = (
            '<div class="table-wrap"><table><thead><tr>'
            f"{head_cols}<th>资源</th><th>分区</th><th>被授权人</th><th>状态</th>"
            f"<th>签发 / 过期时间 UTC</th><th>兑换次数</th><th>吊销信息</th>{tail_cols}"
            "</tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table></div>"
        )
    else:
        table_html = (
            '<div class="empty">当前筛选条件下没有授权记录。'
            '<div style="margin-top:12px"><a class="btn btn-secondary" href="/">返回审批台</a> '
            '<a class="btn btn-secondary" href="/grants">查看全部授权</a></div></div>'
        )

    body = (
        flash
        + head
        + _render_status_tabs(
            "/grants", _GRANT_STATUS_TABS, status_norm, extra={"q": query_norm} if query_norm else None
        )
        + search_form
        + bulk_form
        + table_html
    )
    return _page(
        f"{page_title} · ClearLink",
        body,
        user=service.user_id,
        display_name=user["display_name"],
        role=user["role"],
        active="grants",
        is_owner=is_owner,
        pending_count=_nav_pending_count(service) if is_owner else None,
        remote_pending_count=_pending_join_count(service) if is_owner else None,
        banner_html=policy_banner if is_owner else "",
        script_nonce=script_nonce,
        scripts=[_GRANTS_SCRIPT] if is_owner else [],
    )


def _render_history(
    service: ClearLinkService,
    status_filter: str = "ALL",
    *,
    query: str = "",
    page: int = 1,
    per_page: int = 30,
    csrf_token: str = "",
    script_nonce: str = "",
) -> str:
    """机主审批历史页面：支持状态/关键词筛选与分页，仅展示已处理（非 PENDING）批次。"""
    user = service.user
    data = service.list_approvals("ALL")
    all_requests = data.get("requests") or []
    status_norm = (status_filter or "ALL").strip().upper()
    if status_norm not in _HISTORY_STATUS_TABS:
        status_norm = "ALL"
    processed = [
        req
        for req in all_requests
        if str(req.get("status") or "").upper() != "PENDING"
    ]
    if status_norm != "ALL":
        processed = [
            req
            for req in processed
            if str(req.get("status") or "").upper() == status_norm
        ]
    query_norm = (query or "").strip()[:200]
    if query_norm:
        terms = [term.casefold() for term in query_norm.split() if term]

        def _matches(req: Dict[str, Any]) -> bool:
            parts: List[str] = [
                str(req.get("request_id") or ""),
                str(req.get("purpose") or ""),
                str(req.get("question") or ""),
                str(req.get("decision_note") or ""),
                str(req.get("requester_id") or ""),
                str(req.get("requester_agent") or ""),
                _requester_label(service, str(req.get("requester_id") or "")),
                str(req.get("status") or ""),
            ]
            for item in req.get("items") or []:
                parts.extend(
                    str(item.get(key) or "")
                    for key in (
                        "resource_title",
                        "resource_id",
                        "approved_mode",
                        "decision_note",
                        "status",
                    )
                )
            haystack = " ".join(parts).casefold()
            return all(term in haystack for term in terms)

        processed = [req for req in processed if _matches(req)]
    filtered_total = len(processed)
    page_items, current_page, total_pages, _total = _paginate(processed, page, per_page)

    head = (
        '<div class="page-head">'
        "<div><h1>审批历史</h1>"
        '<p class="muted">展示已处理批次（APPROVED / PARTIAL / DENIED / EXPIRED），'
        "支持按状态与关键词筛选并分页查看；包括逐项决定、批准形态、关联授权最新状态"
        "（含已吊销/已过期）与备注；待审批批次请回到待审批首页处理。</p></div>"
        f'<span class="pill pill-info">已处理 {esc(filtered_total)} 批</span>'
        "</div>"
    )
    tabs_html = _render_status_tabs(
        "/history",
        _HISTORY_STATUS_TABS,
        status_norm,
        extra={"q": query_norm} if query_norm else None,
    )
    search_html = (
        '<form class="search-form" method="get" action="/history">'
        f'<input type="hidden" name="status" value="{esc(status_norm)}">'
        '<div class="grow">'
        '<label for="history-q">搜索关键词（批次号 / 用途 / 资源标题 / 请求方 / 备注）</label>'
        f'<input type="search" id="history-q" name="q" maxlength="200" value="{esc(query_norm)}" '
        'placeholder="例如：预算 或 拒绝理由">'
        "</div>"
        f'<div style="flex:0 1 120px"><label for="history-per-page">每页条数</label>'
        f'<select id="history-per-page" name="per_page">'
        f'<option value="10"{" selected" if int(per_page) == 10 else ""}>10</option>'
        f'<option value="30"{" selected" if int(per_page) == 30 else ""}>30（默认）</option>'
        f'<option value="50"{" selected" if int(per_page) == 50 else ""}>50</option>'
        "</select></div>"
        '<button type="submit" class="btn">筛选历史</button>'
        "</form>"
    )

    cards: List[str] = []
    for req in page_items:
        eid = esc(req.get("request_id") or "")
        items = req.get("items") or []
        requester_label = _requester_label(service, str(req.get("requester_id") or ""))
        question = req.get("question") or ""
        question_html = (
            '<span class="k" style="margin-top:8px">关注问题 question</span>'
            f'<div class="question">{esc(question)}</div>'
            if question
            else ""
        )
        batch_note = req.get("decision_note") or ""
        batch_note_html = (
            '<div class="purpose-box"><span class="k">整批审批备注</span>'
            f'<div class="purpose">{esc(batch_note)}</div></div>'
            if batch_note
            else ""
        )
        rows: List[str] = []
        for item in items:
            grant_id = item.get("grant_id")
            if grant_id:
                grant_bits: List[str] = [f"<code>{esc(grant_id)}</code>"]
                if item.get("grant_status"):
                    grant_bits.append(_status_badge(str(item.get("grant_status"))))
                if item.get("grant_expires_at"):
                    grant_bits.append(
                        f'<div class="muted">过期：{esc(item.get("grant_expires_at"))}</div>'
                    )
                grant_html = " ".join(grant_bits)
            else:
                grant_html = '<span class="muted">-</span>'
            approved_mode = item.get("approved_mode")
            approved_html = (
                f"<code>{esc(approved_mode)}</code>"
                if approved_mode
                else '<span class="muted">-</span>'
            )
            item_note = item.get("decision_note") or ""
            note_html = (
                esc(item_note) if item_note else '<span class="muted">-</span>'
            )
            rows.append(
                "<tr>"
                f'<td><strong>{esc(item.get("resource_title"))}</strong>'
                f'<div class="muted mono">{esc(item.get("resource_id"))}</div></td>'
                f'<td>{_zone_badge(item.get("zone"))}</td>'
                f'<td>{_status_badge(item.get("status"))}</td>'
                f'<td>{approved_html}</td>'
                f'<td>{grant_html}</td>'
                f'<td>{note_html}</td>'
                "</tr>"
            )
        cards.append(
            f'<section class="card" id="hist-{eid}">'
            '<div class="card-head">'
            f'<div><h2>已处理审批批次</h2><div class="req-id">{eid}</div></div>'
            f'<div>{_status_badge(req.get("status"))} '
            f'<span class="pill pill-muted">{esc(len(items))} 项</span></div>'
            "</div>"
            '<div class="meta">'
            f'<div><span class="k">请求方</span>{esc(requester_label)}</div>'
            f'<div><span class="k">请求 Agent</span>{esc(req.get("requester_agent") or "-")}</div>'
            f'<div><span class="k">创建时间 UTC</span>{esc(req.get("created_at"))}</div>'
            f'<div><span class="k">决定时间 UTC</span>{esc(req.get("decided_at") or "-")}</div>'
            "</div>"
            '<div class="purpose-box">'
            '<span class="k">申请用途 purpose</span>'
            f'<div class="purpose">{esc(req.get("purpose"))}</div>'
            f"{question_html}"
            "</div>"
            f"{batch_note_html}"
            '<div class="table-wrap"><table><thead><tr>'
            "<th>资源</th><th>分区</th><th>条目状态</th><th>批准形态</th>"
            "<th>授权及最新状态</th><th>单项备注</th>"
            f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
            "</section>"
        )
    if cards:
        cards_html = "".join(cards)
    else:
        cards_html = (
            '<div class="empty">当前筛选条件下没有已处理的审批批次。'
            '<div style="margin-top:12px"><a class="btn btn-secondary" href="/">返回待审批</a> '
            '<a class="btn btn-secondary" href="/history">查看全部历史</a></div></div>'
        )
    pagination = _render_pagination(
        "/history",
        {
            "status": status_norm,
            "q": query_norm,
            "per_page": int(per_page),
        },
        current_page,
        total_pages,
        filtered_total,
    )
    body = head + tabs_html + search_html + pagination + cards_html + pagination
    policy = service.get_my_access_policy()
    return _page(
        "审批历史 · ClearLink",
        body,
        user=service.user_id,
        display_name=user["display_name"],
        role=user["role"],
        active="history",
        is_owner=True,
        pending_count=_nav_pending_count(service),
        remote_pending_count=_pending_join_count(service),
        banner_html=_render_passthrough_banner(service, csrf_token, policy),
        script_nonce=script_nonce,
    )


def _render_catalog(
    service: ClearLinkService,
    query: str,
    zone_filter: str = "ALL",
    *,
    csrf_token: str = "",
    script_nonce: str = "",
    zone_updated: bool = False,
    revoked_count: int = 0,
    wiki_version: Optional[int] = None,
) -> str:
    """数据目录：支持分区筛选/关键词搜索，机主可在线修改分区与编辑发布 Wiki。"""
    zone_norm = (zone_filter or "ALL").strip().upper()
    if zone_norm not in ("ALL", "GREEN", "AMBER", "RED"):
        zone_norm = "ALL"
    if zone_norm == "RED":
        # service.search_catalog 禁止显式传 zone=RED；按目录可见性取全量后按 RED 过滤
        raw_data = service.search_catalog(query=query)
        items = [item for item in (raw_data.get("items") or []) if item.get("zone") == "RED"]
        data: Dict[str, Any] = {"count": len(items), "total": len(items)}
    elif zone_norm in ("GREEN", "AMBER"):
        data = service.search_catalog(query=query, zone=zone_norm)
        items = data.get("items") or []
    else:
        data = service.search_catalog(query=query)
        items = data.get("items") or []
    user = service.user
    is_owner = user["role"] in _OWNER_ROLES
    user_q = esc(urlencode({"user": service.user_id}))
    flash_html = ""
    if zone_updated:
        flash_html = (
            '<div id="catalog-flash" class="flash">'
            f"资源分区已更新（已同步撤销该资源活跃授权 {esc(revoked_count)} 项），"
            "审计日志已记录 <code>resource_zone_updated</code>。</div>"
        )
    elif wiki_version is not None:
        flash_html = (
            '<div id="catalog-flash" class="flash">'
            f"Wiki 摘要已发布，新版本 v{esc(wiki_version)}，"
            "审计日志已记录 <code>wiki_published</code>。</div>"
        )

    def zone_href(target: str) -> str:
        params: Dict[str, Any] = {"zone": target}
        if query:
            params["q"] = query
        return "/catalog?" + urlencode(params)

    tab_parts: List[str] = ['<nav class="tabs" aria-label="分区筛选">']
    for tab_value, tab_label in (
        ("ALL", "全部分区 ALL"),
        ("GREEN", "绿色区 GREEN"),
        ("AMBER", "黄色区 AMBER"),
        ("RED", "红色区 RED"),
    ):
        css = ' class="active"' if zone_norm == tab_value else ""
        tab_parts.append(
            f'<a{css} href="{esc(zone_href(tab_value))}">{esc(tab_label)}</a>'
        )
    tab_parts.append("</nav>")
    tabs_html = "".join(tab_parts)

    zone_options_html = "".join(
        f'<option value="{esc(value)}"{" selected" if zone_norm == value else ""}>{esc(label)}</option>'
        for value, label in (
            ("ALL", "全部分区 ALL"),
            ("GREEN", "绿色区 GREEN"),
            ("AMBER", "黄色区 AMBER"),
            ("RED", "红色区 RED"),
        )
    )
    search_html = (
        '<form class="search-form" method="get" action="/catalog">'
        f'<input type="hidden" name="user" value="{esc(service.user_id)}">'
        '<div style="flex:0 1 170px">'
        '<label for="catalog-zone">分区筛选</label>'
        f'<select id="catalog-zone" name="zone">{zone_options_html}</select>'
        "</div>"
        '<div class="grow">'
        '<label for="q">搜索绿色区、黄色区与可见红色区（标题 / 分类 / Wiki 摘要）</label>'
        f'<input type="search" id="q" name="q" maxlength="200" value="{esc(query)}" '
        'placeholder="例如：预算 候选人 风险">'
        "</div>"
        '<button type="submit" class="btn">搜索目录</button>'
        "</form>"
    )
    head = (
        '<div class="page-head">'
        "<div><h1>数据目录</h1>"
        '<p class="muted">展示绿色区（GREEN，可直接读取）、黄色区（AMBER，默认仅 Wiki 摘要可见，'
        "读取正文需机主批量审批）以及机主开放人工审批或通行模式的红色区（RED）；"
        "机主可在属于自己且可见的资源卡片内直接调整分区与编辑发布 Wiki 摘要。</p></div>"
        f'<span class="pill pill-info">共 {esc(data.get("count", len(items)))} 条</span>'
        "</div>"
    )

    def _wiki_form(item: Dict[str, Any], res_id: str) -> str:
        wiki = item.get("wiki") if isinstance(item.get("wiki"), dict) else {}
        abstract = str(wiki.get("abstract") or "")
        topics = "\n".join(str(v) for v in (wiki.get("topics") or []))
        entities = "\n".join(str(v) for v in (wiki.get("entities") or []))
        highlights = "\n".join(str(v) for v in (wiki.get("highlights") or []))
        questions = "\n".join(str(v) for v in (wiki.get("suggested_questions") or []))
        return (
            '<details class="wiki-editor">'
            "<summary>编辑并发布 Wiki 摘要</summary>"
            '<form method="post" action="/catalog/wiki" class="wiki-form" autocomplete="off">'
            f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
            f'<input type="hidden" name="user" value="{esc(service.user_id)}">'
            f'<input type="hidden" name="resource_id" value="{esc(res_id)}">'
            '<div><label for="wiki-abstract-'
            f'{esc(res_id)}">摘要 abstract（10~800 字，必填）</label>'
            f'<textarea id="wiki-abstract-{esc(res_id)}" name="abstract" rows="3" '
            f'maxlength="800" required>{esc(abstract)}</textarea></div>'
            '<div><label for="wiki-topics-'
            f'{esc(res_id)}">主题 topics（每行一项）</label>'
            f'<textarea id="wiki-topics-{esc(res_id)}" name="topics" rows="2">{esc(topics)}</textarea></div>'
            '<div><label for="wiki-entities-'
            f'{esc(res_id)}">涉及实体 entities（每行一项）</label>'
            f'<textarea id="wiki-entities-{esc(res_id)}" name="entities" rows="2">{esc(entities)}</textarea></div>'
            '<div><label for="wiki-highlights-'
            f'{esc(res_id)}">要点 highlights（每行一项）</label>'
            f'<textarea id="wiki-highlights-{esc(res_id)}" name="highlights" rows="2">{esc(highlights)}</textarea></div>'
            '<div><label for="wiki-questions-'
            f'{esc(res_id)}">可回答问题 suggested_questions（每行一项）</label>'
            f'<textarea id="wiki-questions-{esc(res_id)}" name="suggested_questions" rows="2">{esc(questions)}</textarea></div>'
            '<div class="muted">发布前会执行 DLP 敏感信息校验；包含密钥、证件号、银行卡号等敏感值时会被拒绝并返回错误类型。</div>'
            '<div><button type="submit" class="btn btn-secondary btn-sm">发布 Wiki 摘要</button></div>'
            "</form>"
            "</details>"
        )

    if not items:
        cards = (
            '<div class="empty">当前筛选条件下没有匹配的资源。'
            "可尝试切换分区、清空关键词，或调整搜索条件。"
            '<div style="margin-top:12px"><a class="btn btn-secondary" href="/catalog">'
            "查看全部分区目录</a></div></div>"
        )
    else:
        rendered: List[str] = []
        for item in items:
            zone = item.get("zone")
            access = item.get("access")
            allowed_purposes = item.get("allowed_purposes")
            wiki = item.get("wiki")
            res_id = str(item.get("resource_id") or "")
            owned = is_owner and str(item.get("owner_id") or "") == service.user_id
            purposes_html = ""
            if allowed_purposes:
                chips = "".join(
                    f'<span class="chip">{esc(p)}</span>' for p in allowed_purposes
                )
                purposes_html = (
                    '<div class="wiki-row"><span class="wiki-label">允许用途</span>'
                    f'<div class="chips">{chips}</div></div>'
                )
            purposes_block = (
                f'<div class="wiki">{purposes_html}</div>' if purposes_html else ""
            )
            if access == "passthrough":
                detail_html = (
                    '<div class="tip-box">机主已开启通行模式：可直接通过 '
                    "<code>clearlink_read_resource</code> 读取该资源（原文，仍写入审计）。</div>"
                )
                if zone in ("AMBER", "RED") and isinstance(wiki, dict):
                    detail_html += _render_wiki(wiki) + purposes_block
            elif zone == "AMBER":
                detail_html = _render_wiki(wiki) + purposes_block
            elif zone == "RED":
                if isinstance(wiki, dict):
                    detail_html = _render_wiki(wiki) + purposes_block
                else:
                    detail_html = (
                        '<div class="wiki wiki-missing">红色区（机主人工审批模式）：无需 Wiki 摘要，'
                        "可直接通过 <code>clearlink_request_access</code> 提交批量申请，等待机主审批。</div>"
                    )
            else:
                detail_html = (
                    '<p class="muted">绿色区资源可直接通过 <code>clearlink_read_resource</code> 读取，无需审批。</p>'
                )
            message = item.get("message") or ""
            ops_html = ""
            if owned:
                dlp_summary: Optional[Dict[str, Any]] = None
                try:
                    dlp_summary = service.get_resource_dlp_summary(res_id)
                except ClearLinkError:
                    dlp_summary = None
                high_risk = bool(
                    isinstance(dlp_summary, dict) and dlp_summary.get("high_risk")
                )
                total_hits = int(dlp_summary.get("total_hits") or 0) if isinstance(dlp_summary, dict) else 0
                zone_select = "".join(
                    f'<option value="{esc(z)}"{" selected" if str(zone) == z else ""}>{esc(_ZONE_SHORT.get(z, z))}</option>'
                    for z in ("GREEN", "AMBER", "RED")
                )
                zone_warn = ""
                if high_risk:
                    zone_warn = (
                        '<div class="zone-warn" data-zone-high-risk-warning="1">'
                        f"⚠️ 高敏警示：该资源命中高敏敏感信息（命中 {total_hits} 处："
                        f"{esc(_dlp_counts_text(dlp_summary.get('counts') if dlp_summary else {}))}）。"
                        "移动到绿色区 GREEN 后将公开可读，请二次确认并先完成脱敏！</div>"
                    )
                zone_form = (
                    '<form method="post" action="/catalog/zone" class="zone-form" '
                    f'data-catalog-zone-form="1" data-high-risk="{1 if high_risk else 0}" '
                    f'data-resource-title="{esc(item.get("title") or res_id)}" autocomplete="off">'
                    f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
                    f'<input type="hidden" name="user" value="{esc(service.user_id)}">'
                    f'<input type="hidden" name="resource_id" value="{esc(res_id)}">'
                    f'<div><label for="zone-{esc(res_id)}">修改分区</label>'
                    f'<select id="zone-{esc(res_id)}" name="zone">{zone_select}</select></div>'
                    f'<div><label for="zone-reason-{esc(res_id)}">修改原因（可选，写入审计）</label>'
                    f'<input type="text" id="zone-reason-{esc(res_id)}" name="reason" '
                    'maxlength="300" placeholder="例如：完成脱敏后降级为绿色区"></div>'
                    '<div><button type="submit" class="btn btn-secondary btn-sm">更新分区</button></div>'
                    f"{zone_warn}"
                    "</form>"
                )
                if zone == "AMBER":
                    wiki_part = _wiki_form(item, res_id)
                else:
                    wiki_part = (
                        '<div class="muted">仅黄色区（AMBER）资源支持发布 Wiki 摘要。</div>'
                    )
                ops_html = (
                    '<div class="catalog-ops">'
                    f"{zone_form}{wiki_part}"
                    f'<div class="muted">DLP 预检：{_render_dlp_badge(dlp_summary)}</div>'
                    "</div>"
                )
            rendered.append(
                '<section class="card">'
                '<div class="card-head">'
                f'<div><h2>{esc(item.get("title"))}</h2>'
                f'<span class="item-sub mono">{esc(res_id)}</span></div>'
                f"<div>{_zone_badge(zone)}</div>"
                "</div>"
                '<div class="meta">'
                f'<div><span class="k">分类 category</span>{esc(item.get("category") or "-")}</div>'
                f'<div><span class="k">机主 owner</span>{esc(item.get("owner_id") or "-")}</div>'
                f'<div><span class="k">媒体类型</span>{esc(item.get("media_type") or "-")}</div>'
                f'<div><span class="k">访问方式</span>{esc(item.get("access") or "-")}</div>'
                "</div>"
                f"{detail_html}"
                f'<p class="muted">{esc(message)}</p>'
                f"{ops_html}"
                "</section>"
            )
        cards = "".join(rendered)
    body = (
        flash_html
        + f'<div class="tip-box">目录只展示可公开的标题、分类与 Wiki 摘要，不输出资源原文；'
        f"搜索当前以 <code>?{user_q}</code> 身份执行。机主可在自己的资源卡片内调整分区与发布 Wiki 摘要。</div>"
        + head
        + tabs_html
        + search_html
        + cards
    )
    policy = service.get_my_access_policy() if is_owner else {}
    scripts = [_CATALOG_SCRIPT] if is_owner else []
    return _page(
        "数据目录 · ClearLink",
        body,
        user=service.user_id,
        display_name=user["display_name"],
        role=user["role"],
        active="catalog",
        is_owner=is_owner,
        pending_count=_nav_pending_count(service) if is_owner else None,
        remote_pending_count=_pending_join_count(service) if is_owner else None,
        banner_html=_render_passthrough_banner(service, csrf_token, policy) if is_owner else "",
        script_nonce=script_nonce,
        scripts=scripts,
    )


def _audit_detail_text(event: Dict[str, Any]) -> str:
    detail = event.get("detail")
    if isinstance(detail, str):
        return detail
    try:
        return json.dumps(detail if detail is not None else {}, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        return str(detail)


def _render_audit(
    service: ClearLinkService,
    *,
    query: str = "",
    action_filter: str = "ALL",
    page: int = 1,
    per_page: int = 30,
    csrf_token: str = "",
    script_nonce: str = "",
) -> str:
    """审计日志页：支持关键词/动作筛选与分页（取消固定 80 条上限），并提供证据包导出入口。"""
    # 直接读取最近 1000 条（store 上限），不再硬编码 80 条；最新事件排在最前
    all_events = list(reversed(service.store.list_audit(1000)))
    chain = service.store.verify_audit_chain()
    user = service.user
    query_norm = (query or "").strip()[:200]
    action_norm = (action_filter or "ALL").strip()
    filtered: List[Dict[str, Any]] = []
    terms = [term.casefold() for term in query_norm.split() if term]
    for event in all_events:
        action_text = str(event.get("action") or "")
        if action_norm.upper() != "ALL" and action_text.casefold() != action_norm.casefold():
            if action_norm.casefold() not in action_text.casefold():
                continue
        if terms:
            haystack = " ".join(
                [
                    action_text,
                    str(event.get("actor_id") or ""),
                    str(event.get("target_type") or ""),
                    str(event.get("target_id") or ""),
                    str(event.get("ts") or ""),
                    _audit_detail_text(event),
                ]
            ).casefold()
            if not all(term in haystack for term in terms):
                continue
        filtered.append(event)
    filtered_total = len(filtered)
    page_events, current_page, total_pages, _total = _paginate(filtered, page, per_page)

    valid = bool(chain.get("valid"))
    if valid:
        chain_html = (
            '<div class="chain-ok">审计哈希链校验通过：'
            f'共 {esc(chain.get("count", 0))} 条事件，未发现断链或内容篡改。</div>'
        )
    else:
        chain_html = (
            '<div class="chain-bad">审计哈希链校验失败：'
            f'broken_at={esc(chain.get("broken_at"))}，'
            f'原因：{esc(chain.get("reason") or "unknown")}。</div>'
        )
    rows: List[str] = []
    for event in page_events:
        detail_text = _audit_detail_text(event)
        event_hash = str(event.get("event_hash") or "")
        short_hash = event_hash[:12] + ("…" if len(event_hash) > 12 else "")
        rows.append(
            "<tr>"
            f'<td class="mono">{esc(event.get("seq"))}</td>'
            f'<td class="mono">{esc(event.get("ts"))}</td>'
            f'<td>{esc(event.get("actor_id"))}</td>'
            f'<td><code>{esc(event.get("action"))}</code></td>'
            f'<td>{esc(event.get("target_type"))}<br><span class="mono muted">{esc(event.get("target_id"))}</span></td>'
            f'<td><div class="detail">{esc(detail_text)}</div></td>'
            f'<td class="mono" title="{esc(event_hash)}">{esc(short_hash)}</td>'
            "</tr>"
        )
    table_html = (
        '<div class="table-wrap"><table><thead><tr>'
        "<th>seq</th><th>时间 UTC</th><th>操作者</th><th>动作</th>"
        "<th>目标</th><th>详情（元数据）</th><th>event_hash</th>"
        "</tr></thead><tbody>"
        + ("".join(rows) if rows else '<tr><td colspan="7" class="muted">暂无匹配的审计事件</td></tr>')
        + "</tbody></table></div>"
    )
    head = (
        '<div class="page-head">'
        "<div><h1>审计日志</h1>"
        '<p class="muted">审计事件仅记录元数据（ID、类型、计数、哈希、模式），不写入原文或敏感值；'
        "事件通过 prev_hash / event_hash 串成防篡改哈希链。支持关键词/动作筛选与分页，"
        "可导出带哈希链校验结果的 JSON 证据包。</p></div>"
        f'<div class="btn-row"><span class="pill pill-muted">查看者 {esc(service.user_id)}</span>'
        '<a class="btn btn-secondary btn-sm" id="audit-export-link" href="/audit/export" '
        'download>导出 JSON 证据包</a></div>'
        "</div>"
    )
    action_options = ["ALL"] + sorted(
        {str(event.get("action") or "") for event in all_events if event.get("action")}
    )
    action_select = "".join(
        f'<option value="{esc(value)}"{" selected" if value.casefold() == action_norm.casefold() else ""}>{esc(value)}</option>'
        for value in action_options
    )
    search_html = (
        '<form class="search-form" method="get" action="/audit">'
        '<div style="flex:0 1 200px">'
        '<label for="audit-action">动作筛选</label>'
        f'<select id="audit-action" name="action">{action_select}</select>'
        "</div>"
        '<div class="grow">'
        '<label for="audit-q">关键词搜索（动作 / 操作者 / 目标 / 详情元数据 / 时间）</label>'
        f'<input type="search" id="audit-q" name="q" maxlength="200" value="{esc(query_norm)}" '
        'placeholder="例如：batch_decided 或 alice">'
        "</div>"
        f'<div style="flex:0 1 120px"><label for="audit-per-page">每页条数</label>'
        f'<select id="audit-per-page" name="per_page">'
        f'<option value="10"{" selected" if int(per_page) == 10 else ""}>10</option>'
        f'<option value="30"{" selected" if int(per_page) == 30 else ""}>30（默认）</option>'
        f'<option value="50"{" selected" if int(per_page) == 50 else ""}>50</option>'
        "</select></div>"
        '<button type="submit" class="btn">筛选日志</button>'
        "</form>"
    )
    warnings_html = (
        '<div class="tip-box">提示：每次审批提交都会记录 <code>batch_decided</code>，'
        "获批条目另记 <code>grant_issued</code>；当前列表共匹配 "
        f"<strong>{esc(filtered_total)}</strong> 条事件。</div>"
    )
    pagination = _render_pagination(
        "/audit",
        {
            "q": query_norm,
            "action": action_norm,
            "per_page": int(per_page),
        },
        current_page,
        total_pages,
        filtered_total,
    )
    body = head + chain_html + search_html + warnings_html + pagination + table_html + pagination
    policy = service.get_my_access_policy()
    return _page(
        "审计日志 · ClearLink",
        body,
        user=service.user_id,
        display_name=user["display_name"],
        role=user["role"],
        active="audit",
        is_owner=True,
        pending_count=_nav_pending_count(service),
        remote_pending_count=_pending_join_count(service),
        banner_html=_render_passthrough_banner(service, csrf_token, policy),
        script_nonce=script_nonce,
    )


def _build_audit_export_payload(service: ClearLinkService) -> Dict[str, Any]:
    """构造审计证据包：仅含审计元数据事件与哈希链校验结果，不含原文或密钥。"""
    events = service.store.list_audit(1000)
    chain = service.store.verify_audit_chain()
    exported_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    safe_events: List[Dict[str, Any]] = []
    forbidden_keys = {"content", "raw", "raw_content", "plaintext", "secret", "token", "password"}
    for event in events:
        copied = dict(event)
        detail = copied.get("detail")
        if isinstance(detail, dict):
            copied["detail"] = {
                key: value for key, value in detail.items() if str(key) not in forbidden_keys
            }
        safe_events.append(copied)
    return {
        "schema": "clearlink-audit-evidence-v1",
        "exported_at": exported_at,
        "exported_by": service.user_id,
        "viewer": service.user_id,
        "chain_valid": bool(chain.get("valid")),
        "chain": chain,
        "event_count": len(safe_events),
        "events": safe_events,
        "note": "仅包含审计元数据与哈希链校验结果，不包含资源原文或密钥。",
    }


# ---------------------------------------------------------------- 远程协作（/remote）


def _render_join_request_card(
    service: ClearLinkService, req: Dict[str, Any], csrf_token: str
) -> str:
    """待审批远程敲门建联申请卡片：含批准/拒绝表单与账号冲突防接管提示。"""
    owner_id = service.user_id
    rid = str(req.get("id") or req.get("request_id") or "")
    eid = esc(rid)
    requested_user = str(req.get("requested_user_id") or "")
    existing_user = (
        service.store.get_user(requested_user) if requested_user else None
    )
    conflict_warning = ""
    prefill_user = requested_user
    if existing_user is not None:
        # 与本地已有用户冲突时，绝不预填原账号 ID，改为可安全新建的 guest_<申请ID尾8位>
        safe_tail = "".join(ch for ch in rid[-8:] if ch.isalnum())[-8:]
        if len(safe_tail) < 8:
            safe_tail = (safe_tail + secrets.token_hex(4))[:8]
        prefill_user = f"guest_{safe_tail}"
        existing_role = str(existing_user.get("role") or "unknown")
        conflict_warning = (
            f'<div class="conflict-warning" id="join-conflict-{eid}" '
            'style="background:#fef2f2;border:1px solid #fca5a5;border-left:4px solid #dc2626;'
            'color:#991b1b;font-weight:700;padding:10px 12px;border-radius:8px;'
            'margin:10px 0;">'
            f"注意：访客请求的账号 ID {esc(requested_user)} 与本地已有用户"
            f"（role={esc(existing_role)}）冲突，已自动改为安全新 ID，"
            f"切勿直接绑定到高权/本人账号（已预填安全新 ID：{esc(prefill_user)}）"
            "</div>"
        )
    label = str(req.get("label") or "")
    label_html = (
        f'<div><span class="k">标签 / 备注</span>{esc(label)}</div>' if label else ""
    )
    return (
        f'<section class="card" id="join-{eid}">'
        '<div class="card-head">'
        f'<div><h2>待审批远程建联申请</h2><div class="req-id">{eid}</div></div>'
        f'<div>{_status_badge(req.get("status"))}</div>'
        "</div>"
        '<div class="meta">'
        f'<div><span class="k">申请访客 requester_name</span>{esc(req.get("requester_name"))}</div>'
        f'<div><span class="k">所属组织 org</span>{esc(req.get("org"))}</div>'
        f'<div><span class="k">期望绑定用户 ID</span>'
        f'{esc(requested_user or "（留空自动生成 guest_xxxxxxxx）")}</div>'
        f'<div><span class="k">创建时间 UTC</span>{esc(req.get("created_at"))}</div>'
        f'<div><span class="k">过期时间 UTC</span>{esc(req.get("expires_at"))}</div>'
        f"{label_html}"
        "</div>"
        '<div class="purpose-box">'
        '<span class="k">申请用途 purpose</span>'
        f'<div class="purpose">{esc(req.get("purpose"))}</div>'
        "</div>"
        '<form method="post" action="/remote/join/decide" autocomplete="off">'
        f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
        f'<input type="hidden" name="user" value="{esc(owner_id)}">'
        f'<input type="hidden" name="request_id" value="{eid}">'
        f"{conflict_warning}"
        '<div class="decision-row">'
        "<div>"
        f'<label for="join-user-{eid}">批准后的用户 ID（可留空自动生成 guest_xxxxxxxx）</label>'
        f'<input type="text" id="join-user-{eid}" name="user_id" maxlength="64" '
        f'value="{esc(prefill_user)}" placeholder="留空按访客名自动生成 guest_xxxxxxxx">'
        "</div>"
        "<div>"
        f'<label for="join-role-{eid}">批准角色（禁止直接授予 admin）</label>'
        f'<select id="join-role-{eid}" name="role">'
        '<option value="member" selected>member（普通成员）</option>'
        '<option value="owner">owner（机主）</option>'
        "</select>"
        "</div>"
        "<div>"
        f'<label for="join-clearance-{eid}">批准密级 clearance（默认 AMBER）</label>'
        f'<select id="join-clearance-{eid}" name="clearance">'
        '<option value="GREEN">GREEN · 绿色区</option>'
        '<option value="AMBER" selected>AMBER · 黄色区（默认）</option>'
        '<option value="RED">RED · 红色区</option>'
        "</select>"
        "</div>"
        "<div>"
        f'<label for="join-ttl-{eid}">Token 有效期</label>'
        f'<select id="join-ttl-{eid}" name="token_ttl_seconds">'
        '<option value="604800">7天</option>'
        '<option value="2592000" selected>30天（默认）</option>'
        '<option value="7776000">90天</option>'
        "</select>"
        "</div>"
        "</div>"
        "<div style=\"margin-top:12px\">"
        f'<label for="join-note-{eid}">审批备注（可选，≤300 字）</label>'
        f'<input type="text" id="join-note-{eid}" name="note" maxlength="300" '
        'placeholder="例如：同意建立协作，仅限绿色与黄色区联合分析">'
        "</div>"
        '<div class="btn-row" style="margin-top:12px">'
        '<button type="submit" name="decision" value="approve" class="btn">批准建联</button>'
        '<button type="submit" name="decision" value="deny" class="btn btn-danger">拒绝</button>'
        "</div>"
        "</form>"
        "</section>"
    )


def _render_processed_joins(records: Sequence[Dict[str, Any]]) -> str:
    """折叠展示近期已处理的建联申请记录。"""
    rows: List[str] = []
    for req in list(records)[:30]:
        rid = str(req.get("id") or req.get("request_id") or "")
        decided_at = req.get("decided_at") or "-"
        approved_user = req.get("approved_user_id") or "-"
        note = req.get("decision_note") or ""
        rows.append(
            "<tr>"
            f'<td class="mono">{esc(rid)}</td>'
            f'<td>{esc(req.get("requester_name"))}'
            f'<div class="muted">{esc(req.get("org"))}</div></td>'
            f'<td>{_status_badge(req.get("status"))}</td>'
            f'<td>{esc(req.get("decided_by") or "-")}'
            f'<div class="muted">{esc(decided_at)}</div></td>'
            f'<td class="mono">{esc(approved_user)}</td>'
            f"<td>{esc(note)}</td>"
            "</tr>"
        )
    if rows:
        table_html = (
            '<div class="table-wrap"><table><thead><tr>'
            "<th>申请 ID</th><th>访客 / 组织</th><th>状态</th>"
            "<th>处理人 / 时间 UTC</th><th>批准用户</th><th>备注</th>"
            f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
        )
    else:
        table_html = '<div class="muted" style="margin-top:8px">暂无已处理的建联记录。</div>'
    return (
        '<details class="processed-joins" id="processed-joins">'
        f"<summary>已处理建联记录（{esc(len(records))}）</summary>"
        f"{table_html}"
        "</details>"
    )


def _render_remote_token_table(
    service: ClearLinkService,
    tokens: Sequence[Dict[str, Any]],
    csrf_token: str,
) -> str:
    """远程 Token 管理表：仅展示前缀/用户/状态/时间，ACTIVE 可立即吊销。"""
    rows: List[str] = []
    for token in tokens:
        token_id = str(token.get("id") or token.get("token_id") or "")
        status = str(token.get("status") or "")
        prefix = str(token.get("token_prefix") or "")
        user_id = str(token.get("user_id") or "")
        user = service.store.get_user(user_id)
        if user is not None:
            user_html = (
                f'{esc(user.get("display_name"))}'
                f'<div class="muted mono">{esc(user_id)}</div>'
            )
        else:
            user_html = esc(user_id or "-")
        last_used = token.get("last_used_at") or "从未使用"
        expires = token.get("expires_at") or "-"
        label = token.get("label") or ""
        if status.upper() == "ACTIVE":
            user_label = user.get("display_name") if user is not None else user_id
            confirm_msg = (
                f"确认立即吊销该远程访问凭证？受影响用户：{user_label}（{user_id}）；"
                f"凭证前缀：{prefix or '-'}。吊销后对方将立即断连且不可恢复。"
            )
            action_html = (
                '<form method="post" action="/remote/token/revoke" class="inline-form" '
                f'data-confirm-message="{esc(confirm_msg)}">'
                f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
                f'<input type="hidden" name="user" value="{esc(service.user_id)}">'
                f'<input type="hidden" name="token_id" value="{esc(token_id)}">'
                '<button type="submit" class="btn btn-danger btn-sm">立即断连吊销</button>'
                "</form>"
            )
        else:
            action_html = '<span class="muted">-</span>'
        rows.append(
            "<tr>"
            f'<td><code>{esc(prefix)}</code></td>'
            f"<td>{user_html}</td>"
            f'<td>{esc(label or "-")}</td>'
            f"<td>{_status_badge(status)}</td>"
            f'<td>{esc(last_used)}</td>'
            f"<td>{esc(expires)}</td>"
            f"<td>{action_html}</td>"
            "</tr>"
        )
    if not rows:
        return (
            '<div class="empty">暂无远程访问凭证。批准建联或兑换一次性邀请后，'
            "凭证会出现在这里。</div>"
        )
    return (
        '<div class="table-wrap"><table><thead><tr>'
        "<th>凭证前缀</th><th>绑定用户</th><th>标签</th><th>状态</th>"
        "<th>最后使用时间 UTC</th><th>过期时间 UTC</th><th>操作</th>"
        f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
    )


def _render_portal_entry_card(public_url: Optional[str]) -> str:
    """渲染「当前公网访客门户入口」卡片：仅展示公开 /portal 地址与原生 SVG 二维码。

    安全约束：二维码内容仅为 <public_url>/portal，绝不含任何明文 Token、配对码或访问令牌。
    """
    try:
        normalized_public = _normalize_public_url(public_url)
    except ValidationError:
        return ""
    if not normalized_public:
        return ""
    portal_home = _build_portal_url(normalized_public)
    try:
        portal_svg = render_qr_svg(
            portal_home,
            box_size=4,
            border=4,
            title="扫码打开 ClearLink 访客门户",
        )
        qr_inner = (
            '<div class="qr-box" id="portal-qr" data-qr-url="'
            f'{esc(portal_home)}">{portal_svg}</div>'
        )
    except ValueError:
        qr_inner = (
            '<div class="warning-box" id="portal-qr-error">公网门户地址过长，无法生成二维码；'
            "请直接复制下方门户地址发送给合作方。</div>"
        )
    return (
        '<section class="card" id="remote-portal-card">'
        '<div class="card-head">'
        "<div><h2>当前公网访客门户入口</h2>"
        '<div class="muted">已配置公网网关地址（serve-ui --public-url 或 CLEARLINK_PUBLIC_URL）。'
        "下方二维码仅包含公开的 /portal 入口地址，绝不含任何明文 Token 或配对码；"
        "合作方用手机相机扫码或电脑打开即可主动敲门申请建联。</div></div>"
        '<span class="pill pill-info">公网入口</span>'
        "</div>"
        f"{qr_inner}"
        '<p class="muted">访客门户地址：'
        f'<a href="{esc(portal_home)}" target="_blank" rel="noopener">{esc(portal_home)}</a></p>'
        "</section>"
    )


def _render_remote(
    service: ClearLinkService,
    csrf_token: str = "",
    script_nonce: str = "",
    public_url: Optional[str] = None,
) -> str:
    """机主「远程协作」管理页：敲门建联审批 + 一次性邀请 + 远程 Token 管理。"""
    user = service.user
    auth = RemoteAuthStore(service.store)
    try:
        valid_public = _normalize_public_url(public_url) or ""
    except ValidationError:
        valid_public = ""
    all_joins = auth.list_join_requests()
    pending = [
        req
        for req in all_joins
        if str(req.get("status") or "").upper() == JOIN_PENDING
    ]
    processed = [
        req
        for req in all_joins
        if str(req.get("status") or "").upper() != JOIN_PENDING
    ]
    tokens = auth.list_tokens()

    if pending:
        pending_html = "".join(
            _render_join_request_card(service, req, csrf_token)
            for req in pending
        )
    else:
        pending_html = (
            '<div class="empty">当前没有待审批的远程建联申请。'
            "合作方在远程网关提交建联申请后会出现在这里等待审批。</div>"
        )

    flash = (
        '<div id="join-decided" class="flash">远程建联申请已处理，审计日志已记录 '
        "<code>join_request_decided</code>。</div>"
        '<div id="token-revoked" class="flash">远程访问凭证已吊销并立即断连，审计日志已记录 '
        "<code>api_token_revoked</code>。</div>"
    )
    head = (
        '<div class="page-head">'
        "<div><h1>远程协作</h1>"
        '<p class="muted">处理合作方主动敲门建联申请、生成一次性配对邀请，并管理远程合作方访问 Token；'
        "明文配对码与 Token 仅在生成时的响应页显示一次，数据库与审计链只保存 SHA-256 哈希。</p></div>"
        f'<span class="pill pill-info">待审批建联 {esc(len(pending))} 条</span>'
        "</div>"
    )

    join_section = (
        '<section class="card" id="remote-join">'
        '<div class="card-head">'
        "<div><h2>待审批建联申请（对方主动敲门）</h2>"
        '<div class="muted">访客在远程网关提交建联申请后出现在这里；批准不会直接授予 admin 角色，'
        "Token 有效期可选 7天 / 30天 / 90天；拒绝或过期后不可再领取。</div></div>"
        f'<span class="pill pill-info">{esc(len(pending))} 条待审</span>'
        "</div>"
        f"{pending_html}"
        f"{_render_processed_joins(processed)}"
        "</section>"
    )

    invite_section = (
        '<section class="card" id="remote-invite-create">'
        '<div class="card-head">'
        "<div><h2>主动发起一次性邀请</h2>"
        '<div class="muted">生成一次性配对码与邀请链接；提交后直接在响应页展示一次明文，'
        "不写入 URL。合作方需在有效期内兑换（默认 15 分钟），兑换后签发个人访问 Token。</div></div>"
        "</div>"
        '<form method="post" action="/remote/invite" autocomplete="off">'
        f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
        f'<input type="hidden" name="user" value="{esc(service.user_id)}">'
        '<div class="decision-row">'
        "<div>"
        '<label for="invite-target-user">合作方 ID（必填）</label>'
        '<input type="text" id="invite-target-user" name="target_user_id" maxlength="64" '
        'placeholder="例如 bob" required>'
        "</div>"
        "<div>"
        '<label for="invite-display-name">显示名（可选）</label>'
        '<input type="text" id="invite-display-name" name="display_name" maxlength="80" '
        'placeholder="例如 Bob（合作方）">'
        "</div>"
        "<div>"
        '<label for="invite-role">角色</label>'
        '<select id="invite-role" name="role">'
        '<option value="member" selected>member（普通成员）</option>'
        '<option value="owner">owner（机主）</option>'
        "</select>"
        "</div>"
        "<div>"
        '<label for="invite-clearance">密级 clearance（默认 AMBER）</label>'
        '<select id="invite-clearance" name="clearance">'
        '<option value="GREEN">GREEN · 绿色区</option>'
        '<option value="AMBER" selected>AMBER · 黄色区（默认）</option>'
        '<option value="RED">RED · 红色区</option>'
        "</select>"
        "</div>"
        "</div>"
        '<div style="margin-top:12px">'
        '<label for="invite-public-url">对外网关地址（可选，例如 https://xxx.ts.net）</label>'
        '<input type="text" id="invite-public-url" name="public_url" maxlength="300" '
        f'value="{esc(valid_public)}" '
        'placeholder="例如 https://xxx.ts.net（留空则只生成配对码与 --url/--code 加入命令）">'
        "</div>"
        '<div class="actions">'
        '<div class="muted">一次性邀请仅可兑换一次；请通过可信渠道发给合作方。</div>'
        '<button type="submit" class="btn">生成一次性邀请</button>'
        "</div>"
        "</form>"
        "</section>"
    )

    token_section = (
        '<section class="card" id="remote-tokens">'
        '<div class="card-head">'
        "<div><h2>远程合作方访问凭证（Token 管理）</h2>"
        '<div class="muted">仅展示 Token 前缀、绑定用户、状态、最后使用时间与过期时间，'
        "绝不展示明文 Token；吊销后立即断连并写入审计哈希链。</div></div>"
        f'<span class="pill pill-muted">共 {esc(len(tokens))} 个</span>'
        "</div>"
        f"{_render_remote_token_table(service, tokens, csrf_token)}"
        "</section>"
    )

    portal_entry_section = _render_portal_entry_card(valid_public)
    body = head + flash + portal_entry_section + join_section + invite_section + token_section
    return _page(
        "远程协作 · ClearLink",
        body,
        user=service.user_id,
        display_name=user["display_name"],
        role=user["role"],
        active="remote",
        is_owner=True,
        pending_count=_nav_pending_count(service),
        remote_pending_count=len(pending),
        banner_html=_render_passthrough_banner(
            service, csrf_token, service.get_my_access_policy()
        ),
        script_nonce=script_nonce,
    )


def _render_remote_invite_result(
    service: ClearLinkService,
    created: Dict[str, Any],
    csrf_token: str = "",
    script_nonce: str = "",
    public_url: Optional[str] = None,
) -> str:
    """POST /remote/invite 的一次性明文响应页（不经重定向，离开后不再展示）。"""
    user = service.user
    code = str(created.get("code") or "")
    invite_uri = str(created.get("invite_uri") or "")
    try:
        valid_public = _normalize_public_url(public_url)
    except ValidationError:
        valid_public = None
    portal_url = ""
    portal_home = ""
    qr_html = ""
    if valid_public:
        portal_home = _build_portal_url(valid_public)
        portal_url = _build_portal_url(valid_public, f"invite={quote(code, safe='')}")
        try:
            qr_svg = render_qr_svg(
                portal_url,
                box_size=5,
                border=4,
                title="扫码打开 ClearLink 协作门户",
            )
            qr_html = f'<div class="qr-box" id="invite-qr">{qr_svg}</div>'
        except ValueError:
            qr_html = (
                '<div class="warning-box" id="invite-qr-error">邀请链接过长，无法生成二维码；'
                "请直接复制下方门户地址发送给合作方。</div>"
            )
    warning = (
        '<section class="pass-banner" id="one-time-credential-warning">'
        "<strong>⚠️ 一次性明文凭证仅在本页显示一次：</strong>"
        "离开本页或刷新后将不再展示明文（数据库与审计链只保存 SHA-256 哈希）。"
        "请立即复制并通过可信渠道发给合作方；不要提交 Git、发到公开群或截图传播。"
        '<label class="ack-check" for="invite-acked">'
        '<input type="checkbox" id="invite-acked" data-invite-ack> 我已复制保存'
        "（勾选后离开本页不再提醒）</label>"
        "</section>"
    )
    head = (
        '<div class="page-head">'
        "<div><h1>一次性配对邀请已生成</h1>"
        '<p class="muted">以下配对码、门户链接、二维码与邀请话术仅在本次响应页展示，'
        "请立即复制发给合作方；离开页面后不再展示明文。</p></div>"
        f'<div>{_status_badge(created.get("status"))}</div>'
        "</div>"
    )
    meta = (
        '<div class="card" id="invite-credential-card">'
        '<div class="meta">'
        f'<div><span class="k">邀请 ID</span><span class="mono">{esc(created.get("invite_id"))}</span></div>'
        f'<div><span class="k">合作方 ID</span>{esc(created.get("target_user_id"))}</div>'
        f'<div><span class="k">显示名</span>{esc(created.get("target_display_name") or "-")}</div>'
        f'<div><span class="k">角色</span>{esc(created.get("target_role"))}</div>'
        f'<div><span class="k">密级 clearance</span>{esc(created.get("target_clearance") or "AMBER")}</div>'
        f'<div><span class="k">邀请过期时间 UTC</span>{esc(created.get("expires_at"))}</div>'
        f'<div><span class="k">兑换后 Token 有效期</span>{esc(created.get("token_ttl_seconds"))} 秒</div>'
        "</div>"
    )
    code_block = (
        '<div style="margin-top:12px">'
        '<label for="invite-code">一次性配对码（仅本次显示，请立即复制）</label>'
        '<div class="btn-row">'
        f'<input type="text" id="invite-code" class="copy-field" readonly value="{esc(code)}">'
        '<button type="button" class="btn btn-secondary btn-sm" '
        'data-copy-target="invite-code">复制配对码</button>'
        "</div>"
        "</div>"
    )
    if valid_public:
        portal_block = (
            '<div style="margin-top:12px">'
            '<label for="invite-portal-url">电脑浏览器协作门户地址（含一次性邀请码）</label>'
            '<div class="btn-row">'
            f'<input type="text" id="invite-portal-url" class="copy-field" readonly '
            f'value="{esc(portal_url)}">'
            '<button type="button" class="btn btn-secondary btn-sm" '
            'data-copy-target="invite-portal-url">复制门户地址</button>'
            "</div>"
            f'<div class="muted">电脑也可打开 <a href="{esc(portal_home)}">{esc(portal_home)}</a> 后输入配对码。</div>'
            "</div>"
        )
    else:
        portal_block = (
            '<div class="warning-box" id="invite-public-url-missing" style="margin-top:12px">'
            "<strong>未填写对外网关地址：</strong>当前无法生成电脑浏览器门户链接与手机扫码二维码。"
            "请在「远程协作 → 主动发起一次性邀请」中填写对外可达网关地址（例如 https://xxx.ts.net）后重新生成，"
            "以便对方直接在电脑打开门户或用手机相机扫码。"
            "</div>"
        )
    if invite_uri:
        uri_block = (
            '<div style="margin-top:12px">'
            '<label for="invite-uri">clearlink-invite:// 邀请链接</label>'
            '<div class="btn-row">'
            f'<input type="text" id="invite-uri" class="copy-field" readonly '
            f'value="{esc(invite_uri)}">'
            '<button type="button" class="btn btn-secondary btn-sm" '
            'data-copy-target="invite-uri">复制邀请链接</button>'
            "</div>"
            "</div>"
        )
        join_command = f'python scripts/clearlink.py join "{invite_uri}"'
        command_block = (
            '<div style="margin-top:12px">'
            '<label for="join-command">可直接发给合作方的 join 命令（可复制）</label>'
            '<div class="btn-row">'
            f'<input type="text" id="join-command" class="copy-field" readonly '
            f'value="{esc(join_command)}">'
            '<button type="button" class="btn btn-secondary btn-sm" '
            'data-copy-target="join-command">复制 join 命令</button>'
            "</div>"
            "</div>"
        )
    else:
        uri_block = ""
        # 未填写 public_url 时绝不输出含 <网关URL> 的不可执行占位命令
        command_block = ""

    script_lines: List[str] = ["【ClearLink 远程协作邀请】"]
    if valid_public:
        script_lines.append(f"1. 电脑浏览器打开协作门户（电脑 /portal 地址）：{portal_url}")
    else:
        script_lines.append(
            "1. 对外网关地址未填写：无法生成电脑浏览器 /portal 地址；请机主填写对外网关地址后重新生成邀请"
        )
    script_lines.append(
        f"2. 一次性配对码：{code}（仅可兑换一次，邀请有效期至 {created.get('expires_at')} UTC）"
    )
    if valid_public:
        script_lines.append(
            "3. 手机扫码提示：请用手机相机直接扫描页面中的原生 SVG 二维码打开门户，无需额外 App。"
        )
    else:
        script_lines.append("3. 手机扫码提示：未填写对外网关地址，暂不生成二维码。")
    if invite_uri:
        script_lines.append(
            f'4. Agent / CLI 加入命令：python scripts/clearlink.py join "{invite_uri}"'
        )
    else:
        script_lines.append("4. Agent / CLI 加入命令：请先填写对外网关地址并重新生成邀请。")
    script_lines.append("提示：请通过可信渠道发送，不要提交到 Git 或公开群。")
    invite_script_text = "\n".join(script_lines)
    script_block = (
        '<div style="margin-top:16px">'
        '<label for="invite-script">一键复制完整协作邀请话术（含电脑 /portal 地址、一次性配对码、有效期与手机扫码提示）</label>'
        '<textarea id="invite-script" class="invite-script copy-field" readonly '
        f'rows="8">{esc(invite_script_text)}</textarea>'
        '<div class="btn-row" style="margin-top:8px">'
        '<button type="button" class="btn" data-copy-target="invite-script">'
        "一键复制完整协作邀请话术</button>"
        "</div>"
        "</div>"
    )
    qr_section = ""
    if qr_html:
        qr_section = (
            '<div style="margin-top:14px"><label>手机扫码邀请二维码（原生内联 SVG，零 JS / 零外链）</label>'
            f"{qr_html}</div>"
        )
    back = (
        '<div class="btn-row" style="margin-top:16px">'
        '<a class="btn btn-secondary" href="/remote">返回远程协作</a>'
        "</div>"
    )
    body = (
        warning
        + head
        + meta
        + code_block
        + portal_block
        + qr_section
        + uri_block
        + script_block
        + command_block
        + back
        + "</div>"
    )
    return _page(
        "一次性配对邀请已生成 · ClearLink",
        body,
        user=service.user_id,
        display_name=user["display_name"],
        role=user["role"],
        active="remote",
        is_owner=True,
        pending_count=_nav_pending_count(service),
        remote_pending_count=_pending_join_count(service),
        banner_html=_render_passthrough_banner(
            service, csrf_token, service.get_my_access_policy()
        ),
        script_nonce=script_nonce,
        scripts=[_COPY_SCRIPT, _INVITE_GUARD_SCRIPT],
    )


# ---------------------------------------------------------------- HTTP 服务


@contextmanager
def _service_for(server: "ClearLinkHTTPServer", user: str) -> Iterator[ClearLinkService]:
    """每个请求独立打开/关闭 Store，避免跨线程共享 SQLite 连接。"""
    store = Store(server.db_path)
    try:
        yield ClearLinkService(store, user)
    finally:
        store.close()


class ClearLinkHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_class: type,
        *,
        db_path: str,
        home: Optional[str],
        default_user: str,
        access_token: str,
        csrf_token: str,
        public_url: Optional[str] = None,
    ) -> None:
        self.db_path = db_path
        self.home = home
        self.default_user = default_user
        self.access_token = access_token
        self.csrf_token = csrf_token
        self.public_url = public_url
        super().__init__(server_address, handler_class)


class ClearLinkRequestHandler(BaseHTTPRequestHandler):
    server: ClearLinkHTTPServer
    server_version = "ClearLinkUI/1.0"

    # 不打印访问日志，避免把查询参数或表单细节写入终端
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    # ------------------------------------------------------------ 响应工具

    def _send(
        self,
        status: int,
        body: Any,
        content_type: str,
        *,
        headers: Optional[Sequence[Tuple[str, str]]] = None,
        script_nonce: Optional[str] = None,
    ) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if content_type.startswith("text/html"):
            nonce = script_nonce or secrets.token_urlsafe(16)
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; "
                f"script-src 'nonce-{nonce}'; connect-src 'self'; "
                "form-action 'self'; base-uri 'none'",
            )
        session_cookie = getattr(self, "_session_cookie", None)
        if session_cookie:
            self.send_header("Set-Cookie", session_cookie)
        for key, value in headers or ():
            self.send_header(key, value)
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _send_html(
        self,
        status: int,
        html_text: str,
        *,
        script_nonce: Optional[str] = None,
        headers: Optional[Sequence[Tuple[str, str]]] = None,
    ) -> None:
        self._send(
            status,
            html_text,
            "text/html; charset=utf-8",
            script_nonce=script_nonce,
            headers=headers,
        )

    def _send_json(
        self,
        status: int,
        payload: Dict[str, Any],
        *,
        headers: Optional[Sequence[Tuple[str, str]]] = None,
    ) -> None:
        text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        merged: List[Tuple[str, str]] = [("Cache-Control", "no-store")]
        if headers:
            merged.extend(headers)
        self._send(status, text, "application/json; charset=utf-8", headers=merged)

    def _send_redirect(self, location: str) -> None:
        safe_url = esc(location)
        body = (
            "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
            f'<meta http-equiv="refresh" content="0;url={safe_url}">'
            "<title>303 跳转</title></head><body>"
            f'<p>正在跳转到 <a href="{safe_url}">{safe_url}</a>。</p>'
            "</body></html>"
        )
        self._send(
            303,
            body,
            "text/html; charset=utf-8",
            headers=[("Location", location)],
        )

    def _current_next_path(self) -> str:
        """构造解锁后回跳的本机安全路径（去掉 token 参数，禁止外站/协议相对 URL）。"""
        try:
            parsed = urlsplit(self.path)
        except ValueError:
            return "/"
        params = parse_qs(parsed.query, keep_blank_values=True)
        params.pop("token", None)
        query = urlencode([(k, v) for k, values in params.items() for v in values])
        path = parsed.path or "/"
        if not path.startswith("/") or path.startswith("//"):
            path = "/"
        return f"{path}?{query}" if query else path

    def _send_error_page(
        self,
        status: int,
        code: str,
        message: str,
        *,
        user: Optional[str] = None,
        unlock_error: str = "",
        next_path: Optional[str] = None,
    ) -> None:
        nonce = secrets.token_urlsafe(16)
        self._send_html(
            status,
            _error_page(
                status,
                code,
                message,
                user=user,
                script_nonce=nonce,
                csrf_token=self.server.csrf_token,
                next_path=next_path if next_path is not None else self._current_next_path(),
                unlock_error=unlock_error,
            ),
            script_nonce=nonce,
        )

    def _send_exception(self, exc: ClearLinkError, *, user: Optional[str] = None) -> None:
        status = int(getattr(exc, "http_status", 400) or 400)
        if status < 400 or status > 599:
            status = 400
        code = str(getattr(exc, "code", "ERROR") or "ERROR")
        message = str(getattr(exc, "message", None) or exc)
        self._send_error_page(status, code, message, user=user)

    # ------------------------------------------------------------ 认证 / CSRF 辅助

    def _cookie_token(self) -> str:
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            if "=" in part:
                key, value = part.strip().split("=", 1)
                if key == "clearlink_session":
                    return value.strip()
        return ""

    def _token_from_params(self, params: Dict[str, List[str]]) -> str:
        return _first(params, "token").strip() or self._cookie_token()

    def _is_authorized(self, params: Dict[str, List[str]]) -> bool:
        supplied = self._token_from_params(params)
        if not supplied:
            return False
        return hmac.compare_digest(supplied, self.server.access_token)

    def _session_cookie_header(self) -> str:
        return (
            f"clearlink_session={self.server.access_token}; HttpOnly; SameSite=Lax; "
            f"Path=/; Max-Age={_SESSION_COOKIE_MAX_AGE}"
        )

    def _require_authorized(self, params: Dict[str, List[str]]) -> None:
        if not self._is_authorized(params):
            raise ClearLinkError(
                "需要访问令牌：请点击下方解锁表单粘贴终端访问令牌或完整启动 URL",
                code="UNAUTHENTICATED",
                http_status=401,
            )
        # 通过查询令牌验证后，写入 HttpOnly + SameSite=Lax 会话 Cookie，便于页面内链接与书签跨重启复用
        if _first(params, "token").strip():
            self._session_cookie = self._session_cookie_header()

    @staticmethod
    def _first_or_none(params: Dict[str, List[str]], key: str) -> Optional[str]:
        raw = _first(params, key).strip()
        return raw or None

    def _reject_identity_switch(self, supplied: Optional[str]) -> None:
        """审批台身份固定为服务端启动身份；任何请求方/表单提交的 user 切换一律拒绝。"""
        if supplied and supplied != self.server.default_user:
            raise ClearLinkError(
                "审批台身份由服务端启动参数固定，不接受通过 user 参数切换身份",
                code="PERMISSION_DENIED",
                http_status=403,
            )

    def _reject_origin(self, origin: str, referer_present: bool, *, referer: bool = False) -> None:
        try:
            print(
                f"[clearlink-web] 拒绝 POST 来源校验：Origin={origin[:80]!r} "
                f"Referer_present={referer_present}",
                file=sys.stderr,
            )
        except Exception:
            pass
        if referer:
            raise ClearLinkError(
                "Referer 校验失败：禁止跨站提交审批",
                code="PERMISSION_DENIED",
                http_status=403,
            )
        extra = f"（收到 Origin: {origin[:120]}）" if origin else ""
        raise ClearLinkError(
            "Origin 校验失败：禁止跨站提交审批" + extra,
            code="PERMISSION_DENIED",
            http_status=403,
        )

    def _check_post_origin(self) -> None:
        """浏览器跨站 POST 防护：如带 Origin/Referer，必须与本地审批台同源。

        说明：部分桌面内嵌浏览器 / sandbox WebView 提交表单时会发送
        ``Origin: null``（同时可能省略 Referer）。由于 POST 仍强制校验本地随机访问令牌、
        HttpOnly + SameSite=Strict 会话 Cookie 与页面内 CSRF 令牌，这里对 ``Origin: null``
        放行（若 Referer 明确为跨站仍拒绝），避免误伤本地审批操作。
        """
        port = int(self.server.server_address[1])
        hosts = {"127.0.0.1", "localhost", "[::1]", str(self.server.server_address[0]).strip().lower()}
        host_header = (self.headers.get("Host") or "").strip().lower()
        if host_header:
            host_only = host_header
            if host_header.startswith("["):
                if "]" in host_header:
                    host_only = host_header[: host_header.index("]") + 1]
            elif ":" in host_header:
                host_only = host_header.rsplit(":", 1)[0]
            if host_only:
                hosts.add(host_only)
        allowed = {f"http://{h}:{port}".lower() for h in hosts if h}
        origin = (self.headers.get("Origin") or "").strip()
        origin_lower = origin.lower()
        referer = (self.headers.get("Referer") or "").strip()
        ref_lower = referer.lower()
        referer_present = bool(referer)
        referer_ok = referer_present and any(
            ref_lower == a or ref_lower.startswith(a + "/") for a in allowed
        )
        if origin_lower:
            if origin_lower == "null":
                if referer_present and not referer_ok:
                    self._reject_origin(origin, referer_present)
            elif origin_lower not in allowed:
                self._reject_origin(origin, referer_present)
        if referer_present and not referer_ok:
            self._reject_origin(origin, referer_present, referer=True)

    # ------------------------------------------------------------ 路由分发

    def do_GET(self) -> None:  # noqa: N802
        self._session_cookie = None
        try:
            self._route_get()
        except ClearLinkError as exc:
            self._send_exception(exc)
        except Exception:  # pragma: no cover - 兜底避免泄漏堆栈/敏感值
            self._send_error_page(500, "INTERNAL_ERROR", "服务器内部错误，请稍后重试。")

    def do_POST(self) -> None:  # noqa: N802
        self._session_cookie = None
        back_user: Optional[str] = self.server.default_user
        try:
            parsed = urlsplit(self.path)
            if parsed.path not in (
                "/unlock",
                "/decide",
                "/policy",
                "/grants/revoke",
                "/notifications/read",
                "/remote/join/decide",
                "/remote/invite",
                "/remote/token/revoke",
                "/catalog/zone",
                "/catalog/wiki",
            ):
                self._send_error_page(404, "NOT_FOUND", "页面不存在")
                return
            post_params = parse_qs(parsed.query, keep_blank_values=True)
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                length = 0
            else:
                try:
                    length = int(raw_length)
                except (TypeError, ValueError):
                    raise ClearLinkError("Content-Length 非法", code="VALIDATION_ERROR", http_status=400)
            if length < 0:
                raise ClearLinkError("Content-Length 非法", code="VALIDATION_ERROR", http_status=400)
            if length > _MAX_FORM_BYTES:
                raise ClearLinkError("请求体过大", code="PAYLOAD_TOO_LARGE", http_status=413)
            # 先完整读取请求体再鉴权/校验，避免在 Windows 上未读 body 就关连接导致客户端 RST
            body_bytes = self.rfile.read(length) if length else b""
            if parsed.path == "/unlock":
                # 401 解锁入口本身不需要已有会话 Cookie，但仍校验同源与 CSRF
                self._check_post_origin()
                form = parse_qs(body_bytes.decode("utf-8", errors="replace"), keep_blank_values=True)
                self._handle_unlock(form)
                return
            self._require_authorized(post_params)
            self._check_post_origin()
            form = parse_qs(body_bytes.decode("utf-8", errors="replace"), keep_blank_values=True)
            if parsed.path == "/policy":
                self._handle_policy(form)
            elif parsed.path == "/grants/revoke":
                self._handle_grants_revoke(form)
            elif parsed.path == "/notifications/read":
                self._handle_notifications_read(form)
            elif parsed.path == "/remote/join/decide":
                self._handle_remote_join_decide(form)
            elif parsed.path == "/remote/invite":
                self._handle_remote_invite(form)
            elif parsed.path == "/remote/token/revoke":
                self._handle_remote_token_revoke(form)
            elif parsed.path == "/catalog/zone":
                self._handle_catalog_zone(form)
            elif parsed.path == "/catalog/wiki":
                self._handle_catalog_wiki(form)
            else:
                self._handle_decide(form)
        except ClearLinkError as exc:
            self._send_exception(exc, user=back_user)
        except Exception:  # pragma: no cover - 兜底避免泄漏堆栈/敏感值
            self._send_error_page(500, "INTERNAL_ERROR", "服务器内部错误，请稍后重试。", user=back_user)

    def _route_get(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        params = parse_qs(parsed.query, keep_blank_values=True)
        if path == "/healthz":
            self._send_json(200, {"status": "ok"})
            return
        if path.startswith("/api/preview/"):
            # 独立 JSON 只读端点：自行返回 JSON 401/403/404 并强制 no-store
            self._handle_api_preview(path, params)
            return
        self._require_authorized(params)
        self._reject_identity_switch(self._first_or_none(params, "user"))
        if path == "/":
            self._handle_home(params)
            return
        if path == "/remote":
            self._handle_remote(params)
            return
        if path == "/grants":
            self._handle_grants(params)
            return
        if path == "/history":
            self._handle_history(params)
            return
        if path == "/catalog":
            self._handle_catalog(params)
            return
        if path == "/audit":
            self._handle_audit(params)
            return
        if path == "/audit/export":
            self._handle_audit_export(params)
            return
        if path == "/api/notifications":
            self._handle_api_notifications(params)
            return
        self._send_error_page(404, "NOT_FOUND", "页面不存在")

    # ------------------------------------------------------------ GET 页面

    def _handle_home(self, params: Dict[str, List[str]]) -> None:
        user = self.server.default_user
        nonce = secrets.token_urlsafe(16)
        with _service_for(self.server, user) as service:
            if service.user["role"] in _OWNER_ROLES:
                page = _render_owner_home(service, csrf_token=self.server.csrf_token, script_nonce=nonce)
            else:
                page = _render_member_home(service, script_nonce=nonce)
        self._send_html(200, page, script_nonce=nonce)

    def _handle_remote(self, params: Dict[str, List[str]]) -> None:
        """机主远程协作管理页：仅 owner/admin 可访问。"""
        user = self.server.default_user
        nonce = secrets.token_urlsafe(16)
        with _service_for(self.server, user) as service:
            if service.user["role"] not in _OWNER_ROLES:
                self._send_error_page(
                    403,
                    "PERMISSION_DENIED",
                    "只有机主（owner/admin）可以访问远程协作管理页",
                    user=service.user_id,
                )
                return
            page = _render_remote(
                service,
                csrf_token=self.server.csrf_token,
                script_nonce=nonce,
                public_url=getattr(self.server, "public_url", None),
            )
        self._send_html(200, page, script_nonce=nonce)

    def _handle_grants(self, params: Dict[str, List[str]]) -> None:
        user = self.server.default_user
        status_filter = _first(params, "status", "ALL").strip().upper() or "ALL"
        query = _first(params, "q")
        nonce = secrets.token_urlsafe(16)
        revoked_count: Optional[int] = None
        skipped_count: Optional[int] = None
        revoked_raw = _first(params, "revoked").strip()
        if revoked_raw:
            try:
                revoked_count = max(0, int(revoked_raw, 10))
            except ValueError:
                revoked_count = None
        skipped_raw = _first(params, "skipped").strip()
        if skipped_raw:
            try:
                skipped_count = max(0, int(skipped_raw, 10))
            except ValueError:
                skipped_count = None
        policy_reset_raw = _first(params, "policy_reset").strip().lower()
        policy_reset = policy_reset_raw in ("1", "true", "yes", "on")
        with _service_for(self.server, user) as service:
            page = _render_grants(
                service,
                status_filter,
                query=query,
                csrf_token=self.server.csrf_token,
                script_nonce=nonce,
                revoked_count=revoked_count,
                skipped_count=skipped_count,
                policy_reset=policy_reset,
            )
        self._send_html(200, page, script_nonce=nonce)

    def _handle_history(self, params: Dict[str, List[str]]) -> None:
        user = self.server.default_user
        status_filter = _first(params, "status", "ALL").strip().upper() or "ALL"
        query = _first(params, "q")
        page_no = _parse_positive_int(_first(params, "page", "1"), 1, minimum=1, maximum=100000)
        per_page = _parse_positive_int(_first(params, "per_page", "30"), 30, minimum=1, maximum=1000)
        nonce = secrets.token_urlsafe(16)
        with _service_for(self.server, user) as service:
            if service.user["role"] not in _OWNER_ROLES:
                self._send_error_page(
                    403,
                    "PERMISSION_DENIED",
                    "只有机主（owner/admin）可以查看审批历史",
                    user=service.user_id,
                )
                return
            page = _render_history(
                service,
                status_filter,
                query=query,
                page=page_no,
                per_page=per_page,
                csrf_token=self.server.csrf_token,
                script_nonce=nonce,
            )
        self._send_html(200, page, script_nonce=nonce)

    def _handle_api_notifications(self, params: Dict[str, List[str]]) -> None:
        """受鉴权只读 JSON 端点：仅返回脱敏元数据摘要，供全站同源轮询。"""
        user = self.server.default_user
        with _service_for(self.server, user) as service:
            summary = service.get_pending_summary()
            summary["pending_join_count"] = _pending_join_count(service)
        self._send_json(200, summary)

    def _handle_api_preview(self, path: str, params: Dict[str, List[str]]) -> None:
        """机主本机正文预览接口：严格要求机主令牌鉴权，响应 no-store。"""
        # _send_json 默认已附加 Cache-Control: no-store，这里只补充禁止缓存的 Pragma
        no_store = [("Pragma", "no-cache")]
        if not self._is_authorized(params):
            self._send_json(
                401,
                {
                    "error": "UNAUTHENTICATED",
                    "message": "需要机主访问令牌才能预览正文",
                },
                headers=no_store,
            )
            return
        supplied_user = self._first_or_none(params, "user")
        if supplied_user and supplied_user != self.server.default_user:
            self._send_json(
                403,
                {
                    "error": "PERMISSION_DENIED",
                    "message": "审批台身份由服务端启动参数固定，不接受切换身份",
                },
                headers=no_store,
            )
            return
        resource_id = unquote(path[len("/api/preview/"):]).strip()
        if not resource_id:
            self._send_json(
                400,
                {"error": "VALIDATION_ERROR", "message": "缺少 resource_id"},
                headers=no_store,
            )
            return
        try:
            with _service_for(self.server, self.server.default_user) as service:
                if service.user["role"] not in _OWNER_ROLES:
                    raise ClearLinkError(
                        "只有机主（owner/admin）可以预览资源正文",
                        code="PERMISSION_DENIED",
                        http_status=403,
                    )
                preview = service.get_resource_preview_for_owner(resource_id)
        except ClearLinkError as exc:
            status = int(getattr(exc, "http_status", 400) or 400)
            if status < 400 or status > 599:
                status = 400
            self._send_json(
                status,
                {
                    "error": str(getattr(exc, "code", "ERROR") or "ERROR"),
                    "message": str(getattr(exc, "message", None) or exc),
                },
                headers=no_store,
            )
            return
        self._send_json(200, preview, headers=no_store)

    def _handle_catalog(self, params: Dict[str, List[str]]) -> None:
        user = self.server.default_user
        query = _first(params, "q")
        zone = _first(params, "zone", "ALL").strip().upper() or "ALL"
        zone_updated = _first(params, "zone_updated").strip() == "1"
        wiki_raw = _first(params, "wiki_version").strip()
        wiki_version: Optional[int] = None
        if wiki_raw:
            try:
                wiki_version = max(0, int(wiki_raw, 10))
            except ValueError:
                wiki_version = None
        revoked_count = _parse_positive_int(
            _first(params, "revoked", "0"), 0, minimum=0, maximum=100000
        )
        nonce = secrets.token_urlsafe(16)
        with _service_for(self.server, user) as service:
            page = _render_catalog(
                service,
                query,
                zone,
                csrf_token=self.server.csrf_token,
                script_nonce=nonce,
                zone_updated=zone_updated,
                revoked_count=revoked_count,
                wiki_version=wiki_version,
            )
        self._send_html(200, page, script_nonce=nonce)

    def _handle_audit(self, params: Dict[str, List[str]]) -> None:
        user = self.server.default_user
        query = _first(params, "q")
        action_filter = _first(params, "action").strip()
        if not action_filter:
            status_alias = _first(params, "status").strip()
            action_filter = status_alias or "ALL"
        page_no = _parse_positive_int(_first(params, "page", "1"), 1, minimum=1, maximum=100000)
        per_page = _parse_positive_int(_first(params, "per_page", "30"), 30, minimum=1, maximum=1000)
        nonce = secrets.token_urlsafe(16)
        with _service_for(self.server, user) as service:
            if service.user["role"] not in _OWNER_ROLES:
                self._send_error_page(
                    403,
                    "PERMISSION_DENIED",
                    "只有机主（owner/admin）可以查看审计日志",
                    user=service.user_id,
                )
                return
            page = _render_audit(
                service,
                query=query,
                action_filter=action_filter,
                page=page_no,
                per_page=per_page,
                csrf_token=self.server.csrf_token,
                script_nonce=nonce,
            )
        self._send_html(200, page, script_nonce=nonce)

    def _handle_audit_export(self, params: Dict[str, List[str]]) -> None:
        """导出带哈希链校验结果的 JSON 审计证据包（仅机主，附件下载）。"""
        user = self.server.default_user
        with _service_for(self.server, user) as service:
            if service.user["role"] not in _OWNER_ROLES:
                self._send_error_page(
                    403,
                    "PERMISSION_DENIED",
                    "只有机主（owner/admin）可以导出审计证据包",
                    user=service.user_id,
                )
                return
            payload = _build_audit_export_payload(service)
        text = json.dumps(payload, ensure_ascii=False, indent=2)
        self._send(
            200,
            text,
            "application/json; charset=utf-8",
            headers=[
                ("Content-Disposition", 'attachment; filename="clearlink-audit-export.json"'),
                ("Cache-Control", "no-store"),
            ],
        )

    # ------------------------------------------------------------ 401 解锁

    def _handle_unlock(self, form: Dict[str, List[str]]) -> None:
        """校验粘贴的访问令牌或完整启动 URL，写入会话 Cookie 并跳回原路径。"""
        self._verify_csrf(form)
        raw = (
            _first(form, "token_or_url").strip()
            or _first(form, "token").strip()
            or _first(form, "access_token").strip()
            or _first(form, "url").strip()
        )
        candidate = raw
        if raw:
            try:
                parsed = urlsplit(raw)
                if parsed.query:
                    query_params = parse_qs(parsed.query, keep_blank_values=True)
                    from_query = _first(query_params, "token").strip()
                    if from_query:
                        candidate = from_query
            except ValueError:
                candidate = raw
        if not candidate or not hmac.compare_digest(candidate, self.server.access_token):
            safe_next = _first(form, "next").strip()
            if not safe_next.startswith("/") or safe_next.startswith("//"):
                safe_next = "/"
            self._send_error_page(
                401,
                "UNAUTHENTICATED",
                "访问令牌无效或已过期：请重新粘贴启动终端打印的完整 URL / 令牌",
                unlock_error="令牌无效：请检查是否完整复制了启动 URL 中的 token 参数",
                next_path=safe_next,
            )
            return
        self._session_cookie = self._session_cookie_header()
        target = _first(form, "next").strip() or "/"
        if not target.startswith("/") or target.startswith("//") or "\\" in target:
            target = "/"
        try:
            parsed_target = urlsplit(target)
            params = parse_qs(parsed_target.query, keep_blank_values=True)
            params.pop("token", None)
            query = urlencode([(k, v) for k, values in params.items() for v in values])
            target = parsed_target.path or "/"
            if not target.startswith("/") or target.startswith("//"):
                target = "/"
            if query:
                target += "?" + query
            if parsed_target.fragment:
                target += "#" + parsed_target.fragment
        except ValueError:
            target = "/"
        self._send_redirect(target)

    # ------------------------------------------------------------ POST /decide、/policy

    def _verify_csrf(self, form: Dict[str, List[str]]) -> None:
        # CSRF 令牌必须与服务端随机令牌一致（常量时间比较）
        csrf_value = _first(form, "csrf_token").strip()
        if not csrf_value or not hmac.compare_digest(csrf_value, self.server.csrf_token):
            raise ClearLinkError(
                "CSRF 校验失败：请从审批台页面表单提交",
                code="PERMISSION_DENIED",
                http_status=403,
            )

    def _handle_policy(self, form: Dict[str, List[str]]) -> None:
        self._verify_csrf(form)
        # 身份固定为服务端启动身份；表单里的 user 只能缺省或与之一致
        self._reject_identity_switch(self._first_or_none(form, "user"))
        amber_mode = _first(form, "amber_mode").strip() or None
        red_mode = _first(form, "red_mode").strip() or None
        reason = _first(form, "reason")
        expires_raw = _first(form, "expires_in_seconds").strip()
        expires_in_seconds: Optional[Any] = None
        if expires_raw and expires_raw != "0":
            expires_in_seconds = expires_raw
        with _service_for(self.server, self.server.default_user) as service:
            service.set_access_policy(
                amber_mode=amber_mode,
                red_mode=red_mode,
                expires_in_seconds=expires_in_seconds,
                reason=reason,
            )
        # 重定向 URL 不再拼回 token，依赖会话 Cookie 保持已解锁状态
        self._send_redirect("/#policy")

    def _handle_decide(self, form: Dict[str, List[str]]) -> None:
        self._verify_csrf(form)
        # 身份固定为服务端启动身份；表单里的 user 只能缺省或与之一致
        self._reject_identity_switch(self._first_or_none(form, "user"))
        user = self.server.default_user
        request_id = _first(form, "request_id").strip()
        if not request_id:
            raise ClearLinkError("缺少 request_id", code="VALIDATION_ERROR", http_status=400)
        note = _first(form, "note")
        ttl_raw = _first(form, "grant_ttl_seconds").strip()
        grant_ttl_seconds: Optional[Any] = ttl_raw or None
        decisions: List[Dict[str, Any]] = []
        for key, values in form.items():
            if not key.startswith("decision__"):
                continue
            item_id = key[len("decision__"):]
            if not item_id:
                continue
            decision = (values[0] if values else "").strip().lower()
            if decision not in ("approve", "deny"):
                raise ClearLinkError(
                    f"条目 {item_id} 的决定为空或非法：请明确选择批准（approve）或拒绝（deny）",
                    code="VALIDATION_ERROR",
                    http_status=400,
                )
            entry: Dict[str, Any] = {"item_id": item_id, "decision": decision}
            mode_value = (
                _first(form, f"mode__{item_id}").strip()
                or _first(form, f"approved_mode__{item_id}").strip()
                or _first(form, "approved_mode").strip()
                or _first(form, "mode").strip()
            )
            if decision == "approve" and mode_value:
                entry["approved_mode"] = mode_value
            entry["note"] = _first(form, f"note__{item_id}")
            one_time_raw = (
                _first(form, f"one_time__{item_id}").strip().lower()
                or _first(form, "one_time").strip().lower()
            )
            pin_raw = (
                _first(form, f"pin_content_hash__{item_id}").strip().lower()
                or _first(form, "pin_content_hash").strip().lower()
            )
            entry["one_time"] = one_time_raw in ("1", "true", "yes", "on")
            entry["pin_content_hash"] = pin_raw in ("1", "true", "yes", "on")
            decisions.append(entry)
        if not decisions:
            raise ClearLinkError(
                "缺少审批决定：请至少为一个待审批条目选择批准或拒绝",
                code="VALIDATION_ERROR",
                http_status=400,
            )
        with _service_for(self.server, user) as service:
            service.decide_batch(
                request_id,
                decisions,
                note=note,
                grant_ttl_seconds=grant_ttl_seconds,
            )
        self._send_redirect("/#decided")

    def _handle_grants_revoke(self, form: Dict[str, List[str]]) -> None:
        """机主手动吊销授权：支持单条、多选与一键吊销全部有效授权。"""
        self._verify_csrf(form)
        self._reject_identity_switch(self._first_or_none(form, "user"))
        user = self.server.default_user
        action = _first(form, "action").strip().lower()
        single_grant_id = _first(form, "single_grant_id").strip()
        reason = _first(form, "reason")
        with _service_for(self.server, user) as service:
            if service.user["role"] not in _OWNER_ROLES:
                raise ClearLinkError(
                    "只有机主（owner/admin）可以吊销授权",
                    code="PERMISSION_DENIED",
                    http_status=403,
                )
            if single_grant_id:
                result = service.revoke_grants(
                    grant_ids=[single_grant_id],
                    revoke_all_active=False,
                    reason=reason,
                )
            elif action == "all_active":
                result = service.revoke_grants(
                    grant_ids=None,
                    revoke_all_active=True,
                    reason=reason,
                )
            else:
                grant_ids = list(form.get("grant_id") or form.get("grant_ids") or [])
                if not grant_ids:
                    raise ClearLinkError(
                        "未勾选任何授权：请先勾选要吊销的授权，或使用一键吊销全部有效授权",
                        code="VALIDATION_ERROR",
                        http_status=400,
                    )
                result = service.revoke_grants(
                    grant_ids=grant_ids,
                    revoke_all_active=False,
                    reason=reason,
                )
        query: Dict[str, Any] = {
            "revoked": int(result.get("revoked_count") or 0),
        }
        query["policy_reset"] = "1" if result.get("policy_synced") else "0"
        skipped = len(result.get("skipped_ids") or [])
        if skipped:
            query["skipped"] = skipped
        location = "/grants?" + urlencode(query) + "#revoked"
        self._send_redirect(location)

    def _handle_notifications_read(self, form: Dict[str, List[str]]) -> None:
        """将当前机主的未读新申请通知标为已读。"""
        self._verify_csrf(form)
        self._reject_identity_switch(self._first_or_none(form, "user"))
        user = self.server.default_user
        notification_ids = form.get("notification_id")
        with _service_for(self.server, user) as service:
            if notification_ids:
                service.mark_notifications_read(list(notification_ids))
            else:
                service.mark_notifications_read()
        self._send_redirect("/#notifications")

    # ------------------------------------------------------------ POST /catalog/*

    def _handle_catalog_zone(self, form: Dict[str, List[str]]) -> None:
        """机主在数据目录在线调整资源分区（CSRF + 同源 + 固定身份 + 归属校验）。"""
        self._verify_csrf(form)
        self._reject_identity_switch(self._first_or_none(form, "user"))
        resource_id = _first(form, "resource_id").strip()
        new_zone = (
            _first(form, "zone").strip()
            or _first(form, "new_zone").strip()
            or _first(form, "target_zone").strip()
        ).upper()
        reason = _first(form, "reason")
        if not resource_id:
            raise ClearLinkError("缺少 resource_id", code="VALIDATION_ERROR", http_status=400)
        if not new_zone:
            raise ClearLinkError("缺少目标分区 zone", code="VALIDATION_ERROR", http_status=400)
        with _service_for(self.server, self.server.default_user) as service:
            self._require_owner_service(service, "只有机主（owner/admin）可以调整资源分区")
            result = service.update_resource_zone(resource_id, new_zone, reason=reason)
        query: Dict[str, Any] = {
            "zone": str(result.get("zone") or new_zone),
            "zone_updated": "1",
            "revoked": int(result.get("revoked_count") or 0),
        }
        self._send_redirect("/catalog?" + urlencode(query) + "#catalog-flash")

    def _handle_catalog_wiki(self, form: Dict[str, List[str]]) -> None:
        """机主在数据目录编辑并发布 Wiki 摘要；DLP 校验失败返回 400 错误页。"""
        self._verify_csrf(form)
        self._reject_identity_switch(self._first_or_none(form, "user"))
        resource_id = _first(form, "resource_id").strip()
        if not resource_id:
            raise ClearLinkError("缺少 resource_id", code="VALIDATION_ERROR", http_status=400)
        payload: Dict[str, Any] = {
            "abstract": _first(form, "abstract"),
            "topics": _parse_multi_values(_first(form, "topics")),
            "entities": _parse_multi_values(_first(form, "entities")),
            "highlights": _parse_multi_values(_first(form, "highlights")),
            "suggested_questions": _parse_multi_values(_first(form, "suggested_questions")),
        }
        generator = _first(form, "generated_by").strip()
        if generator:
            payload["generated_by"] = generator
        with _service_for(self.server, self.server.default_user) as service:
            self._require_owner_service(service, "只有机主（owner/admin）可以编辑发布 Wiki 摘要")
            result = service.publish_wiki(resource_id, payload)
        query = {
            "zone": "AMBER",
            "wiki_version": int(result.get("wiki_version") or 0),
        }
        self._send_redirect("/catalog?" + urlencode(query) + "#catalog-flash")

    # ------------------------------------------------------------ POST /remote/*

    def _require_owner_service(
        self, service: ClearLinkService, message: str
    ) -> None:
        if service.user["role"] not in _OWNER_ROLES:
            raise ClearLinkError(
                message, code="PERMISSION_DENIED", http_status=403
            )

    def _handle_remote_join_decide(self, form: Dict[str, List[str]]) -> None:
        """处理机主对远程敲门建联申请的批准或拒绝。"""
        self._verify_csrf(form)
        self._reject_identity_switch(self._first_or_none(form, "user"))
        actor = self.server.default_user
        request_id = _first(form, "request_id").strip()
        if not request_id:
            raise ClearLinkError("缺少 request_id", code="VALIDATION_ERROR", http_status=400)
        decision = (
            _first(form, "decision").strip() or _first(form, "action").strip()
        ).lower()
        if decision not in ("approve", "deny"):
            raise ClearLinkError(
                "decision 仅允许 approve / deny", code="VALIDATION_ERROR", http_status=400
            )
        user_input = _first(form, "user_id").strip() or None
        role = _first(form, "role", "member").strip().lower() or "member"
        clearance = _first(form, "clearance", "AMBER").strip().upper() or "AMBER"
        ttl_raw = _first(form, "token_ttl_seconds").strip()
        token_ttl: Any = ttl_raw or "2592000"
        note = _first(form, "note")
        with _service_for(self.server, actor) as service:
            self._require_owner_service(
                service, "只有机主（owner/admin）可以审批远程建联申请"
            )
            auth = RemoteAuthStore(service.store)
            if decision == "approve":
                auth.decide_join_request(
                    actor,
                    request_id,
                    "approve",
                    user_id=user_input,
                    role=role,
                    clearance=clearance,
                    token_ttl_seconds=token_ttl,
                    note=note,
                )
            else:
                auth.decide_join_request(
                    actor, request_id, "deny", note=note
                )
        # 重定向保持纯本地干净锚点，绝不把访问令牌拼回 URL
        self._send_redirect("/remote#join-decided")

    def _handle_remote_invite(self, form: Dict[str, List[str]]) -> None:
        """生成一次性远程配对邀请：明文只在本次 POST 响应页展示一次，绝不放进 URL。"""
        self._verify_csrf(form)
        self._reject_identity_switch(self._first_or_none(form, "user"))
        actor = self.server.default_user
        target_user_id = (
            _first(form, "target_user_id").strip()
            or _first(form, "partner_id").strip()
            or _first(form, "user_id").strip()
        )
        if not target_user_id:
            raise ClearLinkError(
                "缺少合作方 ID（target_user_id）",
                code="VALIDATION_ERROR",
                http_status=400,
            )
        display_name = _first(form, "display_name") or _first(form, "name")
        role = _first(form, "role", "member").strip().lower() or "member"
        if role not in ("member", "owner"):
            raise ClearLinkError(
                "远程邀请角色仅允许 member / owner",
                code="VALIDATION_ERROR",
                http_status=400,
            )
        clearance = _first(form, "clearance", "AMBER").strip().upper() or "AMBER"
        raw_public_url = (
            _first(form, "public_url").strip()
            or _first(form, "gateway_url").strip()
            or _first(form, "url").strip()
            or None
        )
        # 表单未填写时回退到 serve-ui --public-url / CLEARLINK_PUBLIC_URL 注入的公网地址；
        # 仅合法 http(s) 对外地址才用于生成邀请链接、门户地址与原生 SVG 二维码。
        if raw_public_url is None:
            raw_public_url = getattr(self.server, "public_url", None)
        public_url = None
        if raw_public_url and _is_valid_public_url(raw_public_url):
            try:
                public_url = _normalize_public_url(raw_public_url)
            except ValidationError:
                public_url = None
        nonce = secrets.token_urlsafe(16)
        with _service_for(self.server, actor) as service:
            self._require_owner_service(
                service, "只有机主（owner/admin）可以创建远程邀请"
            )
            auth = RemoteAuthStore(service.store)
            created = auth.create_invite(
                actor,
                target_user_id,
                display_name=display_name,
                role=role,
                clearance=clearance,
                public_url=public_url,
            )
            page = _render_remote_invite_result(
                service,
                created,
                csrf_token=self.server.csrf_token,
                script_nonce=nonce,
                public_url=public_url,
            )
        # 直接 200 HTML 返回一次性明文，不经 303 重定向写入 URL；响应禁止任何缓存
        self._send_html(
            200,
            page,
            script_nonce=nonce,
            headers=[("Cache-Control", "no-store"), ("Pragma", "no-cache")],
        )

    def _handle_remote_token_revoke(self, form: Dict[str, List[str]]) -> None:
        """机主在远程协作页立即吊销远程 Token（断连）。"""
        self._verify_csrf(form)
        self._reject_identity_switch(self._first_or_none(form, "user"))
        actor = self.server.default_user
        token_id = _first(form, "token_id").strip() or _first(form, "token").strip()
        if not token_id:
            raise ClearLinkError("缺少 token_id", code="VALIDATION_ERROR", http_status=400)
        reason = _first(form, "reason").strip() or "机主在远程协作页手动吊销"
        with _service_for(self.server, actor) as service:
            self._require_owner_service(
                service, "只有机主（owner/admin）可以吊销远程 Token"
            )
            auth = RemoteAuthStore(service.store)
            auth.revoke_token(actor, token_id, reason=reason)
        self._send_redirect("/remote#token-revoked")


# ---------------------------------------------------------------- 对外入口


def load_or_create_ui_token(home: str | Path) -> str:
    """读取或创建 <home>/.ui-token（0600 权限）用于跨重启复用本机审批台访问令牌。

    安全加固：使用 config.resolve_home 统一解析运行目录；拒绝 .ui-token 为符号链接
    （读取/创建均尽量使用 O_NOFOLLOW 防止链接跟随）；使用 O_EXCL 原子创建，并在
    并发创建冲突（FileExistsError）时重试读取已落盘的同一令牌，避免互相覆盖。
    """
    home_path = resolve_home(home)
    token_path = home_path / ".ui-token"
    nofollow = getattr(os, "O_NOFOLLOW", 0)

    def _reject_symlink() -> None:
        raise PermissionError("拒绝将符号链接用作 .ui-token 令牌文件")

    def _read_existing() -> str:
        try:
            link_stat = os.lstat(token_path)
        except FileNotFoundError:
            return ""
        except OSError:
            return ""
        if stat.S_ISLNK(link_stat.st_mode):
            _reject_symlink()
        try:
            fd = os.open(str(token_path), os.O_RDONLY | nofollow)
        except FileNotFoundError:
            return ""
        except OSError:
            if token_path.is_symlink():
                _reject_symlink()
            return ""
        try:
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                return handle.read().strip()
        except OSError:
            return ""

    def _finalize(existing: str) -> str:
        if token_path.is_symlink():
            _reject_symlink()
        try:
            os.chmod(token_path, 0o600)
        except OSError:
            pass
        return existing

    existing = _read_existing()
    if existing:
        return _finalize(existing)

    token = secrets.token_urlsafe(32)
    for _attempt in range(10):
        existing = _read_existing()
        if existing:
            return _finalize(existing)
        if token_path.is_symlink():
            _reject_symlink()
        try:
            path_stat = os.lstat(token_path)
        except FileNotFoundError:
            path_stat = None
        except OSError:
            path_stat = None
        if path_stat is not None:
            if stat.S_ISLNK(path_stat.st_mode):
                _reject_symlink()
            # 已存在空文件：短暂等待并发写入者落盘，仍为空才安全删除后重建
            for _wait in range(5):
                time.sleep(0.01)
                existing = _read_existing()
                if existing:
                    return _finalize(existing)
            try:
                os.unlink(token_path)
            except FileNotFoundError:
                pass
            except OSError:
                return token
        fd: Optional[int] = None
        try:
            fd = os.open(
                str(token_path),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow,
                0o600,
            )
        except FileExistsError:
            # 并发创建：重试读取胜出者已写入的令牌
            time.sleep(0.01)
            continue
        except OSError:
            # 极端文件系统错误时仍返回内存令牌，不阻断审批台启动
            return token
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                fd = None
                handle.write(token + "\n")
        except OSError:
            return token
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        return _finalize(token)
    existing = _read_existing()
    if existing:
        return _finalize(existing)
    return token


def make_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    *,
    db_path: Optional[str | Path] = None,
    home: Optional[str | Path] = None,
    default_user: str = "alice",
    access_token: Optional[str] = None,
    csrf_token: Optional[str] = None,
    persist_token: bool = True,
    public_url: Optional[str] = None,
) -> ThreadingHTTPServer:
    """创建本地审批台 HTTP 服务（默认仅绑定 127.0.0.1；port=0 可用于测试）。

    安全：身份固定为 default_user（忽略/拒绝 user 参数切换）；所有页面与提交需要
    随机 access_token；POST /decide 还需要随机 csrf_token 与同源 Origin/Referer。
    令牌持久化：显式传入 access_token 时始终使用显式值（完全兼容既有测试）；
    未显式传入且提供 home 目录时，从 <home>/.ui-token 读取或创建 0600 令牌文件。
    public_url：未显式传入时读取环境变量 CLEARLINK_PUBLIC_URL；非空非法值抛
    ValidationError（严格拒绝 javascript:/空白/控制字符注入）。
    """
    raw_public_url = (
        public_url
        if public_url is not None
        else os.environ.get("CLEARLINK_PUBLIC_URL")
    )
    resolved_public_url = _normalize_public_url(raw_public_url)
    resolved_db = get_db_path(home=home, db_path=db_path)
    # 确保数据库文件与表结构已初始化（首次启动不会因缺库失败）
    store = Store(resolved_db)
    store.close()
    if access_token:
        resolved_access_token = str(access_token)
    elif persist_token and home is not None:
        resolved_access_token = load_or_create_ui_token(home)
    else:
        resolved_access_token = secrets.token_urlsafe(24)
    server = ClearLinkHTTPServer(
        (host, int(port)),
        ClearLinkRequestHandler,
        db_path=str(resolved_db),
        home=str(home) if home is not None else None,
        default_user=str(default_user),
        access_token=resolved_access_token,
        csrf_token=csrf_token or secrets.token_urlsafe(24),
        public_url=resolved_public_url,
    )
    return server


def run_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    *,
    db_path: Optional[str | Path] = None,
    home: Optional[str | Path] = None,
    default_user: str = "alice",
    access_token: Optional[str] = None,
    persist_token: bool = True,
    public_url: Optional[str] = None,
) -> None:
    """阻塞运行审批台，并在终端打印本机访问 URL。"""
    server = make_server(
        host,
        port,
        db_path=db_path,
        home=home,
        default_user=default_user,
        access_token=access_token,
        persist_token=persist_token,
        public_url=public_url,
    )
    bound_port = int(server.server_address[1])
    display_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    url = f"http://{display_host}:{bound_port}/?{urlencode({'token': server.access_token})}"
    if server.public_url:
        print(
            f"已配置公网访客门户入口：{_build_portal_url(server.public_url)}（/remote 页面自动预填）",
            flush=True,
        )
    print(f"ClearLink 本地审批台已启动（身份固定为 {server.default_user}）：{url}", flush=True)
    print("请使用上面带本地访问令牌的完整 URL；按 Ctrl+C 停止服务。", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="ClearLink 本地 Web 审批台（默认仅监听 127.0.0.1）"
    )
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1）")
    parser.add_argument("--port", type=int, default=8787, help="监听端口（默认 8787；0 表示随机端口）")
    parser.add_argument("--user", default="alice", help="默认查看/审批用户（默认 alice）")
    parser.add_argument("--db", default=None, help="SQLite 数据库路径（默认 <home>/clearlink.db）")
    parser.add_argument("--home", default=None, help="运行数据目录（默认 var/）")
    parser.add_argument(
        "--public-url",
        default=None,
        help="对外可达的公网网关地址（http/https，可选；默认读取 CLEARLINK_PUBLIC_URL）",
    )
    args = parser.parse_args(argv)
    run_server(
        args.host,
        args.port,
        db_path=args.db,
        home=args.home,
        default_user=args.user,
        public_url=args.public_url,
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
