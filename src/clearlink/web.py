"""ClearLink 本地 Web 审批台（零第三方依赖，标准库 http.server + SQLite）。

用途：数据机主在浏览器中查看黄色区（AMBER）批量申请、阅读 Wiki 摘要、
逐项选择批准/拒绝与释放形态，并一次提交整批决定；请求方可查看自己的申请状态，
机主可查看审计哈希链。

安全说明：
- 默认仅绑定 127.0.0.1，面向本地学生 demo；
- 所有动态文本均经 html.escape 转义，不信任任何请求参数；
- 页面不输出资源原文或敏感值，仅展示 Wiki 摘要、元数据与审计元数据；
- 不依赖外部 CDN / JS / 字体，样式内联。
"""

from __future__ import annotations

import argparse
import hmac
import html
import json
import secrets
import sys
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, quote, urlencode, urlsplit

try:  # 作为包导入（测试 / python -m clearlink.web）
    from .config import get_db_path
    from .errors import ClearLinkError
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
    )
    from .remote_auth import JOIN_PENDING, RemoteAuthStore
    from .service import ClearLinkService
    from .store import Store
except ImportError:  # pragma: no cover - 支持直接运行 python src/clearlink/web.py
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from clearlink.config import get_db_path
    from clearlink.errors import ClearLinkError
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
    )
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
/* 未浏览条目偏暗提醒查看；鼠标划过/focus 后永久切为明亮高亮 */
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
}
"""


_REVIEW_SCRIPT = r"""
(function () {
  var bars = document.querySelectorAll("[data-review-progress]");
  for (var i = 0; i < bars.length; i++) {
    (function (bar) {
      var card = bar.closest ? bar.closest(".card") : null;
      if (!card) { return; }
      var items = card.querySelectorAll("[data-item-card]");
      var counter = bar.querySelector("[data-reviewed-count]");
      function update() {
        var done = card.querySelectorAll('[data-item-card][data-reviewed="true"]').length;
        if (counter) { counter.textContent = String(done); }
      }
      for (var j = 0; j < items.length; j++) {
        (function (item) {
          function mark() {
            if (item.getAttribute("data-reviewed") === "true") { return; }
            item.setAttribute("data-reviewed", "true");
            var pill = item.querySelector("[data-review-pill]");
            if (pill) { pill.textContent = "已浏览 ✓"; }
            update();
          }
          item.addEventListener("mouseenter", mark);
          item.addEventListener("mousemove", mark);
          item.addEventListener("focusin", mark);
        })(items[j]);
      }
      update();
    })(bars[i]);
  }
})();
"""

_NOTIFY_SCRIPT = r"""
(function () {
  var badge = document.getElementById("nav-pending-badge");
  var banner = document.getElementById("notify-banner");
  var listEl = document.getElementById("notify-list");
  var countEl = document.getElementById("notify-unread-count");
  var enableBtn = document.getElementById("enable-desktop-notify");
  var baseTitle = document.title.replace(/^\[\d+ 待审批\]\s*/, "");
  var lastSeen = null;
  var lastUnread = null;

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
      .catch(function () {});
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

  setInterval(poll, 5000);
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
    return f'<span class="badge {css}">{esc(key or "UNKNOWN")}</span>'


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
    return (
        '<header class="topbar">'
        '<a class="brand" href="/">'
        '<span class="brand-dot"></span>ClearLink'
        '<span class="brand-sub">本地审批台 · demo</span></a>'
        f'<nav class="nav">{"".join(rendered_links)}</nav>'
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
        "仅监听 127.0.0.1，用于本地 demo；身份固定为服务端启动参数，页面/提交需本地访问令牌与 CSRF 校验，无生产级登录鉴权。</footer>"
    )
    return _document(
        title,
        f"{topbar}\n<main class=\"container\">\n{body_html}\n</main>\n{footer}",
        script_nonce=script_nonce,
        scripts=scripts,
    )


def _error_page(
    status: int,
    code: str,
    message: str,
    *,
    user: Optional[str] = None,
    script_nonce: str = "",
) -> str:
    back_href = f"/?{urlencode({'user': user})}" if user else "/"
    topbar = '<header class="topbar"><a class="brand" href="/">' \
             '<span class="brand-dot"></span>ClearLink' \
             '<span class="brand-sub">本地审批台 · demo</span></a></header>'
    body = (
        '<main class="container">'
        '<section class="card error-card">'
        f'<div class="error-code">HTTP {esc(status)} · {esc(code)}</div>'
        "<h1>请求无法完成</h1>"
        f'<p class="error-msg">{esc(message)}</p>'
        f'<p><a class="btn btn-secondary" href="{esc(back_href)}">返回审批台</a></p>'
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


def _render_item_form(item: Dict[str, Any], index: int) -> str:
    item_id = str(item.get("item_id") or "")
    eid = esc(item_id)
    requested = str(item.get("requested_mode") or "summary")
    requested_label = item.get("requested_mode_label") or MODE_LABELS.get(requested, requested)
    # 现行规则：审批通过后统一按原文（original）发放，不再按脱敏/摘要/摘录降级
    zone = item.get("zone")
    if zone == "RED" and not isinstance(item.get("wiki"), dict):
        wiki_html = (
            '<div class="wiki wiki-missing">红色区（机主人工审批模式）：无需 Wiki 摘要，可直接审批。</div>'
        )
    else:
        wiki_html = _render_wiki(item.get("wiki"))
    reason = item.get("reason") or "（未填写）"
    snapshot_hash = item.get("content_hash") or ""
    title = item.get("resource_title") or item.get("resource_id") or ""
    resource_id = item.get("resource_id") or ""
    wiki_version = item.get("wiki_version", 0)
    status = item.get("status")
    return (
        '<div class="item" data-reviewed="false" data-item-card="1">'
        '<div class="item-head">'
        f'<div><span class="item-title">#{index} {esc(title)}</span>'
        f'<span class="review-pill" data-review-pill>未浏览</span>'
        f'<span class="item-sub mono">{esc(resource_id)}</span></div>'
        f"<div>{_zone_badge(zone)} {_status_badge(status)} {_hash_status(item)}</div>"
        "</div>"
        '<div class="meta">'
        f'<div><span class="k">请求释放形态</span><code>{esc(requested)}</code> '
        f'· {esc(requested_label)}</div>'
        f'<div><span class="k">Wiki 版本快照</span>v{esc(wiki_version)}</div>'
        "</div>"
        f"{wiki_html}"
        f'<div class="reason"><span class="k">申请理由</span>{esc(reason)}</div>'
        f'<div class="hash">申请时内容哈希：<code>{esc(snapshot_hash)}</code></div>'
        '<div class="decision-row">'
        "<div>"
        f'<label for="decision__{eid}">决定</label>'
        f'<select id="decision__{eid}" name="decision__{eid}">'
        '<option value="approve" selected>批准（approve）</option>'
        '<option value="deny">拒绝（deny）</option>'
        "</select>"
        "</div>"
        "<div>"
        "<label>批准释放形态（批准即原文）</label>"
        '<div class="mode-fixed">批准即按原文（original）发放 · 不限次数 · 内容更新仍有效</div>'
        f'<input type="hidden" name="mode__{eid}" value="original">'
        "</div>"
        "<div>"
        f'<label for="note__{eid}">该项备注（可选）</label>'
        f'<input type="text" id="note__{eid}" name="note__{eid}" maxlength="300" '
        'placeholder="可选：说明批准范围或拒绝理由">'
        "</div>"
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
        _render_item_form(item, idx) for idx, item in enumerate(items, start=1)
    )
    item_count = len(items)
    ttl_options = _render_grant_ttl_options()
    return (
        f'<section class="card" id="req-{eid}">'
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
        '<form method="post" action="/decide" autocomplete="off">'
        f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
        f'<input type="hidden" name="user" value="{esc(viewer)}">'
        f'<input type="hidden" name="request_id" value="{eid}">'
        '<div class="review-progress" data-review-progress '
        f'data-total="{esc(item_count)}">'
        f'已浏览 <strong data-reviewed-count>0</strong> / {esc(item_count)} 项 · '
        "鼠标划过条目后变亮，未划过保持偏暗提醒查看"
        "</div>"
        f"{items_html}"
        '<div class="actions">'
        '<div class="batch-note">'
        f'<label for="batch-note-{eid}">整批备注（可选，≤500 字）</label>'
        f'<input type="text" id="batch-note-{eid}" name="note" maxlength="500" '
        'placeholder="例如：本次仅提供受控摘要，其余请走书面申请">'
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

    def _radio(name: str, value: str, current: str, label: str, desc: str) -> str:
        checked = " checked" if value == current else ""
        return (
            '<label class="policy-option">'
            f'<input type="radio" name="{esc(name)}" value="{esc(value)}"{checked}>'
            '<span class="policy-option-text">'
            f"<strong>{esc(label)}</strong><br>"
            f'<span class="muted">{esc(desc)}</span>'
            "</span></label>"
        )

    amber_options = "".join(
        _radio("amber_mode", mode, amber_mode, *amber_info[mode]) for mode in AMBER_MODES
    )
    red_options = "".join(
        _radio("red_mode", mode, red_mode, *red_info[mode]) for mode in RED_MODES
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
    flash = (
        '<div id="policy" class="flash">'
        "访问策略已保存，审计日志已记录 <code>access_policy_updated</code>。"
        "</div>"
    )
    return (
        '<section class="card" id="policy-card">'
        '<div class="card-head">'
        "<div><h2>访问策略（正常审批 / 通行模式）</h2>"
        f'<div class="muted">以下设置只影响我（{esc(service.user_id)}）名下的文件；'
        f"合作方 Agent 每次读取都会记录审计。{updated_note}</div></div>"
        f"<div>{amber_badge} {red_badge}</div>"
        "</div>"
        f"{flash}"
        '<div class="policy-warning">⚠️ 通行模式会让合作方的 Agent 无需审批直接读取原文，'
        "仅建议在任务特别紧急且信任对方时临时开启；随时可以切回正常模式或公司系统审批。</div>"
        '<form method="post" action="/policy" autocomplete="off">'
        f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
        f'<input type="hidden" name="user" value="{esc(service.user_id)}">'
        '<div class="policy-section-title">黄色文件夹（AMBER）访问模式</div>'
        f"{amber_options}"
        '<div class="policy-section-title">红色文件夹（RED）访问模式</div>'
        f"{red_options}"
        '<div class="actions">'
        '<div class="muted">保存后立即生效；切换策略本身也会写入审计哈希链。</div>'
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
        "审批决定已提交，审计日志已记录 <code>batch_decided</code>。"
        "</div>"
        '<div id="notifications" class="flash">'
        "未读新申请通知已全部标为已读。"
        "</div>"
    )
    head = (
        '<div class="page-head">'
        "<div><h1>待审批批量申请</h1>"
        '<p class="muted">黄色区（AMBER）与已开启人工审批的红色区（RED）资源需机主逐项确认；'
        "批准后按原文（original）发放授权，授权默认 7 天内有效且不限兑换次数，"
        "机主可在提交前自选 1/3/7/14/30 天有效期；机主在本地修改资源内容后已发授权仍然有效。</p></div>"
        f'<span class="pill pill-info">待审批 {esc(pending_count)} 批</span>'
        "</div>"
    )
    notify_banner = _render_notify_banner(service, summary, csrf_token)
    policy_card = _render_policy_card(service, csrf_token)
    if not requests:
        body = (
            join_banner
            + flash
            + notify_banner
            + policy_card
            + head
            + '<div class="empty">当前没有待审批的批量申请。<br>'
            "请求方通过 <code>clearlink_request_access</code> 提交黄色区/红色区人工审批申请后，"
            "批次会出现在这里等待一次性审批。</div>"
        )
    else:
        cards = "".join(
            _render_request_card(service, req, service.user_id, csrf_token) for req in requests
        )
        body = join_banner + flash + notify_banner + policy_card + head + cards
    scripts: List[str] = [_NOTIFY_SCRIPT]
    if requests:
        scripts.insert(0, _REVIEW_SCRIPT)
    title = (
        f"[{pending_count} 待审批] 待审批 · ClearLink"
        if pending_count > 0
        else "待审批 · ClearLink"
    )
    return _page(
        title,
        body,
        user=service.user_id,
        display_name=user["display_name"],
        role=user["role"],
        active="home",
        is_owner=True,
        pending_count=pending_count,
        remote_pending_count=join_pending_count,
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
            "选择黄色区资源并填写用途后提交。</div>"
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


def _render_status_tabs(base_path: str, tabs: Sequence[str], current: str) -> str:
    parts: List[str] = ['<nav class="tabs">']
    for tab in tabs:
        href = base_path + "?" + urlencode({"status": tab})
        css = ' class="active"' if tab == current else ""
        parts.append(f'<a{css} href="{esc(href)}">{esc(tab)}</a>')
    parts.append("</nav>")
    return "".join(parts)


def _render_passthrough_banner(
    service: ClearLinkService, csrf_token: str, policy: Dict[str, Any]
) -> str:
    """机主 /grants 页面顶部通行模式警告横幅与一键关闭按钮。"""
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
    return (
        '<section class="pass-banner" id="passthrough-warning">'
        f"<strong>⚠️ 当前处于通行模式（{esc(zones_text)}）：</strong>"
        "合作方 Agent 无需审批即可直接读取原文（仍记录审计）。"
        "吊销单条授权会立即拦住该资源的直读，一键吊销全部会自动同步关闭通行模式。"
        '<form method="post" action="/policy" autocomplete="off">'
        f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
        f'<input type="hidden" name="user" value="{esc(service.user_id)}">'
        f'{"".join(hidden_fields)}'
        '<button type="submit" class="btn btn-danger btn-sm">'
        "立即关闭通行模式（恢复审批）</button>"
        "</form>"
        "</section>"
    )


def _render_grants(
    service: ClearLinkService,
    status_filter: str = "ALL",
    *,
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

    bulk_form = ""
    if is_owner:
        bulk_form = (
            '<section class="card">'
            '<div class="card-head">'
            "<div><h2>批量吊销有效授权</h2>"
            '<div class="muted">勾选表格中的有效授权后吊销，或一键吊销全部有效授权；'
            "一键吊销全部会同时自动关闭通行模式；"
            "操作经访问令牌 + 同源 Origin + CSRF + 固定身份校验。</div></div>"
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
            '<button type="submit" name="action" value="selected" class="btn">吊销所选授权</button>'
            '<button type="submit" name="action" value="all_active" class="btn btn-danger">'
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
                action_td = (
                    "<td>"
                    '<form method="post" action="/grants/revoke" class="inline-form">'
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
        head_cols = "<th>选择</th>" if is_owner else ""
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
        table_html = '<div class="empty">当前筛选条件下没有授权记录。</div>'

    body = (
        policy_banner
        + flash
        + head
        + _render_status_tabs("/grants", _GRANT_STATUS_TABS, status_norm)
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
        script_nonce=script_nonce,
    )


def _render_history(
    service: ClearLinkService,
    status_filter: str = "ALL",
    *,
    script_nonce: str = "",
) -> str:
    """机主审批历史页面：仅展示已处理（非 PENDING）批次及其授权最新状态。"""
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

    head = (
        '<div class="page-head">'
        "<div><h1>审批历史</h1>"
        '<p class="muted">展示所有已处理批次（APPROVED / PARTIAL / DENIED / EXPIRED），'
        "包括逐项决定、批准形态、关联授权最新状态（含已吊销/已过期）与备注；"
        "待审批批次请回到待审批首页处理。</p></div>"
        f'<span class="pill pill-info">已处理 {esc(len(processed))} 批</span>'
        "</div>"
    )
    tabs_html = _render_status_tabs("/history", _HISTORY_STATUS_TABS, status_norm)

    cards: List[str] = []
    for req in processed:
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
                f"<td>{approved_html}</td>"
                f"<td>{grant_html}</td>"
                f"<td>{note_html}</td>"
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
        cards_html = '<div class="empty">当前筛选条件下没有已处理的审批批次。</div>'
    body = head + tabs_html + cards_html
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
        script_nonce=script_nonce,
    )


def _render_catalog(
    service: ClearLinkService, query: str, script_nonce: str = ""
) -> str:
    data = service.search_catalog(query=query)
    items = data.get("items") or []
    user = service.user
    user_q = esc(urlencode({"user": service.user_id}))
    search_html = (
        '<form class="search-form" method="get" action="/catalog">'
        f'<input type="hidden" name="user" value="{esc(service.user_id)}">'
        '<div class="grow">'
        '<label for="q">搜索绿色区与黄色区（标题 / 分类 / Wiki 摘要）</label>'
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
        "公司系统审批模式的红色区不进入普通目录。</p></div>"
        f'<span class="pill pill-info">共 {esc(data.get("count", len(items)))} 条</span>'
        "</div>"
    )
    if not items:
        cards = (
            '<div class="empty">没有找到匹配的资源。'
            "可尝试更短的关键词，或清空搜索查看全部目录。</div>"
        )
    else:
        rendered: List[str] = []
        for item in items:
            zone = item.get("zone")
            access = item.get("access")
            allowed_purposes = item.get("allowed_purposes")
            wiki = item.get("wiki")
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
            rendered.append(
                '<section class="card">'
                '<div class="card-head">'
                f'<div><h2>{esc(item.get("title"))}</h2>'
                f'<span class="item-sub mono">{esc(item.get("resource_id"))}</span></div>'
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
                "</section>"
            )
        cards = "".join(rendered)
    body = (
        f'<div class="tip-box">目录只展示可公开的标题、分类与 Wiki 摘要，不输出资源原文；'
        f"搜索当前以 <code>?{user_q}</code> 身份执行。</div>"
        + head
        + search_html
        + cards
    )
    is_owner = user["role"] in _OWNER_ROLES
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
        script_nonce=script_nonce,
    )


def _render_audit(service: ClearLinkService, script_nonce: str = "") -> str:
    data = service.audit_tail(80)
    events = data.get("events") or []
    chain = data.get("chain") or {}
    user = service.user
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
    for event in events:
        detail = event.get("detail")
        if not isinstance(detail, str):
            try:
                detail_text = json.dumps(detail or {}, ensure_ascii=False, sort_keys=True)
            except (TypeError, ValueError):
                detail_text = str(detail)
        else:
            detail_text = detail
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
        + ("".join(rows) if rows else '<tr><td colspan="7" class="muted">暂无审计事件</td></tr>')
        + "</tbody></table></div>"
    )
    head = (
        '<div class="page-head">'
        "<div><h1>审计日志（最近 80 条）</h1>"
        '<p class="muted">审计事件仅记录元数据（ID、类型、计数、哈希、模式），不写入原文或敏感值；'
        "事件通过 prev_hash / event_hash 串成防篡改哈希链。</p></div>"
        f'<span class="pill pill-muted">查看者 {esc(data.get("viewer") or service.user_id)}</span>'
        "</div>"
    )
    warnings_html = (
        '<div class="tip-box">提示：每次审批提交都会记录 <code>batch_decided</code>，'
        "获批条目另记 <code>grant_issued</code>。</div>"
    )
    body = head + chain_html + warnings_html + table_html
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
        script_nonce=script_nonce,
    )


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
            action_html = (
                '<form method="post" action="/remote/token/revoke" class="inline-form">'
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


def _render_remote(
    service: ClearLinkService,
    csrf_token: str = "",
    script_nonce: str = "",
) -> str:
    """机主「远程协作」管理页：敲门建联审批 + 一次性邀请 + 远程 Token 管理。"""
    user = service.user
    auth = RemoteAuthStore(service.store)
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
        "</div>"
        '<div style="margin-top:12px">'
        '<label for="invite-public-url">对外网关地址（可选，例如 https://xxx.ts.net）</label>'
        '<input type="text" id="invite-public-url" name="public_url" maxlength="300" '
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

    body = head + flash + join_section + invite_section + token_section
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
        script_nonce=script_nonce,
    )


def _render_remote_invite_result(
    service: ClearLinkService,
    created: Dict[str, Any],
    csrf_token: str = "",
    script_nonce: str = "",
) -> str:
    """POST /remote/invite 的一次性明文响应页（不经重定向，离开后不再展示）。"""
    user = service.user
    code = str(created.get("code") or "")
    invite_uri = str(created.get("invite_uri") or "")
    if invite_uri:
        join_command = f'python scripts/clearlink.py join "{invite_uri}"'
    else:
        join_command = (
            f'python scripts/clearlink.py join --url <网关URL> --code "{code}"'
        )
    warning = (
        '<section class="pass-banner" id="one-time-credential-warning">'
        "<strong>⚠️ 一次性明文凭证仅在本页显示一次：</strong>"
        "离开本页或刷新后将不再展示明文（数据库与审计链只保存 SHA-256 哈希）。"
        "请立即复制并通过可信渠道发给合作方；不要提交 Git、发到公开群或截图传播。"
        "</section>"
    )
    head = (
        '<div class="page-head">'
        "<div><h1>一次性配对邀请已生成</h1>"
        '<p class="muted">以下配对码、clearlink-invite:// 链接与 join 命令仅在本次响应页展示，'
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
    else:
        uri_block = (
            '<div class="tip-box" id="invite-uri-missing" style="margin-top:12px">'
            "未填写对外网关地址，未生成 clearlink-invite:// 链接；"
            "可让对方使用下方 <code>--url &lt;网关URL&gt; --code</code> 命令加入。"
            "</div>"
        )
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
        "</div>"
    )
    back = (
        '<div class="btn-row">'
        '<a class="btn btn-secondary" href="/remote">返回远程协作</a>'
        "</div>"
    )
    body = (
        warning
        + head
        + meta
        + code_block
        + uri_block
        + command_block
        + back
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
        script_nonce=script_nonce,
        scripts=[_COPY_SCRIPT],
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
    ) -> None:
        self.db_path = db_path
        self.home = home
        self.default_user = default_user
        self.access_token = access_token
        self.csrf_token = csrf_token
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

    def _send_html(self, status: int, html_text: str, *, script_nonce: Optional[str] = None) -> None:
        self._send(
            status,
            html_text,
            "text/html; charset=utf-8",
            script_nonce=script_nonce,
        )

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        self._send(status, text, "application/json; charset=utf-8")

    def _send_redirect(self, location: str) -> None:
        safe_url = esc(location)
        body = (
            "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
            f'<meta http-equiv="refresh" content="0;url={safe_url}">'
            "<title>303 已提交</title></head><body>"
            f'<p>已提交审批决定，正在跳转到 <a href="{safe_url}">{safe_url}</a>。</p>'
            "</body></html>"
        )
        self._send(
            303,
            body,
            "text/html; charset=utf-8",
            headers=[("Location", location)],
        )

    def _send_error_page(
        self,
        status: int,
        code: str,
        message: str,
        *,
        user: Optional[str] = None,
    ) -> None:
        nonce = secrets.token_urlsafe(16)
        self._send_html(
            status,
            _error_page(status, code, message, user=user, script_nonce=nonce),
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

    def _require_authorized(self, params: Dict[str, List[str]]) -> None:
        if not self._is_authorized(params):
            raise ClearLinkError(
                "需要访问令牌：请使用启动审批台时终端打印的完整 URL（包含本地访问令牌）",
                code="UNAUTHENTICATED",
                http_status=401,
            )
        # 通过查询令牌验证后，写入 HttpOnly + SameSite=Strict 会话 Cookie，便于页面内链接跳转
        if _first(params, "token").strip():
            self._session_cookie = (
                f"clearlink_session={self.server.access_token}; HttpOnly; SameSite=Strict; Path=/"
            )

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
                "/decide",
                "/policy",
                "/grants/revoke",
                "/notifications/read",
                "/remote/join/decide",
                "/remote/invite",
                "/remote/token/revoke",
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
                service, csrf_token=self.server.csrf_token, script_nonce=nonce
            )
        self._send_html(200, page, script_nonce=nonce)

    def _handle_grants(self, params: Dict[str, List[str]]) -> None:
        user = self.server.default_user
        status_filter = _first(params, "status", "ALL").strip().upper() or "ALL"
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
            page = _render_history(service, status_filter, script_nonce=nonce)
        self._send_html(200, page, script_nonce=nonce)

    def _handle_api_notifications(self, params: Dict[str, List[str]]) -> None:
        """受鉴权只读 JSON 端点：仅返回脱敏元数据摘要，供首页同源轮询。"""
        user = self.server.default_user
        with _service_for(self.server, user) as service:
            summary = service.get_pending_summary()
            summary["pending_join_count"] = _pending_join_count(service)
        self._send_json(200, summary)

    def _handle_catalog(self, params: Dict[str, List[str]]) -> None:
        user = self.server.default_user
        query = _first(params, "q")
        nonce = secrets.token_urlsafe(16)
        with _service_for(self.server, user) as service:
            page = _render_catalog(service, query, script_nonce=nonce)
        self._send_html(200, page, script_nonce=nonce)

    def _handle_audit(self, params: Dict[str, List[str]]) -> None:
        user = self.server.default_user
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
            page = _render_audit(service, script_nonce=nonce)
        self._send_html(200, page, script_nonce=nonce)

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
        with _service_for(self.server, self.server.default_user) as service:
            service.set_access_policy(amber_mode=amber_mode, red_mode=red_mode)
        location = "/?" + urlencode({"token": self.server.access_token}) + "#policy"
        self._send_redirect(location)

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
            entry: Dict[str, Any] = {"item_id": item_id, "decision": decision}
            mode_value = _first(form, f"mode__{item_id}").strip()
            if decision == "approve" and mode_value:
                entry["approved_mode"] = mode_value
            entry["note"] = _first(form, f"note__{item_id}")
            decisions.append(entry)
        with _service_for(self.server, user) as service:
            service.decide_batch(
                request_id,
                decisions,
                note=note,
                grant_ttl_seconds=grant_ttl_seconds,
            )
        location = "/?" + urlencode({"token": self.server.access_token}) + "#decided"
        self._send_redirect(location)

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
                grant_ids = list(form.get("grant_id") or [])
                if action != "selected" and not grant_ids:
                    raise ClearLinkError(
                        "缺少吊销目标：请勾选授权后吊销所选，或使用一键吊销全部有效授权",
                        code="VALIDATION_ERROR",
                        http_status=400,
                    )
                result = service.revoke_grants(
                    grant_ids=grant_ids,
                    revoke_all_active=False,
                    reason=reason,
                )
        query: Dict[str, Any] = {
            "token": self.server.access_token,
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
        location = "/?" + urlencode({"token": self.server.access_token}) + "#notifications"
        self._send_redirect(location)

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
                    token_ttl_seconds=token_ttl,
                    note=note,
                )
            else:
                auth.decide_join_request(
                    actor, request_id, "deny", note=note
                )
        location = (
            "/remote?" + urlencode({"token": self.server.access_token}) + "#join-decided"
        )
        self._send_redirect(location)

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
        public_url = (
            _first(form, "public_url").strip()
            or _first(form, "gateway_url").strip()
            or _first(form, "url").strip()
            or None
        )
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
                public_url=public_url,
            )
            page = _render_remote_invite_result(
                service,
                created,
                csrf_token=self.server.csrf_token,
                script_nonce=nonce,
            )
        # 直接 200 HTML 返回一次性明文，不经 303 重定向写入 URL
        self._send_html(200, page, script_nonce=nonce)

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
        location = (
            "/remote?" + urlencode({"token": self.server.access_token}) + "#token-revoked"
        )
        self._send_redirect(location)


# ---------------------------------------------------------------- 对外入口


def make_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    *,
    db_path: Optional[str | Path] = None,
    home: Optional[str | Path] = None,
    default_user: str = "alice",
    access_token: Optional[str] = None,
    csrf_token: Optional[str] = None,
) -> ThreadingHTTPServer:
    """创建本地审批台 HTTP 服务（默认仅绑定 127.0.0.1；port=0 可用于测试）。

    安全：身份固定为 default_user（忽略/拒绝 user 参数切换）；所有页面与提交需要
    随机 access_token；POST /decide 还需要随机 csrf_token 与同源 Origin/Referer。
    """
    resolved_db = get_db_path(home=home, db_path=db_path)
    # 确保数据库文件与表结构已初始化（首次启动不会因缺库失败）
    store = Store(resolved_db)
    store.close()
    server = ClearLinkHTTPServer(
        (host, int(port)),
        ClearLinkRequestHandler,
        db_path=str(resolved_db),
        home=str(home) if home is not None else None,
        default_user=str(default_user),
        access_token=access_token or secrets.token_urlsafe(24),
        csrf_token=csrf_token or secrets.token_urlsafe(24),
    )
    return server


def run_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    *,
    db_path: Optional[str | Path] = None,
    home: Optional[str | Path] = None,
    default_user: str = "alice",
) -> None:
    """阻塞运行审批台，并在终端打印本机访问 URL。"""
    server = make_server(
        host,
        port,
        db_path=db_path,
        home=home,
        default_user=default_user,
    )
    bound_port = int(server.server_address[1])
    display_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    url = f"http://{display_host}:{bound_port}/?{urlencode({'token': server.access_token})}"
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
        description="ClearLink 本地 Web 审批台（默认仅监听 127.0.0.1，用于本地 demo）"
    )
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1）")
    parser.add_argument("--port", type=int, default=8787, help="监听端口（默认 8787；0 表示随机端口）")
    parser.add_argument("--user", default="alice", help="默认查看/审批用户（默认 alice）")
    parser.add_argument("--db", default=None, help="SQLite 数据库路径（默认 <home>/clearlink.db）")
    parser.add_argument("--home", default=None, help="运行数据目录（默认 var/）")
    args = parser.parse_args(argv)
    run_server(
        args.host,
        args.port,
        db_path=args.db,
        home=args.home,
        default_user=args.user,
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
