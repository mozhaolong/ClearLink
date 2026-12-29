"""ClearLink 访客协作门户视图层（零第三方依赖，仅 Python 标准库）。

用途：
- 为跨网络协作者（电脑浏览器、手机浏览器及手机端浏览器操作 Agent）提供
  纯 HTML 表单驱动的响应式协作门户；
- 大触控按钮、清晰 `<label>` 与 `aria-label`、语义化表单、零 JavaScript，
  对浏览器 Agent 与低带宽移动网络均友好；
- 仅包含安全辅助（CSP / 转义 / Cookie 序列化）与页面渲染纯函数，
  不访问数据库、不执行审批逻辑，由网关挂载路由并注入已校验的数据。

安全约束：
- 全部动态文本统一经 `esc()`（html.escape）转义；
- Wiki 摘要只渲染白名单字段（abstract / topics / entities / highlights /
  suggested_questions），绝不输出资源原文或未知字段；
- 不引入任何外部 CDN / 字体 / 脚本，配合 `PORTAL_CSP` 天然防御 XSS。
"""

from __future__ import annotations

import html
import re
from typing import Any, Dict, List, Optional
from urllib.parse import quote

# 纯 HTML 表单门户的严格 CSP：禁止一切脚本、外部资源与跨域表单提交
PORTAL_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; "
    "form-action 'self'; base-uri 'none'"
)

_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$")
# Cookie 值/路径中禁止出现的字符：控制字符、空白、分号、逗号、引号、反斜杠
_COOKIE_FORBIDDEN_RE = re.compile(r"[\x00-\x20\x7f;,\"\\]")
_SAME_SITE_MAP = {"strict": "Strict", "lax": "Lax", "none": "None"}

_ZONE_SHORT = {
    "GREEN": "绿色区 GREEN",
    "AMBER": "黄色区 AMBER",
    "RED": "红色区 RED",
}
_ZONE_CSS = {
    "GREEN": "zone-green",
    "AMBER": "zone-amber",
    "RED": "zone-red",
}
_ZONE_LABELS = {
    "GREEN": "绿色区（自由区，可直接读取）",
    "AMBER": "黄色区（需机主审批；先读 Wiki 摘要再批量申请）",
    "RED": "红色区（机主人工审批或通行模式）",
}

_STATUS_TEXT = {
    "PENDING": "待审批",
    "APPROVED": "已批准",
    "PARTIAL": "部分批准",
    "DENIED": "已拒绝",
    "STALE": "已失效",
    "EXPIRED": "已过期",
    "ACTIVE": "有效",
    "REVOKED": "已吊销",
    "USED": "已用完",
    "CLAIMED": "已领取",
    "CANCELLED": "已取消",
}

_RELEASE_MODE_TEXT = {
    "original": "原文（机主显式批准后发放）",
    "summary": "受控摘要",
    "excerpt": "摘录",
    "redacted": "脱敏全文",
}

_WIKI_FIELDS = (
    ("topics", "主题", "chips"),
    ("entities", "涉及实体", "chips"),
    ("highlights", "要点", "list"),
    ("suggested_questions", "可回答问题", "list"),
)

_PORTAL_CSS = """
*, *::before, *::after { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
html, body { margin: 0; padding: 0; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC",
    "Microsoft YaHei", "Noto Sans CJK SC", Arial, sans-serif;
  background: #f3f5fa;
  color: #1f2937;
  line-height: 1.65;
  font-size: 16px;
}
a { color: #4338ca; }
h1 { font-size: 25px; margin: 0 0 6px; color: #0f172a; line-height: 1.3; }
h2 { font-size: 19px; margin: 0; color: #0f172a; line-height: 1.35; }
h3 { font-size: 17px; margin: 0 0 8px; color: #0f172a; line-height: 1.4; }
h4 { font-size: 13px; margin: 0; letter-spacing: 0.04em; color: #92400e; }
p { margin: 0 0 10px; }
[hidden] { display: none !important; }
.muted { color: #64748b; font-size: 14px; }
.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  word-break: break-all;
}
.topbar {
  background: linear-gradient(120deg, #0f172a 0%, #1e293b 70%, #312e81 100%);
  color: #f8fafc;
  padding: 14px 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.brand {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  font-weight: 700;
  font-size: 18px;
  color: #fff;
  text-decoration: none;
  letter-spacing: 0.02em;
}
.brand-dot {
  width: 12px;
  height: 12px;
  border-radius: 50%;
  background: #34d399;
  box-shadow: 0 0 0 4px rgba(52, 211, 153, 0.18);
  display: inline-block;
}
.brand-sub { font-size: 13px; font-weight: 400; color: #cbd5e1; margin-left: 4px; }
.nav {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.nav a {
  color: #e2e8f0;
  text-decoration: none;
  padding: 9px 13px;
  border-radius: 9px;
  font-size: 15px;
  min-height: 42px;
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.nav a:hover { background: rgba(255, 255, 255, 0.10); color: #fff; }
.nav a.active { background: rgba(255, 255, 255, 0.18); color: #fff; font-weight: 700; }
.nav-badge {
  display: inline-block;
  min-width: 20px;
  padding: 1px 6px;
  border-radius: 999px;
  background: #ef4444;
  color: #fff;
  font-size: 12px;
  font-weight: 700;
  text-align: center;
  line-height: 1.5;
}
.who {
  color: #e2e8f0;
  font-size: 14px;
  padding-left: 12px;
  border-left: 1px solid rgba(255, 255, 255, 0.22);
}
.who strong { color: #fff; }
.who .role { color: #a5b4fc; }
.topbar form { margin: 0; }
.container { max-width: 1080px; margin: 0 auto; padding: 24px 18px 8px; }
.container-narrow { max-width: 760px; }
.page-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
  margin-bottom: 16px;
}
.hero {
  text-align: center;
  margin: 8px 0 20px;
}
.hero p { max-width: 720px; margin: 0 auto; color: #475569; }
.card {
  background: #fff;
  border: 1px solid #e2e8f0;
  border-radius: 14px;
  padding: 18px;
  margin-bottom: 16px;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04), 0 8px 22px rgba(15, 23, 42, 0.04);
}
.card-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 8px;
}
.panel { margin-bottom: 22px; }
.panel-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  margin: 0 0 10px;
}
.panel-desc { color: #64748b; font-size: 14px; margin: 0 0 12px; }
.grid-2 { display: grid; grid-template-columns: 1fr; gap: 18px; }
.banner {
  border-radius: 11px;
  padding: 12px 14px;
  margin-bottom: 14px;
  font-size: 15px;
  border: 1px solid transparent;
  white-space: pre-wrap;
  word-break: break-word;
}
.banner-info { background: #eff6ff; border-color: #bfdbfe; color: #1e3a8a; }
.banner-warn { background: #fffbeb; border-color: #fde68a; color: #92400e; font-weight: 700; }
.banner-error { background: #fef2f2; border-color: #fecaca; color: #991b1b; }
.banner-success { background: #ecfdf5; border-color: #a7f3d0; color: #065f46; }
mark { background: #fde68a; color: #451a03; padding: 0 2px; border-radius: 3px; }
.tip {
  background: #f8fafc;
  border: 1px dashed #cbd5e1;
  color: #475569;
  border-radius: 10px;
  padding: 11px 13px;
  font-size: 14px;
  margin: 10px 0;
}
.field { margin-bottom: 14px; }
.field .hint { color: #64748b; font-size: 13px; margin-top: 4px; }
label {
  display: block;
  font-size: 14px;
  font-weight: 700;
  color: #334155;
  margin-bottom: 5px;
}
input[type="text"], input[type="search"], input[type="password"], textarea {
  width: 100%;
  min-height: 46px;
  padding: 10px 12px;
  border: 1px solid #cbd5e1;
  border-radius: 10px;
  font: inherit;
  font-size: 16px;
  background: #fff;
  color: #0f172a;
}
textarea { min-height: 92px; resize: vertical; line-height: 1.55; }
input:focus, textarea:focus {
  outline: 3px solid #c7d2fe;
  border-color: #6366f1;
}
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 46px;
  padding: 10px 18px;
  border-radius: 10px;
  border: 1px solid #4f46e5;
  background: #4f46e5;
  color: #fff;
  font: inherit;
  font-weight: 700;
  font-size: 15px;
  line-height: 1.35;
  text-align: center;
  text-decoration: none;
  cursor: pointer;
  -webkit-tap-highlight-color: transparent;
}
.btn:hover { background: #4338ca; border-color: #4338ca; }
.btn:focus-visible { outline: 3px solid #c7d2fe; outline-offset: 2px; }
.btn-block { display: flex; width: 100%; }
.btn-lg { min-height: 54px; font-size: 16px; padding: 12px 20px; }
.btn-secondary { background: #fff; color: #334155; border-color: #cbd5e1; }
.btn-secondary:hover { background: #f8fafc; border-color: #94a3b8; }
.btn-success { background: #15803d; border-color: #15803d; color: #fff; }
.btn-success:hover { background: #166534; border-color: #166534; }
.inline-form { display: inline; margin: 0; }
.actions-row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-top: 12px; }
.badge {
  display: inline-block;
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 12.5px;
  font-weight: 700;
  border: 1px solid transparent;
  white-space: nowrap;
  vertical-align: middle;
}
.zone-green { background: #e7f6ec; color: #166534; border-color: #b7e4c7; }
.zone-amber { background: #fff4d6; color: #92400e; border-color: #f6d58e; }
.zone-red { background: #fde8e8; color: #991b1b; border-color: #f5b5b5; }
.zone-unknown { background: #f1f5f9; color: #475569; border-color: #cbd5e1; }
.st-PENDING { background: #e0f2fe; color: #075985; border-color: #bae6fd; }
.st-APPROVED, .st-ACTIVE { background: #dcfce7; color: #166534; border-color: #a7f3d0; }
.st-PARTIAL { background: #fef3c7; color: #92400e; border-color: #fcd34d; }
.st-DENIED, .st-REVOKED { background: #fee2e2; color: #991b1b; border-color: #fca5a5; }
.st-EXPIRED, .st-USED, .st-CLAIMED, .st-CANCELLED { background: #e2e8f0; color: #475569; border-color: #cbd5e1; }
.st-STALE { background: #ffedd5; color: #9a3412; border-color: #fdba74; }
.st-UNKNOWN { background: #f1f5f9; color: #475569; border-color: #cbd5e1; }
.pill {
  display: inline-block;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 700;
  background: #f1f5f9;
  color: #475569;
}
.pill-purple { background: #eef2ff; color: #3730a3; }
.pill-warn { background: #fef3c7; color: #92400e; }
.item-title { margin: 0; font-size: 17px; }
.item-card { border-left: 4px solid #6366f1; }
.item-card.passthrough-card { border-left-color: #15803d; }
.pick-row {
  display: flex;
  align-items: center;
  gap: 12px;
  min-height: 52px;
  padding: 10px 12px;
  margin: 10px 0;
  border: 2px solid #cbd5e1;
  border-radius: 10px;
  background: #f8fafc;
  cursor: pointer;
  font-size: 15px;
  font-weight: 700;
  color: #1e293b;
  margin-bottom: 10px;
}
.pick-row input[type="checkbox"] {
  width: 24px;
  height: 24px;
  flex: 0 0 auto;
  accent-color: #4f46e5;
}
.wiki {
  background: #fffbeb;
  border: 1px solid #fde68a;
  border-radius: 10px;
  padding: 12px 14px;
  margin: 10px 0;
  font-size: 14px;
}
.wiki-missing { background: #f8fafc; border-color: #e2e8f0; color: #64748b; }
.wiki-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  margin-bottom: 6px;
}
.wiki-abstract {
  margin: 0 0 8px;
  color: #451a03;
  white-space: pre-wrap;
  word-break: break-word;
}
.wiki-row { display: flex; flex-direction: column; gap: 3px; margin-top: 8px; }
.wiki-label { color: #92400e; font-size: 13px; font-weight: 700; }
.chips { display: flex; flex-wrap: wrap; gap: 6px; }
.chip {
  background: #fef3c7;
  color: #92400e;
  border: 1px solid #fde68a;
  border-radius: 999px;
  padding: 3px 10px;
  font-size: 13px;
}
.chip-purpose { background: #eef2ff; color: #3730a3; border-color: #c7d2fe; }
.wiki-list { margin: 0; padding-left: 20px; color: #451a03; }
.wiki-list li { margin: 2px 0; }
.purpose-hint {
  background: #eef2ff;
  border: 1px solid #c7d2fe;
  border-radius: 10px;
  padding: 10px 12px;
  margin: 10px 0;
  font-size: 14px;
}
.purpose-hint .k { color: #3730a3; font-weight: 700; font-size: 13px; margin-bottom: 6px; }
.batch-box {
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  border-radius: 12px;
  padding: 16px;
  margin-top: 14px;
}
.search-form {
  display: flex;
  align-items: flex-end;
  gap: 10px;
  flex-wrap: wrap;
  background: #fff;
  border: 1px solid #e2e8f0;
  border-radius: 14px;
  padding: 14px;
  margin-bottom: 18px;
}
.search-form .grow { flex: 1 1 260px; }
.success-card { border-left: 5px solid #15803d; background: #f0fdf4; }
.error-card { border-left: 5px solid #dc2626; margin-top: 28px; }
.error-code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 14px;
  font-weight: 700;
  color: #b91c1c;
  letter-spacing: 0.04em;
}
.error-msg { color: #334155; white-space: pre-wrap; word-break: break-word; font-size: 15px; }
.alert {
  border-radius: 9px;
  padding: 9px 12px;
  margin-top: 8px;
  font-size: 14px;
  font-weight: 600;
  border: 1px solid transparent;
  word-break: break-word;
}
.alert-danger { background: #fef2f2; border-color: #fecaca; color: #991b1b; }
.alert-info { background: #eff6ff; border-color: #bfdbfe; color: #1e3a8a; }
.alert-success { background: #ecfdf5; border-color: #a7f3d0; color: #065f46; }
.kv {
  display: grid;
  grid-template-columns: 1fr;
  gap: 8px;
  margin: 12px 0;
  font-size: 14px;
}
.kv .k { display: block; color: #64748b; font-size: 12.5px; font-weight: 700; }
.kv .v { color: #1e293b; white-space: pre-wrap; word-break: break-word; }
.content-pre {
  margin: 12px 0;
  padding: 14px;
  background: #f8fafc;
  border: 1px solid #cbd5e1;
  border-radius: 10px;
  color: #0f172a;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  font-size: 14px;
  line-height: 1.65;
  white-space: pre-wrap;
  word-break: break-word;
  overflow-x: auto;
}
.empty {
  text-align: center;
  color: #64748b;
  padding: 26px 16px;
  background: #fff;
  border: 1px dashed #cbd5e1;
  border-radius: 12px;
  font-size: 15px;
}
.empty-inline { margin: 0 0 10px; }
.table-wrap {
  overflow-x: auto;
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  background: #fff;
  margin-top: 10px;
}
table { width: 100%; border-collapse: collapse; font-size: 14px; }
th {
  text-align: left;
  padding: 9px 10px;
  background: #f1f5f9;
  color: #334155;
  font-weight: 700;
  border-bottom: 1px solid #e2e8f0;
  white-space: nowrap;
}
td { padding: 9px 10px; border-bottom: 1px solid #eef2f7; vertical-align: top; }
tr:last-child td { border-bottom: none; }
.reason-box {
  background: #fef2f2;
  border: 1px solid #fecaca;
  border-radius: 10px;
  padding: 12px 14px;
  margin: 12px 0;
  color: #7f1d1d;
}
.reason-box .k { display: block; font-size: 13px; font-weight: 700; color: #991b1b; margin-bottom: 3px; }
.footer {
  text-align: center;
  color: #94a3b8;
  font-size: 12.5px;
  margin: 26px 0 32px;
  padding: 0 16px;
}
.zone-block { margin-bottom: 16px; }
.knock-records { list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 8px; }
.knock-records li {
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  padding: 9px 11px;
  background: #f8fafc;
  font-size: 14px;
}
.knock-records li.current { border-color: #818cf8; background: #eef2ff; }
.knock-records a { font-weight: 700; text-decoration: none; }
.read-topbar {
  position: sticky;
  top: 0;
  z-index: 20;
  background: #ffffff;
  border-bottom: 1px solid #e2e8f0;
  box-shadow: 0 4px 14px rgba(15, 23, 42, 0.08);
  padding: 10px 16px;
  margin-bottom: 12px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.read-topbar .read-meta { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; font-size: 14px; color: #475569; }
.read-topbar .read-title { font-weight: 700; color: #0f172a; font-size: 16px; }
.read-topbar .actions-row { margin-top: 0; }
.md-body {
  background: #fff;
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  padding: 14px 16px;
  line-height: 1.7;
  color: #0f172a;
  word-break: break-word;
}
.md-body h1, .md-body h2, .md-body h3, .md-body h4, .md-body h5, .md-body h6 {
  margin: 14px 0 8px;
  color: #0f172a;
  line-height: 1.35;
}
.md-body p { margin: 0 0 10px; }
.md-body ul, .md-body ol { margin: 0 0 10px; padding-left: 22px; }
.md-body blockquote {
  margin: 0 0 10px;
  padding: 8px 12px;
  border-left: 4px solid #cbd5e1;
  background: #f8fafc;
  color: #475569;
}
.md-body code {
  background: #f1f5f9;
  padding: 1px 5px;
  border-radius: 4px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
}
.md-body pre code { background: transparent; padding: 0; }
.md-body hr { border: none; border-top: 1px solid #e2e8f0; margin: 14px 0; }
@media (min-width: 640px) {
  .wiki-row { flex-direction: row; gap: 10px; }
  .wiki-label { flex: 0 0 92px; padding-top: 2px; }
  .kv { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (min-width: 820px) {
  .grid-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 640px) {
  .container { padding: 16px 12px 6px; }
  .topbar { padding: 12px 14px; }
  .card { padding: 15px; }
  h1 { font-size: 22px; }
  .btn { width: 100%; }
  .actions-row .btn { width: 100%; }
  .nav a { padding: 8px 10px; }
}
"""

_PORTAL_FOOTER = (
    '<footer class="footer">ClearLink 访客协作门户 · 纯 HTML 表单 · '
    "零 JavaScript 与外部资源依赖 · 所有提交均需 CSRF 校验</footer>"
)


# ---------------------------------------------------------------- 安全辅助


def esc(value: Any) -> str:
    """统一 HTML 转义（文本与属性通用）；None 视为空串。"""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def parse_cookies(cookie_header: str) -> Dict[str, str]:
    """解析 HTTP Cookie 请求头为字典。

    规则：按 `;` 分段、以第一个 `=` 分隔名称与值；畸形片段静默忽略；
    同名 Cookie 保留首个；支持去除值两侧双引号；绝不抛异常。
    """
    result: Dict[str, str] = {}
    if not isinstance(cookie_header, str) or not cookie_header:
        return result
    for part in cookie_header.split(";"):
        if "=" not in part:
            continue
        name, _sep, raw_value = part.partition("=")
        name = name.strip()
        if not name or name in result:
            continue
        value = raw_value.strip()
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            value = value[1:-1]
        result[name] = value
    return result


def _validate_cookie_name(name: Any) -> str:
    if not isinstance(name, str) or not name or not _COOKIE_NAME_RE.fullmatch(name):
        raise ValueError("Cookie 名称非法：仅允许 RFC 6265 token 字符且不能为空")
    return name


def _validate_cookie_path(path: Any) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or _COOKIE_FORBIDDEN_RE.search(path)
    ):
        raise ValueError("Cookie Path 必须以 / 开头且不能包含控制字符、空白或分号")
    return path


def _normalize_same_site(same_site: Any) -> str:
    if not isinstance(same_site, str):
        raise ValueError("Cookie SameSite 必须是 Strict / Lax / None")
    normalized = _SAME_SITE_MAP.get(same_site.strip().lower())
    if normalized is None:
        raise ValueError("Cookie SameSite 必须是 Strict / Lax / None")
    return normalized


def build_cookie(
    name: str,
    value: str,
    *,
    max_age: Optional[int] = None,
    http_only: bool = True,
    secure: bool = False,
    same_site: str = "Strict",
    path: str = "/portal",
) -> str:
    """构造安全 Set-Cookie 值（拒绝 CRLF / 分号等响应头注入字符）。"""
    cookie_name = _validate_cookie_name(name)
    if not isinstance(value, str) or _COOKIE_FORBIDDEN_RE.search(value):
        raise ValueError(
            "Cookie 值非法：不能包含控制字符、空白、分号、逗号、引号或反斜杠"
        )
    if max_age is not None:
        if isinstance(max_age, bool) or not isinstance(max_age, int) or max_age < 0:
            raise ValueError("Cookie Max-Age 必须是非负整数（秒）")
    cookie_path = _validate_cookie_path(path)
    same_site_norm = _normalize_same_site(same_site)
    parts = [f"{cookie_name}={value}", f"Path={cookie_path}"]
    if max_age is not None:
        parts.append(f"Max-Age={max_age}")
    if http_only:
        parts.append("HttpOnly")
    if secure:
        parts.append("Secure")
    parts.append(f"SameSite={same_site_norm}")
    return "; ".join(parts)


def clear_cookie(
    name: str, *, path: str = "/portal", secure: bool = False
) -> str:
    """构造立即清除浏览器 Cookie 的 Set-Cookie 值。"""
    base = build_cookie(
        name,
        "",
        max_age=0,
        http_only=True,
        secure=secure,
        same_site="Strict",
        path=path,
    )
    return f"{base}; Expires=Thu, 01 Jan 1970 00:00:00 GMT"


# ---------------------------------------------------------------- 内部渲染辅助


def _document(
    title: str, body_html: str, *, refresh_seconds: Optional[int] = None
) -> str:
    refresh_meta = ""
    if refresh_seconds is not None:
        refresh_meta = f'<meta http-equiv="refresh" content="{int(refresh_seconds)}">\n'
    return (
        "<!doctype html>\n"
        '<html lang="zh-CN">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{esc(PORTAL_CSP)}">\n'
        f"{refresh_meta}"
        f"<title>{esc(title)}</title>\n"
        f"<style>{_PORTAL_CSS}</style>\n"
        "</head>\n<body>\n"
        f"{body_html}\n"
        "</body>\n</html>\n"
    )


def _flash(message: Any, error: Any) -> str:
    parts: List[str] = []
    if message:
        parts.append(
            f'<div class="banner banner-info" role="status">{esc(message)}</div>'
        )
    if error:
        parts.append(
            f'<div class="banner banner-error" role="alert">{esc(error)}</div>'
        )
    return "".join(parts)


def _safe_count(value: Any) -> int:
    try:
        count = int(value or 0)
    except (TypeError, ValueError):
        count = 0
    return max(0, count)


def _user_info(user: Any) -> Dict[str, str]:
    data = user if isinstance(user, dict) else {}
    user_id = str(data.get("id") or data.get("user_id") or "").strip()
    display_name = str(data.get("display_name") or data.get("name") or user_id or "访客")
    role = str(data.get("role") or "member")
    org = str(data.get("org") or "").strip()
    clearance = str(data.get("clearance") or "").strip()
    return {
        "id": user_id,
        "display_name": display_name,
        "role": role,
        "org": org,
        "clearance": clearance,
    }


def _zone_badge(zone: Any, zone_label: Any = "") -> str:
    key = str(zone or "").strip().upper()
    css = _ZONE_CSS.get(key, "zone-unknown")
    short = _ZONE_SHORT.get(key, key or "未知分区")
    full_label = str(zone_label or "").strip() or _ZONE_LABELS.get(key, "")
    title_attr = f' title="{esc(full_label)}"' if full_label else ""
    return f'<span class="badge {css}"{title_attr}>{esc(short)}</span>'


def _status_badge(status: Any) -> str:
    key = str(status or "").strip().upper() or "UNKNOWN"
    css_key = key if key in _STATUS_TEXT else "UNKNOWN"
    chinese = _STATUS_TEXT.get(key)
    text = f"{key} · {chinese}" if chinese else key
    return f'<span class="badge st-{css_key}">{esc(text)}</span>'


def _safe_str_list(value: Any) -> List[str]:
    if not isinstance(value, (list, tuple)):
        return []
    result: List[str] = []
    for entry in value:
        if entry is None:
            continue
        text = str(entry).strip()
        if text:
            result.append(text)
    return result


def _highlight_text(value: Any, query: Any = "") -> str:
    """对命中搜索关键词的文本做安全转义 + `<mark>` 高亮（绝不输出未转义 HTML）。"""
    raw = "" if value is None else str(value)
    query_text = str(query or "")
    terms = [term for term in query_text.casefold().split() if term]
    if not raw or not terms:
        return esc(raw)
    ordered_terms = sorted(set(terms), key=len, reverse=True)
    pattern = re.compile(
        "|".join(re.escape(term) for term in ordered_terms), re.IGNORECASE
    )
    parts: List[str] = []
    cursor = 0
    for match in pattern.finditer(raw):
        start, end = match.span()
        if start >= end:
            continue
        if start > cursor:
            parts.append(esc(raw[cursor:start]))
        parts.append("<mark>" + esc(raw[start:end]) + "</mark>")
        cursor = end
    if cursor < len(raw):
        parts.append(esc(raw[cursor:]))
    return "".join(parts)


def _render_markdown_inline(text: str) -> str:
    """在整体 HTML 转义之后仅插入受控 Markdown 行内标签，杜绝 XSS。"""
    escaped = esc(text)
    escaped = re.sub(
        r"`([^`]+)`",
        lambda match: "<code>" + match.group(1) + "</code>",
        escaped,
    )
    escaped = re.sub(
        r"\*\*(?=\S)(.+?)(?<=\S)\*\*",
        r"<strong>\1</strong>",
        escaped,
    )
    escaped = re.sub(
        r"__(?=\S)(.+?)(?<=\S)__",
        r"<strong>\1</strong>",
        escaped,
    )
    escaped = re.sub(
        r"(?<!\*)\*(?=\S)(.+?)(?<=\S)\*(?!\*)",
        r"<em>\1</em>",
        escaped,
    )
    escaped = re.sub(
        r"(?<!_)_(?=\S)(.+?)(?<=\S)_(?!_)",
        r"<em>\1</em>",
        escaped,
    )
    return escaped


def render_markdown_safe(text: Any = "") -> str:
    """纯服务端轻量安全 Markdown 渲染：先严格转义，再输出白名单标签。"""
    raw = "" if text is None else str(text)
    raw = raw.replace("\r\n", "\n").replace("\r", "\n")
    if not raw:
        return ""
    lines = raw.split("\n")
    out: List[str] = []
    paragraph: List[str] = []
    list_type: Optional[str] = None
    in_code = False
    code_lines: List[str] = []

    def flush_paragraph() -> None:
        nonlocal paragraph
        if paragraph:
            out.append(
                "<p>"
                + "<br>".join(_render_markdown_inline(line) for line in paragraph)
                + "</p>"
            )
            paragraph = []

    def close_list() -> None:
        nonlocal list_type
        if list_type is not None:
            out.append(f"</{list_type}>")
            list_type = None

    def flush_code() -> None:
        nonlocal code_lines
        out.append(
            '<pre class="content-pre"><code>'
            + esc("\n".join(code_lines))
            + "</code></pre>"
        )
        code_lines = []

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("```"):
            if in_code:
                flush_code()
                in_code = False
            else:
                flush_paragraph()
                close_list()
                in_code = True
                code_lines = []
            continue
        if in_code:
            code_lines.append(line)
            continue
        if not stripped:
            flush_paragraph()
            close_list()
            continue
        heading = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if heading:
            flush_paragraph()
            close_list()
            level = len(heading.group(1))
            out.append(
                f"<h{level}>"
                + _render_markdown_inline(heading.group(2))
                + f"</h{level}>"
            )
            continue
        if re.match(r"^(-{3,}|\*{3,}|_{3,})$", stripped):
            flush_paragraph()
            close_list()
            out.append("<hr>")
            continue
        if stripped.startswith(">"):
            flush_paragraph()
            close_list()
            quote_text = stripped[1:].lstrip()
            out.append(
                "<blockquote>"
                + _render_markdown_inline(quote_text)
                + "</blockquote>"
            )
            continue
        unordered = re.match(r"^[-*+]\s+(.*)$", stripped)
        ordered = re.match(r"^\d+[.)]\s+(.*)$", stripped)
        if unordered or ordered:
            flush_paragraph()
            wanted = "ul" if unordered else "ol"
            if list_type != wanted:
                close_list()
                out.append(f"<{wanted}>")
                list_type = wanted
            item_text = (unordered or ordered).group(1)  # type: ignore[union-attr]
            out.append("<li>" + _render_markdown_inline(item_text) + "</li>")
            continue
        close_list()
        paragraph.append(stripped)
    if in_code:
        flush_code()
    flush_paragraph()
    close_list()
    return "".join(out)


def _portal_topbar(
    user: Any, csrf_token: str, *, active: str = "", pending_count: int = 0
) -> str:
    info = _user_info(user)
    pending = _safe_count(pending_count)
    portal_cls = ' class="active"' if active == "workspace" else ""
    requests_cls = ' class="active"' if active == "requests" else ""
    badge = f'<span class="nav-badge" aria-label="待审批申请 {pending} 条">{pending}</span>' if pending > 0 else ""
    org_html = f' · {esc(info["org"])}' if info["org"] else ""
    return (
        '<header class="topbar">'
        '<a class="brand" href="/portal">'
        '<span class="brand-dot"></span>ClearLink'
        '<span class="brand-sub">访客协作门户</span></a>'
        '<nav class="nav" aria-label="门户导航">'
        f'<a href="/portal"{portal_cls}>浏览资料与申请</a>'
        f'<a href="/portal/requests"{requests_cls}>我的申请与原文{badge}</a>'
        "</nav>"
        '<div class="who">当前身份：'
        f'<strong>{esc(info["display_name"])}</strong> '
        f'<span class="role">@{esc(info["id"])} · {esc(info["role"])}{org_html}</span>'
        "</div>"
        '<form method="post" action="/portal/logout" autocomplete="off">'
        f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
        '<button type="submit" class="btn btn-secondary" aria-label="退出登录">退出登录</button>'
        "</form>"
        "</header>"
    )


def _render_wiki_card(wiki: Any, query: str = "") -> str:
    """渲染安全 Wiki 摘要卡片：只输出白名单字段，绝不输出资源原文。"""
    if not isinstance(wiki, dict):
        return (
            '<div class="wiki wiki-missing">机主尚未发布 Wiki 摘要，暂不可申请该项。</div>'
        )
    abstract = wiki.get("abstract")
    if not isinstance(abstract, str) or not abstract.strip():
        return (
            '<div class="wiki wiki-missing">机主尚未发布 Wiki 摘要，暂不可申请该项。</div>'
        )
    parts: List[str] = ['<div class="wiki">']
    version = wiki.get("wiki_version", 0)
    parts.append(
        '<div class="wiki-head"><h4>Wiki 摘要</h4>'
        f'<span class="pill pill-warn">wiki v{esc(version)}</span></div>'
    )
    parts.append(f'<p class="wiki-abstract">{_highlight_text(abstract, query)}</p>')
    for key, label, kind in _WIKI_FIELDS:
        values = _safe_str_list(wiki.get(key))
        if not values:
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


def _render_allowed_purposes(allowed_purposes: Any) -> str:
    values = _safe_str_list(allowed_purposes)
    if not values:
        return ""
    chips = "".join(f'<span class="chip chip-purpose">{esc(v)}</span>' for v in values)
    return (
        '<div class="purpose-hint">'
        '<div class="k">推荐 / 允许用途：申请用途请与以下列表保持一致</div>'
        f'<div class="chips">{chips}</div>'
        "</div>"
    )


def _resource_id(item: Dict[str, Any]) -> str:
    return str(item.get("resource_id") or item.get("id") or "").strip()


def _resource_href(resource_id: str) -> str:
    return f'/portal/resource?id={esc(quote(resource_id, safe=""))}'


def _render_direct_card(item: Dict[str, Any], query: str = "") -> str:
    rid_raw = _resource_id(item)
    rid = esc(rid_raw)
    title_raw = str(item.get("title") or rid_raw or "未命名资料")
    title_safe = esc(title_raw)
    title_html = _highlight_text(title_raw, query)
    zone = _zone_badge(item.get("zone"), item.get("zone_label"))
    category = str(item.get("category") or "").strip()
    category_html = (
        f'<div class="muted">分类：{_highlight_text(category, query)}</div>'
        if category
        else ""
    )
    href = _resource_href(rid_raw)
    return (
        '<article class="card item-card">'
        '<div class="card-head">'
        f'<h3 class="item-title">{title_html}</h3>'
        f"<div>{zone}<span class=\"pill\">可直接读取</span></div>"
        "</div>"
        f'<div class="muted mono">{rid}</div>'
        f"{category_html}"
        '<div class="actions-row">'
        f'<a class="btn" href="{href}" aria-label="直接读取正文：{title_safe}">直接读取正文</a>'
        "</div>"
        "</article>"
    )


def _render_gated_item(
    item: Dict[str, Any],
    index: int,
    *,
    query: str = "",
    checked_ids: Optional[set] = None,
) -> str:
    rid_raw = _resource_id(item)
    rid = esc(rid_raw)
    title_raw = str(item.get("title") or rid_raw or "未命名资料")
    title_safe = esc(title_raw)
    title_html = _highlight_text(title_raw, query)
    zone = _zone_badge(item.get("zone"), item.get("zone_label"))
    access = str(item.get("access") or "").strip().lower()
    category = str(item.get("category") or "").strip()
    category_html = (
        f'<div class="muted">分类：{_highlight_text(category, query)}</div>'
        if category
        else ""
    )
    href = _resource_href(rid_raw)
    if access == "passthrough":
        wiki = item.get("wiki")
        wiki_html = _render_wiki_card(wiki, query) if isinstance(wiki, dict) else ""
        return (
            '<article class="card item-card passthrough-card">'
            '<div class="card-head">'
            f'<h3 class="item-title">{title_html}</h3>'
            f'<div>{zone}<span class="pill pill-purple">通行模式</span></div>'
            "</div>"
            f'<div class="muted mono">{rid}</div>'
            f"{category_html}"
            '<div class="tip">机主已开启通行模式（passthrough）：可直接读取正文，仍写入审计日志。</div>'
            f"{wiki_html}"
            '<div class="actions-row">'
            f'<a class="btn" href="{href}" aria-label="直接读取正文：{title_safe}">直接读取正文</a>'
            "</div>"
            "</article>"
        )
    checkbox_id = f"pick-{index}"
    wiki_html = _render_wiki_card(item.get("wiki"), query)
    purposes_html = _render_allowed_purposes(item.get("allowed_purposes"))
    checked_attr = " checked" if checked_ids and rid_raw in checked_ids else ""
    zone_key = str(item.get("zone") or "").strip().upper()
    approval_pill = "机主人工审批" if zone_key == "RED" else "需机主审批"
    # 阅读流：先读 Wiki 摘要与允许用途，再决定是否勾选申请
    return (
        '<article class="card item-card" data-resource-id="' + rid + '">'
        '<div class="card-head">'
        f'<h3 class="item-title">{title_html}</h3>'
        f'<div>{zone}<span class="pill pill-warn">{approval_pill}</span></div>'
        "</div>"
        f'<div class="muted mono">{rid}</div>'
        f"{category_html}"
        f"{wiki_html}"
        f"{purposes_html}"
        f'<label class="pick-row" for="{checkbox_id}">'
        f'<input type="checkbox" id="{checkbox_id}" name="resource_id" '
        f'value="{rid}"{checked_attr} aria-label="选择申请：{title_safe}">'
        "<span>勾选申请该资料</span>"
        "</label>"
        "</article>"
    )


# ---------------------------------------------------------------- 页面渲染


def render_portal_login(
    *,
    csrf_token: str,
    message: str = "",
    error: str = "",
    gateway_hint: str = "",
    notice: str = "",
    invite_code: str = "",
    claim_label: str = "",
    knock_values: Optional[Dict[str, Any]] = None,
) -> str:
    """未登录门户入口页：配对邀请码加入 + 向机主主动敲门建联，双卡片并排/移动端堆叠。"""
    hint_html = ""
    if gateway_hint:
        hint_html = (
            '<div class="tip">网关提示：' + esc(gateway_hint) + "</div>"
        )
    notice_html = ""
    if notice:
        notice_html = (
            f'<div class="banner banner-warn" role="status">{esc(notice)}</div>'
        )
    values = knock_values if isinstance(knock_values, dict) else {}
    knock_name = str(values.get("requester_name") or "")
    knock_user_id = str(values.get("requested_user_id") or "")
    knock_org = str(values.get("org") or "")
    knock_purpose = str(values.get("purpose") or "")
    body = (
        '<main class="container container-narrow">'
        f"{notice_html}"
        '<div class="hero">'
        "<h1>ClearLink 访客协作门户</h1>"
        '<p>跨网络安全协作入口：输入机主发的配对邀请码立即加入，'
        "或向机主主动申请建立协作（敲门）。手机与电脑浏览器均可直接使用，"
        "无需 JavaScript。</p>"
        "</div>"
        f"{_flash(message, error)}"
        f"{hint_html}"
        '<div class="grid-2">'
        # 卡片 1：配对邀请码
        '<section class="card" aria-labelledby="claim-card-title">'
        '<h2 id="claim-card-title">方式一：输入机主发的配对邀请码</h2>'
        '<p class="muted">机主发来一次性配对邀请（<code>clpair_...</code> 配对码或整段 '
        "<code>clearlink-invite://...</code> 邀请链接），粘贴后即可加入协作。</p>"
        '<form method="post" action="/portal/claim" autocomplete="off" enctype="application/x-www-form-urlencoded">'
        f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
        '<div class="field">'
        '<label for="claim-code">配对邀请码或完整邀请链接</label>'
        '<input type="text" id="claim-code" name="code" required maxlength="512" '
        f'value="{esc(invite_code)}" '
        'placeholder="clpair_... 或 clearlink-invite://v1?url=...&amp;code=clpair_..." '
        'aria-label="配对邀请码或完整邀请链接" spellcheck="false" autocapitalize="off">'
        '<div class="hint">支持直接粘贴整段邀请链接；配对码一次性使用，请勿公开分享。</div>'
        "</div>"
        '<div class="field">'
        '<label for="claim-label">设备名称（可选）</label>'
        '<input type="text" id="claim-label" name="label" maxlength="120" '
        f'value="{esc(claim_label)}" '
        'placeholder="例如：手机 Chrome / 图书馆电脑" aria-label="设备名称（可选）">'
        "</div>"
        '<button type="submit" class="btn btn-block btn-lg">使用配对码加入协作</button>'
        "</form>"
        "</section>"
        # 卡片 2：主动敲门
        '<section class="card" aria-labelledby="knock-card-title">'
        '<h2 id="knock-card-title">方式二：向机主主动申请建立协作（敲门）</h2>'
        '<p class="muted">没有配对码？填写你的称呼与协作目的，机主会在审批台收到建联申请；'
        "同意后即可回到本页进入协作工作台。</p>"
        '<form method="post" action="/portal/knock" autocomplete="off" enctype="application/x-www-form-urlencoded">'
        f"<input type='hidden' name='csrf_token' value=\"{esc(csrf_token)}\">"
        '<div class="field">'
        '<label for="knock-name">你的称呼（必填）</label>'
        '<input type="text" id="knock-name" name="requester_name" required maxlength="80" '
        f'value="{esc(knock_name)}" '
        'placeholder="例如：李同学（张老师课题组）" aria-label="你的称呼（必填）">'
        "</div>"
        '<div class="field">'
        '<label for="knock-user-id">希望使用的账号 ID（可选）</label>'
        '<input type="text" id="knock-user-id" name="requested_user_id" maxlength="64" '
        f'value="{esc(knock_user_id)}" '
        'placeholder="例如：bob" aria-label="希望使用的账号 ID（可选）" '
        'spellcheck="false" autocapitalize="off">'
        "</div>"
        '<div class="field">'
        '<label for="knock-org">团队 / 单位（可选）</label>'
        '<input type="text" id="knock-org" name="org" maxlength="80" '
        f'value="{esc(knock_org)}" '
        'placeholder="例如：某高校海洋科学学院" aria-label="团队或单位（可选）">'
        "</div>"
        '<div class="field">'
        '<label for="knock-purpose">协作目的与说明（必填）</label>'
        '<textarea id="knock-purpose" name="purpose" required maxlength="500" rows="4" '
        f'placeholder="说明你的身份、合作课题与希望访问的资料范围" '
        f'aria-label="协作目的与说明（必填）">{esc(knock_purpose)}</textarea>'
        "</div>"
        '<button type="submit" class="btn btn-block btn-lg">提交建联申请</button>'
        "</form>"
        "</section>"
        "</div>"
        # 卡片 3：已有访问令牌（Token）直接登录（独立限流，绝不回填明文）
        '<section class="card" aria-labelledby="token-login-title">'
        '<h2 id="token-login-title">已有访问令牌（Token）直接登录</h2>'
        '<p class="muted">若机主已向你签发个人访问令牌（<code>cltok_...</code>），'
        "可直接粘贴登录；仅填写机主签发的个人访问令牌，切勿填写配对码或敲门凭证，"
        "令牌不会回显在本页。</p>"
        '<form method="post" action="/portal/login" autocomplete="off" enctype="application/x-www-form-urlencoded">'
        f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
        '<div class="field">'
        '<label for="portal-token">个人访问令牌（Token）</label>'
        '<input type="password" id="portal-token" name="token" required maxlength="512" '
        'autocomplete="off" spellcheck="false" autocapitalize="off" '
        'placeholder="cltok_..." aria-label="个人访问令牌（Token）">'
        '<div class="hint">令牌仅通过 HTTPS 安全提交，校验成功后才写入受保护 Cookie。</div>'
        "</div>"
        '<button type="submit" class="btn btn-block btn-lg">使用访问令牌登录</button>'
        "</form>"
        "</section>"
        '<div class="tip">绿色区资料可直接读取；黄色区资料展示 Wiki 摘要，需勾选后批量申请，'
        "机主批准后按原文发放；红色区按机主策略需人工审批或处于通行模式。</div>"
        f"{_PORTAL_FOOTER}"
        "</main>"
    )
    return _document("登录 · ClearLink 访客协作门户", body)


def render_knock_status(
    status_data: Dict[str, Any],
    *,
    csrf_token: str,
    message: str = "",
    error: str = "",
    knock_records: Optional[List[Dict[str, Any]]] = None,
) -> str:
    """敲门（建联申请）等待与领取页：PENDING 自动刷新，APPROVED 可领取进入工作台。"""
    data = status_data if isinstance(status_data, dict) else {}
    records_data = (
        [record for record in knock_records if isinstance(record, dict)]
        if isinstance(knock_records, (list, tuple))
        else []
    )
    status = str(data.get("status") or "").strip().upper()
    request_id = str(data.get("request_id") or data.get("id") or "").strip()
    requester_name = str(data.get("requester_name") or "").strip()
    purpose = str(data.get("purpose") or "").strip()
    requested_user_id = str(data.get("requested_user_id") or "").strip()
    org = str(data.get("org") or "").strip()
    created_at = str(data.get("created_at") or "").strip()
    expires_at = str(data.get("expires_at") or "").strip()
    raw_reason = str(
        data.get("reason")
        or data.get("decision_note")
        or data.get("message")
        or ""
    ).strip()

    detail_items: List[str] = []
    if request_id:
        detail_items.append(
            f'<div><span class="k">申请编号</span><span class="v mono">{esc(request_id)}</span></div>'
        )
    if requester_name:
        detail_items.append(
            f'<div><span class="k">称呼</span><span class="v">{esc(requester_name)}</span></div>'
        )
    if requested_user_id:
        detail_items.append(
            f'<div><span class="k">期望账号 ID</span><span class="v mono">{esc(requested_user_id)}</span></div>'
        )
    if org:
        detail_items.append(
            f'<div><span class="k">团队 / 单位</span><span class="v">{esc(org)}</span></div>'
        )
    if purpose:
        detail_items.append(
            f'<div><span class="k">协作目的与说明</span><span class="v">{esc(purpose)}</span></div>'
        )
    if created_at:
        detail_items.append(
            f'<div><span class="k">提交时间 UTC</span><span class="v mono">{esc(created_at)}</span></div>'
        )
    if expires_at:
        detail_items.append(
            f'<div><span class="k">过期时间 UTC</span><span class="v mono">{esc(expires_at)}</span></div>'
        )
    details_html = (
        f'<div class="kv">{"".join(detail_items)}</div>' if detail_items else ""
    )

    refresh_seconds: Optional[int] = None
    if status == "PENDING":
        refresh_seconds = 6
        request_id_input = (
            f'<input type="hidden" name="request_id" value="{esc(request_id)}">'
            if request_id
            else ""
        )
        cancel_form = (
            '<form method="post" action="/portal/knock-cancel" class="actions-row" autocomplete="off">'
            f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
            f"{request_id_input}"
            '<button type="submit" class="btn btn-secondary" '
            'aria-label="放弃当前等待（取消本次敲门）">放弃当前等待（取消本次敲门）</button>'
            "</form>"
        )
        content = (
            '<section class="card" aria-labelledby="knock-status-title">'
            '<div class="card-head">'
            '<h2 id="knock-status-title">建联申请已提交，等待机主审批</h2>'
            f'{_status_badge("PENDING")}'
            "</div>"
            '<div class="banner banner-info" role="status">'
            "申请已提交，请等待机主在审批台点击同意。"
            "本页每 6 秒自动刷新一次，也可点击下方按钮立即刷新审批状态。"
            "</div>"
            f"{details_html}"
            '<form method="get" action="/portal/knock-status" class="actions-row">'
            f"{request_id_input}"
            '<button type="submit" class="btn btn-secondary btn-lg" '
            'aria-label="刷新审批状态">刷新审批状态</button>'
            "</form>"
            f"{cancel_form}"
            '<p class="muted">若长时间未通过，可返回登录页重新提交、取消当前等待，或通过其他方式联系机主。</p>'
            '<p><a class="btn btn-secondary" href="/portal">返回登录页</a></p>'
            "</section>"
        )
    elif status == "APPROVED":
        request_id_input = (
            f'<input type="hidden" name="request_id" value="{esc(request_id)}">'
            if request_id
            else ""
        )
        content = (
            '<section class="card success-card" aria-labelledby="knock-approved-title">'
            '<div class="card-head">'
            '<h2 id="knock-approved-title">机主已同意你的建联申请</h2>'
            f'{_status_badge("APPROVED")}'
            "</div>"
            '<div class="banner banner-success" role="status">'
            "机主已同意本次建联申请。点击下方按钮即可领取访问凭据并进入协作工作台。"
            "</div>"
            f"{details_html}"
            '<form method="post" action="/portal/knock-claim" autocomplete="off">'
            f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
            f"{request_id_input}"
            '<button type="submit" class="btn btn-success btn-block btn-lg">'
            "机主已同意 · 立即进入协作工作台</button>"
            "</form>"
            '<p class="muted">领取凭据仅可使用一次；若你不是本人操作，请立即返回登录页。</p>'
            "</section>"
        )
    else:
        if status == "DENIED":
            heading = "机主拒绝了本次建联申请"
            fallback_reason = "机主未同意本次协作申请，可补充说明后重新提交建联申请。"
        elif status == "EXPIRED":
            heading = "建联申请已过期"
            fallback_reason = "申请超过有效期仍未获批，请返回登录页重新提交建联申请。"
        elif status == "CLAIMED":
            heading = "该建联申请已领取"
            fallback_reason = "领取凭据已使用；若已加入协作，可直接访问工作台或重新登录。"
        elif status == "CANCELLED":
            heading = "本次建联申请已取消"
            fallback_reason = "你已取消本次敲门申请，可返回登录页重新提交建联申请。"
        else:
            heading = "建联申请当前不可领取"
            fallback_reason = "申请状态异常或不可用，请返回登录页重新发起建联申请。"
        reason_text = raw_reason or fallback_reason
        status_badge_html = _status_badge(status) if status else ""
        content = (
            '<section class="card" aria-labelledby="knock-closed-title">'
            '<div class="card-head">'
            f'<h2 id="knock-closed-title">{esc(heading)}</h2>'
            f"{status_badge_html}"
            "</div>"
            '<div class="reason-box" role="alert">'
            '<span class="k">原因</span>'
            f"{esc(reason_text)}</div>"
            f"{details_html}"
            '<div class="actions-row">'
            '<a class="btn btn-secondary btn-lg" href="/portal">返回登录页</a>'
            "</div>"
            "</section>"
        )

    history_html = ""
    if records_data:
        record_items: List[str] = []
        for record in records_data:
            rec_id = str(record.get("request_id") or record.get("id") or "").strip()
            if not rec_id:
                continue
            rec_status = str(record.get("status") or "").strip().upper()
            rec_name = str(record.get("requester_name") or "").strip() or "未命名申请"
            rec_purpose = str(record.get("purpose") or "").strip()
            purpose_preview = rec_purpose[:36] + ("…" if len(rec_purpose) > 36 else "")
            current_cls = " current" if rec_id == request_id else ""
            current_tag = ' <span class="pill pill-purple">当前查看</span>' if current_cls else ""
            link_href = (
                "/portal/knock-status?request_id=" + quote(rec_id, safe="")
            )
            record_items.append(
                f'<li class="{current_cls.strip()}">'
                f'<a href="{esc(link_href)}">{esc(rec_name)}</a>'
                f' <span class="pill">{_status_badge(rec_status) if rec_status else "状态未知"}</span>'
                f"{current_tag}"
                f'<div class="muted mono">{esc(rec_id)}</div>'
                + (
                    f'<div class="muted">用途摘要：{esc(purpose_preview)}</div>'
                    if purpose_preview
                    else ""
                )
                + "</li>"
            )
        if record_items:
            history_html = (
                '<section class="card" aria-labelledby="knock-history-title">'
                '<h2 id="knock-history-title">我的敲门申请记录</h2>'
                '<p class="muted">浏览器本地最多保留最近 3 条敲门申请，可点击切换查看。</p>'
                f'<ul class="knock-records">{"".join(record_items)}</ul>'
                "</section>"
            )

    body = (
        '<main class="container container-narrow">'
        '<div class="page-head">'
        '<div><h1>建联申请状态</h1>'
        '<p class="muted">查看向机主主动敲门建联的审批进度。</p></div>'
        "</div>"
        f"{_flash(message, error)}"
        f"{content}"
        f"{history_html}"
        f"{_PORTAL_FOOTER}"
        "</main>"
    )
    return _document(
        "建联申请状态 · ClearLink 访客协作门户",
        body,
        refresh_seconds=refresh_seconds,
    )


def render_portal_workspace(
    *,
    user: Dict[str, Any],
    catalog_items: List[Dict[str, Any]],
    csrf_token: str,
    query: str = "",
    message: str = "",
    error: str = "",
    pending_requests_count: int = 0,
    form_purpose: str = "",
    form_question: str = "",
    checked_ids: Optional[List[str]] = None,
) -> str:
    """已登录主工作台：绿色区直读 + 黄色区/红色人工区分别展示 Wiki 与批量申请。"""
    info = _user_info(user)
    items = (
        [item for item in catalog_items if isinstance(item, dict)]
        if isinstance(catalog_items, (list, tuple))
        else []
    )
    query_text = str(query or "")
    pending = _safe_count(pending_requests_count)
    purpose_value = str(form_purpose or "")
    question_value = str(form_question or "")
    checked_set = {
        str(entry).strip()
        for entry in (checked_ids or [])
        if str(entry).strip()
    }

    direct_items: List[Dict[str, Any]] = []
    amber_items: List[Dict[str, Any]] = []
    red_items: List[Dict[str, Any]] = []
    for item in items:
        zone = str(item.get("zone") or "").strip().upper()
        access = str(item.get("access") or "").strip().lower()
        if zone == "GREEN" or access == "free":
            direct_items.append(item)
        elif zone == "RED":
            red_items.append(item)
        else:
            amber_items.append(item)
    gated_items = amber_items + red_items

    if direct_items:
        direct_html = "".join(
            _render_direct_card(item, query=query_text) for item in direct_items
        )
    else:
        direct_html = (
            '<div class="empty empty-inline">当前没有可直接读取的绿色区资料。</div>'
        )

    # 黄色区与红色区使用全局递增索引生成唯一复选框 id
    amber_html_parts: List[str] = []
    red_html_parts: List[str] = []
    card_index = 1
    for item in amber_items:
        amber_html_parts.append(
            _render_gated_item(
                item,
                card_index,
                query=query_text,
                checked_ids=checked_set,
            )
        )
        card_index += 1
    for item in red_items:
        red_html_parts.append(
            _render_gated_item(
                item,
                card_index,
                query=query_text,
                checked_ids=checked_set,
            )
        )
        card_index += 1
    amber_cards_html = "".join(amber_html_parts) or (
        '<div class="empty empty-inline">当前没有需要黄色区机主审批的资料。</div>'
    )
    red_cards_html = "".join(red_html_parts) or (
        '<div class="empty empty-inline">当前没有需要红色区机主人工审批的资料。</div>'
    )

    query_summary = ""
    if query_text.strip():
        query_summary = (
            '<div class="banner banner-info">当前搜索：'
            f"<strong>{esc(query_text)}</strong> 共匹配 "
            f"<strong>{len(items)}</strong> 项"
            '（<a href="/portal">清空搜索</a>）</div>'
        )

    pending_tip = ""
    if pending > 0:
        pending_tip = (
            '<div class="tip">你有 '
            f"<strong>{pending}</strong> 条待审批申请，可前往 "
            '<a href="/portal/requests">「我的申请与原文」</a> 查看最新状态。</div>'
        )

    search_html = (
        '<form class="search-form" method="get" action="/portal" role="search">'
        '<div class="field grow" style="margin-bottom:0">'
        '<label for="portal-q">搜索资料（标题 / 分类 / Wiki 摘要）</label>'
        f'<input type="search" id="portal-q" name="q" maxlength="200" '
        f'value="{esc(query_text)}" placeholder="例如：赤潮 潮汐 监测数据" '
        'aria-label="搜索资料">'
        "</div>"
        '<button type="submit" class="btn btn-secondary">搜索资料</button>'
        "</form>"
    )

    green_section = (
        '<section class="panel" aria-labelledby="green-zone-heading">'
        '<div class="panel-head">'
        '<h2 id="green-zone-heading">绿色区（自由区，可直接读取）</h2>'
        f'<span class="pill">{len(direct_items)} 项</span>'
        "</div>"
        '<p class="panel-desc">绿色区资料无需审批，点击「直接读取正文」即可查看（仍记录审计）。</p>'
        f"{direct_html}"
        "</section>"
    )

    if gated_items:
        zone_sections_html = (
            '<div id="amber-zone" class="zone-block">'
            '<div class="panel-head">'
            '<h3 id="amber-zone-heading">黄色区 · 需机主审批</h3>'
            f'<span class="pill pill-warn">{len(amber_items)} 项</span>'
            "</div>"
            '<p class="panel-desc">黄色区资料仅展示安全 Wiki 摘要与允许用途，不展示原文；'
            "请先阅读摘要，再在卡片底部勾选所需资料后一次性提交批量申请。</p>"
            f"{amber_cards_html}"
            "</div>"
            '<div id="red-zone" class="zone-block">'
            '<div class="panel-head">'
            '<h3 id="red-zone-heading">红色区 · 机主人工审批</h3>'
            f'<span class="pill pill-warn">{len(red_items)} 项</span>'
            "</div>"
            '<p class="panel-desc">红色区资料按机主策略仅开放「机主人工审批」或「通行模式」时才出现；'
            "人工审批同样先读 Wiki 摘要再勾选申请，机主批准后按原文发放。</p>"
            f"{red_cards_html}"
            "</div>"
        )
    else:
        zone_sections_html = (
            '<div class="empty empty-inline">当前没有需要审批的黄色区或受限红色区资料。</div>'
        )

    gated_section = (
        '<section class="panel" aria-labelledby="gated-zone-heading">'
        '<div class="panel-head">'
        '<h2 id="gated-zone-heading">需审批资料（先读摘要再勾选）</h2>'
        f'<span class="pill pill-warn">{len(gated_items)} 项</span>'
        "</div>"
        '<p class="panel-desc">黄色区（机主审批）与红色区（机主人工审批）已分开展示；'
        "每张卡片先展示 Wiki 摘要与允许用途，再决定是否勾选申请。"
        "若某项处于通行模式，则无需勾选，可直接读取正文。</p>"
        '<form method="post" action="/portal/request-access" autocomplete="off">'
        f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
        f"{zone_sections_html}"
        '<div class="batch-box" id="batch-box">'
        "<h3>批量申请信息</h3>"
        '<div class="field">'
        '<label for="portal-purpose">申请用途 purpose（必填）</label>'
        '<input type="text" id="portal-purpose" name="purpose" required maxlength="200" '
        f'value="{esc(purpose_value)}" '
        'placeholder="例如：近岸赤潮联合研究" aria-label="申请用途（必填）">'
        "</div>"
        '<div class="field">'
        '<label for="portal-question">具体问题 question（可选）</label>'
        '<textarea id="portal-question" name="question" rows="3" maxlength="1000" '
        'placeholder="可选：说明你希望从这些资料回答的问题" '
        f'aria-label="具体问题（可选）">{esc(question_value)}</textarea>'
        "</div>"
        '<button type="submit" class="btn btn-block btn-lg">提交所选文件的批量申请</button>'
        '<p class="muted">提交后申请会出现在机主审批台；机主批准后，可在'
        "「我的申请与原文」页面读取已批准原文。</p>"
        "</div>"
        "</form>"
        "</section>"
    )

    body = (
        f"{_portal_topbar(user, csrf_token, active='workspace', pending_count=pending)}"
        '<main class="container">'
        '<div class="page-head">'
        "<div><h1>资源目录与协作申请</h1>"
        '<p class="muted">绿色区可直接读取；黄色区先看 Wiki 摘要再批量申请；'
        "红色区按机主策略需人工审批或处于通行模式。</p></div>"
        '<div class="actions-row">'
        '<a class="btn btn-secondary" href="#batch-box">直达批量申请提交区</a>'
        f'<span class="pill pill-purple">共 {len(items)} 条资料</span>'
        "</div>"
        "</div>"
        f"{_flash(message, error)}"
        f"{pending_tip}"
        f"{search_html}"
        f"{query_summary}"
        f"{green_section}"
        f"{gated_section}"
        f"{_PORTAL_FOOTER}"
        "</main>"
    )
    return _document("资源目录与协作申请 · ClearLink 访客协作门户", body)


def render_portal_resource(
    *,
    user: Dict[str, Any],
    resource_data: Dict[str, Any],
    csrf_token: str,
    from_grant: bool = False,
) -> str:
    """资源正文阅读页：绿色区直读、通行模式直读或批准后凭 grant 兑换的原文全文。"""
    data = resource_data if isinstance(resource_data, dict) else {}
    manifest = data.get("manifest") if isinstance(data.get("manifest"), dict) else {}
    rid_raw = str(data.get("resource_id") or data.get("id") or "").strip()
    title = str(data.get("title") or rid_raw or "资源正文").strip() or "资源正文"
    zone = data.get("zone")
    zone_label = data.get("zone_label") or manifest.get("zone_label") or ""
    mode = str(data.get("mode") or manifest.get("mode") or "").strip()
    mode_label = str(data.get("mode_label") or _RELEASE_MODE_TEXT.get(mode, mode)).strip()
    grant_id = str(
        data.get("grant_id") or manifest.get("grant_id") or ""
    ).strip()
    expires_at = str(
        data.get("expires_at")
        or data.get("grant_expires_at")
        or manifest.get("expires_at")
        or ""
    ).strip()
    uses_left = data.get("uses_left")
    unlimited = data.get("unlimited")
    if unlimited is None and isinstance(uses_left, int) and not isinstance(uses_left, bool):
        unlimited = uses_left < 0
    redeem_count = data.get("redeem_count")

    content = data.get("content")
    if content is None:
        content = ""
    if not isinstance(content, str):
        content = str(content)

    meta_items: List[str] = []
    if rid_raw:
        meta_items.append(
            f'<div><span class="k">资源编号</span><span class="v mono">{esc(rid_raw)}</span></div>'
        )
    if zone_label or zone:
        meta_items.append(
            f'<div><span class="k">所属分区</span><span class="v">{esc(zone_label or zone)}</span></div>'
        )
    if mode_label:
        meta_items.append(
            f'<div><span class="k">释放形态</span><span class="v">{esc(mode_label)}</span></div>'
        )
    if from_grant:
        meta_items.append(
            '<div><span class="k">读取方式</span><span class="v">授权读取（已批准原文）</span></div>'
        )
        if grant_id:
            meta_items.append(
                f'<div><span class="k">授权编号</span><span class="v mono">{esc(grant_id)}</span></div>'
            )
        if expires_at:
            meta_items.append(
                f'<div><span class="k">有效期至（UTC）</span><span class="v mono">{esc(expires_at)}</span></div>'
            )
        if unlimited is True:
            uses_text = "不限次数（按原文发放，内容更新后仍有效）"
        elif isinstance(uses_left, int) and not isinstance(uses_left, bool):
            uses_text = f"剩余可读取 {uses_left} 次"
        else:
            uses_text = "不限次数（按原文发放，内容更新后仍有效）"
        meta_items.append(
            f'<div><span class="k">读取次数</span><span class="v">{esc(uses_text)}</span></div>'
        )
        if isinstance(redeem_count, int) and not isinstance(redeem_count, bool):
            meta_items.append(
                f'<div><span class="k">累计读取次数</span><span class="v">{esc(redeem_count)}</span></div>'
            )

    badge_parts = [_zone_badge(zone, zone_label)]
    if from_grant or grant_id:
        badge_parts.append('<span class="pill pill-purple">授权读取</span>')
    elif str(data.get("access") or "").strip().lower() == "passthrough":
        badge_parts.append('<span class="pill">通行模式直读</span>')
    else:
        badge_parts.append('<span class="pill">直接读取</span>')

    grant_notice = ""
    if from_grant:
        grant_notice = (
            '<div class="banner banner-success" role="status">'
            "已通过机主批准并凭授权读取原文；本次读取已写入审计日志。"
            "</div>"
        )

    body = (
        f"{_portal_topbar(user, csrf_token)}"
        '<main class="container">'
        '<div class="page-head">'
        f"<div><h1>{esc(title)}</h1>"
        '<p class="muted">资源正文阅读页</p></div>'
        f'<div>{" ".join(badge_parts)}</div>'
        "</div>"
        f"{grant_notice}"
        '<section class="card" aria-labelledby="resource-content-title">'
        '<div class="card-head">'
        '<h2 id="resource-content-title">正文内容</h2>'
        '<span class="pill">已转义安全展示</span>'
        "</div>"
        f'<div class="kv">{"".join(meta_items)}</div>'
        "<!--email_off-->"
        f'<pre class="content-pre" tabindex="0" aria-label="资源正文内容">{esc(content)}</pre>'
        "<!--/email_off-->"
        '<div class="actions-row">'
        + (
            f'<a class="btn" href="/portal/download/{quote(grant_id, safe="")}" download '
            'aria-label="下载原文文件">下载文件</a>'
            if from_grant and grant_id
            else ""
        )
        + '<a class="btn btn-secondary" href="/portal">返回工作台</a>'
        '<a class="btn btn-secondary" href="/portal/requests">返回我的申请</a>'
        "</div>"
        "</section>"
        f"{_PORTAL_FOOTER}"
        "</main>"
    )
    return _document(f"{title} · ClearLink 访客协作门户", body)


def _is_markdown_resource(data: Dict[str, Any]) -> bool:
    """判断资源是否为 Markdown 文本（按 media_type / 文件名 / 扩展名）。"""
    media_type = str(data.get("media_type") or "").strip().lower()
    if "markdown" in media_type or media_type in ("text/x-markdown", "text/md"):
        return True
    for key in ("filename", "file_name", "resource_id"):
        name = str(data.get(key) or "").strip().lower()
        if name.endswith((".md", ".markdown", ".mdown")):
            return True
    return False


def render_portal_reading(
    *,
    user: Dict[str, Any],
    resource_data: Dict[str, Any],
    csrf_token: str,
    grant_id: str = "",
    view: str = "",
    remaining_text: str = "",
) -> str:
    """授权原文阅读页（GET PRG 落地页）：吸顶信息栏、原生下载、安全 Markdown 渲染。"""
    data = resource_data if isinstance(resource_data, dict) else {}
    manifest = data.get("manifest") if isinstance(data.get("manifest"), dict) else {}
    rid_raw = str(data.get("resource_id") or data.get("id") or "").strip()
    title = str(data.get("title") or rid_raw or "资源正文").strip() or "资源正文"
    zone = data.get("zone")
    zone_label = str(data.get("zone_label") or manifest.get("zone_label") or "").strip()
    mode = str(data.get("mode") or manifest.get("mode") or "").strip()
    mode_label = str(data.get("mode_label") or _RELEASE_MODE_TEXT.get(mode, mode)).strip()
    grant_text = str(data.get("grant_id") or grant_id or manifest.get("grant_id") or "").strip()
    expires_at = str(
        data.get("expires_at")
        or data.get("grant_expires_at")
        or manifest.get("expires_at")
        or ""
    ).strip()
    content = data.get("content")
    if content is None:
        content = ""
    if not isinstance(content, str):
        content = str(content)

    is_markdown = _is_markdown_resource(data)
    view_norm = str(view or "").strip().lower()
    if view_norm not in ("raw", "pretty"):
        view_norm = "pretty" if is_markdown else "raw"

    download_href = "/portal/download/" + quote(grant_text, safe="")
    meta_bits: List[str] = []
    meta_bits.append(
        f'<span class="read-title">{esc(title)}</span>'
    )
    meta_bits.append(_zone_badge(zone, zone_label))
    if mode_label:
        meta_bits.append(
            f'<span class="pill pill-purple">释放形态：{esc(mode_label)}</span>'
        )
    if expires_at:
        meta_bits.append(
            f'<span class="muted mono">有效期至（UTC）：{esc(expires_at)}</span>'
        )
    if remaining_text:
        meta_bits.append(
            f'<span class="pill pill-warn">{esc(remaining_text)}</span>'
        )

    sticky_actions: List[str] = []
    if grant_text:
        sticky_actions.append(
            f'<a class="btn" href="{esc(download_href)}" download '
            'aria-label="下载原文文件">下载文件</a>'
        )
    sticky_actions.append(
        '<a class="btn btn-secondary" href="/portal/requests">返回我的申请</a>'
    )
    sticky_actions.append(
        '<a class="btn btn-secondary" href="/portal">返回工作台</a>'
    )
    sticky_bar = (
        '<div class="read-topbar" role="region" aria-label="阅读信息与操作">'
        f'<div class="read-meta">{"".join(meta_bits)}</div>'
        f'<div class="actions-row">{"".join(sticky_actions)}</div>'
        "</div>"
    )

    content_view = ""
    if is_markdown:
        if view_norm == "pretty":
            raw_href = "/portal/read/" + quote(grant_text, safe="") + "?view=raw"
            pretty_href = "/portal/read/" + quote(grant_text, safe="") + "?view=pretty"
            content_view = (
                '<div class="actions-row" style="margin-top:0">'
                f'<a class="btn btn-secondary" href="{esc(pretty_href)}">美化预览</a>'
                f'<a class="btn btn-secondary" href="{esc(raw_href)}">源码视图</a>'
                '<span class="pill">安全 Markdown 渲染（纯服务端转义）</span>'
                "</div>"
                f'<div class="md-body">{render_markdown_safe(content)}</div>'
            )
        else:
            raw_href = "/portal/read/" + quote(grant_text, safe="") + "?view=raw"
            pretty_href = "/portal/read/" + quote(grant_text, safe="") + "?view=pretty"
            content_view = (
                '<div class="actions-row" style="margin-top:0">'
                f'<a class="btn btn-secondary" href="{esc(pretty_href)}">美化预览</a>'
                f'<a class="btn btn-secondary" href="{esc(raw_href)}">源码视图</a>'
                '<span class="pill">源码视图（已转义）</span>'
                "</div>"
                f'<pre class="content-pre" tabindex="0" aria-label="资源正文内容">{esc(content)}</pre>'
            )
    else:
        content_view = (
            '<pre class="content-pre" tabindex="0" aria-label="资源正文内容">'
            f"{esc(content)}</pre>"
        )

    grant_notice = (
        '<div class="banner banner-success" role="status">'
        "已通过机主批准并凭授权读取原文；本次读取已写入审计日志。"
        "</div>"
    )
    info_rows: List[str] = []
    if rid_raw:
        info_rows.append(
            f'<div><span class="k">资源编号</span><span class="v mono">{esc(rid_raw)}</span></div>'
        )
    if grant_text:
        info_rows.append(
            f'<div><span class="k">授权编号</span><span class="v mono">{esc(grant_text)}</span></div>'
        )
    if mode_label:
        info_rows.append(
            f'<div><span class="k">释放形态</span><span class="v">{esc(mode_label)}</span></div>'
        )
    if expires_at:
        info_rows.append(
            f'<div><span class="k">有效期至（UTC）</span><span class="v mono">{esc(expires_at)}</span></div>'
        )
    if remaining_text:
        info_rows.append(
            f'<div><span class="k">剩余时间</span><span class="v">{esc(remaining_text)}</span></div>'
        )

    body = (
        f"{_portal_topbar(user, csrf_token, active='requests')}"
        f"{sticky_bar}"
        '<main class="container">'
        f"{grant_notice}"
        '<section class="card" aria-labelledby="reading-content-title">'
        '<div class="card-head">'
        '<h2 id="reading-content-title">原文阅读</h2>'
        '<span class="pill">已转义安全展示</span>'
        "</div>"
        f'<div class="kv">{"".join(info_rows)}</div>'
        "<!--email_off-->"
        f"{content_view}"
        "<!--/email_off-->"
        "</section>"
        f"{_PORTAL_FOOTER}"
        "</main>"
    )
    return _document(f"{title} · ClearLink 访客协作门户", body)


def _grant_fields(item: Dict[str, Any]) -> tuple:
    nested = item.get("grant") if isinstance(item.get("grant"), dict) else {}
    grant_id = str(
        item.get("grant_id") or nested.get("grant_id") or nested.get("id") or ""
    ).strip()
    grant_status = str(
        item.get("grant_status") or nested.get("status") or ""
    ).strip().upper()
    grant_expires_at = str(
        item.get("grant_expires_at") or nested.get("expires_at") or ""
    ).strip()
    return grant_id, grant_status, grant_expires_at


def _redeem_form(grant_id: str, csrf_token: str, *, label_suffix: str = "") -> str:
    aria = f"读取已批准原文{label_suffix}"
    return (
        '<form method="post" action="/portal/redeem" class="inline-form" autocomplete="off">'
        f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
        f'<input type="hidden" name="grant_id" value="{esc(grant_id)}">'
        f'<button type="submit" class="btn btn-lg" aria-label="{esc(aria)}">读取已批准原文</button>'
        "</form>"
    )


def _render_request_item(
    item: Dict[str, Any], csrf_token: str
) -> str:
    rid_raw = str(item.get("resource_id") or item.get("id") or "").strip()
    title = str(item.get("resource_title") or item.get("title") or rid_raw or "未命名资料")
    zone_html = _zone_badge(item.get("zone"), item.get("zone_label")) if item.get("zone") else ""
    status_html = _status_badge(item.get("status")) if item.get("status") else ""
    approved_mode = str(
        item.get("approved_mode_label") or item.get("approved_mode") or ""
    ).strip()
    mode_html = (
        f'<div class="muted">批准形态：{esc(approved_mode)}</div>' if approved_mode else ""
    )
    note = str(item.get("decision_note") or "").strip()
    note_html = (
        f'<div class="tip"><strong>机主备注：</strong>{esc(note)}</div>' if note else ""
    )
    grant_id, grant_status, grant_expires_at = _grant_fields(item)
    grant_html = ""
    if grant_id:
        grant_meta = (
            f'<div class="muted mono">授权编号：{esc(grant_id)}</div>'
        )
        if grant_expires_at:
            grant_meta += (
                f'<div class="muted mono">有效期至（UTC）：{esc(grant_expires_at)}</div>'
            )
        if grant_status == "ACTIVE":
            read_href = "/portal/read/" + quote(grant_id, safe="")
            grant_html = (
                '<div class="alert alert-success">'
                f"<div>授权有效，可读取已批准原文。{_status_badge('ACTIVE')}</div>"
                f"{grant_meta}"
                f'<div class="actions-row">{_redeem_form(grant_id, csrf_token)}'
                f'<a class="btn btn-secondary btn-lg" href="{esc(read_href)}">'
                "打开原文阅读页</a></div>"
                "</div>"
            )
        elif grant_status == "REVOKED":
            grant_html = (
                '<div class="alert alert-danger" role="alert">'
                f"授权已被机主吊销，无法读取。{_status_badge('REVOKED')}"
                f"{grant_meta}</div>"
            )
        elif grant_status == "EXPIRED":
            grant_html = (
                '<div class="alert alert-danger" role="alert">'
                f"授权已过期，无法读取。{_status_badge('EXPIRED')}"
                f"{grant_meta}</div>"
            )
        elif grant_status == "USED":
            grant_html = (
                '<div class="alert alert-danger" role="alert">'
                f"授权已使用完毕，无法读取。{_status_badge('USED')}"
                f"{grant_meta}</div>"
            )
        else:
            status_note = _status_badge(grant_status) if grant_status else ""
            grant_html = (
                '<div class="alert alert-danger" role="alert">'
                f"授权当前不可读取。{status_note}{grant_meta}</div>"
            )
    item_head_badges = " ".join(part for part in (zone_html, status_html) if part)
    return (
        '<article class="card item-card">'
        '<div class="card-head">'
        f'<h3 class="item-title">{esc(title)}</h3>'
        f"<div>{item_head_badges}</div>"
        "</div>"
        f'<div class="muted mono">{esc(rid_raw)}</div>'
        f"{mode_html}"
        f"{note_html}"
        f"{grant_html}"
        "</article>"
    )


def render_portal_requests(
    *,
    user: Dict[str, Any],
    requests_list: List[Dict[str, Any]],
    grants_list: List[Dict[str, Any]],
    csrf_token: str,
    message: str = "",
    error: str = "",
) -> str:
    """我的申请与授权读取页：查看批量申请进度、机主备注，并凭有效授权读取原文。"""
    requests_data = (
        [req for req in requests_list if isinstance(req, dict)]
        if isinstance(requests_list, (list, tuple))
        else []
    )
    grants_data = (
        [grant for grant in grants_list if isinstance(grant, dict)]
        if isinstance(grants_list, (list, tuple))
        else []
    )

    request_cards: List[str] = []
    for req in requests_data:
        request_id = str(req.get("request_id") or req.get("id") or "").strip()
        req_status = str(req.get("status") or "").strip().upper()
        purpose = str(req.get("purpose") or "").strip()
        question = str(req.get("question") or "").strip()
        created_at = str(req.get("created_at") or "").strip()
        expires_at = str(req.get("expires_at") or "").strip()
        decided_at = str(req.get("decided_at") or "").strip()
        decision_note = str(req.get("decision_note") or "").strip()
        raw_items = req.get("items")
        items = (
            [item for item in raw_items if isinstance(item, dict)]
            if isinstance(raw_items, (list, tuple))
            else []
        )
        item_cards = "".join(
            _render_request_item(item, csrf_token) for item in items
        ) or '<div class="empty empty-inline">该申请没有条目明细。</div>'
        meta_bits: List[str] = []
        if purpose:
            meta_bits.append(
                f'<div><span class="k">申请用途</span><span class="v">{esc(purpose)}</span></div>'
            )
        if question:
            meta_bits.append(
                f'<div><span class="k">具体问题</span><span class="v">{esc(question)}</span></div>'
            )
        if created_at:
            meta_bits.append(
                f'<div><span class="k">提交时间（UTC）</span><span class="v mono">{esc(created_at)}</span></div>'
            )
        if expires_at:
            meta_bits.append(
                f'<div><span class="k">有效期至（UTC）</span><span class="v mono">{esc(expires_at)}</span></div>'
            )
        if decided_at:
            meta_bits.append(
                f'<div><span class="k">审批时间（UTC）</span><span class="v mono">{esc(decided_at)}</span></div>'
            )
        meta_html = f'<div class="kv">{"".join(meta_bits)}</div>' if meta_bits else ""
        decision_note_html = (
            '<div class="tip"><strong>机主整批备注：</strong>'
            f"{esc(decision_note)}</div>"
            if decision_note
            else ""
        )
        request_cards.append(
            '<section class="card">'
            '<div class="card-head">'
            "<div><h2>批量申请</h2>"
            f'<div class="muted mono">{esc(request_id)}</div></div>'
            f"<div>{_status_badge(req_status or 'UNKNOWN')}</div>"
            "</div>"
            f"{meta_html}"
            f"{decision_note_html}"
            f"{item_cards}"
            "</section>"
        )
    if request_cards:
        requests_html = "".join(request_cards)
    else:
        requests_html = (
            '<div class="empty">你还没有发起过批量申请。'
            '可返回 <a href="/portal">工作台</a> 浏览资料并提交批量申请。</div>'
        )

    grant_rows: List[str] = []
    for grant in grants_data:
        grant_id = str(grant.get("grant_id") or grant.get("id") or "").strip()
        grant_status = str(grant.get("status") or "").strip().upper()
        resource_title = str(
            grant.get("resource_title")
            or grant.get("title")
            or grant.get("resource_id")
            or ""
        ).strip()
        resource_id = str(grant.get("resource_id") or "").strip()
        zone_html = (
            _zone_badge(grant.get("zone"), grant.get("zone_label"))
            if grant.get("zone")
            else '<span class="muted">-</span>'
        )
        expires_at = str(grant.get("expires_at") or "").strip()
        uses_left = grant.get("uses_left")
        unlimited = grant.get("unlimited")
        if unlimited is None and isinstance(uses_left, int) and not isinstance(uses_left, bool):
            unlimited = uses_left < 0
        if unlimited is True:
            uses_text = "不限次数"
        elif isinstance(uses_left, int) and not isinstance(uses_left, bool):
            uses_text = f"剩余 {uses_left} 次"
        else:
            uses_text = "-"
        revoke_reason = str(grant.get("revoke_reason") or "").strip()
        if grant_status == "ACTIVE":
            action_html = _redeem_form(
                grant_id,
                csrf_token,
                label_suffix=f"：{resource_title or grant_id}",
            )
        elif grant_status == "REVOKED":
            reason_html = (
                f'<div class="muted">原因：{esc(revoke_reason)}</div>'
                if revoke_reason
                else ""
            )
            action_html = (
                f'<span class="alert-text" style="color:#991b1b;font-weight:700">'
                f"授权已被机主吊销，无法读取</span>{reason_html}"
            )
        elif grant_status == "EXPIRED":
            action_html = (
                '<span style="color:#991b1b;font-weight:700">授权已过期，无法读取</span>'
            )
        elif grant_status == "USED":
            action_html = (
                '<span class="muted">授权已使用完毕，无法读取</span>'
            )
        else:
            action_html = (
                f'<span class="muted">当前不可读取（{esc(grant_status or "UNKNOWN")}）</span>'
            )
        title_html = f"<strong>{esc(resource_title or '-')}</strong>"
        if resource_id:
            title_html += f'<div class="muted mono">{esc(resource_id)}</div>'
        grant_rows.append(
            "<tr>"
            f'<td class="mono">{esc(grant_id or "-")}</td>'
            f"<td>{title_html}</td>"
            f"<td>{zone_html}</td>"
            f"<td>{_status_badge(grant_status or 'UNKNOWN')}</td>"
            f'<td class="mono">{esc(expires_at or "-")}</td>'
            f"<td>{esc(uses_text)}</td>"
            f"<td>{action_html}</td>"
            "</tr>"
        )
    if grant_rows:
        grants_table = (
            '<div class="table-wrap"><table>'
            "<thead><tr>"
            "<th>授权编号</th><th>资源</th><th>分区</th><th>状态</th>"
            "<th>有效期至（UTC）</th><th>次数</th><th>操作 / 状态说明</th>"
            "</tr></thead>"
            f'<tbody>{"".join(grant_rows)}</tbody></table></div>'
        )
    else:
        grants_table = (
            '<div class="empty empty-inline">我名下暂无授权记录。'
            "机主批准申请后，授权会出现在这里。</div>"
        )

    has_pending = any(
        str(req.get("status") or "").strip().upper() == "PENDING"
        for req in requests_data
    )
    refresh_note = (
        "提示：存在待审批申请，本页每 15 秒自动刷新一次；也可随时点击右上角「刷新申请状态」。"
        if has_pending
        else "提示：本页不会自动轮询；如需查看最新审批结果，请点击右上角「刷新申请状态」。"
    )
    body = (
        f"{_portal_topbar(user, csrf_token, active='requests')}"
        '<main class="container">'
        '<div class="page-head">'
        "<div><h1>我的申请与授权读取</h1>"
        '<p class="muted">查看你发起的全部批量申请与审批结果；授权有效时可直接读取已批准原文，'
        "已被机主吊销或过期的授权会明确标红提示。</p></div>"
        '<form method="get" action="/portal/requests" class="inline-form">'
        '<button type="submit" class="btn btn-secondary" aria-label="刷新申请状态">'
        "刷新申请状态</button></form>"
        "</div>"
        f"{_flash(message, error)}"
        f'<p class="muted">{esc(refresh_note)}</p>'
        '<section class="panel" aria-labelledby="my-requests-heading">'
        '<div class="panel-head">'
        '<h2 id="my-requests-heading">我发起的批量申请</h2>'
        f'<span class="pill">{len(requests_data)} 批</span>'
        "</div>"
        f"{requests_html}"
        "</section>"
        '<section class="panel" aria-labelledby="my-grants-heading">'
        '<div class="panel-head">'
        '<h2 id="my-grants-heading">我名下的授权清单</h2>'
        f'<span class="pill">{len(grants_data)} 条</span>'
        "</div>"
        f"{grants_table}"
        "</section>"
        f"{_PORTAL_FOOTER}"
        "</main>"
    )
    return _document(
        "我的申请与原文 · ClearLink 访客协作门户",
        body,
        refresh_seconds=15 if has_pending else None,
    )


def _safe_back_href(back_href: Any) -> str:
    if isinstance(back_href, str):
        text = back_href.strip()
        if (
            text.startswith("/")
            and not text.startswith("//")
            and not any(ch in text for ch in "\r\n\t\\\"'<>")
            and " " not in text
        ):
            return text
    return "/portal"


def render_portal_error(
    status: int, code: str, message: str, *, back_href: str = "/portal"
) -> str:
    """门户统一安全错误页（全部动态文本转义，回跳链接限制为站内相对路径）。"""
    try:
        status_code = int(status)
    except (TypeError, ValueError):
        status_code = 400
    safe_back = _safe_back_href(back_href)
    body = (
        '<main class="container container-narrow">'
        '<section class="card error-card" role="alert">'
        f'<div class="error-code">HTTP {esc(status_code)} · {esc(code)}</div>'
        "<h1>请求无法完成</h1>"
        f'<p class="error-msg">{esc(message)}</p>'
        '<div class="actions-row">'
        f'<a class="btn btn-secondary btn-lg" href="{esc(safe_back)}">返回协作门户</a>'
        "</div>"
        "</section>"
        f"{_PORTAL_FOOTER}"
        "</main>"
    )
    return _document(f"HTTP {status_code} · ClearLink 访客协作门户", body)


__all__ = [
    "PORTAL_CSP",
    "build_cookie",
    "clear_cookie",
    "esc",
    "parse_cookies",
    "render_knock_status",
    "render_markdown_safe",
    "render_portal_error",
    "render_portal_login",
    "render_portal_reading",
    "render_portal_requests",
    "render_portal_resource",
    "render_portal_workspace",
]
