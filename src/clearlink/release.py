"""受控释放：根据机主批准的形态生成释放内容与 manifest。

形态（最小披露程度从低到高）：
- summary  ：基于已发布 Wiki 的受控摘要，不含原文正文；
- excerpt  ：原文截断片段 + DLP 脱敏；
- redacted ：全文 DLP 脱敏；
- original ：原文（仅机主显式批准）。
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from . import dlp as dlp_module
from . import models, wiki as wiki_module
from .errors import CompanyApprovalRequiredError, ValidationError

DEFAULT_EXCERPT_MAX_CHARS = 600


def _manifest(
    resource: Dict[str, Any],
    grant: Optional[Dict[str, Any]],
    mode: str,
    content: str,
    findings: Any,
    source: str,
    generated_at: str,
    *,
    redacted: bool,
    excerpt_max_chars: int = DEFAULT_EXCERPT_MAX_CHARS,
) -> Dict[str, Any]:
    return {
        "grant_id": (grant or {}).get("id"),
        "request_id": (grant or {}).get("request_id"),
        "resource_id": resource["id"],
        "zone": resource.get("zone"),
        "mode": mode,
        "source_content_hash": resource["content_hash"],
        "release_hash": models.sha256_text(content),
        "dlp_findings": dlp_module.summary_counts(findings),
        "transform": {
            "source": source,
            "redacted": redacted,
            "excerpt_max_chars": excerpt_max_chars if mode == models.MODE_EXCERPT else None,
            "wiki_version": resource.get("wiki_version", 0),
        },
        "generated_at": generated_at,
        "no_forward": True,
        "policy_version": (grant or {}).get("policy_version", models.POLICY_VERSION),
    }


def build_release(
    resource: Dict[str, Any],
    mode: str,
    grant: Optional[Dict[str, Any]],
    *,
    now_iso: str,
    excerpt_max_chars: int = DEFAULT_EXCERPT_MAX_CHARS,
    summary_max_chars: int = 1400,
    allow_red: bool = False,
) -> Dict[str, Any]:
    """返回 {"content": str, "manifest": dict}。

    allow_red 仅在机主把红色区设为「机主人工审批」且经过审批签发 grant 时由
    fetch_grant 传入；直接调用默认仍阻断红色区。
    """
    mode = models.normalize_mode(mode, "mode")
    if resource.get("zone") == models.ZONE_RED and not allow_red:
        raise CompanyApprovalRequiredError(
            "红色区（RED）资源不得在本地释放，必须走公司审批系统",
            details={"resource_id": resource.get("id"), "zone": models.ZONE_RED, "company_approval_required": True},
        )
    content = resource.get("content") or ""
    if not isinstance(content, str):
        raise ValidationError("资源 content 非法")

    if mode == models.MODE_SUMMARY:
        wiki = resource.get("wiki")
        if wiki_module.is_published(resource) and isinstance(wiki, dict):
            raw = wiki_module.summary_text_from_wiki(wiki)
            source = f"wiki_v{int(resource.get('wiki_version') or 0)}"
            raw = raw[:summary_max_chars]
        else:
            # 无 Wiki 兜底：仅取开头极小片段并脱敏
            snippet = content[:200]
            redacted, _ = dlp_module.redact(snippet)
            raw = "[自动抽取摘要（无已发布 Wiki）]\n" + redacted
            source = "extractive_fallback"
        released, findings = dlp_module.redact(raw)
        manifest = _manifest(
            resource, grant, mode, released, findings, source, now_iso, redacted=True
        )
        return {"content": released, "manifest": manifest}

    if mode == models.MODE_EXCERPT:
        raw = content[:excerpt_max_chars]
        released, findings = dlp_module.redact(raw)
        if len(content) > excerpt_max_chars:
            released = released + "\n…（已截断）"
        manifest = _manifest(
            resource,
            grant,
            mode,
            released,
            findings,
            "extract",
            now_iso,
            redacted=True,
            excerpt_max_chars=excerpt_max_chars,
        )
        return {"content": released, "manifest": manifest}

    if mode == models.MODE_REDACTED:
        released, findings = dlp_module.redact(content)
        manifest = _manifest(
            resource, grant, mode, released, findings, "full_redacted", now_iso, redacted=True
        )
        return {"content": released, "manifest": manifest}

    # original
    findings = dlp_module.detect(content)
    manifest = _manifest(
        resource, grant, mode, content, findings, "original", now_iso, redacted=False
    )
    return {"content": content, "manifest": manifest}
