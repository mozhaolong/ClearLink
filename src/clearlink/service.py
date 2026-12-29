"""ClearLink 服务层：三区策略、Wiki 发布、批量审批、授权与受控释放。

核心安全不变量：
1. GREEN 直接读取；AMBER 必须由机主对批次逐项批准后才能发放 grant；RED 一律阻断。
2. 请求方不能审批自己的申请；机主只能审批自己作为 owner_id 的批次。
3. 兼容旧客户端仍校验 approved_mode 枚举合法性，但批准后统一按原文（original）发放。
4. grant 绑定 recipient + mode + expires_at；默认一周有效、不限次数，支持机主自定义有效期（60 秒~90 天）与单条/批量/一键吊销；批准后按原文发放，资源内容在本地修改后已发 grant 仍然有效（仅归属/分区/红色策略失效时撤销）。
5. LLM 不参与放行；所有判定为确定性规则。
6. 审计只写元数据/哈希，不写原文敏感值。
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Optional

from . import config, dlp, models, notify as notify_module, release, wiki as wiki_module
from .errors import (
    ApprovalRequiredError,
    AuthenticationError,
    CompanyApprovalRequiredError,
    GrantInvalidError,
    InsufficientClearanceError,
    InvalidStateError,
    NotFoundError,
    PermissionDeniedError,
    StaleResourceError,
    ValidationError,
)
from .models import (
    AMBER_MODE_APPROVAL,
    AMBER_MODE_LABELS,
    AMBER_MODE_PASSTHROUGH,
    AMBER_MODES,
    ITEM_APPROVED,
    ITEM_BLOCKED_CLEARANCE,
    ITEM_BLOCKED_RED,
    ITEM_BLOCKED_WIKI_MISSING,
    ITEM_DENIED,
    ITEM_DENIED_PURPOSE,
    ITEM_EXPIRED,
    ITEM_FREE,
    ITEM_OWNER_FREE,
    ITEM_PASSTHROUGH,
    ITEM_PENDING,
    ITEM_STALE,
    MODE_RANK,
    MODE_SUMMARY,
    RED_MODE_COMPANY,
    RED_MODE_LABELS,
    RED_MODE_MANUAL,
    RED_MODE_PASSTHROUGH,
    RED_MODES,
    RELEASE_MODES,
    REQUEST_APPROVED,
    REQUEST_DENIED,
    REQUEST_EXPIRED,
    REQUEST_PARTIAL,
    REQUEST_PENDING,
    ROLE_ADMIN,
    ROLE_OWNER,
    ZONE_AMBER,
    ZONE_GREEN,
    ZONE_LABELS,
    ZONE_RANK,
    ZONE_RED,
)
from .store import Store

_REQUEST_TTL = 86400
# 授权默认一周有效（有效期内不限次数，且不因资源内容更新失效）
_GRANT_TTL = 7 * 24 * 3600
# 向无权访问的外部访客返回红色区受限信息时使用的泛化标题，避免回显敏感文档标题
_RED_RESTRICTED_TITLE = "红色区受限资源"


class _InsufficientClearanceReadError(InsufficientClearanceError, ApprovalRequiredError):
    """低密级读取拒绝异常；同时兼容旧调用方按 ApprovalRequiredError 捕获。"""


class _RetryRelease(Exception):
    """授权兑换乐观并发重试信号：预计算快照与事务内状态不一致时回滚重试。"""


def _mode_labels() -> Dict[str, str]:
    return dict(models.MODE_LABELS)


class ClearLinkService:
    def __init__(
        self,
        store: Store,
        user_id: str,
        *,
        clock: Optional[Callable[[], datetime]] = None,
        request_ttl_seconds: Optional[int] = None,
        grant_ttl_seconds: Optional[int] = None,
        excerpt_max_chars: Optional[int] = None,
    ) -> None:
        self.store = store
        self.user_id = models.normalize_user_id(user_id)
        user = store.get_user(self.user_id)
        if user is None:
            raise AuthenticationError(f"用户未注册: {self.user_id}（请先 init-demo 或注册用户）")
        self.user = user
        self.clock = clock or models.utcnow
        # 未显式传参时从环境变量配置读取，并与显式传参走同一套边界校验
        settings: Optional[config.Settings] = None
        if (
            request_ttl_seconds is None
            or grant_ttl_seconds is None
            or excerpt_max_chars is None
        ):
            settings = config.Settings.from_env()
        self.request_ttl_seconds = config.validate_request_ttl_seconds(
            settings.request_ttl_seconds if request_ttl_seconds is None else request_ttl_seconds
        )
        self.grant_ttl_seconds = config.validate_grant_ttl_seconds(
            settings.grant_ttl_seconds if grant_ttl_seconds is None else grant_ttl_seconds
        )
        self.excerpt_max_chars = config.validate_excerpt_max_chars(
            settings.excerpt_max_chars if excerpt_max_chars is None else excerpt_max_chars
        )

    # ------------------------------------------------------------ 基础

    def _now(self) -> datetime:
        value = self.clock()
        if value.tzinfo is None:
            value = value.replace(tzinfo=models.timezone.utc)
        return value.astimezone(models.timezone.utc)

    def _now_iso(self) -> str:
        return models.iso(self._now())

    @staticmethod
    def _normalize_pagination(
        limit: Optional[int], offset: Optional[int]
    ) -> tuple:
        """校验分页参数：limit 缺省不限制；offset 默认 0 且必须为非负整数。"""
        if offset is None:
            offset = 0
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValidationError("offset 必须是非负整数")
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
                raise ValidationError("limit 必须是正整数")
        return limit, offset

    @staticmethod
    def _sanitize_detail(value: Any) -> Any:
        """审计明细中所有字符串再做一次 DLP 脱敏，避免用户在 purpose 等自由文本中夹带敏感值。"""
        if isinstance(value, str):
            redacted, _ = dlp.redact(value)
            return redacted
        if isinstance(value, dict):
            return {k: ClearLinkService._sanitize_detail(v) for k, v in value.items()}
        if isinstance(value, list):
            return [ClearLinkService._sanitize_detail(v) for v in value]
        if isinstance(value, tuple):
            return [ClearLinkService._sanitize_detail(v) for v in value]
        return value

    def _audit(
        self,
        action: str,
        target_type: str,
        target_id: str,
        detail: Optional[Dict[str, Any]] = None,
        *,
        actor_id: Optional[str] = None,
        ts: Optional[str] = None,
    ) -> Dict[str, Any]:
        safe_detail = self._sanitize_detail(detail or {})
        return self.store.append_audit(
            actor_id or self.user_id,
            action,
            target_type,
            target_id,
            safe_detail,
            ts=ts or self._now_iso(),
        )

    def _is_owner_role(self) -> bool:
        return self.user["role"] in (ROLE_OWNER, ROLE_ADMIN)

    def _clearance_rank(self) -> int:
        """读取当前用户最新 clearance 等级，避免会话快照过期导致权限绕过。"""
        user = self.store.get_user(self.user_id) or self.user
        return ZONE_RANK.get(user.get("clearance", ""), 0)

    def _deny_insufficient_clearance_read(self, res: Dict[str, Any], zone: str) -> None:
        """记录低密级用户越权读取审计并拒绝访问非绿色区资源。"""
        self._audit(
            "resource_read_denied",
            "resource",
            res["id"],
            {
                "zone": zone,
                "reason": "insufficient_clearance",
                "requester_id": self.user_id,
            },
        )
        raise _InsufficientClearanceReadError("当前用户 clearance 不足，无权访问非绿色区资源")

    # ------------------------------------------------------------ 访问策略（通行模式）

    def _policy_for(self, owner_id: str) -> Dict[str, Any]:
        # 按服务时钟读取策略：已到期的通行模式自动回退为安全默认模式
        row = self.store.get_access_policy(owner_id, now=self._now())
        if row is None:
            return {
                "owner_id": owner_id,
                "amber_mode": AMBER_MODE_APPROVAL,
                "red_mode": RED_MODE_COMPANY,
                "expires_at": None,
                "expired": False,
                "updated_at": None,
                "updated_by": None,
            }
        policy = dict(row)
        policy.setdefault("expires_at", None)
        policy.setdefault("expired", False)
        return policy

    def _active_passthrough_zones(self, owner_id: str) -> List[str]:
        """返回机主当前开启通行模式的分区列表（按 AMBER、RED 固定顺序）。"""
        policy = self._policy_for(owner_id)
        zones: List[str] = []
        if policy.get("amber_mode") == AMBER_MODE_PASSTHROUGH:
            zones.append(ZONE_AMBER)
        if policy.get("red_mode") == RED_MODE_PASSTHROUGH:
            zones.append(ZONE_RED)
        return zones

    @staticmethod
    def _parse_ts(value: Any) -> Optional[datetime]:
        """尽力解析 ISO 时间戳；空值或非法值返回 None。"""
        if not isinstance(value, str) or not value.strip():
            return None
        try:
            return models.parse_iso(value)
        except ValidationError:
            return None

    def _passthrough_blocked_by_revocation_for(
        self, recipient_id: str, res: Dict[str, Any], policy: Dict[str, Any]
    ) -> bool:
        """保险 A（Deny-Overrides-Passthrough）：单资源+接收方显式手动吊销优先于通行模式。

        规则：
        - 仅检查非机主本人；存在有效未过期的 ACTIVE grant 时不阻断；
        - 查找该接收方在该资源上由机主手动吊销的 grant（排除 system 自动吊销），
          取最新手动吊销时间 latest_revoked_at；
        - 若机主在吊销之后显式重新保存/开启通行模式（policy.updated_at 严格晚于
          latest_revoked_at），尊重机主最新操作不阻断；
        - 否则（先开通行、后手动吊销，含同一秒 revoked_at >= policy.updated_at）阻断。
        """
        owner_id = res.get("owner_id")
        if owner_id == recipient_id:
            return False
        grants = [
            g
            for g in self.store.list_grants(
                recipient_id=recipient_id, owner_id=owner_id
            )
            if g.get("resource_id") == res["id"]
        ]
        if not grants:
            return False
        now = self._now()
        active_issued: List[datetime] = []
        for grant in grants:
            if grant.get("status") != models.GRANT_ACTIVE:
                continue
            expires_at = self._parse_ts(grant.get("expires_at"))
            if expires_at is not None and expires_at <= now:
                continue
            issued_at = self._parse_ts(grant.get("issued_at"))
            if issued_at is not None:
                active_issued.append(issued_at)
        # 存在有效且未过期的 ACTIVE grant 时不阻断（正常走 grant 通道即可）
        if active_issued:
            return False

        latest_revoked_at: Optional[datetime] = None
        for grant in grants:
            if grant.get("status") != models.GRANT_REVOKED:
                continue
            revoked_by = str(grant.get("revoked_by") or "").strip()
            revoked_at_raw = grant.get("revoked_at")
            revoke_reason = str(grant.get("revoke_reason") or "").strip()
            # 机主手动吊销：revoked_by 非空且非 system；兼容老数据：revoked_by 为空时
            # 若 revoked_at 非空且非分区变化自动吊销，也视为手动吊销
            manual_revoked = (
                bool(revoked_by) and revoked_by != "system"
            ) or (
                not revoked_by
                and bool(revoked_at_raw)
                and revoke_reason != "resource_zone_changed"
            )
            if not manual_revoked:
                continue
            revoked_at = self._parse_ts(revoked_at_raw)
            if revoked_at is None:
                continue
            if latest_revoked_at is None or revoked_at > latest_revoked_at:
                latest_revoked_at = revoked_at
        if latest_revoked_at is None:
            return False
        # 存在比手动吊销更新的 ACTIVE grant 时不阻断（理论上已被上一步覆盖，保留显式判断）
        if any(issued > latest_revoked_at for issued in active_issued):
            return False
        policy_updated_at = self._parse_ts(policy.get("updated_at"))
        if policy_updated_at is not None and policy_updated_at > latest_revoked_at:
            # 机主在吊销之后又主动明确重新保存/开启了通行模式，尊重最新操作
            return False
        # 先开启通行模式、后手动吊销（含同一秒）→ 明确阻断通行直读
        return True

    def _passthrough_blocked_by_revocation(
        self, res: Dict[str, Any], policy: Dict[str, Any]
    ) -> bool:
        """检查当前服务用户对指定资源的通行模式是否被机主手动吊销阻断。"""
        return self._passthrough_blocked_by_revocation_for(self.user_id, res, policy)

    def get_my_access_policy(self) -> Dict[str, Any]:
        policy = self._policy_for(self.user_id)
        return {
            "owner_id": self.user_id,
            "amber_mode": policy["amber_mode"],
            "amber_mode_label": AMBER_MODE_LABELS.get(policy["amber_mode"], policy["amber_mode"]),
            "red_mode": policy["red_mode"],
            "red_mode_label": RED_MODE_LABELS.get(policy["red_mode"], policy["red_mode"]),
            "expires_at": policy.get("expires_at"),
            "expired": bool(policy.get("expired")),
            "updated_at": policy.get("updated_at"),
            "updated_by": policy.get("updated_by"),
            "amber_options": [
                {"value": mode, "label": AMBER_MODE_LABELS[mode]} for mode in AMBER_MODES
            ],
            "red_options": [
                {"value": mode, "label": RED_MODE_LABELS[mode]} for mode in RED_MODES
            ],
        }

    def set_access_policy(
        self,
        *,
        amber_mode: Optional[str] = None,
        red_mode: Optional[str] = None,
        expires_in_seconds: Optional[int] = None,
        reason: str = "",
    ) -> Dict[str, Any]:
        """机主设置自己的黄色/红色文件夹访问策略（正常审批 / 通行模式等）。

        expires_in_seconds 仅在开启通行模式时生效（60 秒 ~ 7 天），到期后通行模式自动失效；
        两个分区都切回非通行模式时清空 expires_at。
        """
        if not self._is_owner_role():
            raise PermissionDeniedError("只有机主（owner/admin）可以设置自己的访问策略")
        if amber_mode is None and red_mode is None:
            raise ValidationError("amber_mode 和 red_mode 不能同时为空")
        reason_text = models.clean_str(reason, "reason", max_len=300, default="")
        expiry_seconds: Optional[int] = None
        if expires_in_seconds is not None:
            expiry_seconds = models.normalize_passthrough_expires_seconds(expires_in_seconds)
        current = self._policy_for(self.user_id)
        new_amber = (
            models.normalize_amber_mode(amber_mode)
            if amber_mode is not None
            else current["amber_mode"]
        )
        new_red = (
            models.normalize_red_mode(red_mode)
            if red_mode is not None
            else current["red_mode"]
        )
        now = self._now()
        now_iso = models.iso(now)
        has_passthrough = (
            new_amber == AMBER_MODE_PASSTHROUGH or new_red == RED_MODE_PASSTHROUGH
        )
        current_expires_raw = current.get("expires_at")
        # 已过期的旧 expires_at 不再续用，避免过期通行模式被意外无限延长
        current_expires_valid = (
            current_expires_raw if not current.get("expired") else None
        )
        if not has_passthrough:
            new_expires_at: Optional[str] = None
        elif expiry_seconds is not None:
            new_expires_at = models.iso(now + timedelta(seconds=expiry_seconds))
        else:
            new_expires_at = current_expires_valid
        modes_changed = (
            new_amber != current["amber_mode"] or new_red != current["red_mode"]
        )
        expires_changed = new_expires_at != current_expires_valid
        changed = modes_changed or expires_changed
        if changed:
            with self.store.transaction():
                self.store.set_access_policy(
                    self.user_id,
                    amber_mode=new_amber,
                    red_mode=new_red,
                    expires_at=new_expires_at,
                    updated_by=self.user_id,
                    updated_at=now_iso,
                )
                self._audit(
                    "access_policy_updated",
                    "access_policy",
                    self.user_id,
                    {
                        "amber_mode_before": current["amber_mode"],
                        "amber_mode_after": new_amber,
                        "red_mode_before": current["red_mode"],
                        "red_mode_after": new_red,
                        "expires_at": new_expires_at,
                        "reason": reason_text,
                    },
                    ts=now_iso,
                )
        else:
            # 即使模式未变化，机主显式重新保存也刷新 updated_at，
            # 表示“机主在吊销后再次确认开启通行模式”，用以解除单资源吊销阻断；
            # 不重复写策略变更审计，保持既有审计语义。
            self.store.set_access_policy(
                self.user_id,
                amber_mode=new_amber,
                red_mode=new_red,
                expires_at=new_expires_at,
                updated_by=self.user_id,
                updated_at=now_iso,
            )
        result = self.get_my_access_policy()
        result["changed"] = changed
        return result

    def _read_passthrough(self, res: Dict[str, Any]) -> Dict[str, Any]:
        """通行模式下的直接读取：返回原文，但仍做 DLP 统计并记录审计。"""
        content = res["content"]
        now_iso = self._now_iso()
        findings = dlp.summary_counts(dlp.detect(content))
        manifest = {
            "resource_id": res["id"],
            "zone": res["zone"],
            "content_hash": res["content_hash"],
            "release_hash": models.sha256_text(content),
            "generated_at": now_iso,
            "passthrough": True,
            "no_forward": False,
            "dlp_findings": findings,
        }
        self._audit(
            "resource_read_passthrough",
            "resource",
            res["id"],
            {
                "zone": res["zone"],
                "content_hash": res["content_hash"],
                "mode": "passthrough",
                "dlp_findings": findings,
            },
            ts=now_iso,
        )
        return {
            "resource_id": res["id"],
            "title": res["title"],
            "zone": res["zone"],
            "zone_label": ZONE_LABELS[res["zone"]],
            "access": "passthrough",
            "content": content,
            "manifest": manifest,
        }

    def whoami(self) -> Dict[str, Any]:
        return {
            "id": self.user["id"],
            "display_name": self.user["display_name"],
            "role": self.user["role"],
            "org": self.user["org"],
            "clearance": self.user["clearance"],
            "clearance_label": ZONE_LABELS.get(self.user["clearance"], self.user["clearance"]),
        }

    # ------------------------------------------------------------ 过期处理

    def _expire_due_requests(self, now_iso: Optional[str] = None) -> int:
        now = models.parse_iso(now_iso or self._now_iso())
        expired_count = 0
        with self.store.transaction():
            pending_requests = self.store.list_requests(status=REQUEST_PENDING)
            for req in pending_requests:
                try:
                    expires_at = models.parse_iso(req["expires_at"])
                except ValidationError:
                    continue
                if expires_at > now:
                    continue
                items = self.store.get_items_for_request(req["id"])
                pending_items = [it for it in items if it["status"] == ITEM_PENDING]
                if not pending_items:
                    continue
                for item in pending_items:
                    self.store.update_item(
                        item["id"],
                        status=ITEM_EXPIRED,
                        decided_at=now_iso or self._now_iso(),
                        decision_note="请求已过期",
                    )
                self.store.update_request(
                    req["id"],
                    status=REQUEST_EXPIRED,
                    decided_at=now_iso or self._now_iso(),
                    decision_note="请求已过期",
                )
                self._audit(
                    "request_expired",
                    "approval_request",
                    req["id"],
                    {
                        "owner_id": req["owner_id"],
                        "requester_id": req["requester_id"],
                        "item_count": len(pending_items),
                    },
                    actor_id="system",
                    ts=now_iso or self._now_iso(),
                )
                expired_count += 1
        return expired_count

    # ------------------------------------------------------------ 目录 / Wiki

    def search_catalog(
        self,
        query: str = "",
        zone: Optional[str] = None,
        limit: Optional[int] = None,
        offset: Optional[int] = 0,
    ) -> Dict[str, Any]:
        query_text = models.clean_str(query, "query", max_len=200, default="")
        zone_filter = models.normalize_zone(zone) if zone is not None else None
        page_limit, page_offset = self._normalize_pagination(limit, offset)
        if zone_filter == ZONE_RED:
            raise ValidationError("红色区不进入普通目录，请通过公司审批流程处理")
        terms = [t for t in query_text.casefold().split() if t]
        resources = self.store.list_resources()
        policy_cache: Dict[str, Dict[str, Any]] = {}

        def policy_of(owner_id: str) -> Dict[str, Any]:
            if owner_id not in policy_cache:
                policy_cache[owner_id] = self._policy_for(owner_id)
            return policy_cache[owner_id]

        items: List[Dict[str, Any]] = []
        for res in resources:
            rz = res["zone"]
            if rz == ZONE_RED:
                if policy_of(res["owner_id"])["red_mode"] == RED_MODE_COMPANY:
                    continue
            elif rz not in (ZONE_GREEN, ZONE_AMBER):
                continue
            if zone_filter and rz != zone_filter:
                continue
            wiki = wiki_module.wiki_card(res) if rz in (ZONE_AMBER, ZONE_RED) else None
            haystack_parts = [res["title"], res.get("category", "")]
            if rz in (ZONE_AMBER, ZONE_RED):
                haystack_parts.append(wiki_module.wiki_text(res.get("wiki") or {}))
            haystack = " ".join(haystack_parts).casefold()
            if terms and not all(term in haystack for term in terms):
                continue
            if rz == ZONE_GREEN:
                items.append(
                    {
                        "resource_id": res["id"],
                        "title": res["title"],
                        "zone": rz,
                        "zone_label": ZONE_LABELS[rz],
                        "owner_id": res["owner_id"],
                        "category": res.get("category", ""),
                        "media_type": res.get("media_type", "text/plain"),
                        "access": "free",
                        "message": "绿色区：可直接调用 clearlink_read_resource 读取",
                    }
                )
            elif rz == ZONE_AMBER:
                amber_policy = policy_of(res["owner_id"])
                amber_mode = amber_policy["amber_mode"]
                passthrough = (
                    res["owner_id"] != self.user_id
                    and amber_mode == AMBER_MODE_PASSTHROUGH
                )
                revoked_blocks_passthrough = False
                if passthrough and self._clearance_rank() < ZONE_RANK[ZONE_AMBER]:
                    access = "approval_required"
                    message = "当前用户 clearance 低于 AMBER，无法通过通行模式直接读取黄色区资源，请联系机主"
                elif passthrough:
                    if self._passthrough_blocked_by_revocation(res, amber_policy):
                        revoked_blocks_passthrough = True
                        access = "approval_required"
                        message = (
                            "该资源原授权已被机主吊销，通行模式对本资源已失效，需重新申请机主审批"
                        )
                    else:
                        access = "passthrough"
                        message = (
                            "黄色区（通行模式）：机主已开启通行模式，可直接调用 clearlink_read_resource 读取（仍记录审计）"
                        )
                else:
                    access = "approval_required"
                    message = (
                        "黄色区：请先阅读 Wiki 摘要，选出需要的文件后通过 clearlink_request_access 一次性批量申请；机主批准后凭 grant 读取"
                        if wiki is not None
                        else "黄色区：机主尚未发布 Wiki 摘要，暂不可申请"
                    )
                amber_item: Dict[str, Any] = {
                    "resource_id": res["id"],
                    "title": res["title"],
                    "zone": rz,
                    "zone_label": ZONE_LABELS[rz],
                    "owner_id": res["owner_id"],
                    "category": res.get("category", ""),
                    "media_type": res.get("media_type", "text/plain"),
                    "access": access,
                    "policy_mode": amber_mode,
                    "wiki": wiki,
                    "wiki_published": wiki is not None,
                    "allowed_purposes": res.get("allowed_purposes"),
                    "message": message,
                }
                if revoked_blocks_passthrough:
                    amber_item["revoked_blocks_passthrough"] = True
                items.append(amber_item)
            else:  # RED：仅 manual / passthrough 模式会进入普通目录
                red_policy = policy_of(res["owner_id"])
                red_mode = red_policy["red_mode"]
                if red_mode == RED_MODE_COMPANY:
                    continue
                red_owner_self = res["owner_id"] == self.user_id and self._is_owner_role()
                # RED 目录条目不向低密级非机主展示，避免泄露标题/Wiki 元数据
                if not red_owner_self and self._clearance_rank() < ZONE_RANK[ZONE_RED]:
                    continue
                revoked_blocks_passthrough = False
                if red_mode == RED_MODE_PASSTHROUGH:
                    if self._passthrough_blocked_by_revocation(res, red_policy):
                        revoked_blocks_passthrough = True
                        access = "approval_required"
                        zone_label = "红色区（机主人工审批模式）"
                        message = (
                            "该资源原授权已被机主吊销，通行模式对本资源已失效，需重新申请机主审批"
                        )
                    else:
                        access = "passthrough"
                        zone_label = "红色区（通行模式）"
                        message = "红色区（通行模式）：机主已开放，可直接调用 clearlink_read_resource 读取（仍记录审计）"
                else:
                    access = "approval_required"
                    zone_label = "红色区（机主人工审批模式）"
                    message = "红色区（机主人工审批模式）：请通过 clearlink_request_access 一次性批量申请，机主批准后按原文发放"
                red_item: Dict[str, Any] = {
                    "resource_id": res["id"],
                    "title": res["title"],
                    "zone": rz,
                    "zone_label": zone_label,
                    "owner_id": res["owner_id"],
                    "category": res.get("category", ""),
                    "media_type": res.get("media_type", "text/plain"),
                    "access": access,
                    "policy_mode": red_mode,
                    "wiki": wiki,
                    "wiki_published": wiki is not None,
                    "allowed_purposes": res.get("allowed_purposes"),
                    "message": message,
                }
                if revoked_blocks_passthrough:
                    red_item["revoked_blocks_passthrough"] = True
                items.append(red_item)
        items.sort(key=lambda x: (ZONE_RANK.get(x["zone"], 9), x["resource_id"]))
        total = len(items)
        if page_limit is None:
            page_items = items[page_offset:]
        else:
            page_items = items[page_offset : page_offset + page_limit]
        returned = len(page_items)
        return {
            "query": query_text,
            "count": total,
            "total": total,
            "returned": returned,
            "offset": page_offset,
            "limit": page_limit,
            "has_more": page_offset + returned < total,
            "items": page_items,
        }

    def get_wiki(self, resource_id: str) -> Dict[str, Any]:
        res = self.store.get_resource(resource_id)
        if res is None:
            raise NotFoundError(f"资源不存在: {resource_id}")
        rz = res["zone"]
        base = {
            "resource_id": res["id"],
            "title": res["title"],
            "zone": rz,
            "zone_label": ZONE_LABELS[rz],
            "owner_id": res["owner_id"],
            "category": res.get("category", ""),
            "media_type": res.get("media_type", "text/plain"),
        }
        if rz == ZONE_RED:
            red_policy = self._policy_for(res["owner_id"])
            red_mode = red_policy["red_mode"]
            red_owner_self = res["owner_id"] == self.user_id and self._is_owner_role()
            if red_mode != RED_MODE_COMPANY and not red_owner_self:
                if self._clearance_rank() < ZONE_RANK[ZONE_RED]:
                    self._deny_insufficient_clearance_read(res, rz)
            if red_mode == RED_MODE_COMPANY:
                blocked_base = base
                if res["owner_id"] != self.user_id:
                    # 非机主外部访客探测已知 RED ID 时隐藏敏感标题
                    blocked_base = {**base, "title": _RED_RESTRICTED_TITLE}
                return {
                    **blocked_base,
                    "access": "company_approval_required",
                    "wiki": None,
                    "message": "红色区数据需公司系统审批，本地网关不提供 Wiki 或正文",
                }
            wiki = wiki_module.wiki_card(res)
            if wiki is not None:
                self._audit(
                    "wiki_viewed",
                    "resource",
                    res["id"],
                    {"wiki_version": wiki["wiki_version"], "requester_id": self.user_id},
                )
            if red_mode == RED_MODE_PASSTHROUGH:
                if self._passthrough_blocked_by_revocation(res, red_policy):
                    return {
                        **base,
                        "zone_label": "红色区（机主人工审批模式）",
                        "access": "approval_required",
                        "policy_mode": red_mode,
                        "revoked_blocks_passthrough": True,
                        "wiki": wiki,
                        "wiki_published": wiki is not None,
                        "allowed_purposes": res.get("allowed_purposes"),
                        "message": "该资源原授权已被机主吊销，通行模式对本资源已失效，需重新申请机主审批",
                    }
                return {
                    **base,
                    "zone_label": "红色区（通行模式）",
                    "access": "passthrough",
                    "policy_mode": red_mode,
                    "wiki": wiki,
                    "wiki_published": wiki is not None,
                    "message": "红色区（通行模式）：机主已开放，可直接调用 clearlink_read_resource 读取（仍记录审计）",
                }
            return {
                **base,
                "zone_label": "红色区（机主人工审批模式）",
                "access": "approval_required",
                "policy_mode": red_mode,
                "wiki": wiki,
                "wiki_published": wiki is not None,
                "allowed_purposes": res.get("allowed_purposes"),
                "message": "红色区（机主人工审批模式）：请通过 clearlink_request_access 一次性批量申请，机主批准后按原文发放",
            }
        if rz == ZONE_GREEN:
            return {
                **base,
                "access": "free",
                "wiki": None,
                "message": "绿色区可直接调用 clearlink_read_resource 读取",
            }
        amber_policy = self._policy_for(res["owner_id"])
        amber_mode = amber_policy["amber_mode"]
        amber_passthrough = (
            res["owner_id"] != self.user_id and amber_mode == AMBER_MODE_PASSTHROUGH
        )
        wiki = wiki_module.wiki_card(res)
        if wiki is not None:
            self._audit(
                "wiki_viewed",
                "resource",
                res["id"],
                {"wiki_version": wiki["wiki_version"], "requester_id": self.user_id},
            )
        if amber_passthrough:
            if self._clearance_rank() < ZONE_RANK[ZONE_AMBER]:
                return {
                    **base,
                    "access": "approval_required",
                    "policy_mode": amber_mode,
                    "wiki": wiki,
                    "wiki_published": wiki is not None,
                    "allowed_purposes": res.get("allowed_purposes"),
                    "message": "当前用户 clearance 低于 AMBER，无法通过通行模式直接读取黄色区资源，请联系机主",
                }
            if self._passthrough_blocked_by_revocation(res, amber_policy):
                return {
                    **base,
                    "access": "approval_required",
                    "policy_mode": amber_mode,
                    "revoked_blocks_passthrough": True,
                    "wiki": wiki,
                    "wiki_published": wiki is not None,
                    "allowed_purposes": res.get("allowed_purposes"),
                    "message": "该资源原授权已被机主吊销，通行模式对本资源已失效，需重新申请机主审批",
                }
            return {
                **base,
                "access": "passthrough",
                "policy_mode": amber_mode,
                "wiki": wiki,
                "wiki_published": wiki is not None,
                "allowed_purposes": res.get("allowed_purposes"),
                "message": "黄色区（通行模式）：机主已开启通行模式，可直接调用 clearlink_read_resource 读取（仍记录审计）",
            }
        return {
            **base,
            "access": "approval_required",
            "policy_mode": amber_mode,
            "wiki": wiki,
            "wiki_published": wiki is not None,
            "allowed_purposes": res.get("allowed_purposes"),
            "message": (
                "阅读 Wiki 后，请用 clearlink_request_access 一次性提交你需要的一组文件（批量申请）"
                if wiki is not None
                else "机主尚未发布 Wiki 摘要，暂不可申请"
            ),
        }

    def publish_wiki(self, resource_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        res = self.store.get_resource(resource_id)
        if res is None:
            raise NotFoundError(f"资源不存在: {resource_id}")
        if res["owner_id"] != self.user_id or not self._is_owner_role():
            raise PermissionDeniedError("只有资源机主（owner/admin）可以发布/更新 Wiki 摘要")
        if res["zone"] != ZONE_AMBER:
            raise ValidationError("只有黄色区（AMBER）资源需要且允许发布 Wiki 摘要")
        normalized = wiki_module.normalize_wiki_payload(payload)
        wiki_module.ensure_wiki_safe(normalized)
        now_iso = self._now_iso()
        new_version = int(res.get("wiki_version") or 0) + 1
        finalized = wiki_module.finalize_wiki(
            normalized, new_version, self.user_id, now_iso
        )
        with self.store.transaction():
            updated = self.store.update_resource_wiki(resource_id, finalized, new_version, now_iso)
            self._audit(
                "wiki_published",
                "resource",
                resource_id,
                {
                    "wiki_version": new_version,
                    "topics": len(finalized["topics"]),
                    "highlights": len(finalized["highlights"]),
                    "text_length": len(wiki_module.wiki_text(finalized)),
                },
            )
        return {
            "resource_id": resource_id,
            "wiki_version": new_version,
            "wiki": wiki_module.wiki_card(updated),
        }

    # ------------------------------------------------------------ 直接读取

    def _owner_self_read(self, res: Dict[str, Any]) -> Dict[str, Any]:
        content = res["content"]
        self._audit(
            "resource_read_owner",
            "resource",
            res["id"],
            {"zone": res["zone"], "content_hash": res["content_hash"]},
        )
        return {
            "resource_id": res["id"],
            "title": res["title"],
            "zone": res["zone"],
            "zone_label": ZONE_LABELS[res["zone"]],
            "content": content,
            "manifest": {
                "resource_id": res["id"],
                "zone": res["zone"],
                "content_hash": res["content_hash"],
                "release_hash": models.sha256_text(content),
                "generated_at": self._now_iso(),
                "owner_self_read": True,
            },
        }

    def read_resource(self, resource_id: str) -> Dict[str, Any]:
        res = self.store.get_resource(resource_id)
        if res is None:
            raise NotFoundError(f"资源不存在: {resource_id}")
        rz = res["zone"]
        if rz == ZONE_GREEN:
            if self._clearance_rank() < ZONE_RANK[ZONE_GREEN]:
                raise InsufficientClearanceError("当前用户 clearance 不足")
            content = res["content"]
            manifest = {
                "resource_id": res["id"],
                "zone": rz,
                "content_hash": res["content_hash"],
                "release_hash": models.sha256_text(content),
                "generated_at": self._now_iso(),
                "no_forward": False,
            }
            self._audit(
                "resource_read",
                "resource",
                res["id"],
                {"zone": rz, "content_hash": res["content_hash"]},
            )
            return {
                "resource_id": res["id"],
                "title": res["title"],
                "zone": rz,
                "zone_label": ZONE_LABELS[rz],
                "content": content,
                "manifest": manifest,
            }
        owner_policy = self._policy_for(res["owner_id"])
        if rz == ZONE_AMBER:
            if res["owner_id"] == self.user_id and self._is_owner_role():
                return self._owner_self_read(res)
            if self._clearance_rank() < ZONE_RANK[ZONE_AMBER]:
                self._deny_insufficient_clearance_read(res, rz)
            if owner_policy["amber_mode"] == AMBER_MODE_PASSTHROUGH:
                if self._passthrough_blocked_by_revocation(res, owner_policy):
                    self._audit(
                        "resource_read_denied",
                        "resource",
                        res["id"],
                        {
                            "zone": rz,
                            "reason": "revoked_blocks_passthrough",
                            "requester_id": self.user_id,
                        },
                    )
                    raise ApprovalRequiredError(
                        "该资源的授权已被机主手动吊销，即使当前处于通行模式也禁止直接读取；请重新提交审批申请或联系机主重新授权",
                        details={
                            "resource_id": res["id"],
                            "zone": rz,
                            "revoked_blocks_passthrough": True,
                        },
                    )
                return self._read_passthrough(res)
            self._audit(
                "resource_read_denied",
                "resource",
                res["id"],
                {"zone": rz, "reason": "approval_required", "requester_id": self.user_id},
            )
            raise ApprovalRequiredError(
                f"资源 '{res['title']}' 位于黄色区（AMBER），需机主审批：请先阅读 Wiki 摘要，再用 clearlink_request_access 批量申请",
                details={
                    "resource_id": res["id"],
                    "zone": rz,
                    "wiki_version": res.get("wiki_version", 0),
                    "wiki_published": wiki_module.is_published(res),
                },
            )
        # RED：按机主设置的红色区策略处理
        red_mode = owner_policy["red_mode"]
        owner_self = res["owner_id"] == self.user_id and self._is_owner_role()
        if red_mode == RED_MODE_PASSTHROUGH:
            if not owner_self and self._clearance_rank() < ZONE_RANK[ZONE_RED]:
                self._deny_insufficient_clearance_read(res, rz)
            if self._passthrough_blocked_by_revocation(res, owner_policy):
                self._audit(
                    "resource_read_denied",
                    "resource",
                    res["id"],
                    {
                        "zone": rz,
                        "reason": "revoked_blocks_passthrough",
                        "requester_id": self.user_id,
                    },
                )
                raise ApprovalRequiredError(
                    "该资源的授权已被机主手动吊销，即使当前处于通行模式也禁止直接读取；请重新提交审批申请或联系机主重新授权",
                    details={
                        "resource_id": res["id"],
                        "zone": rz,
                        "revoked_blocks_passthrough": True,
                    },
                )
            return self._read_passthrough(res)
        if red_mode == RED_MODE_MANUAL:
            if owner_self:
                return self._owner_self_read(res)
            if self._clearance_rank() < ZONE_RANK[ZONE_RED]:
                self._deny_insufficient_clearance_read(res, rz)
            self._audit(
                "resource_read_denied",
                "resource",
                res["id"],
                {
                    "zone": rz,
                    "reason": "approval_required",
                    "policy_mode": RED_MODE_MANUAL,
                    "requester_id": self.user_id,
                },
            )
            raise ApprovalRequiredError(
                f"资源 '{res['id']}' 位于红色区（机主人工审批模式），需机主审批：请通过 clearlink_request_access 批量申请",
                details={
                    "resource_id": res["id"],
                    "zone": rz,
                    "policy_mode": RED_MODE_MANUAL,
                    "wiki_version": res.get("wiki_version", 0),
                    "wiki_published": wiki_module.is_published(res),
                },
            )
        self._audit(
            "company_approval_required",
            "resource",
            res["id"],
            {"zone": rz, "requester_id": self.user_id},
        )
        raise CompanyApprovalRequiredError(
            f"资源 '{res['id']}' 位于红色区（RED），必须走公司系统审批，本地网关不释放",
            details={"resource_id": res["id"], "zone": rz, "company_approval_required": True},
        )

    def draft_wiki(self, resource_id: str) -> Dict[str, Any]:
        """机主为黄色区资源生成确定性、已脱敏的 Wiki 草稿（不发布，需审阅后 publish_wiki）。"""
        res = self.store.get_resource(resource_id)
        if res is None:
            raise NotFoundError(f"资源不存在: {resource_id}")
        if res["zone"] != ZONE_AMBER:
            raise ValidationError("只有黄色区（AMBER）资源可以生成 Wiki 草稿")
        if res["owner_id"] != self.user_id or not self._is_owner_role():
            raise PermissionDeniedError("只有资源机主可以生成 Wiki 草稿")
        from . import wiki_draft  # 延迟导入，避免循环依赖

        draft = wiki_draft.draft_wiki(res)
        self._audit(
            "wiki_drafted",
            "resource",
            resource_id,
            {
                "topics": len(draft.get("topics", [])),
                "highlights": len(draft.get("highlights", [])),
                "abstract_length": len(draft.get("abstract", "")),
                "wiki_version_before": int(res.get("wiki_version") or 0),
            },
        )
        return {
            "resource_id": resource_id,
            "title": res["title"],
            "draft": draft,
            "published": False,
            "note": "请机主审阅草稿；确认后调用 clearlink_publish_wiki 发布（发布会再次经过 DLP 敏感值校验）",
        }

    # ------------------------------------------------------------ 机主治理与审批预检

    @staticmethod
    def _high_risk_from_counts(counts: Dict[str, int]) -> bool:
        # api_key / private_key / id_card / bank_card 任一命中即视为高风险
        return any(
            int(counts.get(kind, 0)) > 0
            for kind in ("api_key", "private_key", "id_card", "bank_card")
        )

    def _require_owned_resource(self, resource_id: str) -> Dict[str, Any]:
        if not isinstance(resource_id, str) or not resource_id.strip():
            raise ValidationError("resource_id 不能为空")
        res = self.store.get_resource(resource_id.strip())
        if res is None:
            raise NotFoundError(f"资源不存在: {resource_id}")
        if res["owner_id"] != self.user_id or not self._is_owner_role():
            raise PermissionDeniedError("只有资源机主（owner/admin）本人可以执行该治理操作")
        return res

    def get_resource_dlp_summary(self, resource_id: str) -> Dict[str, Any]:
        """机主预检：返回资源正文的 DLP 命中类型计数，绝不包含原始敏感值。"""
        res = self._require_owned_resource(resource_id)
        findings = dlp.detect(res.get("content") or "")
        counts = dlp.summary_counts(findings)
        return {
            "resource_id": res["id"],
            "zone": res["zone"],
            "total_hits": sum(int(v) for v in counts.values()),
            "counts": counts,
            "hit_types": sorted(counts.keys()),
            "high_risk": self._high_risk_from_counts(counts),
        }

    def get_resource_preview_for_owner(
        self, resource_id: str, max_chars: int = 8000
    ) -> Dict[str, Any]:
        """机主审批抽屉预览：返回截断正文与脱敏高亮位置，仅写元数据审计。"""
        if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars <= 0:
            raise ValidationError("max_chars 必须是正整数")
        res = self._require_owned_resource(resource_id)
        content = res.get("content") or ""
        if not isinstance(content, str):
            content = ""
        total_chars = len(content)
        preview = content[:max_chars]
        truncated = total_chars > len(preview)
        findings = dlp.detect(content)
        counts = dlp.summary_counts(findings)
        high_risk = self._high_risk_from_counts(counts)
        highlights: List[Dict[str, Any]] = []
        preview_len = len(preview)
        for finding in findings:
            if finding.start >= preview_len:
                continue
            clipped_end = min(finding.end, preview_len)
            if clipped_end <= finding.start:
                continue
            highlights.append(
                {
                    "type": finding.type,
                    "start": finding.start,
                    "end": clipped_end,
                }
            )
        self._audit(
            "owner_preview_viewed",
            "resource",
            res["id"],
            {
                "zone": res["zone"],
                "total_chars": total_chars,
                "returned_chars": preview_len,
                "truncated": truncated,
                "dlp_counts": counts,
                "high_risk": high_risk,
                "highlight_count": len(highlights),
            },
        )
        return {
            "resource_id": res["id"],
            "title": res.get("title", ""),
            "zone": res["zone"],
            "content": preview,
            "truncated": truncated,
            "total_chars": total_chars,
            "returned_chars": preview_len,
            "dlp_counts": counts,
            "high_risk": high_risk,
            "highlights": highlights,
        }

    def update_resource_zone(
        self, resource_id: str, new_zone: str, reason: str = ""
    ) -> Dict[str, Any]:
        """机主调整资源分区；事务内同步撤销该资源旧分区的活跃授权并写审计。"""
        res = self._require_owned_resource(resource_id)
        target_zone = models.normalize_zone(new_zone)
        reason_text = models.clean_str(reason, "reason", max_len=300, default="")
        now_iso = self._now_iso()
        revoked_ids: List[str] = []
        with self.store.transaction():
            current = self.store.get_resource(res["id"])
            if current is None:
                raise NotFoundError(f"资源不存在: {resource_id}")
            if current["owner_id"] != self.user_id or not self._is_owner_role():
                raise PermissionDeniedError("只有资源机主（owner/admin）本人可以调整资源分区")
            old_zone = current["zone"]
            changed = old_zone != target_zone
            if changed:
                updated = self.store.update_resource_zone(
                    resource_id, target_zone, updated_at=now_iso
                )
                active_grants = self.store.list_grants(
                    owner_id=self.user_id, status=models.GRANT_ACTIVE
                )
                for grant in active_grants:
                    if grant.get("resource_id") != resource_id:
                        continue
                    self.store.update_grant(
                        grant["id"],
                        status=models.GRANT_REVOKED,
                        revoked_at=now_iso,
                        revoked_by=self.user_id,
                        revoke_reason="resource_zone_changed",
                    )
                    revoked_ids.append(grant["id"])
                    self._audit(
                        "grant_revoked",
                        "grant",
                        grant["id"],
                        {
                            "resource_id": resource_id,
                            "recipient_id": grant.get("recipient_id"),
                            "reason": "resource_zone_changed",
                            "old_zone": old_zone,
                            "new_zone": target_zone,
                        },
                        ts=now_iso,
                    )
                self._audit(
                    "resource_zone_updated",
                    "resource",
                    resource_id,
                    {
                        "old_zone": old_zone,
                        "new_zone": target_zone,
                        "reason": reason_text,
                        "revoked_count": len(revoked_ids),
                        "revoked_grant_ids": revoked_ids,
                    },
                    ts=now_iso,
                )
            else:
                updated = current
        summary = {
            "resource_id": updated["id"],
            "title": updated.get("title", ""),
            "zone": updated["zone"],
            "zone_label": ZONE_LABELS.get(updated["zone"], updated["zone"]),
            "owner_id": updated.get("owner_id"),
            "content_hash": updated.get("content_hash"),
            "wiki_version": int(updated.get("wiki_version") or 0),
            "updated_at": updated.get("updated_at"),
            "old_zone": old_zone,
            "changed": changed,
            "revoked_count": len(revoked_ids),
            "revoked_grant_ids": revoked_ids,
            "reason": reason_text,
        }
        return summary

    # ------------------------------------------------------------ 批量申请

    def request_access(
        self,
        purpose: str,
        items: List[Dict[str, Any]],
        question: str = "",
        agent: str = "",
    ) -> Dict[str, Any]:
        purpose_text = models.clean_str(purpose, "purpose", required=True, min_len=3, max_len=200)
        question_text = models.clean_str(question, "question", max_len=1000, default="")
        agent_text = models.clean_str(agent, "agent", max_len=120, default="") or f"agent:{self.user_id}"
        if not isinstance(items, list) or not items:
            raise ValidationError("items 必须是非空数组")
        if len(items) > 20:
            raise ValidationError("单次批量申请最多 20 个资源")
        normalized_items: List[Dict[str, Any]] = []
        seen_ids = set()
        for idx, raw in enumerate(items):
            if not isinstance(raw, dict):
                raise ValidationError(f"items[{idx}] 必须是对象")
            resource_id = models.clean_str(raw.get("resource_id"), f"items[{idx}].resource_id", required=True, max_len=100)
            if resource_id in seen_ids:
                raise ValidationError(f"资源重复申请: {resource_id}")
            seen_ids.add(resource_id)
            requested_mode = models.normalize_mode(raw.get("requested_mode"), f"items[{idx}].requested_mode")
            reason = models.clean_str(raw.get("reason"), f"items[{idx}].reason", max_len=300, default="")
            normalized_items.append(
                {
                    "resource_id": resource_id,
                    "requested_mode": requested_mode,
                    "reason": reason,
                }
            )

        resources: Dict[str, Dict[str, Any]] = {}
        for item in normalized_items:
            res = self.store.get_resource(item["resource_id"])
            if res is None:
                raise NotFoundError(f"资源不存在: {item['resource_id']}")
            resources[item["resource_id"]] = res

        now = self._now()
        now_iso = models.iso(now)
        expires_iso = models.iso(now + timedelta(seconds=self.request_ttl_seconds))
        requester_clearance = self._clearance_rank()

        non_approval: List[Dict[str, Any]] = []
        grouped: Dict[str, List[Dict[str, Any]]] = {}
        policy_cache: Dict[str, Dict[str, Any]] = {}

        def policy_of(owner_id: str) -> Dict[str, Any]:
            if owner_id not in policy_cache:
                policy_cache[owner_id] = self._policy_for(owner_id)
            return policy_cache[owner_id]

        for item in normalized_items:
            res = resources[item["resource_id"]]
            rz = res["zone"]
            base_non = {
                "resource_id": res["id"],
                "resource_title": res["title"],
                "zone": rz,
                "zone_label": ZONE_LABELS[rz],
                "requested_mode": item["requested_mode"],
            }
            if rz == ZONE_GREEN:
                non_approval.append(
                    {
                        **base_non,
                        "status": ITEM_FREE,
                        "message": "绿色区可直接调用 clearlink_read_resource 读取，无需审批",
                    }
                )
                continue
            if rz == ZONE_RED:
                red_mode = policy_of(res["owner_id"])["red_mode"]
                if red_mode == RED_MODE_COMPANY:
                    blocked_non = base_non
                    if not (res["owner_id"] == self.user_id and self._is_owner_role()):
                        # 非机主外部访客申请 RED 资源时不回显敏感标题
                        blocked_non = {**base_non, "resource_title": _RED_RESTRICTED_TITLE}
                    non_approval.append(
                        {
                            **blocked_non,
                            "status": ITEM_BLOCKED_RED,
                            "company_approval_required": True,
                            "message": "红色区必须走公司审批系统，本地网关不创建审批单、不释放内容",
                        }
                    )
                    self._audit(
                        "company_approval_required",
                        "resource",
                        res["id"],
                        {"zone": rz, "requested_mode": item["requested_mode"], "requester_id": self.user_id},
                    )
                    continue
                red_owner_self = res["owner_id"] == self.user_id and self._is_owner_role()
                if not red_owner_self and requester_clearance < ZONE_RANK[ZONE_RED]:
                    blocked_non = (
                        base_non
                        if res["owner_id"] == self.user_id and self._is_owner_role()
                        else {**base_non, "resource_title": _RED_RESTRICTED_TITLE}
                    )
                    non_approval.append(
                        {
                            **blocked_non,
                            "status": ITEM_BLOCKED_CLEARANCE,
                            "message": "当前用户 clearance 低于 RED，无法申请红色区资源",
                        }
                    )
                    self._audit(
                        "request_item_blocked",
                        "resource",
                        res["id"],
                        {"reason": "insufficient_clearance", "requested_mode": item["requested_mode"]},
                    )
                    continue
                if red_mode == RED_MODE_PASSTHROUGH:
                    red_policy = policy_of(res["owner_id"])
                    if not self._passthrough_blocked_by_revocation(res, red_policy):
                        non_approval.append(
                            {
                                **base_non,
                                "zone_label": "红色区（通行模式）",
                                "status": ITEM_PASSTHROUGH,
                                "message": "红色区（通行模式）：机主已开放，可直接调用 clearlink_read_resource 读取，无需审批",
                            }
                        )
                        continue
                    # 通行模式对该资源已被手动吊销阻断：不按通行跳过，进入机主人工审批队列显式重审
                # RED 机主人工审批模式（类似黄色区）
                base_non["zone_label"] = "红色区（机主人工审批模式）"
                if res["owner_id"] == self.user_id and self._is_owner_role():
                    non_approval.append(
                        {
                            **base_non,
                            "status": ITEM_OWNER_FREE,
                            "message": "这是你自己的资源，可直接调用 clearlink_read_resource 读取",
                        }
                    )
                    continue
                allowed_purposes = res.get("allowed_purposes") or []
                if allowed_purposes and purpose_text not in allowed_purposes:
                    non_approval.append(
                        {
                            **base_non,
                            "status": ITEM_DENIED_PURPOSE,
                            "allowed_purposes": list(allowed_purposes),
                            "hint": "请从 allowed_purposes 列表中原样选择用途重新申请",
                            "message": "申请用途不在该资源允许的 purpose 列表内",
                        }
                    )
                    self._audit(
                        "request_item_blocked",
                        "resource",
                        res["id"],
                        {"reason": "purpose_not_allowed", "requested_mode": item["requested_mode"]},
                    )
                    continue
                grouped.setdefault(res["owner_id"], []).append({"item": item, "resource": res})
                continue
            # AMBER
            if res["owner_id"] == self.user_id and self._is_owner_role():
                non_approval.append(
                    {
                        **base_non,
                        "status": ITEM_OWNER_FREE,
                        "message": "这是你自己的资源，可直接调用 clearlink_read_resource 读取",
                    }
                )
                continue
            if requester_clearance < ZONE_RANK[ZONE_AMBER]:
                non_approval.append(
                    {
                        **base_non,
                        "status": ITEM_BLOCKED_CLEARANCE,
                        "message": "当前用户 clearance 低于黄色区要求，无法申请",
                    }
                )
                self._audit(
                    "request_item_blocked",
                    "resource",
                    res["id"],
                    {"reason": "insufficient_clearance", "requested_mode": item["requested_mode"]},
                )
                continue
            amber_policy = policy_of(res["owner_id"])
            if amber_policy["amber_mode"] == AMBER_MODE_PASSTHROUGH:
                if not self._passthrough_blocked_by_revocation(res, amber_policy):
                    non_approval.append(
                        {
                            **base_non,
                            "status": ITEM_PASSTHROUGH,
                            "message": "黄色区（通行模式）：机主已开放，可直接调用 clearlink_read_resource 读取，无需审批",
                        }
                    )
                    continue
                # 通行模式对该资源已被手动吊销阻断：不跳过，继续走正常审批校验并创建 PENDING 批次
            allowed_purposes = res.get("allowed_purposes") or []
            if allowed_purposes and purpose_text not in allowed_purposes:
                non_approval.append(
                    {
                        **base_non,
                        "status": ITEM_DENIED_PURPOSE,
                        "allowed_purposes": list(allowed_purposes),
                        "hint": "请从 allowed_purposes 列表中原样选择用途重新申请",
                        "message": "申请用途不在该资源允许的 purpose 列表内",
                    }
                )
                self._audit(
                    "request_item_blocked",
                    "resource",
                    res["id"],
                    {"reason": "purpose_not_allowed", "requested_mode": item["requested_mode"]},
                )
                continue
            if not wiki_module.is_published(res):
                non_approval.append(
                    {
                        **base_non,
                        "status": ITEM_BLOCKED_WIKI_MISSING,
                        "message": "黄色区资源尚未发布 Wiki 摘要，机主需先发布 Wiki 后才能接收申请",
                    }
                )
                continue
            grouped.setdefault(res["owner_id"], []).append({"item": item, "resource": res})

        created_requests: List[Dict[str, Any]] = []
        pending_notifications: List[Dict[str, Any]] = []
        with self.store.transaction():
            for owner_id, group in grouped.items():
                request_id = models.new_id("req")
                request_record = {
                    "id": request_id,
                    "requester_id": self.user_id,
                    "requester_agent": agent_text,
                    "owner_id": owner_id,
                    "purpose": purpose_text,
                    "question": question_text,
                    "status": REQUEST_PENDING,
                    "created_at": now_iso,
                    "expires_at": expires_iso,
                    "decided_at": None,
                    "decision_note": "",
                }
                item_records: List[Dict[str, Any]] = []
                for entry in group:
                    res = entry["resource"]
                    req_item = entry["item"]
                    item_records.append(
                        {
                            "id": models.new_id("itm"),
                            "request_id": request_id,
                            "resource_id": res["id"],
                            "resource_title": res["title"],
                            "content_hash": res["content_hash"],
                            "wiki_version": int(res.get("wiki_version") or 0),
                            "requested_mode": req_item["requested_mode"],
                            "approved_mode": None,
                            "reason": req_item["reason"],
                            "status": ITEM_PENDING,
                        }
                    )
                self.store.create_request(request_record, item_records)
                self._audit(
                    "access_requested",
                    "approval_request",
                    request_id,
                    {
                        "owner_id": owner_id,
                        "requester_id": self.user_id,
                        "purpose": purpose_text,
                        "item_count": len(item_records),
                        "items": [
                            {
                                "item_id": it["id"],
                                "resource_id": it["resource_id"],
                                "requested_mode": it["requested_mode"],
                            }
                            for it in item_records
                        ],
                    },
                    ts=now_iso,
                )
                full = self.store.get_request(request_id)
                items_now = self.store.get_items_for_request(request_id)
                detail = self._request_detail(full, items_now)  # type: ignore[arg-type]
                created_requests.append(detail)

                # 为机主写入持久化通知，并在事务提交后进行非阻塞外部触达
                notification = notify_module.build_request_notification(detail)
                notification_record = {
                    "id": models.new_id("ntf"),
                    "recipient_id": notification["recipient_id"],
                    "request_id": notification["request_id"],
                    "kind": notification["kind"],
                    "title": notification["title"],
                    "summary": notification["summary"],
                    "is_read": 0,
                    "created_at": now_iso,
                    "read_at": None,
                }
                stored_notification = self.store.create_notification(notification_record)
                if stored_notification.get("recipient_id"):
                    pending_notifications.append(stored_notification)

            if not created_requests:
                self._audit(
                    "access_request_no_approval",
                    "approval_request",
                    "none",
                    {
                        "requester_id": self.user_id,
                        "purpose": purpose_text,
                        "item_count": len(normalized_items),
                        "outcomes": sorted({str(x.get("status")) for x in non_approval}),
                    },
                    ts=now_iso,
                )

        # 事务提交后再触达（失败静默吞掉，绝不影响申请结果）
        for notification in pending_notifications:
            try:
                notify_module.dispatch_notification(notification)
            except Exception:
                pass

        return {
            "requester_id": self.user_id,
            "purpose": purpose_text,
            "question": question_text,
            "requests": created_requests,
            "non_approval_items": non_approval,
            "message": (
                "已创建 %d 个批量审批请求，等待机主一次性审批" % len(created_requests)
                if created_requests
                else "没有可进入机主审批的黄色区条目，请查看 non_approval_items"
            ),
        }

    # ------------------------------------------------------------ 查询与审批

    def _request_detail(
        self, req: Dict[str, Any], items: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, Any]:
        items = items if items is not None else self.store.get_items_for_request(req["id"])
        out_items: List[Dict[str, Any]] = []
        for item in items:
            res = self.store.get_resource(item["resource_id"])
            zone = res["zone"] if res else None
            entry: Dict[str, Any] = {
                "item_id": item["id"],
                "request_id": item["request_id"],
                "resource_id": item["resource_id"],
                "resource_title": item["resource_title"],
                "zone": zone,
                "zone_label": ZONE_LABELS.get(zone or "", ""),
                "content_hash": item["content_hash"],
                "wiki_version": item["wiki_version"],
                "requested_mode": item["requested_mode"],
                "requested_mode_label": _mode_labels().get(item["requested_mode"], item["requested_mode"]),
                "approved_mode": item.get("approved_mode"),
                "effective_mode": item.get("approved_mode"),
                "approved_mode_label": _mode_labels().get(item.get("approved_mode") or "", None),
                "reason": item.get("reason", ""),
                "status": item["status"],
                "decided_by": item.get("decided_by"),
                "decided_at": item.get("decided_at"),
                "decision_note": item.get("decision_note", ""),
                "grant_id": item.get("grant_id"),
            }
            if res is not None:
                entry["resource_current_hash"] = res["content_hash"]
                entry["hash_matches_snapshot"] = res["content_hash"] == item["content_hash"]
                if zone == ZONE_AMBER:
                    entry["wiki"] = wiki_module.wiki_card(res)
            if item.get("grant_id"):
                grant = self.store.get_grant(item["grant_id"])
                if grant is not None:
                    unlimited = int(grant["uses_left"]) < 0
                    entry["mode"] = grant["mode"]
                    entry["effective_mode"] = grant["mode"]
                    entry["grant_status"] = grant["status"]
                    entry["grant_expires_at"] = grant["expires_at"]
                    entry["grant_uses_left"] = grant["uses_left"]
                    entry["grant_unlimited"] = unlimited
                    entry["unlimited"] = unlimited
                    entry["one_time"] = not unlimited
                    entry["pin_content_hash"] = bool(int(grant.get("pin_content_hash") or 0))
            out_items.append(entry)
        return {
            "request_id": req["id"],
            "requester_id": req["requester_id"],
            "requester_agent": req.get("requester_agent", ""),
            "owner_id": req["owner_id"],
            "purpose": req["purpose"],
            "question": req.get("question", ""),
            "status": req["status"],
            "created_at": req["created_at"],
            "expires_at": req["expires_at"],
            "decided_at": req.get("decided_at"),
            "decision_note": req.get("decision_note", ""),
            "items": out_items,
        }

    def check_request(self, request_id: str) -> Dict[str, Any]:
        self._expire_due_requests()
        req = self.store.get_request(request_id)
        if req is None:
            raise NotFoundError(f"审批请求不存在: {request_id}")
        if self.user_id not in (req["requester_id"], req["owner_id"]):
            raise PermissionDeniedError("只有请求方或机主可以查看该审批请求")
        detail = self._request_detail(req)
        detail["viewer"] = self.user_id
        return detail

    def list_approvals(
        self,
        status: str = "PENDING",
        limit: Optional[int] = None,
        offset: Optional[int] = 0,
    ) -> Dict[str, Any]:
        if not self._is_owner_role():
            raise PermissionDeniedError("只有机主（owner/admin）可以查看待审批列表")
        if not isinstance(status, str):
            raise ValidationError("status 必须是字符串")
        status_norm = (status or "PENDING").strip().upper()
        if status_norm not in {"PENDING", "ALL", REQUEST_APPROVED, REQUEST_PARTIAL, REQUEST_DENIED, REQUEST_EXPIRED}:
            raise ValidationError("status 仅支持 PENDING / ALL / APPROVED / PARTIAL / DENIED / EXPIRED")
        page_limit, page_offset = self._normalize_pagination(limit, offset)
        self._expire_due_requests()
        owner_filter = self.user_id
        filter_status = None if status_norm == "ALL" else status_norm
        requests = self.store.list_requests(owner_id=owner_filter, status=filter_status)
        details = [self._request_detail(req) for req in requests]
        details.sort(key=lambda r: (r["created_at"], r["request_id"]), reverse=True)
        total = len(details)
        pending_total = sum(1 for r in details if r["status"] == REQUEST_PENDING)
        if page_limit is None:
            page_details = details[page_offset:]
        else:
            page_details = details[page_offset : page_offset + page_limit]
        returned = len(page_details)
        return {
            "viewer": self.user_id,
            "filter": status_norm,
            "count": total,
            "total": total,
            "returned": returned,
            "offset": page_offset,
            "limit": page_limit,
            "has_more": page_offset + returned < total,
            "requests": page_details,
            "pending_requests": pending_total,
        }

    def decide_batch(
        self,
        request_id: str,
        decisions: List[Dict[str, Any]],
        note: str = "",
        grant_ttl_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        note_text = models.clean_str(note, "note", max_len=500, default="")
        batch_ttl: Optional[int] = None
        if grant_ttl_seconds is not None:
            batch_ttl = models.normalize_grant_ttl_seconds(grant_ttl_seconds)
        now = self._now()
        now_iso = models.iso(now)
        self._expire_due_requests(now_iso)

        with self.store.transaction():
            req = self.store.get_request(request_id)
            if req is None:
                raise NotFoundError(f"审批请求不存在: {request_id}")
            if req["owner_id"] != self.user_id or not self._is_owner_role():
                raise PermissionDeniedError("只有该请求对应的资源机主可以审批")
            if req["requester_id"] == self.user_id:
                raise PermissionDeniedError("不能审批自己发起的申请")
            if req["status"] == REQUEST_EXPIRED:
                raise InvalidStateError("审批请求已过期，需请求方重新提交")
            if req["status"] != REQUEST_PENDING:
                raise InvalidStateError(f"审批请求不处于待审批状态: {req['status']}")
            try:
                if models.parse_iso(req["expires_at"]) <= now:
                    # 理论上 _expire_due_requests 已处理；双保险
                    raise InvalidStateError("审批请求已过期，需请求方重新提交")
            except ValidationError:
                raise InvalidStateError("审批请求有效期非法")

            items = self.store.get_items_for_request(request_id)
            pending = [it for it in items if it["status"] == ITEM_PENDING]
            if not pending:
                raise InvalidStateError("该请求没有待审批条目")
            if not isinstance(decisions, list) or not decisions:
                raise ValidationError("decisions 必须是非空数组")
            if len(decisions) > 20:
                raise ValidationError("decisions 数量超出限制")
            pending_by_id = {it["id"]: it for it in pending}
            seen: set = set()
            parsed: Dict[str, Dict[str, Any]] = {}
            for idx, raw in enumerate(decisions):
                if not isinstance(raw, dict):
                    raise ValidationError(f"decisions[{idx}] 必须是对象")
                item_id = models.clean_str(raw.get("item_id"), f"decisions[{idx}].item_id", required=True, max_len=100)
                if item_id not in pending_by_id:
                    raise ValidationError(f"decisions[{idx}].item_id 不是该请求的待审批条目: {item_id}")
                if item_id in seen:
                    raise ValidationError(f"重复的 item_id: {item_id}")
                seen.add(item_id)
                decision = str(raw.get("decision", "")).strip().lower()
                if decision not in (models.DECISION_APPROVE, models.DECISION_DENY):
                    raise ValidationError(f"decisions[{idx}].decision 必须为 approve 或 deny")
                item_note = models.clean_str(raw.get("note"), f"decisions[{idx}].note", max_len=300, default="")
                approved_mode = None
                effective_ttl: Optional[int] = None
                one_time = False
                pin_content_hash = False
                for flag_key in ("one_time", "pin_content_hash"):
                    flag_value = raw.get(flag_key, False)
                    if flag_value is None:
                        flag_value = False
                    if not isinstance(flag_value, bool):
                        raise ValidationError(f"decisions[{idx}].{flag_key} 必须是布尔值")
                    if flag_key == "one_time":
                        one_time = flag_value
                    else:
                        pin_content_hash = flag_value
                if decision == models.DECISION_APPROVE:
                    raw_mode = raw.get("approved_mode")
                    # 未传或空字符串默认按原文（original）发放，保持低摩擦默认向后兼容；
                    # 显式传入合法枚举时按机主选择的形态签发授权。
                    if raw_mode is None or (isinstance(raw_mode, str) and not raw_mode.strip()):
                        approved_mode = models.MODE_ORIGINAL
                    else:
                        approved_mode = models.normalize_mode(
                            raw_mode, f"decisions[{idx}].approved_mode"
                        )
                    raw_item_ttl = raw.get("grant_ttl_seconds")
                    if raw_item_ttl is not None:
                        effective_ttl = models.normalize_grant_ttl_seconds(
                            raw_item_ttl, f"decisions[{idx}].grant_ttl_seconds"
                        )
                    elif batch_ttl is not None:
                        effective_ttl = batch_ttl
                    else:
                        effective_ttl = int(self.grant_ttl_seconds)
                parsed[item_id] = {
                    "decision": decision,
                    "approved_mode": approved_mode,
                    "grant_ttl_seconds": effective_ttl,
                    "one_time": one_time,
                    "pin_content_hash": pin_content_hash,
                    "note": item_note,
                }
            if seen != set(pending_by_id):
                missing = sorted(set(pending_by_id) - seen)
                raise ValidationError("必须对批次内所有待审批条目给出决定，缺少: " + ", ".join(missing))

            issued_grants: List[Dict[str, Any]] = []
            decision_audit: List[Dict[str, Any]] = []
            requester = self.store.get_user(req["requester_id"])
            requester_clearance = ZONE_RANK.get(
                (requester or {}).get("clearance", ""), 0
            )
            requester_low_clearance = requester_clearance < ZONE_RANK[ZONE_AMBER]
            requester_red_clearance_low = requester_clearance < ZONE_RANK[ZONE_RED]
            for item in pending:
                item_id = item["id"]
                choice = parsed[item_id]
                item_note = choice["note"]
                res = self.store.get_resource(item["resource_id"])
                if choice["decision"] == models.DECISION_APPROVE:
                    owner_mismatch = (
                        res is not None
                        and (res["owner_id"] != req["owner_id"] or res["owner_id"] != self.user_id)
                    )
                    red_policy_mode: Optional[str] = None
                    red_policy: Optional[Dict[str, Any]] = None
                    if res is not None and res["zone"] == ZONE_RED:
                        red_policy = self._policy_for(res["owner_id"])
                        red_policy_mode = red_policy["red_mode"]
                    red_manual_ok = (
                        res is not None
                        and res["zone"] == ZONE_RED
                        and red_policy_mode == RED_MODE_MANUAL
                    )
                    # 红色区通行模式下若该请求方原授权已被机主手动吊销，则允许进入机主显式重审
                    red_passthrough_reapproval_ok = (
                        res is not None
                        and res["zone"] == ZONE_RED
                        and red_policy_mode == RED_MODE_PASSTHROUGH
                        and red_policy is not None
                        and self._passthrough_blocked_by_revocation_for(
                            req["requester_id"], res, red_policy
                        )
                    )
                    zone_ok = res is not None and (
                        res["zone"] == ZONE_AMBER
                        or red_manual_ok
                        or red_passthrough_reapproval_ok
                    )
                    red_clearance_blocked = (
                        res is not None
                        and res["zone"] == ZONE_RED
                        and red_policy_mode in (RED_MODE_MANUAL, RED_MODE_PASSTHROUGH)
                        and req["requester_id"] != res["owner_id"]
                        and requester_red_clearance_low
                    )
                    if (
                        requester_low_clearance
                        or red_clearance_blocked
                        or owner_mismatch
                        or res is None
                        or not zone_ok
                        or res["content_hash"] != item["content_hash"]
                    ):
                        if requester_low_clearance:
                            stale_reason = "insufficient_clearance"
                            stale_note = "请求方 clearance 已降级至低于 AMBER，原审批失效，请重新申请"
                        elif red_clearance_blocked:
                            stale_reason = "insufficient_clearance"
                            stale_note = "请求方 clearance 低于 RED，原红色区审批失效，请重新申请"
                        elif res is None:
                            stale_reason = "resource_missing"
                            stale_note = "资源不存在，需重新申请"
                        elif res["owner_id"] != req["owner_id"] or res["owner_id"] != self.user_id:
                            stale_reason = "resource_owner_changed"
                            stale_note = "资源归属已变化，原审批申请失效，请向新机主重新申请"
                        elif res["zone"] == ZONE_RED:
                            if red_policy_mode == RED_MODE_COMPANY:
                                stale_reason = "resource_upgraded_to_red"
                                stale_note = "资源处于红色区且为公司系统审批模式，需走公司审批系统，本次批准无效"
                            elif red_policy_mode == RED_MODE_PASSTHROUGH:
                                stale_reason = "resource_red_policy_passthrough"
                                stale_note = "机主已开启红色区通行模式，可直接读取，无需审批"
                            else:
                                stale_reason = "content_hash_changed"
                                stale_note = "资源内容已变化，需重新申请"
                        elif res["zone"] != ZONE_AMBER:
                            stale_reason = "resource_zone_changed"
                            stale_note = "资源分区已变化，请重新申请"
                        else:
                            stale_reason = "content_hash_changed"
                            stale_note = "资源内容已变化，需重新申请"
                        self.store.update_item(
                            item_id,
                            status=ITEM_STALE,
                            approved_mode=None,
                            decided_by=self.user_id,
                            decided_at=now_iso,
                            decision_note=(item_note + " " if item_note else "") + stale_note,
                        )
                        self._audit(
                            "approval_item_stale",
                            "approval_item",
                            item_id,
                            {
                                "request_id": request_id,
                                "resource_id": item["resource_id"],
                                "reason": stale_reason,
                                "current_zone": None if res is None else res["zone"],
                                "current_owner": None if res is None else res["owner_id"],
                            },
                            ts=now_iso,
                        )
                        decision_audit.append(
                            {"item_id": item_id, "decision": "approve", "approved_mode": None, "status": ITEM_STALE}
                        )
                        continue
                    grant_ttl = int(
                        choice.get("grant_ttl_seconds")
                        if choice.get("grant_ttl_seconds") is not None
                        else self.grant_ttl_seconds
                    )
                    one_time = bool(choice.get("one_time"))
                    pin_content_hash = bool(choice.get("pin_content_hash"))
                    grant_uses_left = 1 if one_time else models.GRANT_UNLIMITED_USES
                    grant = {
                        "id": models.new_id("grt"),
                        "request_id": request_id,
                        "item_id": item_id,
                        "resource_id": item["resource_id"],
                        "recipient_id": req["requester_id"],
                        "owner_id": self.user_id,
                        "zone": res["zone"],
                        "mode": choice["approved_mode"],
                        "pin_content_hash": 1 if pin_content_hash else 0,
                        "content_hash": item["content_hash"],
                        "issued_at": now_iso,
                        "expires_at": models.iso(now + timedelta(seconds=grant_ttl)),
                        "uses_left": grant_uses_left,
                        "status": models.GRANT_ACTIVE,
                        "policy_version": models.POLICY_VERSION,
                        "approval_note": item_note or note_text,
                    }
                    self.store.create_grant(grant)
                    self.store.update_item(
                        item_id,
                        status=ITEM_APPROVED,
                        approved_mode=choice["approved_mode"],
                        decided_by=self.user_id,
                        decided_at=now_iso,
                        decision_note=item_note,
                        grant_id=grant["id"],
                    )
                    self._audit(
                        "grant_issued",
                        "grant",
                        grant["id"],
                        {
                            "request_id": request_id,
                            "item_id": item_id,
                            "resource_id": item["resource_id"],
                            "zone": None if res is None else res["zone"],
                            "recipient_id": grant["recipient_id"],
                            "mode": grant["mode"],
                            "effective_mode": grant["mode"],
                            "one_time": one_time,
                            "pin_content_hash": pin_content_hash,
                            "unlimited": not one_time,
                            "uses_left": grant_uses_left,
                            "expires_at": grant["expires_at"],
                            "grant_ttl_seconds": grant_ttl,
                            "content_hash": grant["content_hash"],
                        },
                        ts=now_iso,
                    )
                    issued_grants.append(
                        {
                            "grant_id": grant["id"],
                            "item_id": item_id,
                            "resource_id": item["resource_id"],
                            "resource_title": item["resource_title"],
                            "recipient_id": grant["recipient_id"],
                            "mode": grant["mode"],
                            "effective_mode": grant["mode"],
                            "expires_at": grant["expires_at"],
                            "grant_ttl_seconds": grant_ttl,
                            "uses_left": grant_uses_left,
                            "unlimited": not one_time,
                            "one_time": one_time,
                            "pin_content_hash": pin_content_hash,
                        }
                    )
                    decision_audit.append(
                        {
                            "item_id": item_id,
                            "decision": "approve",
                            "approved_mode": choice["approved_mode"],
                            "effective_mode": choice["approved_mode"],
                            "one_time": one_time,
                            "pin_content_hash": pin_content_hash,
                            "status": ITEM_APPROVED,
                        }
                    )
                else:
                    self.store.update_item(
                        item_id,
                        status=ITEM_DENIED,
                        approved_mode=None,
                        decided_by=self.user_id,
                        decided_at=now_iso,
                        decision_note=item_note,
                    )
                    decision_audit.append(
                        {"item_id": item_id, "decision": "deny", "approved_mode": None, "status": ITEM_DENIED}
                    )

            final_items = self.store.get_items_for_request(request_id)
            approved_count = sum(1 for it in final_items if it["status"] == ITEM_APPROVED)
            if approved_count == len(final_items) and len(final_items) > 0:
                final_status = REQUEST_APPROVED
            elif approved_count > 0:
                final_status = REQUEST_PARTIAL
            else:
                final_status = REQUEST_DENIED
            self.store.update_request(
                request_id,
                status=final_status,
                decided_at=now_iso,
                decision_note=note_text,
            )
            self._audit(
                "batch_decided",
                "approval_request",
                request_id,
                {
                    "owner_id": self.user_id,
                    "requester_id": req["requester_id"],
                    "final_status": final_status,
                    "decisions": decision_audit,
                },
                ts=now_iso,
            )
            # 审批完成后，该请求对应给当前机主的未读通知自动标为已读
            related_unread = [
                n
                for n in self.store.list_notifications(
                    self.user_id, unread_only=True, limit=200
                )
                if n.get("request_id") == request_id
            ]
            if related_unread:
                self.store.mark_notifications_read(
                    self.user_id,
                    [n["id"] for n in related_unread],
                    read_at=now_iso,
                )
            req_after = self.store.get_request(request_id)
            detail = self._request_detail(req_after, final_items)  # type: ignore[arg-type]
        detail["grants"] = issued_grants
        detail["viewer"] = self.user_id
        return detail

    # ------------------------------------------------------------ 授权兑换 / 管理

    def _fetch_precheck_releasable(
        self, grant: Dict[str, Any], res: Dict[str, Any], now: datetime
    ) -> bool:
        """事务外预判：当前状态是否可能进入受控释放（仅用于提前计算 release，不做任何写入）。"""
        if grant.get("recipient_id") != self.user_id:
            return False
        if grant.get("status") != models.GRANT_ACTIVE:
            return False
        try:
            expires_at = models.parse_iso(grant.get("expires_at") or "")
        except ValidationError:
            return False
        if expires_at <= now:
            return False
        if int(grant.get("uses_left") or 0) == 0:
            return False
        zone = res.get("zone")
        required_rank: Optional[int] = None
        if zone == ZONE_RED:
            required_rank = ZONE_RANK[ZONE_RED]
        elif zone == ZONE_AMBER:
            required_rank = ZONE_RANK[ZONE_AMBER]
        if required_rank is not None and self._clearance_rank() < required_rank:
            return False
        if res.get("owner_id") != grant.get("owner_id"):
            return False
        if int(grant.get("pin_content_hash") or 0) and res.get("content_hash") != grant.get(
            "content_hash"
        ):
            return False
        original_zone = str(grant.get("zone") or "")
        if original_zone and res.get("zone") != original_zone:
            return False
        if zone == ZONE_RED:
            red_mode = self._policy_for(grant["owner_id"])["red_mode"]
            return red_mode == RED_MODE_MANUAL
        return zone == ZONE_AMBER

    def _release_snapshot_key(
        self, grant: Dict[str, Any], res: Dict[str, Any], red_policy_mode: Optional[str]
    ) -> str:
        """生成释放快照指纹，用于确认事务外计算的 release 与事务内最新状态一致。"""
        return models.canonical_json(
            {
                "grant": [
                    grant.get("id"),
                    grant.get("request_id"),
                    grant.get("status"),
                    grant.get("recipient_id"),
                    grant.get("owner_id"),
                    grant.get("resource_id"),
                    grant.get("zone") or "",
                    grant.get("mode"),
                    int(grant.get("pin_content_hash") or 0),
                    grant.get("expires_at"),
                    int(grant.get("uses_left") or 0),
                    int(grant.get("redeem_count") or 0),
                    grant.get("policy_version"),
                ],
                "resource": [
                    res.get("id"),
                    res.get("zone"),
                    res.get("owner_id"),
                    res.get("content_hash"),
                    res.get("wiki_version"),
                    res.get("wiki"),
                ],
                "red_policy_mode": red_policy_mode,
                "excerpt_max_chars": self.excerpt_max_chars,
            }
        )

    def fetch_grant(self, grant_id: str) -> Dict[str, Any]:
        # 耗时 DLP 释放计算尽量放在 BEGIN IMMEDIATE 写事务之外；
        # 事务内重新校验完整安全条件并比对快照指纹，保证任何状态变化都不会误放行。
        for attempt in range(5):
            now = self._now()
            now_iso = models.iso(now)
            pre_key: Optional[str] = None
            pre_released: Optional[Dict[str, Any]] = None
            grant_pre = self.store.get_grant(grant_id)
            if grant_pre is not None:
                res_pre = self.store.get_resource(grant_pre["resource_id"])
                if res_pre is not None and self._fetch_precheck_releasable(grant_pre, res_pre, now):
                    pre_red_mode = (
                        self._policy_for(grant_pre["owner_id"])["red_mode"]
                        if res_pre["zone"] == ZONE_RED
                        else None
                    )
                    pre_key = self._release_snapshot_key(grant_pre, res_pre, pre_red_mode)
                    pre_released = release.build_release(
                        res_pre,
                        grant_pre["mode"],
                        grant_pre,
                        now_iso=now_iso,
                        excerpt_max_chars=self.excerpt_max_chars,
                        allow_red=(res_pre["zone"] == ZONE_RED),
                    )
            pending_error: Optional[Exception] = None
            result: Optional[Dict[str, Any]] = None
            try:
                with self.store.transaction():
                    # 进入写事务后重新采样当前时间，消除 DLP 预计算窗口导致的过期漂移
                    tx_now = self._now()
                    now_iso = models.iso(tx_now)
                    grant = self.store.get_grant(grant_id)
                    if grant is None:
                        raise NotFoundError(f"授权不存在: {grant_id}")
                    if grant["recipient_id"] != self.user_id:
                        raise PermissionDeniedError("只有被授权人本人可以兑换该授权")
                    if grant["status"] != models.GRANT_ACTIVE:
                        pending_error = GrantInvalidError(f"授权不可用（状态：{grant['status']}）")
                    else:
                        expired = False
                        try:
                            expired = models.parse_iso(grant["expires_at"]) <= tx_now
                        except ValidationError:
                            pending_error = GrantInvalidError("授权有效期非法")
                            expired = False
                        if pending_error is None and expired:
                            self.store.update_grant(grant_id, status=models.GRANT_EXPIRED)
                            self._audit(
                                "grant_expired",
                                "grant",
                                grant_id,
                                {"resource_id": grant["resource_id"], "mode": grant["mode"]},
                                ts=now_iso,
                            )
                            pending_error = GrantInvalidError("授权已过期，请重新申请")
                        elif pending_error is None and int(grant["uses_left"]) == 0:
                            self.store.update_grant(grant_id, status=models.GRANT_USED)
                            pending_error = GrantInvalidError("授权已使用完毕")
                        elif pending_error is None:
                            res = self.store.get_resource(grant["resource_id"])
                            if res is not None and res["owner_id"] != grant["owner_id"]:
                                self.store.update_grant(grant_id, status=models.GRANT_REVOKED)
                                self._audit(
                                    "grant_revoked_owner_changed",
                                    "grant",
                                    grant_id,
                                    {
                                        "resource_id": grant["resource_id"],
                                        "mode": grant["mode"],
                                        "reason": "resource_owner_changed",
                                        "original_owner": grant["owner_id"],
                                        "current_owner": res["owner_id"],
                                    },
                                    ts=now_iso,
                                )
                                pending_error = StaleResourceError("资源归属已变化，原授权失效，请向新机主重新申请审批")
                            elif (
                                int(grant.get("pin_content_hash") or 0)
                                and res.get("content_hash") != grant.get("content_hash")
                            ):
                                # 版本锁定授权：资源内容与审批时快照不一致时立即拒绝并撤销
                                self.store.update_grant(
                                    grant_id,
                                    status=models.GRANT_REVOKED,
                                    revoked_at=now_iso,
                                    revoked_by="system",
                                    revoke_reason="content_changed_pinned",
                                )
                                self._audit(
                                    "grant_revoked_content_changed",
                                    "grant",
                                    grant_id,
                                    {
                                        "resource_id": grant["resource_id"],
                                        "mode": grant["mode"],
                                        "reason": "content_changed_pinned",
                                        "granted_content_hash": grant.get("content_hash"),
                                        "current_content_hash": res.get("content_hash"),
                                    },
                                    ts=now_iso,
                                )
                                pending_error = GrantInvalidError(
                                    "该授权已锁定审批时版本，资源内容已更新，请重新申请"
                                )
                            else:
                                red_policy_mode: Optional[str] = None
                                if res is not None and res["zone"] == ZONE_RED:
                                    red_policy_mode = self._policy_for(grant["owner_id"])["red_mode"]
                                # 授权绑定签发时的原始分区：分区升级或降级后旧 grant 一律失效
                                original_zone = str(grant.get("zone") or "")
                                zone_binding_mismatch = (
                                    res is not None
                                    and bool(original_zone)
                                    and res["zone"] != original_zone
                                )
                                if zone_binding_mismatch:
                                    self.store.update_grant(
                                        grant_id,
                                        status=models.GRANT_REVOKED,
                                        revoked_at=now_iso,
                                        revoked_by="system",
                                        revoke_reason="resource_zone_changed",
                                    )
                                    assert res is not None
                                    if res["zone"] == ZONE_RED and red_policy_mode == RED_MODE_COMPANY:
                                        self._audit(
                                            "grant_revoked_red_zone",
                                            "grant",
                                            grant_id,
                                            {
                                                "resource_id": grant["resource_id"],
                                                "mode": grant["mode"],
                                                "reason": "resource_zone_changed",
                                                "original_zone": original_zone,
                                                "current_zone": res["zone"],
                                            },
                                            ts=now_iso,
                                        )
                                        pending_error = CompanyApprovalRequiredError(
                                            "资源所在红色区已切换为公司系统审批模式（RED），本地授权失效，必须走公司系统审批",
                                            details={
                                                "resource_id": grant["resource_id"],
                                                "zone": res["zone"],
                                                "company_approval_required": True,
                                            },
                                        )
                                    else:
                                        self._audit(
                                            "grant_revoked_zone_changed",
                                            "grant",
                                            grant_id,
                                            {
                                                "resource_id": grant["resource_id"],
                                                "mode": grant["mode"],
                                                "original_zone": original_zone,
                                                "current_zone": res["zone"],
                                                "reason": "resource_zone_changed",
                                            },
                                            ts=now_iso,
                                        )
                                        pending_error = StaleResourceError(
                                            "资源分区已变化，原授权失效，请重新申请审批"
                                        )
                                else:
                                    red_manual_ok = (
                                        res is not None
                                        and res["zone"] == ZONE_RED
                                        and red_policy_mode == RED_MODE_MANUAL
                                    )
                                    zone_ok = res is not None and (res["zone"] == ZONE_AMBER or red_manual_ok)
                                    # 说明：机主在本地修改资源内容后，已签发 grant 仍然有效（按最新内容释放）；
                                    # 仅在资源不存在、归属变更、分区/红色策略失效时撤销授权。
                                    if res is None or not zone_ok:
                                        self.store.update_grant(grant_id, status=models.GRANT_REVOKED)
                                        if res is not None and res["zone"] == ZONE_RED:
                                            if red_policy_mode == RED_MODE_COMPANY:
                                                self._audit(
                                                    "grant_revoked_red_zone",
                                                    "grant",
                                                    grant_id,
                                                    {
                                                        "resource_id": grant["resource_id"],
                                                        "mode": grant["mode"],
                                                        "reason": "resource_red_company_policy",
                                                        "current_zone": res["zone"],
                                                    },
                                                    ts=now_iso,
                                                )
                                                pending_error = CompanyApprovalRequiredError(
                                                    "资源所在红色区已切换为公司系统审批模式（RED），本地授权失效，必须走公司系统审批",
                                                    details={
                                                        "resource_id": grant["resource_id"],
                                                        "zone": res["zone"],
                                                        "company_approval_required": True,
                                                    },
                                                )
                                            elif red_policy_mode == RED_MODE_PASSTHROUGH:
                                                self._audit(
                                                    "grant_revoked_red_policy",
                                                    "grant",
                                                    grant_id,
                                                    {
                                                        "resource_id": grant["resource_id"],
                                                        "mode": grant["mode"],
                                                        "reason": "resource_red_passthrough_policy",
                                                        "current_zone": res["zone"],
                                                    },
                                                    ts=now_iso,
                                                )
                                                pending_error = StaleResourceError(
                                                    "机主已开启红色区通行模式，原授权失效，请直接读取"
                                                )
                                            else:
                                                self._audit(
                                                    "grant_revoked_stale",
                                                    "grant",
                                                    grant_id,
                                                    {
                                                        "resource_id": grant["resource_id"],
                                                        "mode": grant["mode"],
                                                        "reason": "content_hash_or_zone_changed",
                                                        "current_zone": res["zone"],
                                                    },
                                                    ts=now_iso,
                                                )
                                                pending_error = StaleResourceError(
                                                    "资源内容已变化，原授权失效，请重新申请审批"
                                                )
                                        else:
                                            self._audit(
                                                "grant_revoked_stale",
                                                "grant",
                                                grant_id,
                                                {
                                                    "resource_id": grant["resource_id"],
                                                    "mode": grant["mode"],
                                                    "reason": "content_hash_or_zone_changed",
                                                    "current_zone": None if res is None else res["zone"],
                                                },
                                                ts=now_iso,
                                            )
                                            pending_error = StaleResourceError(
                                                "资源内容或分区已变化，原授权失效，请重新申请审批"
                                            )
                                    else:
                                        required_rank = (
                                            ZONE_RANK[ZONE_RED]
                                            if res["zone"] == ZONE_RED
                                            else ZONE_RANK[ZONE_AMBER]
                                        )
                                        if self._clearance_rank() < required_rank:
                                            self._audit(
                                                "grant_redeem_denied",
                                                "grant",
                                                grant_id,
                                                {
                                                    "resource_id": grant["resource_id"],
                                                    "zone": res["zone"],
                                                    "reason": "insufficient_clearance",
                                                    "required_clearance": res["zone"],
                                                },
                                                ts=now_iso,
                                            )
                                            pending_error = InsufficientClearanceError(
                                                "当前用户 clearance 低于资源要求，无法兑换该授权"
                                            )
                                        else:
                                            current_key = self._release_snapshot_key(
                                                grant, res, red_policy_mode
                                            )
                                            if pre_released is not None and pre_key == current_key:
                                                released = pre_released
                                            elif attempt < 4:
                                                # 事务外快照已过期：回滚本次事务，事务外重新计算后重试
                                                raise _RetryRelease()
                                            else:
                                                released = release.build_release(
                                                    res,
                                                    grant["mode"],
                                                    grant,
                                                    now_iso=now_iso,
                                                    excerpt_max_chars=self.excerpt_max_chars,
                                                    allow_red=(res["zone"] == ZONE_RED),
                                                )
                                            old_uses = int(grant["uses_left"])
                                            unlimited = old_uses < 0
                                            if unlimited:
                                                new_uses = models.GRANT_UNLIMITED_USES
                                                new_status = models.GRANT_ACTIVE
                                            else:
                                                new_uses = old_uses - 1
                                                new_status = (
                                                    models.GRANT_USED if new_uses <= 0 else models.GRANT_ACTIVE
                                                )
                                            new_redeem_count = int(grant.get("redeem_count") or 0) + 1
                                            self.store.update_grant(
                                                grant_id,
                                                uses_left=new_uses,
                                                status=new_status,
                                                redeem_count=new_redeem_count,
                                                last_redeemed_at=now_iso,
                                            )
                                            self._audit(
                                                "grant_redeemed",
                                                "grant",
                                                grant_id,
                                                {
                                                    "resource_id": grant["resource_id"],
                                                    "zone": res["zone"],
                                                    "mode": grant["mode"],
                                                    "effective_mode": grant["mode"],
                                                    "one_time": not unlimited,
                                                    "pin_content_hash": bool(
                                                        int(grant.get("pin_content_hash") or 0)
                                                    ),
                                                    "release_hash": released["manifest"]["release_hash"],
                                                    "dlp_findings": released["manifest"].get("dlp_findings", {}),
                                                    "uses_left_after": new_uses,
                                                    "unlimited": unlimited,
                                                    "redeem_count": new_redeem_count,
                                                    "policy_version": grant.get(
                                                        "policy_version", models.POLICY_VERSION
                                                    ),
                                                },
                                                ts=now_iso,
                                            )
                                            result = {
                                                "grant_id": grant_id,
                                                "request_id": grant["request_id"],
                                                "resource_id": grant["resource_id"],
                                                "zone": res["zone"],
                                                "mode": grant["mode"],
                                                "effective_mode": grant["mode"],
                                                "mode_label": _mode_labels().get(grant["mode"], grant["mode"]),
                                                "pin_content_hash": bool(
                                                    int(grant.get("pin_content_hash") or 0)
                                                ),
                                                "content": released["content"],
                                                "manifest": released["manifest"],
                                                "uses_left": new_uses,
                                                "unlimited": unlimited,
                                                "one_time": not unlimited,
                                                "redeem_count": new_redeem_count,
                                                "last_redeemed_at": now_iso,
                                            }
            except _RetryRelease:
                continue
            if pending_error is not None:
                raise pending_error
            assert result is not None
            return result
        raise RuntimeError("授权兑换并发重试次数耗尽，请稍后重试")

    def _expire_overdue_grants(self, now: Optional[datetime] = None) -> int:
        """惰性将所有已过（expires_at <= now）的 ACTIVE 授权标记为 EXPIRED。"""
        current = now or self._now()
        expired_count = 0
        with self.store.transaction():
            active_grants = self.store.list_grants(status=models.GRANT_ACTIVE)
            for grant in active_grants:
                try:
                    expires_at = models.parse_iso(grant["expires_at"])
                except ValidationError:
                    continue
                if expires_at > current:
                    continue
                self.store.update_grant(grant["id"], status=models.GRANT_EXPIRED)
                expired_count += 1
        return expired_count

    def _disable_active_passthrough_in_tx(
        self, now_iso: str, *, trigger: str
    ) -> List[str]:
        """保险 B：在同一事务内关闭机主当前开启的通行模式（非通行模式保持原样）。"""
        policy = self._policy_for(self.user_id)
        disabled_zones = self._active_passthrough_zones(self.user_id)
        if not disabled_zones:
            return []
        new_amber = (
            AMBER_MODE_APPROVAL
            if policy.get("amber_mode") == AMBER_MODE_PASSTHROUGH
            else policy.get("amber_mode", AMBER_MODE_APPROVAL)
        )
        new_red = (
            RED_MODE_COMPANY
            if policy.get("red_mode") == RED_MODE_PASSTHROUGH
            else policy.get("red_mode", RED_MODE_COMPANY)
        )
        self.store.set_access_policy(
            self.user_id,
            amber_mode=new_amber,
            red_mode=new_red,
            expires_at=None,
            updated_by=self.user_id,
            updated_at=now_iso,
        )
        self._audit(
            "access_policy_updated",
            "access_policy",
            self.user_id,
            {
                "amber_mode_before": policy.get("amber_mode"),
                "amber_mode_after": new_amber,
                "red_mode_before": policy.get("red_mode"),
                "red_mode_after": new_red,
                "expires_at": None,
                "trigger": trigger,
            },
            ts=now_iso,
        )
        return disabled_zones

    def revoke_grant(
        self,
        grant_id: str,
        reason: str = "",
        disable_passthrough: bool = False,
    ) -> Dict[str, Any]:
        if not isinstance(disable_passthrough, bool):
            raise ValidationError("disable_passthrough 必须是布尔值")
        reason_text = models.clean_str(reason, "reason", max_len=300, default="")
        now_iso = self._now_iso()
        disabled_passthrough_zones: List[str] = []
        with self.store.transaction():
            grant = self.store.get_grant(grant_id)
            if grant is None:
                raise NotFoundError(f"授权不存在: {grant_id}")
            if grant["owner_id"] != self.user_id or not self._is_owner_role():
                raise PermissionDeniedError("只有授权机主（owner/admin）可以撤销自己签发的授权")
            if grant["status"] == models.GRANT_REVOKED:
                result = dict(grant)
                result["already_revoked"] = True
            else:
                updated = self.store.update_grant(
                    grant_id,
                    status=models.GRANT_REVOKED,
                    revoked_at=now_iso,
                    revoked_by=self.user_id,
                    revoke_reason=reason_text,
                )
                self._audit(
                    "grant_revoked",
                    "grant",
                    grant_id,
                    {
                        "resource_id": grant["resource_id"],
                        "recipient_id": grant["recipient_id"],
                        "reason": reason_text,
                    },
                    ts=now_iso,
                )
                result = dict(updated)
                result["already_revoked"] = False
            if disable_passthrough:
                disabled_passthrough_zones = self._disable_active_passthrough_in_tx(
                    now_iso,
                    trigger="revoke_grants_auto_disable_passthrough",
                )
        result["policy_synced"] = bool(disabled_passthrough_zones)
        result["disabled_passthrough_zones"] = disabled_passthrough_zones
        result["active_passthrough_zones"] = self._active_passthrough_zones(self.user_id)
        return result

    def revoke_grants(
        self,
        *,
        grant_ids: Optional[List[str]] = None,
        revoke_all_active: bool = False,
        disable_passthrough: Optional[bool] = None,
        reason: str = "",
    ) -> Dict[str, Any]:
        """机主批量吊销授权：支持指定 grant_ids 或一键吊销本人全部有效授权。

        默认策略：一键吊销全部有效授权时自动同步关闭通行模式（disable_passthrough=True）；
        单条/多选吊销默认保留通行模式（但被吊销资源由保险 A 立即阻断通行直读）。
        """
        if not self._is_owner_role():
            raise PermissionDeniedError("只有机主（owner/admin）可以批量吊销授权")
        if not isinstance(revoke_all_active, bool):
            raise ValidationError("revoke_all_active 必须是布尔值")
        if disable_passthrough is not None and not isinstance(disable_passthrough, bool):
            raise ValidationError("disable_passthrough 必须是布尔值")
        reason_text = models.clean_str(reason, "reason", max_len=300, default="")
        if grant_ids is not None and revoke_all_active:
            raise ValidationError("grant_ids 与 revoke_all_active 只能二选一")
        if grant_ids is None and not revoke_all_active:
            raise ValidationError("必须提供 grant_ids 或 revoke_all_active=True")
        normalized_ids: List[str] = []
        if grant_ids is not None:
            if not isinstance(grant_ids, (list, tuple)):
                raise ValidationError("grant_ids 必须是字符串数组")
            raw_ids = models.clean_str_list(
                grant_ids, "grant_ids", max_items=500, max_len=100, required=True
            )
            seen_ids: set = set()
            for gid in raw_ids:
                if gid in seen_ids:
                    continue
                seen_ids.add(gid)
                normalized_ids.append(gid)

        now = self._now()
        now_iso = models.iso(now)
        effective_disable_passthrough = (
            bool(revoke_all_active) if disable_passthrough is None else disable_passthrough
        )
        revoked_ids: List[str] = []
        skipped_ids: List[str] = []
        disabled_passthrough_zones: List[str] = []
        with self.store.transaction():
            if revoke_all_active:
                # 先惰性刷新过期授权，避免把已过期的算作吊销
                self._expire_overdue_grants(now)
                candidates = self.store.list_grants(
                    owner_id=self.user_id, status=models.GRANT_ACTIVE
                )
                target_ids = [g["id"] for g in candidates]
            else:
                target_ids = normalized_ids

            for gid in target_ids:
                grant = self.store.get_grant(gid)
                if grant is None:
                    raise NotFoundError(f"授权不存在: {gid}")
                if grant["owner_id"] != self.user_id:
                    raise PermissionDeniedError("只能吊销自己作为机主签发的授权")
                if grant["status"] != models.GRANT_ACTIVE:
                    skipped_ids.append(gid)
                    continue
                try:
                    expired = models.parse_iso(grant["expires_at"]) <= now
                except ValidationError:
                    expired = False
                if expired:
                    self.store.update_grant(gid, status=models.GRANT_EXPIRED)
                    skipped_ids.append(gid)
                    continue
                self.store.update_grant(
                    gid,
                    status=models.GRANT_REVOKED,
                    revoked_at=now_iso,
                    revoked_by=self.user_id,
                    revoke_reason=reason_text,
                )
                revoked_ids.append(gid)
                self._audit(
                    "grant_revoked",
                    "grant",
                    gid,
                    {
                        "resource_id": grant["resource_id"],
                        "recipient_id": grant["recipient_id"],
                        "reason": reason_text,
                        "batch": True,
                    },
                    ts=now_iso,
                )
            self._audit(
                "grants_revoked_batch",
                "grant",
                "batch",
                {
                    "count": len(revoked_ids),
                    "grant_ids": revoked_ids,
                    "revoke_all_active": bool(revoke_all_active),
                    "reason": reason_text,
                },
                ts=now_iso,
            )
            if effective_disable_passthrough:
                disabled_passthrough_zones = self._disable_active_passthrough_in_tx(
                    now_iso,
                    trigger="revoke_grants_auto_disable_passthrough",
                )
        active_passthrough_zones = self._active_passthrough_zones(self.user_id)
        warning = ""
        if active_passthrough_zones:
            warning = (
                "已立即阻断被吊销用户对所选资源的通行直读；"
                "但当前仍开启通行模式（对其他未吊销资源免审批），如需全面收回请关闭通行模式"
            )
        return {
            "revoked_count": len(revoked_ids),
            "revoked_ids": revoked_ids,
            "skipped_ids": skipped_ids,
            "reason": reason_text,
            "policy_synced": bool(disabled_passthrough_zones),
            "disabled_passthrough_zones": disabled_passthrough_zones,
            "active_passthrough_zones": active_passthrough_zones,
            "warning": warning,
        }

    def list_grants(
        self,
        status: Optional[str] = None,
        scope: Optional[str] = None,
        limit: Optional[int] = None,
        offset: Optional[int] = 0,
    ) -> Dict[str, Any]:
        scope_norm: Optional[str] = None
        if scope is not None:
            if not isinstance(scope, str) or scope.strip().lower() not in ("issued", "received"):
                raise ValidationError("scope 仅支持 issued 或 received")
            scope_norm = scope.strip().lower()
        status_norm = status.strip().upper() if isinstance(status, str) and status.strip() else None
        page_limit, page_offset = self._normalize_pagination(limit, offset)
        self._expire_overdue_grants()
        if scope_norm == "issued":
            grants = self.store.list_grants(owner_id=self.user_id, status=status_norm)
        elif scope_norm == "received":
            grants = self.store.list_grants(recipient_id=self.user_id, status=status_norm)
        else:
            mine = {
                g["id"]: g
                for g in self.store.list_grants(recipient_id=self.user_id, status=status_norm)
            }
            owned = {
                g["id"]: g
                for g in self.store.list_grants(owner_id=self.user_id, status=status_norm)
            }
            mine.update(owned)
            grants = sorted(mine.values(), key=lambda g: (g["issued_at"], g["id"]), reverse=True)

        total = len(grants)
        if page_limit is None:
            page_grants = grants[page_offset:]
        else:
            page_grants = grants[page_offset : page_offset + page_limit]

        user_cache: Dict[str, Optional[Dict[str, Any]]] = {}
        resource_cache: Dict[str, Optional[Dict[str, Any]]] = {}

        def display_name(user_id: str) -> str:
            if user_id not in user_cache:
                user_cache[user_id] = self.store.get_user(user_id)
            user = user_cache[user_id]
            return user["display_name"] if user is not None else user_id

        enriched: List[Dict[str, Any]] = []
        for grant in page_grants:
            resource_id = grant["resource_id"]
            if resource_id not in resource_cache:
                resource_cache[resource_id] = self.store.get_resource(resource_id)
            res = resource_cache[resource_id]
            entry = dict(grant)
            # 兼容保留 id，并补充与 fetch_grant/revoke_grant 入参一致的 grant_id 别名
            entry["grant_id"] = entry["id"]
            entry["resource_title"] = res["title"] if res is not None else ""
            entry["zone"] = res["zone"] if res is not None else (entry.get("zone") or None)
            unlimited = int(entry.get("uses_left") or 0) < 0
            entry["mode"] = entry.get("mode")
            entry["effective_mode"] = entry.get("mode")
            entry["pin_content_hash"] = bool(int(entry.get("pin_content_hash") or 0))
            entry["unlimited"] = unlimited
            entry["one_time"] = not unlimited
            entry["recipient_display_name"] = display_name(entry["recipient_id"])
            entry["owner_display_name"] = display_name(entry["owner_id"])
            entry["redeem_count"] = int(entry.get("redeem_count") or 0)
            entry["last_redeemed_at"] = entry.get("last_redeemed_at")
            entry["revoked_at"] = entry.get("revoked_at")
            entry["revoked_by"] = entry.get("revoked_by")
            entry["revoke_reason"] = entry.get("revoke_reason") or ""
            enriched.append(entry)
        returned = len(enriched)
        return {
            "viewer": self.user_id,
            "scope": scope_norm or "all",
            "count": total,
            "total": total,
            "returned": returned,
            "offset": page_offset,
            "limit": page_limit,
            "has_more": page_offset + returned < total,
            "grants": enriched,
        }

    # ------------------------------------------------------------ 通知

    def list_notifications(self, unread_only: bool = False, limit: int = 30) -> Dict[str, Any]:
        if not isinstance(unread_only, bool):
            raise ValidationError("unread_only 必须是布尔值")
        try:
            n = int(limit)
        except (TypeError, ValueError):
            raise ValidationError("limit 必须是整数")
        n = max(1, min(n, 200))
        items = self.store.list_notifications(
            self.user_id, unread_only=unread_only, limit=n
        )
        return {
            "viewer": self.user_id,
            "recipient_id": self.user_id,
            "unread_only": unread_only,
            "count": len(items),
            "unread_count": self.store.count_unread_notifications(self.user_id),
            "notifications": items,
        }

    def mark_notifications_read(
        self,
        notification_ids: Optional[List[str]] = None,
        *,
        read_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        ids_norm: Optional[List[str]] = None
        if notification_ids is not None:
            if not isinstance(notification_ids, (list, tuple)):
                raise ValidationError("notification_ids 必须是字符串数组")
            ids_norm = models.clean_str_list(
                notification_ids, "notification_ids", max_items=500, max_len=100, required=False
            )
        ts = read_at or self._now_iso()
        if ids_norm is not None and not ids_norm:
            marked = 0
        else:
            marked = self.store.mark_notifications_read(
                self.user_id, ids_norm, read_at=ts
            )
        return {
            "viewer": self.user_id,
            "recipient_id": self.user_id,
            "marked_count": marked,
            "marked": marked,
            "count": marked,
            "read_at": ts,
            "unread_count": self.store.count_unread_notifications(self.user_id),
        }

    def get_pending_summary(self) -> Dict[str, Any]:
        """供 Web 审批台实时轮询：待审批数量、未读通知数、最新请求 ID 与最近未读通知。"""
        self._expire_due_requests()
        pending_requests = self.store.list_requests(
            owner_id=self.user_id, status=REQUEST_PENDING
        )
        pending_requests.sort(
            key=lambda req: (req["created_at"], req["id"]), reverse=True
        )
        unread_items = self.store.list_notifications(
            self.user_id, unread_only=True, limit=10
        )
        return {
            "viewer": self.user_id,
            "pending_count": len(pending_requests),
            "unread_count": self.store.count_unread_notifications(self.user_id),
            "latest_request_id": pending_requests[0]["id"] if pending_requests else None,
            "notifications": unread_items,
        }

    # ------------------------------------------------------------ 审计

    def audit_tail(self, limit: int = 20) -> Dict[str, Any]:
        if not self._is_owner_role():
            raise PermissionDeniedError("只有机主（owner/admin）可以查看审计日志")
        try:
            n = int(limit)
        except (TypeError, ValueError):
            raise ValidationError("limit 必须是整数")
        n = max(1, min(n, 200))
        events = self.store.list_audit(limit=n)
        return {
            "viewer": self.user_id,
            "count": len(events),
            "events": events,
            "chain": self.store.verify_audit_chain(),
        }
