"""访客主动敲门建联状态机 + 机主 /remote 远程协作管理页验收测试。

覆盖：
- 敲门建联全流程：创建申请、自动写入机主/管理员通知、错误凭证拒绝、审批前不可领取、
  批准后一次性领取 Token、二次领取不重复发 Token、Token 可认证、拒绝/过期/越权/禁止 admin；
- 数据库与审计哈希链零明文 claim_secret / token；
- Web /remote：导航角标、首页提示、/api/notifications pending_join_count、
  表单批准/拒绝建联、一次性邀请响应页展示明文且不进 URL、Token 吊销；
- 成员访问 403、CSRF / Origin / 固定身份 / 访问令牌校验与动态文本转义。
"""

import _bootstrap  # noqa: F401

import hashlib
import html
import json
import re
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

from clearlink import __version__, models
from clearlink.errors import (
    AuthenticationError,
    InvalidStateError,
    NotFoundError,
    PermissionDeniedError,
    ValidationError,
)
from clearlink.remote_auth import (
    JOIN_APPROVED,
    JOIN_CANCELLED,
    JOIN_CLAIMED,
    JOIN_DENIED,
    JOIN_EXPIRED,
    JOIN_PENDING,
    JOIN_STATUS_CANCELLED,
    RemoteAuthStore,
)
from clearlink.seed import seed_demo
from clearlink.store import Store
from clearlink.web import make_server


class FakeClock:
    """可控 UTC 时钟。"""

    def __init__(self, start: Optional[datetime] = None) -> None:
        self.now = start or datetime(2026, 12, 23, 8, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now = self.now + timedelta(seconds=seconds)


class JoinStateMachineTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_join_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.db_path = self.tmpdir / "clearlink.db"
        self.store = Store(self.db_path)
        self.addCleanup(self.store.close)
        self.clock = FakeClock()
        seed_demo(self.store, now=self.clock.now)
        # 额外管理员，验证 owner 与 admin 均会收到敲门通知
        self.store.upsert_user(
            "dave",
            "Dave（管理员）",
            role="admin",
            org="demo-team",
            clearance="AMBER",
            created_at=models.iso(self.clock.now),
        )
        self.auth = RemoteAuthStore(self.store, clock=self.clock)

    # ------------------------------------------------------------ 测试工具

    def _db_dump(self) -> str:
        """把数据库所有表所有列序列化为文本，用于断言零明文凭证。"""
        tables = [
            row["name"]
            for row in self.store.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
            if row["name"] != "sqlite_sequence"
        ]
        parts: List[str] = []
        for table in tables:
            for row in self.store.conn.execute(f'SELECT * FROM "{table}"').fetchall():
                parts.append(json.dumps(dict(row), ensure_ascii=False, default=str))
        return "\n".join(parts)

    def _audit_events(self) -> List[Dict[str, Any]]:
        return self.store.list_audit(1000)

    def _join_notes(self, recipient_id: str, request_id: str) -> List[Dict[str, Any]]:
        return [
            note
            for note in self.store.list_notifications(recipient_id, limit=100)
            if note.get("request_id") == request_id
            and note.get("kind") == "join_requested"
        ]

    # ------------------------------------------------------------ 全流程

    def test_full_join_flow_token_claim_and_zero_plaintext(self) -> None:
        purpose = "联合分析海洋遥感数据；联系人 dana@example.org，电话 13800138000"
        created = self.auth.create_join_request(
            "Dana（合作方）",
            purpose,
            requested_user_id="dana",
            org="ocean-lab",
            label="联合课题",
            ttl_seconds=3600,
        )
        request_id = created["request_id"]
        raw_secret = created["claim_secret"]
        self.assertRegex(request_id, r"^join_[0-9a-f]{16}$")
        self.assertTrue(raw_secret.startswith("clsec_"))
        self.assertGreater(len(raw_secret), 30)
        self.assertEqual(created["status"], JOIN_PENDING)
        self.assertEqual(created["requester_name"], "Dana（合作方）")
        self.assertEqual(created["requested_user_id"], "dana")
        self.assertEqual(created["org"], "ocean-lab")
        self.assertEqual(created["purpose"], purpose)
        created_dt = models.parse_iso(created["created_at"])
        expires_dt = models.parse_iso(created["expires_at"])
        self.assertEqual(int((expires_dt - created_dt).total_seconds()), 3600)

        # 数据库仅存 sha256(claim_secret)，绝不存明文
        row = self.store.conn.execute(
            "SELECT * FROM join_requests WHERE id=?", (request_id,)
        ).fetchone()
        self.assertIsNotNone(row)
        expected_hash = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()
        self.assertEqual(row["claim_secret_hash"], expected_hash)
        self.assertNotIn(raw_secret, json.dumps(dict(row), ensure_ascii=False))

        # 安全读取视图绝不包含 claim_secret_hash
        got = self.auth.get_join_request(request_id)
        self.assertIsNotNone(got)
        assert got is not None
        self.assertNotIn("claim_secret_hash", got)
        self.assertNotIn(expected_hash, json.dumps(got, ensure_ascii=False))
        listed = self.auth.list_join_requests(status="PENDING")
        self.assertEqual([item["id"] for item in listed], [request_id])
        self.assertNotIn("claim_secret_hash", listed[0])
        self.assertNotIn(expected_hash, json.dumps(listed, ensure_ascii=False))
        self.assertIsNone(self.auth.get_join_request("join_missing"))

        # 本地 owner 与 admin 均收到未读 join_requested 通知，且摘要经 DLP 脱敏
        for recipient in ("alice", "dave"):
            notes = self._join_notes(recipient, request_id)
            self.assertEqual(len(notes), 1, f"{recipient} 应收到 1 条建联通知")
            note = notes[0]
            self.assertEqual(note["kind"], "join_requested")
            self.assertEqual(note["title"], "新的远程建联申请")
            self.assertEqual(note["is_read"], 0)
            self.assertIn("Dana（合作方）", note["summary"])
            self.assertIn("ocean-lab", note["summary"])
            self.assertIn("联合分析海洋遥感数据", note["summary"])
            self.assertNotIn("dana@example.org", note["summary"])
            self.assertNotIn("13800138000", note["summary"])
            self.assertNotIn(raw_secret, note["summary"])
        # 普通成员 bob 不会收到机主敲门通知
        self.assertEqual(self._join_notes("bob", request_id), [])

        # 审计 join_request_created 仅含脱敏元数据，不含 secret
        audit_events = self._audit_events()
        created_events = [e for e in audit_events if e["action"] == "join_request_created"]
        self.assertEqual(len(created_events), 1)
        detail = created_events[0]["detail"]
        self.assertEqual(
            set(detail.keys()), {"request_id", "requester_name", "org", "purpose"}
        )
        self.assertNotIn("dana@example.org", json.dumps(detail, ensure_ascii=False))
        self.assertNotIn("13800138000", json.dumps(detail, ensure_ascii=False))

        # 错误/缺失凭证统一拒绝（防枚举、防冒领）
        for bad_rid, bad_secret in (
            (request_id, "clsec_wrong_secret"),
            ("join_does_not_exist", raw_secret),
            ("", raw_secret),
            (request_id, ""),
        ):
            with self.assertRaises(AuthenticationError) as ctx:
                self.auth.check_and_claim_join_request(bad_rid, bad_secret)
            self.assertIn("建联申请凭证无效", str(ctx.exception))

        # 审批前即使凭证正确也不能领取 Token，返回安全状态视图
        pending_view = self.auth.check_and_claim_join_request(request_id, raw_secret)
        self.assertEqual(pending_view["status"], JOIN_PENDING)
        self.assertNotIn("token", pending_view)
        self.assertEqual(
            set(pending_view.keys()),
            {
                "request_id",
                "status",
                "requester_name",
                "org",
                "purpose",
                "created_at",
                "expires_at",
                "decided_at",
                "decision_note",
                "approved_user_id",
            },
        )

        # 普通成员越权审批被拒绝；未注册操作者不存在
        with self.assertRaises(PermissionDeniedError):
            self.auth.decide_join_request("bob", request_id, "approve")
        with self.assertRaises(AuthenticationError):
            self.auth.decide_join_request("nobody", request_id, "approve")
        with self.assertRaises(ValidationError):
            self.auth.decide_join_request("alice", request_id, "maybe")
        with self.assertRaises(NotFoundError):
            self.auth.decide_join_request("alice", "join_missing", "approve")

        # 禁止通过远程敲门直接授予 admin，且非法参数不应改变 PENDING 状态
        with self.assertRaises(ValidationError):
            self.auth.decide_join_request("alice", request_id, "approve", role="admin")
        with self.assertRaises(ValidationError):
            self.auth.decide_join_request(
                "alice", request_id, "approve", clearance="PURPLE"
            )
        with self.assertRaises(ValidationError):
            self.auth.decide_join_request(
                "alice", request_id, "approve", token_ttl_seconds=59
            )
        with self.assertRaises(ValidationError):
            self.auth.decide_join_request(
                "alice", request_id, "approve", token_ttl_seconds=365 * 24 * 3600 + 1
            )
        self.assertEqual(self.auth.get_join_request(request_id)["status"], JOIN_PENDING)

        # 机主批准
        decided = self.auth.decide_join_request(
            "alice",
            request_id,
            "approve",
            role="member",
            clearance="AMBER",
            token_ttl_seconds=604800,
            note="同意建立协作",
        )
        self.assertEqual(decided["status"], JOIN_APPROVED)
        self.assertEqual(decided["decision"], "approve")
        self.assertEqual(decided["approved_user_id"], "dana")
        self.assertEqual(decided["approved_role"], "member")
        self.assertEqual(decided["approved_clearance"], "AMBER")
        self.assertEqual(decided["token_ttl_seconds"], 604800)
        self.assertEqual(decided["decided_by"], "alice")
        self.assertEqual(decided["decision_note"], "同意建立协作")
        self.assertNotIn("claim_secret_hash", decided)

        # 审批后所有机主/管理员关于该申请的通知标为已读
        for recipient in ("alice", "dave"):
            notes = self._join_notes(recipient, request_id)
            self.assertEqual(len(notes), 1)
            self.assertEqual(notes[0]["is_read"], 1)
            self.assertIsNotNone(notes[0]["read_at"])

        # APPROVED 但 claim=False 只返回状态视图，不发 Token
        approved_view = self.auth.check_and_claim_join_request(
            request_id, raw_secret, claim=False
        )
        self.assertEqual(approved_view["status"], JOIN_APPROVED)
        self.assertNotIn("token", approved_view)

        # claim=True 原子领取 Token，并自动注册用户 dana
        claimed = self.auth.check_and_claim_join_request(
            request_id, raw_secret, claim=True, label="Dana 工作站"
        )
        self.assertEqual(claimed["status"], JOIN_CLAIMED)
        self.assertEqual(claimed["request_id"], request_id)
        raw_token = claimed["token"]
        self.assertTrue(raw_token.startswith("cltok_"))
        self.assertGreater(len(raw_token), 40)
        self.assertEqual(claimed["token_prefix"], raw_token[:12])
        self.assertEqual(claimed["gateway"], {
            "mcp_path": "/mcp",
            "whoami_path": "/api/whoami",
            "version": __version__,
        })
        token_created = models.parse_iso(created["created_at"])
        token_expires = models.parse_iso(claimed["expires_at"])
        self.assertEqual(
            int((token_expires - self.clock.now).total_seconds()), 604800
        )
        self.assertEqual(claimed["user"]["id"], "dana")
        self.assertEqual(claimed["user"]["display_name"], "Dana（合作方）")
        self.assertEqual(claimed["user"]["role"], "member")
        self.assertEqual(claimed["user"]["org"], "ocean-lab")
        self.assertEqual(claimed["user"]["clearance"], "AMBER")

        # 签发的 Token 可通过 authenticate_token 认证，过期后拒绝
        authed = self.auth.authenticate_token(raw_token)
        self.assertEqual(authed["user_id"], "dana")
        self.assertEqual(authed["token_id"], claimed["token_id"])
        self.assertEqual(authed["token_prefix"], claimed["token_prefix"])
        self.assertEqual(authed["label"], "Dana 工作站")
        self.clock.advance(604800)
        with self.assertRaises(AuthenticationError):
            self.auth.authenticate_token(raw_token)
        self.clock.now = token_created  # 回拨避免影响后续断言

        # 二次领取不重复发 Token，返回 CLAIMED 状态视图
        second = self.auth.check_and_claim_join_request(request_id, raw_secret, claim=True)
        self.assertEqual(second["status"], JOIN_CLAIMED)
        self.assertNotIn("token", second)
        self.assertEqual(len(self.auth.list_tokens(user_id="dana")), 1)

        # 审计链事件齐全且通过校验；数据库与审计链零明文 secret/token
        actions = [e["action"] for e in self._audit_events()]
        for expected_action in (
            "join_request_created",
            "join_request_decided",
            "join_request_claimed",
            "api_token_issued",
        ):
            self.assertIn(expected_action, actions)
        chain = self.store.verify_audit_chain()
        self.assertTrue(chain["valid"], chain)
        dump = self._db_dump()
        self.assertNotIn(raw_secret, dump)
        self.assertNotIn(raw_token, dump)
        self.assertNotIn(raw_secret, json.dumps(self._audit_events(), ensure_ascii=False))
        self.assertNotIn(raw_token, json.dumps(self._audit_events(), ensure_ascii=False))

    # ------------------------------------------------------------ 拒绝与默认用户

    def test_deny_flow_and_guest_auto_id_existing_user_not_overwritten(self) -> None:
        # 管理员 dave 可拒绝；拒绝后不可领取、不可重复决定
        denied_req = self.auth.create_join_request(
            "Eve（外部访客）", "远程数据核验协作", requested_user_id=""
        )
        denied_result = self.auth.decide_join_request(
            "dave", denied_req["request_id"], "deny", note="本轮暂不合作"
        )
        self.assertEqual(denied_result["status"], JOIN_DENIED)
        self.assertEqual(denied_result["decision"], "deny")
        self.assertEqual(denied_result["decided_by"], "dave")
        self.assertEqual(denied_result["decision_note"], "本轮暂不合作")
        self.assertIsNone(denied_result["approved_user_id"])
        denied_view = self.auth.check_and_claim_join_request(
            denied_req["request_id"], denied_req["claim_secret"], claim=True
        )
        self.assertEqual(denied_view["status"], JOIN_DENIED)
        self.assertNotIn("token", denied_view)
        self.assertEqual(self._join_notes("alice", denied_req["request_id"])[0]["is_read"], 1)
        self.assertEqual(self._join_notes("dave", denied_req["request_id"])[0]["is_read"], 1)
        with self.assertRaises(InvalidStateError):
            self.auth.decide_join_request("alice", denied_req["request_id"], "approve")
        with self.assertRaises(InvalidStateError):
            self.auth.decide_join_request("alice", denied_req["request_id"], "deny")

        # 未指定 requested_user_id 时批准自动生成 guest_<8位hex> 并自动注册
        guest_req = self.auth.create_join_request(
            "Lin（外部合作者）", "长期海洋观测联合分析", org="ocean-vis"
        )
        guest_decided = self.auth.decide_join_request(
            "alice",
            guest_req["request_id"],
            "approve",
            role="owner",
            clearance="RED",
            token_ttl_seconds=2592000,
        )
        guest_id = guest_decided["approved_user_id"]
        self.assertRegex(guest_id, r"^guest_[0-9a-f]{8}$")
        guest_claim = self.auth.check_and_claim_join_request(
            guest_req["request_id"], guest_req["claim_secret"]
        )
        self.assertEqual(guest_claim["status"], JOIN_CLAIMED)
        self.assertEqual(guest_claim["user"]["id"], guest_id)
        self.assertEqual(guest_claim["user"]["display_name"], "Lin（外部合作者）")
        self.assertEqual(guest_claim["user"]["role"], "owner")
        self.assertEqual(guest_claim["user"]["org"], "ocean-vis")
        self.assertEqual(guest_claim["user"]["clearance"], "RED")

        # 已存在用户不降权也不覆盖原角色/密级/显示名
        existing_req = self.auth.create_join_request(
            "Carol 远程设备", "共享目录协作", requested_user_id="carol"
        )
        self.auth.decide_join_request(
            "alice",
            existing_req["request_id"],
            "approve",
            role="owner",
            clearance="RED",
        )
        existing_claim = self.auth.check_and_claim_join_request(
            existing_req["request_id"], existing_req["claim_secret"]
        )
        self.assertEqual(existing_claim["status"], JOIN_CLAIMED)
        carol = self.store.get_user("carol")
        self.assertEqual(carol["role"], "member")
        self.assertEqual(carol["clearance"], "GREEN")
        self.assertEqual(carol["display_name"], "Carol（低权限成员）")

        # 机主审批时可传入 user_id 覆盖申请里的期望 ID
        override_req = self.auth.create_join_request(
            "Fred", "短期协作项目", requested_user_id="fred_old"
        )
        override_decided = self.auth.decide_join_request(
            "alice", override_req["request_id"], "approve", user_id="fred_new"
        )
        self.assertEqual(override_decided["approved_user_id"], "fred_new")
        override_claim = self.auth.check_and_claim_join_request(
            override_req["request_id"], override_req["claim_secret"]
        )
        self.assertEqual(override_claim["user"]["id"], "fred_new")

    # ------------------------------------------------------------ 过期与输入校验

    def test_expiry_is_lazy_for_pending_and_approved(self) -> None:
        pending_req = self.auth.create_join_request(
            "Expire One", "短时有效申请测试", ttl_seconds=60
        )
        # 恰好到期（expires_at <= now）即过期
        self.clock.advance(60)
        listed = self.auth.list_join_requests(status=JOIN_PENDING)
        self.assertEqual(listed, [])
        all_rows = self.auth.list_join_requests()
        row = next(r for r in all_rows if r["id"] == pending_req["request_id"])
        self.assertEqual(row["status"], JOIN_EXPIRED)
        expired_view = self.auth.check_and_claim_join_request(
            pending_req["request_id"], pending_req["claim_secret"]
        )
        self.assertEqual(expired_view["status"], JOIN_EXPIRED)
        self.assertNotIn("token", expired_view)
        with self.assertRaises(InvalidStateError):
            self.auth.decide_join_request("alice", pending_req["request_id"], "approve")

        # 已批准但超过申请有效期仍未领取：惰性置为 EXPIRED，不签发 Token
        approved_req = self.auth.create_join_request(
            "Expire Two", "批准后超时领取测试", requested_user_id="expire2", ttl_seconds=60
        )
        self.auth.decide_join_request("alice", approved_req["request_id"], "approve")
        self.clock.advance(61)
        expired_approved = self.auth.check_and_claim_join_request(
            approved_req["request_id"], approved_req["claim_secret"], claim=True
        )
        self.assertEqual(expired_approved["status"], JOIN_EXPIRED)
        self.assertNotIn("token", expired_approved)
        self.assertIsNone(self.store.get_user("expire2"))
        self.assertEqual(self.auth.list_tokens(user_id="expire2"), [])

    def test_create_join_request_input_validation(self) -> None:
        invalid_cases = [
            {"requester_name": "", "purpose": "合法用途"},
            {"requester_name": "x" * 81, "purpose": "合法用途"},
            {"requester_name": "访客甲", "purpose": "ab"},
            {"requester_name": "访客甲", "purpose": "x" * 301},
        ]
        for kwargs in invalid_cases:
            with self.assertRaises(ValidationError):
                self.auth.create_join_request(**kwargs)
        with self.assertRaises(ValidationError):
            self.auth.create_join_request("访客乙", "合法用途", org="o" * 81)
        with self.assertRaises(ValidationError):
            self.auth.create_join_request("访客乙", "合法用途", label="l" * 81)
        with self.assertRaises(ValidationError):
            self.auth.create_join_request(
                "访客乙", "合法用途", requested_user_id="bad user id"
            )
        with self.assertRaises(ValidationError):
            self.auth.create_join_request("访客乙", "合法用途", ttl_seconds=59)
        with self.assertRaises(ValidationError):
            self.auth.create_join_request(
                "访客乙", "合法用途", ttl_seconds=7 * 24 * 3600 + 1
            )
        with self.assertRaises(ValidationError):
            self.auth.create_join_request("访客乙", "合法用途", ttl_seconds=True)
        self.assertEqual(
            self.store.conn.execute("SELECT COUNT(*) AS c FROM join_requests").fetchone()["c"],
            0,
        )

    def test_notify_dispatch_failure_is_silently_ignored(self) -> None:
        with mock.patch(
            "clearlink.remote_auth.notify.dispatch_notification",
            side_effect=RuntimeError("webhook down"),
        ) as patched:
            created = self.auth.create_join_request(
                "Grace", "通知失败不能阻塞建联申请"
            )
        self.assertEqual(created["status"], JOIN_PENDING)
        self.assertGreaterEqual(patched.call_count, 2)
        self.assertEqual(
            len(self._join_notes("alice", created["request_id"])), 1
        )
        self.assertEqual(
            len(self._join_notes("dave", created["request_id"])), 1
        )

    # ------------------------------------------------------------ 冒名接管与账号冲突防护

    def test_decide_rejects_binding_to_admin_approver_or_high_privilege_existing_user(self) -> None:
        self.store.upsert_user(
            "olivia",
            "Olivia（另一位机主）",
            role="owner",
            org="demo-team",
            clearance="GREEN",
            created_at=models.iso(self.clock.now),
        )
        self.store.upsert_user(
            "redmember",
            "高密级成员",
            role="member",
            org="demo-team",
            clearance="RED",
            created_at=models.iso(self.clock.now),
        )

        # 既有 admin
        req_admin = self.auth.create_join_request(
            "冒充管理员", "试图绑定管理员账号", requested_user_id="dave"
        )
        with self.assertRaises(ValidationError) as ctx:
            self.auth.decide_join_request("alice", req_admin["request_id"], "approve")
        self.assertIn(
            "不能通过远程敲门将访客绑定到管理员或审批人本人账号，请分配新的协作账号 ID",
            str(ctx.exception),
        )

        # 审批人本人（机主 alice）
        req_self = self.auth.create_join_request(
            "冒充机主本人", "试图绑定审批人本人", requested_user_id="alice"
        )
        with self.assertRaises(ValidationError) as ctx:
            self.auth.decide_join_request("alice", req_self["request_id"], "approve")
        self.assertIn("管理员或审批人本人账号", str(ctx.exception))

        # 审批时 user_id 显式覆盖为 admin 也应拒绝
        req_override_admin = self.auth.create_join_request(
            "正常访客", "覆盖为管理员应被拒绝"
        )
        with self.assertRaises(ValidationError) as ctx:
            self.auth.decide_join_request(
                "alice", req_override_admin["request_id"], "approve", user_id="dave"
            )
        self.assertIn("管理员或审批人本人账号", str(ctx.exception))

        # 既有 owner（非审批人本人）而以 member 批准 -> 拒绝
        req_owner = self.auth.create_join_request(
            "绑定既有 owner", "以 member 批准应拒绝", requested_user_id="olivia"
        )
        with self.assertRaises(ValidationError) as ctx:
            self.auth.decide_join_request(
                "alice",
                req_owner["request_id"],
                "approve",
                role="member",
                clearance="AMBER",
            )
        self.assertIn(
            "目标账号已存在且权限高于当前批准等级，请分配新的协作账号 ID 或显式匹配角色密级",
            str(ctx.exception),
        )

        # 既有用户密级高于本次批准密级 -> 拒绝
        req_high_clearance = self.auth.create_join_request(
            "高密级成员", "批准密级低于现有用户", requested_user_id="redmember"
        )
        with self.assertRaises(ValidationError) as ctx:
            self.auth.decide_join_request(
                "alice",
                req_high_clearance["request_id"],
                "approve",
                role="member",
                clearance="AMBER",
            )
        self.assertIn("目标账号已存在且权限高于当前批准等级", str(ctx.exception))

        # 以上被拒绝的申请均保持 PENDING，且没有创建 Token
        for req in (req_admin, req_self, req_override_admin, req_owner, req_high_clearance):
            self.assertEqual(
                self.auth.get_join_request(req["request_id"])["status"], JOIN_PENDING
            )
        self.assertEqual(self.auth.list_tokens(), [])

    def test_claim_defensive_recheck_rejects_privilege_tamper(self) -> None:
        self.store.upsert_user(
            "redmember2",
            "高密级成员二",
            role="member",
            org="demo-team",
            clearance="RED",
            created_at=models.iso(self.clock.now),
        )
        self.store.upsert_user(
            "olivia2",
            "另一位机主二",
            role="owner",
            org="demo-team",
            clearance="GREEN",
            created_at=models.iso(self.clock.now),
        )
        created = self.auth.create_join_request(
            "Tamper Guest", "领取前防御性复查测试", requested_user_id="tamper_guest"
        )
        rid = created["request_id"]
        secret = created["claim_secret"]
        self.auth.decide_join_request(
            "alice", rid, "approve", role="member", clearance="AMBER"
        )

        tamper_cases = [
            ("dave", "member", "AMBER"),  # 篡改为 admin
            ("alice", "owner", "RED"),  # 篡改为审批人本人
            ("redmember2", "member", "AMBER"),  # 既有用户密级高于批准密级
            ("olivia2", "member", "AMBER"),  # 既有用户角色高于批准角色
        ]
        for target_uid, target_role, target_clearance in tamper_cases:
            with self.store.transaction():
                self.store.conn.execute(
                    """UPDATE join_requests
                    SET approved_user_id=?, approved_role=?, approved_clearance=?
                    WHERE id=?""",
                    (target_uid, target_role, target_clearance, rid),
                )
            with self.assertRaises(PermissionDeniedError):
                self.auth.check_and_claim_join_request(rid, secret)
            # 拒绝签发后事务回滚，申请仍为 APPROVED 且未产生 Token
            self.assertEqual(
                self.auth.get_join_request(rid)["status"], JOIN_APPROVED
            )
            self.assertEqual(self.auth.list_tokens(), [])

        # 恢复合法批准信息后可正常领取 Token
        with self.store.transaction():
            self.store.conn.execute(
                """UPDATE join_requests
                SET approved_user_id=?, approved_role=?, approved_clearance=?
                WHERE id=?""",
                ("tamper_guest", "member", "AMBER", rid),
            )
        claimed = self.auth.check_and_claim_join_request(rid, secret)
        self.assertEqual(claimed["status"], JOIN_CLAIMED)
        self.assertEqual(claimed["user"]["id"], "tamper_guest")

    # ------------------------------------------------------------ High #3 控制字符拒绝

    def test_control_chars_rejected_across_join_invite_and_decide(self) -> None:
        bad_values = [
            "访客\x1b[31m",
            "访客\x1b]8;;https://evil.example\x07",
            "访客\r",
            "访客\n换行",
            "访客\t制表",
            "访客\x7f",
            "访客\x9b31m",
            "访客\x9f",
        ]
        for bad in bad_values:
            with self.assertRaises(ValidationError) as ctx:
                self.auth.create_join_request(bad, "合法用途说明")
            self.assertIn("requester_name 不能包含控制字符", str(ctx.exception))
            with self.assertRaises(ValidationError) as ctx:
                self.auth.create_join_request("正常访客", f"合法用途{bad}")
            self.assertIn("purpose 不能包含控制字符", str(ctx.exception))
            with self.assertRaises(ValidationError) as ctx:
                self.auth.create_join_request("正常访客", "合法用途说明", org=bad)
            self.assertIn("org 不能包含控制字符", str(ctx.exception))
            with self.assertRaises(ValidationError) as ctx:
                self.auth.create_join_request("正常访客", "合法用途说明", label=bad)
            self.assertIn("label 不能包含控制字符", str(ctx.exception))
            with self.assertRaises(ValidationError) as ctx:
                self.auth.create_join_request(
                    "正常访客", "合法用途说明", requested_user_id=f"user{bad}"
                )
            self.assertIn("requested_user_id 不能包含控制字符", str(ctx.exception))

        # 配对邀请的目标用户/显示名/组织/备注同样拒绝控制字符
        for bad in ("bob\x1b[31m", "bob\x1b]8;;x\x07", "bob\r", "bob\t", "bob\x9f"):
            with self.assertRaises(ValidationError) as ctx:
                self.auth.create_invite("alice", bad)
            self.assertIn("target_user_id 不能包含控制字符", str(ctx.exception))
            with self.assertRaises(ValidationError) as ctx:
                self.auth.create_invite("alice", "bob", display_name=f"Bob{bad}")
            self.assertIn("display_name 不能包含控制字符", str(ctx.exception))
            with self.assertRaises(ValidationError) as ctx:
                self.auth.create_invite("alice", "bob", org=f"org{bad}")
            self.assertIn("org 不能包含控制字符", str(ctx.exception))
            with self.assertRaises(ValidationError) as ctx:
                self.auth.create_invite("alice", "bob", note=f"note{bad}")
            self.assertIn("note 不能包含控制字符", str(ctx.exception))
        self.assertEqual(self.auth.list_invites(), [])

        # 审批备注与覆盖 user_id 也拒绝控制字符
        req = self.auth.create_join_request(
            "正常访客", "审批控制字符校验", requested_user_id="normal_user"
        )
        with self.assertRaises(ValidationError) as ctx:
            self.auth.decide_join_request("alice", req["request_id"], "approve", note="备注\r\x1b[31m")
        self.assertIn("note 不能包含控制字符", str(ctx.exception))
        with self.assertRaises(ValidationError) as ctx:
            self.auth.decide_join_request(
                "alice", req["request_id"], "approve", user_id="new\x1b[31m"
            )
        self.assertIn("user_id 不能包含控制字符", str(ctx.exception))
        with self.assertRaises(ValidationError) as ctx:
            self.auth.decide_join_request(
                "alice", req["request_id"], "deny", note="拒绝\t原因"
            )
        self.assertIn("note 不能包含控制字符", str(ctx.exception))
        self.assertEqual(
            self.auth.get_join_request(req["request_id"])["status"], JOIN_PENDING
        )

    # ------------------------------------------------------------ 服务端真取消 CANCELLED

    def test_cancel_join_request_state_machine_and_audit_redaction(self) -> None:
        self.assertEqual(JOIN_STATUS_CANCELLED, "CANCELLED")
        self.assertEqual(JOIN_CANCELLED, "CANCELLED")
        created = self.auth.create_join_request(
            "取消测试访客",
            "验证服务端取消状态机",
            requested_user_id="cancel_user",
            org="ocean-lab",
        )
        rid = created["request_id"]
        secret = created["claim_secret"]

        # 空参数 / 错误密钥 / 不存在记录统一鉴权错误且不泄露是否存在
        for bad_rid, bad_secret in (
            (rid, ""),
            ("", secret),
            (rid, "clsec_wrong_secret"),
            ("join_does_not_exist", secret),
        ):
            with self.assertRaises(AuthenticationError) as ctx:
                self.auth.cancel_join_request(bad_rid, bad_secret)
            self.assertIn("建联申请凭证无效", str(ctx.exception))
        self.assertEqual(
            self.auth.get_join_request(rid)["status"], JOIN_PENDING
        )

        cancelled = self.auth.cancel_join_request(rid, secret)
        self.assertEqual(cancelled["status"], JOIN_STATUS_CANCELLED)
        self.assertEqual(cancelled["decision_note"], "cancelled_by_requester")
        self.assertIsNotNone(cancelled["decided_at"])
        self.assertEqual(cancelled["already_cancelled"], False)
        self.assertNotIn("claim_secret_hash", cancelled)

        # PENDING 队列不再包含孤儿；CANCELLED 筛选可见
        self.assertEqual(self.auth.list_join_requests(status="PENDING"), [])
        listed = self.auth.list_join_requests(status="CANCELLED")
        self.assertEqual([row["request_id"] for row in listed], [rid])
        self.assertNotIn(secret, json.dumps(listed, ensure_ascii=False))

        # 不可再批准/拒绝/领取，已取消可幂等返回
        with self.assertRaises(InvalidStateError):
            self.auth.decide_join_request("alice", rid, "approve")
        with self.assertRaises(InvalidStateError):
            self.auth.decide_join_request("alice", rid, "deny")
        view = self.auth.check_and_claim_join_request(rid, secret, claim=True)
        self.assertEqual(view["status"], JOIN_STATUS_CANCELLED)
        self.assertNotIn("token", view)
        again = self.auth.cancel_join_request(rid, secret)
        self.assertEqual(again["status"], JOIN_STATUS_CANCELLED)
        self.assertTrue(again["already_cancelled"])

        # 审计 join_request_cancelled 仅含脱敏元数据，绝不含明文或前缀
        events = [
            e for e in self._audit_events() if e["action"] == "join_request_cancelled"
        ]
        self.assertEqual(len(events), 1)
        detail_blob = json.dumps(events[0]["detail"], ensure_ascii=False)
        self.assertNotIn(secret, detail_blob)
        self.assertNotIn(secret[:12], detail_blob)
        self.assertEqual(events[0]["detail"]["request_id"], rid)
        self.assertEqual(
            events[0]["detail"]["decision_note"], "cancelled_by_requester"
        )
        self.assertTrue(self.store.verify_audit_chain()["valid"])
        self.assertNotIn(secret, self._db_dump())

        # 已 APPROVED / DENIED / CLAIMED / EXPIRED 均拒绝取消
        approved = self.auth.create_join_request(
            "已批准访客", "已批准不可取消", requested_user_id="cancel_approved"
        )
        self.auth.decide_join_request("alice", approved["request_id"], "approve")
        with self.assertRaises(InvalidStateError):
            self.auth.cancel_join_request(
                approved["request_id"], approved["claim_secret"]
            )
        self.assertEqual(
            self.auth.get_join_request(approved["request_id"])["status"],
            JOIN_APPROVED,
        )

        denied = self.auth.create_join_request(
            "已拒绝访客", "已拒绝不可取消", requested_user_id="cancel_denied"
        )
        self.auth.decide_join_request("alice", denied["request_id"], "deny")
        with self.assertRaises(InvalidStateError):
            self.auth.cancel_join_request(
                denied["request_id"], denied["claim_secret"]
            )
        self.assertEqual(
            self.auth.get_join_request(denied["request_id"])["status"],
            JOIN_DENIED,
        )

        claimed_req = self.auth.create_join_request(
            "已领取访客", "已领取不可取消", requested_user_id="cancel_claimed"
        )
        self.auth.decide_join_request(
            "alice", claimed_req["request_id"], "approve"
        )
        claimed = self.auth.check_and_claim_join_request(
            claimed_req["request_id"], claimed_req["claim_secret"]
        )
        self.assertEqual(claimed["status"], JOIN_CLAIMED)
        with self.assertRaises(InvalidStateError):
            self.auth.cancel_join_request(
                claimed_req["request_id"], claimed_req["claim_secret"]
            )

        expiring = self.auth.create_join_request(
            "将过期访客", "过期不可取消", requested_user_id="cancel_expired"
        )
        self.clock.advance(86401)
        with self.assertRaises(InvalidStateError):
            self.auth.cancel_join_request(
                expiring["request_id"], expiring["claim_secret"]
            )
        self.assertEqual(
            self.auth.get_join_request(expiring["request_id"])["status"],
            JOIN_EXPIRED,
        )

    def test_cancel_join_request_migrates_legacy_check_constraint(self) -> None:
        legacy_db = self.tmpdir / "legacy_join.db"
        store = Store(legacy_db)
        self.addCleanup(store.close)
        raw_secret = "clsec_legacy_cancel_secret_123"
        request_id = "join_legacy_cancel_1"
        now_iso = models.iso(self.clock.now)
        with store.transaction():
            store.conn.execute(
                """CREATE TABLE join_requests (
                    id TEXT PRIMARY KEY,
                    requester_name TEXT NOT NULL,
                    requested_user_id TEXT NOT NULL DEFAULT '',
                    org TEXT NOT NULL DEFAULT 'remote-collab',
                    purpose TEXT NOT NULL,
                    label TEXT NOT NULL DEFAULT '',
                    claim_secret_hash TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL DEFAULT 'PENDING'
                        CHECK(status IN ('PENDING','APPROVED','DENIED','CLAIMED','EXPIRED')),
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    decided_by TEXT,
                    decided_at TEXT,
                    decision_note TEXT NOT NULL DEFAULT '',
                    approved_user_id TEXT,
                    approved_role TEXT,
                    approved_clearance TEXT,
                    token_ttl_seconds INTEGER,
                    claimed_at TEXT,
                    claimed_token_id TEXT
                )"""
            )
            store.conn.execute(
                """INSERT INTO join_requests
                (id, requester_name, requested_user_id, org, purpose, label,
                 claim_secret_hash, status, created_at, expires_at)
                VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (
                    request_id,
                    "旧库访客",
                    "legacy_cancel_user",
                    "legacy-org",
                    "旧库迁移取消验证",
                    "",
                    hashlib.sha256(raw_secret.encode("utf-8")).hexdigest(),
                    "PENDING",
                    now_iso,
                    models.iso(self.clock.now + timedelta(seconds=3600)),
                ),
            )
        # 构造 RemoteAuthStore 触发旧 CHECK 约束表无损重建
        auth = RemoteAuthStore(store, clock=self.clock)
        result = auth.cancel_join_request(request_id, raw_secret)
        self.assertEqual(result["status"], JOIN_STATUS_CANCELLED)
        self.assertEqual(auth.list_join_requests(status="PENDING"), [])
        self.assertEqual(
            auth.get_join_request(request_id)["requester_name"], "旧库访客"
        )


class _RedirectCaught(Exception):
    """捕获 303 重定向，避免 urllib 自动跟随。"""

    def __init__(self, status, location, headers, body):
        super().__init__(f"redirect {status}")
        self.status = status
        self.location = location
        self.headers = headers
        self.body = body


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            body = fp.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
        raise _RedirectCaught(code, headers.get("Location", ""), dict(headers), body)


class WebRemoteTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_join_web_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.db_path = self.tmpdir / "clearlink.db"
        self.store = Store(self.db_path)
        self.addCleanup(self.store.close)
        seed_demo(self.store)
        self.auth = RemoteAuthStore(self.store)
        self.server = make_server(
            "127.0.0.1", 0, db_path=self.db_path, default_user="alice"
        )
        self.token = self.server.access_token
        self.csrf = self.server.csrf_token
        self.assertTrue(self.token)
        self.assertTrue(self.csrf)
        self.base_url, self.thread = self._serve(self.server)
        self.addCleanup(self._stop_server, self.server, self.thread)
        self.opener = urllib.request.build_opener(_NoRedirectHandler())

    def _serve(self, server):
        port = server.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        thread.start()
        return base_url, thread

    def _stop_server(self, server, thread):
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    def _extra_server(self, user):
        server = make_server(
            "127.0.0.1", 0, db_path=self.db_path, default_user=user
        )
        base_url, thread = self._serve(server)
        self.addCleanup(self._stop_server, server, thread)
        return server, base_url, thread

    def _fetch(
        self,
        path,
        *,
        form=None,
        headers=None,
        add_csrf=True,
        token=True,
        base_url=None,
        access_token=None,
        csrf=None,
    ):
        base = base_url or self.base_url
        tok = self.token if access_token is None else access_token
        csrf_tok = self.csrf if csrf is None else csrf
        url = base + path
        if token and tok:
            sep = "&" if "?" in url else "?"
            url = url + sep + urllib.parse.urlencode({"token": tok})
        if form is not None:
            items = list(form.items()) if isinstance(form, dict) else list(form)
            if add_csrf and not any(key == "csrf_token" for key, _ in items):
                items.append(("csrf_token", csrf_tok))
            data = urllib.parse.urlencode(items).encode("utf-8")
            req_headers = {"Content-Type": "application/x-www-form-urlencoded"}
            if headers:
                req_headers.update(headers)
            req = urllib.request.Request(
                url, data=data, headers=req_headers, method="POST"
            )
        else:
            req = urllib.request.Request(url, headers=headers or {}, method="GET")
        try:
            with self.opener.open(req, timeout=15) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return resp.status, body, dict(resp.headers), ""
        except _RedirectCaught as exc:
            return exc.status, exc.body, exc.headers, exc.location
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read().decode("utf-8", errors="replace")
            finally:
                exc.close()
            return exc.code, body, dict(exc.headers or {}), ""

    # ------------------------------------------------------------ 工具

    def _join_row(self, request_id: str) -> Optional[Dict[str, Any]]:
        row = self.store.conn.execute(
            "SELECT * FROM join_requests WHERE id=?", (request_id,)
        ).fetchone()
        return dict(row) if row is not None else None

    def _db_dump(self) -> str:
        tables = [
            row["name"]
            for row in self.store.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
            if row["name"] != "sqlite_sequence"
        ]
        parts: List[str] = []
        for table in tables:
            for row in self.store.conn.execute(f'SELECT * FROM "{table}"').fetchall():
                parts.append(json.dumps(dict(row), ensure_ascii=False, default=str))
        return "\n".join(parts)

    @staticmethod
    def _extract_invite_code(body: str) -> str:
        text = html.unescape(body)
        match = re.search(r'id="invite-code"[^>]*value="([^"]+)"', text)
        if match:
            return match.group(1)
        raise AssertionError("响应页缺少 invite-code 一次性配对码")

    # ------------------------------------------------------------ 页面与通知

    def test_owner_remote_page_nav_badge_home_banner_and_notifications(self) -> None:
        created = self.auth.create_join_request(
            "Dana（合作方）",
            "联合分析海洋遥感数据",
            requested_user_id="dana",
            org="ocean-lab",
            label="联合课题",
        )
        request_id = created["request_id"]
        raw_secret = created["claim_secret"]

        # 机主首页：6 项导航 + 远程协作角标 + 顶部提示卡
        status, home, _, _ = self._fetch("/")
        self.assertEqual(status, 200)
        for label, href in (
            ("待审批", 'href="/"'),
            ("远程协作", 'href="/remote"'),
            ("已发授权", 'href="/grants"'),
            ("审批历史", 'href="/history"'),
            ("数据目录", 'href="/catalog"'),
            ("审计日志", 'href="/audit"'),
        ):
            self.assertIn(label, home)
            self.assertIn(href, home)
        self.assertIn('id="nav-remote-badge"', home)
        self.assertRegex(home, r'id="nav-remote-badge">1</span>')
        self.assertIn('id="join-pending-banner"', home)
        self.assertIn("有 1 条远程建联申请待审批", home)
        self.assertIn("前往远程协作页处理", home)
        self.assertIn('href="/remote"', home)
        self.assertNotIn(raw_secret, home)

        # /api/notifications 保留原字段并新增 pending_join_count
        status, body, headers, _ = self._fetch("/api/notifications")
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers.get("Content-Type", ""))
        data = json.loads(body)
        for key in (
            "viewer",
            "pending_count",
            "unread_count",
            "latest_request_id",
            "notifications",
            "pending_join_count",
        ):
            self.assertIn(key, data)
        self.assertEqual(data["pending_join_count"], 1)
        self.assertTrue(data["notifications"])
        self.assertTrue(
            any(
                n.get("request_id") == request_id
                and n.get("kind") == "join_requested"
                and n.get("title") == "新的远程建联申请"
                for n in data["notifications"]
            )
        )
        self.assertNotIn(raw_secret, body)

        # /remote 页面内容：待审申请表单、邀请表单、Token 管理区
        status, page, _, _ = self._fetch("/remote")
        self.assertEqual(status, 200)
        self.assertIn("远程协作", page)
        self.assertIn(request_id, page)
        self.assertIn("Dana（合作方）", page)
        self.assertIn("ocean-lab", page)
        self.assertIn("联合分析海洋遥感数据", page)
        self.assertIn('action="/remote/join/decide"', page)
        self.assertIn(f'name="request_id" value="{request_id}"', page)
        self.assertIn('name="user_id"', page)
        self.assertIn('value="dana"', page)
        self.assertIn('name="role"', page)
        self.assertIn('value="member"', page)
        self.assertIn('value="owner"', page)
        self.assertIn('name="token_ttl_seconds"', page)
        self.assertIn('value="604800"', page)
        self.assertIn('value="2592000"', page)
        self.assertIn('value="7776000"', page)
        self.assertIn("7天", page)
        self.assertIn("30天", page)
        self.assertIn("90天", page)
        self.assertIn('name="note"', page)
        self.assertIn("批准建联", page)
        self.assertIn("拒绝", page)
        self.assertIn('action="/remote/invite"', page)
        self.assertIn('name="target_user_id"', page)
        self.assertIn('name="display_name"', page)
        self.assertIn('name="public_url"', page)
        self.assertIn("生成一次性邀请", page)
        self.assertIn("远程合作方访问凭证", page)
        self.assertIn("暂无远程访问凭证", page)
        self.assertIn("<details", page)
        self.assertIn("已处理建联记录（0）", page)
        self.assertNotIn(raw_secret, page)
        self.assertNotIn("claim_secret_hash", page)

    def test_remote_page_escapes_untrusted_dynamic_text(self) -> None:
        created = self.auth.create_join_request(
            '<script>alert("j")</script>',
            '<img src=x onerror=alert(1)>联合分析',
            requested_user_id="safe-u",
            org="<b onmouseover=alert(2)>org</b>",
            label="<svg onload=alert(3)>",
        )
        self.assertEqual(created["status"], JOIN_PENDING)
        status, page, _, _ = self._fetch("/remote")
        self.assertEqual(status, 200)
        for raw in (
            '<script>alert("j")</script>',
            "<img src=x onerror=alert(1)>",
            "<b onmouseover=alert(2)>org</b>",
            "<svg onload=alert(3)>",
        ):
            self.assertNotIn(raw, page)
        self.assertIn("&lt;script&gt;alert(&quot;j&quot;)&lt;/script&gt;", page)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", page)
        status, home, _, _ = self._fetch("/")
        self.assertEqual(status, 200)
        self.assertNotIn('<img src=x onerror=alert(1)>', home)

    # ------------------------------------------------------------ 批准 / 拒绝

    def test_remote_join_decide_forms_approve_deny_and_processed_records(self) -> None:
        req1 = self.auth.create_join_request(
            "Dana", "联合分析海洋遥感数据", requested_user_id="dana"
        )
        req2 = self.auth.create_join_request(
            "Eve", "短期核验任务", requested_user_id="eve"
        )
        rid1, rid2 = req1["request_id"], req2["request_id"]

        # 批准 req1（表单提交）
        status, body, headers, location = self._fetch(
            "/remote/join/decide",
            form={
                "user": "alice",
                "request_id": rid1,
                "user_id": "dana",
                "role": "member",
                "token_ttl_seconds": "604800",
                "note": "批准建立协作",
                "decision": "approve",
            },
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 303, body)
        self.assertEqual(location, "/remote#join-decided")
        self.assertNotIn("token=", location)
        self.assertIn("clearlink_session=", headers.get("Set-Cookie", ""))
        row1 = self._join_row(rid1)
        self.assertEqual(row1["status"], JOIN_APPROVED)
        self.assertEqual(row1["approved_user_id"], "dana")
        self.assertEqual(row1["approved_role"], "member")
        self.assertEqual(row1["approved_clearance"], "AMBER")
        self.assertEqual(row1["token_ttl_seconds"], 604800)
        self.assertEqual(row1["decided_by"], "alice")
        self.assertEqual(row1["decision_note"], "批准建立协作")
        # req1 通知已读，req2 仍未读
        note1 = [
            n for n in self.store.list_notifications("alice", limit=100)
            if n.get("request_id") == rid1
        ][0]
        note2 = [
            n for n in self.store.list_notifications("alice", limit=100)
            if n.get("request_id") == rid2
        ][0]
        self.assertEqual(note1["is_read"], 1)
        self.assertEqual(note2["is_read"], 0)

        # 页面：待审 1 条，已处理折叠区展示 APPROVED/dana，角标同步
        status, page, _, _ = self._fetch("/remote")
        self.assertEqual(status, 200)
        self.assertIn(rid1, page)
        self.assertIn("已处理建联记录（1）", page)
        self.assertIn("APPROVED", page)
        self.assertIn("dana", page)
        self.assertIn(rid2, page)
        self.assertRegex(page, r'id="nav-remote-badge">1</span>')
        status, home, _, _ = self._fetch("/")
        self.assertEqual(status, 200)
        self.assertIn("有 1 条远程建联申请待审批", home)

        # 拒绝 req2（表单提交）
        status, body, headers, location = self._fetch(
            "/remote/join/decide",
            form={
                "user": "alice",
                "request_id": rid2,
                "decision": "deny",
                "note": "本轮暂不合作",
            },
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 303, body)
        self.assertEqual(location, "/remote#join-decided")
        self.assertNotIn("token=", location)
        self.assertIn("clearlink_session=", headers.get("Set-Cookie", ""))
        row2 = self._join_row(rid2)
        self.assertEqual(row2["status"], JOIN_DENIED)
        self.assertEqual(row2["decided_by"], "alice")
        self.assertEqual(row2["decision_note"], "本轮暂不合作")
        self.assertIsNone(row2["approved_user_id"])

        status, home, _, _ = self._fetch("/")
        self.assertEqual(status, 200)
        self.assertNotIn('id="join-pending-banner"', home)
        self.assertNotIn('id="nav-remote-badge"', home)
        data = json.loads(self._fetch("/api/notifications")[1])
        self.assertEqual(data["pending_join_count"], 0)

        # 非法提交：错误 decision / 授予 admin / 非法 TTL / 重复处理均拒绝且不改变状态
        req3 = self.auth.create_join_request(
            "Frank", "待验证非法表单提交", requested_user_id="frank"
        )
        rid3 = req3["request_id"]
        status, body, _, _ = self._fetch(
            "/remote/join/decide",
            form={"request_id": rid3, "decision": "maybe"},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 400, body)
        self.assertIn("VALIDATION_ERROR", body)
        status, body, _, _ = self._fetch(
            "/remote/join/decide",
            form={"request_id": rid3, "decision": "approve", "role": "admin"},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 400, body)
        self.assertIn("VALIDATION_ERROR", body)
        status, body, _, _ = self._fetch(
            "/remote/join/decide",
            form={
                "request_id": rid3,
                "decision": "approve",
                "role": "member",
                "token_ttl_seconds": "10",
            },
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 400, body)
        self.assertIn("VALIDATION_ERROR", body)
        status, body, _, _ = self._fetch(
            "/remote/join/decide",
            form={"user": "alice"},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 400, body)
        self.assertIn("VALIDATION_ERROR", body)
        self.assertEqual(self._join_row(rid3)["status"], JOIN_PENDING)
        # 重复处理已批准申请 -> 409 INVALID_STATE
        status, body, _, _ = self._fetch(
            "/remote/join/decide",
            form={"request_id": rid1, "decision": "approve"},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 409, body)
        self.assertIn("INVALID_STATE", body)

    # ------------------------------------------------------------ 一次性邀请

    def test_remote_invite_one_time_credentials_in_response_body_only(self) -> None:
        status, body, headers, location = self._fetch(
            "/remote/invite",
            form={
                "user": "alice",
                "target_user_id": "partner1",
                "display_name": "合作方一号",
                "role": "member",
                "public_url": "https://alice.ts.net",
            },
            headers={"Origin": self.base_url},
        )
        # 直接 200 HTML 响应页展示明文，不重定向、不写入 Location/URL
        self.assertEqual(status, 200, body)
        self.assertEqual(location, "")
        self.assertNotIn("Location", headers)
        self.assertIn("text/html", headers.get("Content-Type", ""))
        code = self._extract_invite_code(body)
        self.assertRegex(code, r"^clpair_[A-Za-z0-9_-]{20,}$")
        unescaped = html.unescape(body)
        expected_invite_uri = (
            "clearlink-invite://v1?url=https%3A%2F%2Falice.ts.net&code=" + code
        )
        self.assertIn("clearlink-invite://v1?url=", body)
        self.assertIn(expected_invite_uri, unescaped)
        expected_join_cmd = (
            f'python scripts/clearlink.py join "{expected_invite_uri}"'
        )
        self.assertIn(expected_join_cmd, unescaped)
        self.assertIn("一次性明文凭证仅在本页显示一次", body)
        self.assertIn("离开本页", body)
        self.assertIn("不再展示明文", body)
        self.assertIn("复制 join 命令", body)

        # 数据库与审计链仅存配对码哈希（前缀为安全展示字段），不存明文完整 code
        invite_rows = self.auth.list_invites()
        self.assertEqual(len(invite_rows), 1)
        self.assertEqual(
            invite_rows[0]["target_user_id"], "partner1"
        )
        raw_row = self.store.conn.execute(
            "SELECT * FROM pairing_invites"
        ).fetchone()
        self.assertEqual(
            raw_row["code_hash"], hashlib.sha256(code.encode("utf-8")).hexdigest()
        )
        self.assertNotIn(code, self._db_dump())
        self.assertNotIn(
            code, json.dumps(self.store.list_audit(1000), ensure_ascii=False)
        )

        # 再次 GET /remote 不重新展示已生成的配对码明文
        status, page, _, _ = self._fetch("/remote")
        self.assertEqual(status, 200)
        self.assertNotIn(code, page)

        # 配对码仍可一次性兑换
        claimed = self.auth.claim_invite(code)
        self.assertEqual(claimed["user"]["id"], "partner1")
        with self.assertRaises(AuthenticationError):
            self.auth.claim_invite(code)

        # 不填 public_url：仍生成配对码与黄色引导提示，但绝不输出 <网关URL> 假占位命令
        status, body2, headers2, _ = self._fetch(
            "/remote/invite",
            form={
                "user": "alice",
                "target_user_id": "partner2",
                "display_name": "合作方二号",
                "role": "member",
                "public_url": "",
            },
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 200, body2)
        self.assertEqual(headers2.get("Location", ""), "")
        code2 = self._extract_invite_code(body2)
        self.assertNotEqual(code2, code)
        self.assertIn("未填写对外网关地址", body2)
        self.assertIn("warning-box", body2)
        self.assertNotIn("<网关URL>", body2)
        self.assertNotIn("--url <网关URL>", html.unescape(body2))
        self.assertNotIn(
            f'python scripts/clearlink.py join --url <网关URL> --code "{code2}"',
            html.unescape(body2),
        )
        self.assertNotIn("<svg", body2)
        # 一次性明文响应禁止缓存
        self.assertIn("no-store", headers2.get("Cache-Control", ""))
        self.assertIn("no-cache", headers2.get("Pragma", ""))

        # 非法角色（admin）与缺失合作方 ID 拒绝，不新增邀请
        before_count = len(self.auth.list_invites())
        status, body_bad, _, _ = self._fetch(
            "/remote/invite",
            form={"target_user_id": "x1", "role": "admin"},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 400, body_bad)
        self.assertIn("VALIDATION_ERROR", body_bad)
        status, body_bad, _, _ = self._fetch(
            "/remote/invite",
            form={"role": "member"},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 400, body_bad)
        self.assertIn("VALIDATION_ERROR", body_bad)
        self.assertEqual(len(self.auth.list_invites()), before_count)

    # ------------------------------------------------------------ Token 吊销

    def test_remote_token_table_and_revoke_via_form(self) -> None:
        created = self.auth.create_join_request(
            "Eve", "远程数据核验协作", requested_user_id="eve"
        )
        self.auth.decide_join_request(
            "alice",
            created["request_id"],
            "approve",
            role="member",
            token_ttl_seconds=2592000,
        )
        claim = self.auth.check_and_claim_join_request(
            created["request_id"], created["claim_secret"], label="Eve 笔记本"
        )
        self.assertEqual(claim["status"], JOIN_CLAIMED)
        raw_token = claim["token"]
        token_id = claim["token_id"]
        prefix = claim["token_prefix"]
        self.assertEqual(self.auth.authenticate_token(raw_token)["user_id"], "eve")

        # /remote 列出 Token 前缀/用户/状态/时间与吊销按钮，但不展示明文 Token
        status, page, _, _ = self._fetch("/remote")
        self.assertEqual(status, 200)
        self.assertIn(prefix, page)
        self.assertIn("Eve", page)
        self.assertIn("eve", page)
        self.assertIn("Eve 笔记本", page)
        self.assertIn("ACTIVE", page)
        self.assertIn('action="/remote/token/revoke"', page)
        self.assertIn(f'name="token_id" value="{token_id}"', page)
        self.assertIn("立即断连吊销", page)
        self.assertNotIn(raw_token, page)
        self.assertNotIn(created["claim_secret"], page)

        # 表单吊销：立即生效 + 303 回 /remote（干净锚点，不回拼 token）
        status, body, headers, location = self._fetch(
            "/remote/token/revoke",
            form={"user": "alice", "token_id": token_id, "reason": "合作结束"},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 303, body)
        self.assertEqual(location, "/remote#token-revoked")
        self.assertNotIn("token=", location)
        self.assertIn("clearlink_session=", headers.get("Set-Cookie", ""))
        raw_tok_row = self.store.conn.execute(
            "SELECT * FROM api_tokens WHERE id=?", (token_id,)
        ).fetchone()
        self.assertEqual(raw_tok_row["status"], "REVOKED")
        self.assertEqual(raw_tok_row["revoked_by"], "alice")
        self.assertEqual(raw_tok_row["revoke_reason"], "合作结束")
        self.assertIsNotNone(raw_tok_row["revoked_at"])
        with self.assertRaises(AuthenticationError):
            self.auth.authenticate_token(raw_token)

        # 吊销后页面不再提供该 Token 的吊销按钮
        status, page2, _, _ = self._fetch("/remote")
        self.assertEqual(status, 200)
        self.assertIn(prefix, page2)
        self.assertIn("REVOKED", page2)
        self.assertNotIn(f'name="token_id" value="{token_id}"', page2)

        # 非法吊销：不存在 token -> 404；缺少 token_id -> 400
        status, body, _, _ = self._fetch(
            "/remote/token/revoke",
            form={"user": "alice", "token_id": "tok_missing"},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 404, body)
        self.assertIn("NOT_FOUND", body)
        status, body, _, _ = self._fetch(
            "/remote/token/revoke",
            form={"user": "alice"},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 400, body)
        self.assertIn("VALIDATION_ERROR", body)

    # ------------------------------------------------------------ 权限与安全校验

    def test_remote_member_forbidden_and_post_security_checks(self) -> None:
        pending = self.auth.create_join_request(
            "Guest", "越权与安全校验测试", requested_user_id="guestx"
        )
        rid = pending["request_id"]

        # 普通成员 bob 访问 /remote 与三个新 POST 路由均 403
        bob_server, bob_base, _ = self._extra_server("bob")
        status, body, _, _ = self._fetch(
            "/remote",
            base_url=bob_base,
            access_token=bob_server.access_token,
        )
        self.assertEqual(status, 403, body)
        self.assertIn("PERMISSION_DENIED", body)
        for path, form in (
            (
                "/remote/join/decide",
                {"user": "bob", "request_id": rid, "decision": "approve"},
            ),
            ("/remote/invite", {"user": "bob", "target_user_id": "bob-pal"}),
            ("/remote/token/revoke", {"user": "bob", "token_id": "tok_x"}),
        ):
            status, body, _, _ = self._fetch(
                path,
                form=form,
                headers={"Origin": bob_base},
                base_url=bob_base,
                access_token=bob_server.access_token,
                csrf=bob_server.csrf_token,
            )
            self.assertEqual(status, 403, f"{path}: {body}")
            self.assertIn("PERMISSION_DENIED", body)

        # 机主会话安全校验：访问令牌 / CSRF / 跨站 Origin / 切身份
        for path, form in (
            (
                "/remote/join/decide",
                {"user": "alice", "request_id": rid, "decision": "approve"},
            ),
            (
                "/remote/invite",
                {"user": "alice", "target_user_id": "evil-pal"},
            ),
            (
                "/remote/token/revoke",
                {"user": "alice", "token_id": "tok_x"},
            ),
        ):
            status, _, _, _ = self._fetch(
                path, form=form, token=False, headers={"Origin": self.base_url}
            )
            self.assertEqual(status, 401, f"{path} 无令牌应 401")
            status, body, _, _ = self._fetch(
                path,
                form=form,
                add_csrf=False,
                headers={"Origin": self.base_url},
            )
            self.assertEqual(status, 403, f"{path} 缺 CSRF 应 403")
            self.assertIn("CSRF 校验失败", body)
            status, body, _, _ = self._fetch(
                path, form=form, headers={"Origin": "https://evil.example"}
            )
            self.assertEqual(status, 403, f"{path} 跨站 Origin 应 403")
            self.assertIn("Origin 校验失败", body)
            cross_form = dict(form)
            cross_form["user"] = "bob"
            status, body, _, _ = self._fetch(
                path, form=cross_form, headers={"Origin": self.base_url}
            )
            self.assertEqual(status, 403, f"{path} 切身份应 403")
            self.assertIn("PERMISSION_DENIED", body)

        # 以上拒绝均不得改变状态：申请仍 PENDING、无邀请、无 Token
        self.assertEqual(self._join_row(rid)["status"], JOIN_PENDING)
        self.assertEqual(self.auth.list_invites(), [])
        self.assertEqual(self.auth.list_tokens(), [])

        # GET /remote 无访问令牌 401；查询参数切身份 403
        status, _, _, _ = self._fetch("/remote", token=False)
        self.assertEqual(status, 401)
        status, body, _, _ = self._fetch("/remote?user=bob")
        self.assertEqual(status, 403)
        self.assertIn("PERMISSION_DENIED", body)

    # ------------------------------------------------------------ 账号冲突防冒名接管

    def test_remote_join_card_does_not_prefill_conflicting_high_privilege_user(self) -> None:
        self.store.upsert_user(
            "dave",
            "Dave（管理员）",
            role="admin",
            org="demo-team",
            clearance="AMBER",
            created_at=models.iso(),
        )
        req_self = self.auth.create_join_request(
            "冒充机主", "试图绑定机主本人账号", requested_user_id="alice"
        )
        req_admin = self.auth.create_join_request(
            "冒充管理员", "试图绑定管理员账号", requested_user_id="dave"
        )
        req_member = self.auth.create_join_request(
            "冒充成员", "试图绑定已有普通成员", requested_user_id="bob"
        )

        status, page, _, _ = self._fetch("/remote")
        self.assertEqual(status, 200)
        for req, expected_role in (
            (req_self, "owner"),
            (req_admin, "admin"),
            (req_member, "member"),
        ):
            rid = req["request_id"]
            target_id = req["requested_user_id"]
            safe_id = "guest_" + rid[-8:]
            input_match = re.search(
                rf'id="join-user-{re.escape(rid)}"[^>]*value="([^"]*)"', page
            )
            self.assertIsNotNone(input_match, f"缺少 {rid} 的用户 ID 输入框")
            self.assertEqual(input_match.group(1), safe_id)
            self.assertNotEqual(input_match.group(1), target_id)
            expected_warning = (
                f"注意：访客请求的账号 ID {target_id} 与本地已有用户"
                f"（role={expected_role}）冲突，已自动改为安全新 ID，"
                "切勿直接绑定到高权/本人账号"
            )
            self.assertIn(expected_warning, page)
            self.assertIn(f'id="join-conflict-{rid}"', page)
            self.assertIn(f"已预填安全新 ID：{safe_id}", page)
        # 冲突警告为醒目红字样式
        self.assertIn("color:#991b1b", page)
        self.assertIn("#dc2626", page)

        # 即使绕过页面提示直接提交冲突高权账号，服务端也拒绝并保持 PENDING
        status, body, _, _ = self._fetch(
            "/remote/join/decide",
            form={
                "user": "alice",
                "request_id": req_admin["request_id"],
                "user_id": "dave",
                "role": "owner",
                "token_ttl_seconds": "2592000",
                "decision": "approve",
            },
            headers={"Origin": self.base_url},
        )
        self.assertEqual(status, 400, body)
        self.assertIn("VALIDATION_ERROR", body)
        self.assertIn(
            "不能通过远程敲门将访客绑定到管理员或审批人本人账号", body
        )
        self.assertEqual(
            self._join_row(req_admin["request_id"])["status"], JOIN_PENDING
        )


if __name__ == "__main__":
    unittest.main()
