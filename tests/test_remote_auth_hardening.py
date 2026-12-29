"""T49-1 身份边界与提权封堵 + 敲门/邀请状态机加固专项回归测试。

覆盖：
- 禁止签发 admin 配对邀请（服务层与 CLI 参数层）及禁止自我发邀请；
- 禁止通过配对邀请绑定既有 admin / owner 账号，脏邀请兑换二次阻断并写审计；
- 禁止通过敲门建联绑定既有 owner / admin 账号，新建用户 member/owner 与既有 member 正常；
- revoke_token 仅允许 admin、创建者、Token 归属本人，无关 owner 不得越权吊销；
- create_invite 的 ttl_seconds / token_ttl_seconds 严格边界校验；
- 已 APPROVED 但超时的敲门申请在 list_join_requests 时自动置为 EXPIRED。
"""

import _bootstrap  # noqa: F401

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from clearlink import cli, models
from clearlink.errors import (
    AuthenticationError,
    PermissionDeniedError,
    ValidationError,
)
from clearlink.remote_auth import (
    DEFAULT_TOKEN_TTL_SECONDS,
    INVITE_STATUS_PENDING,
    JOIN_APPROVED,
    JOIN_CLAIMED,
    JOIN_EXPIRED,
    JOIN_PENDING,
    RemoteAuthStore,
)
from clearlink.seed import seed_demo
from clearlink.store import Store


class FakeClock:
    """可控 UTC 时钟，便于验证 TTL 与状态机过期。"""

    def __init__(self, start: Optional[datetime] = None) -> None:
        self.now = start or datetime(2026, 12, 29, 8, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now = self.now + timedelta(seconds=seconds)


class RemoteAuthHardeningTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_auth_hardening_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.db_path = self.tmpdir / "clearlink.db"
        self.store = Store(self.db_path)
        self.addCleanup(self.store.close)
        self.clock = FakeClock()
        seed_demo(self.store, now=self.clock.now)
        # 额外管理员与第二位机主，用于验证跨账号提权/越权吊销
        self.store.upsert_user(
            "rootadmin",
            "Root Admin",
            role="admin",
            org="demo-team",
            clearance="RED",
            created_at=models.iso(self.clock.now),
        )
        self.store.upsert_user(
            "owner_b",
            "Owner B（另一位机主）",
            role="owner",
            org="demo-team",
            clearance="AMBER",
            created_at=models.iso(self.clock.now),
        )
        self.auth = RemoteAuthStore(self.store, clock=self.clock)

    def _audit_actions(self):
        return [event["action"] for event in self.store.list_audit(2000)]

    def _insert_dirty_invite(
        self,
        *,
        target_user_id: str,
        target_role: str,
        created_by: str = "alice",
        code: str = "clpair_dirty_tampered_invite_code_001",
    ) -> str:
        """直接向 SQLite 写入伪造脏邀请，验证兑换阶段纵深防御。"""
        invite_id = models.new_id("inv")
        with self.store.transaction():
            self.store.conn.execute(
                """INSERT INTO pairing_invites
                (id, code_hash, code_prefix, target_user_id, target_display_name,
                 target_role, target_org, target_clearance, created_by, note,
                 token_ttl_seconds, status, created_at, expires_at,
                 claimed_at, claimed_token_id)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    invite_id,
                    models.sha256_text(code),
                    code[:12],
                    target_user_id,
                    "",
                    target_role,
                    "remote-collab",
                    "AMBER",
                    created_by,
                    "",
                    DEFAULT_TOKEN_TTL_SECONDS,
                    INVITE_STATUS_PENDING,
                    models.iso(self.clock.now),
                    models.iso(self.clock.now + timedelta(seconds=900)),
                    None,
                    None,
                ),
            )
        return code

    # ------------------------------------------------------------ 场景 1：admin 邀请与自我邀请

    def test_invite_admin_role_and_self_invite_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            self.auth.create_invite("alice", "newbie", role="admin")
        with self.assertRaises(ValidationError):
            self.auth.create_invite("alice", "bob", role="admin")
        # admin 也不能借配对邀请签发 admin 角色
        with self.assertRaises(ValidationError):
            self.auth.create_invite("rootadmin", "newbie2", role="admin")
        # 禁止自我发邀请
        with self.assertRaises(ValidationError):
            self.auth.create_invite("alice", "alice", role="member")
        with self.assertRaises(ValidationError):
            self.auth.create_invite("owner_b", "owner_b", role="owner")
        self.assertEqual(self.auth.list_invites(), [])

    def test_cli_invite_create_rejects_admin_role_at_argument_level(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            cli.main(
                [
                    "invite",
                    "create",
                    "--user",
                    "newbie",
                    "--role",
                    "admin",
                    "--home",
                    str(self.tmpdir / "cli-home"),
                ]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertEqual(self.auth.list_invites(), [])

    # ------------------------------------------------------------ 场景 2：邀请绑定既有高权账号

    def test_create_invite_rejects_existing_admin_or_owner(self) -> None:
        with self.assertRaises(ValidationError):
            self.auth.create_invite("alice", "rootadmin", role="member")
        with self.assertRaises(ValidationError):
            self.auth.create_invite("alice", "owner_b", role="member")
        with self.assertRaises(ValidationError):
            self.auth.create_invite("alice", "owner_b", role="owner")
        self.assertEqual(self.auth.list_invites(), [])

    def test_claim_invite_rechecks_dirty_invite_and_writes_audit(self) -> None:
        dirty_owner = self._insert_dirty_invite(
            target_user_id="owner_b", target_role="member"
        )
        with self.assertRaises(PermissionDeniedError):
            self.auth.claim_invite(dirty_owner)
        self.assertEqual(self.auth.list_tokens(), [])

        dirty_admin = self._insert_dirty_invite(
            target_user_id="rootadmin",
            target_role="owner",
            code="clpair_dirty_tampered_invite_code_002",
        )
        with self.assertRaises(PermissionDeniedError):
            self.auth.claim_invite(dirty_admin)
        self.assertEqual(self.auth.list_tokens(), [])

        dirty_admin_role = self._insert_dirty_invite(
            target_user_id="fresh_user",
            target_role="admin",
            code="clpair_dirty_tampered_invite_code_003",
        )
        with self.assertRaises(PermissionDeniedError):
            self.auth.claim_invite(dirty_admin_role)
        self.assertIsNone(self.store.get_user("fresh_user"))
        self.assertEqual(self.auth.list_tokens(), [])

        audit_events = [
            event
            for event in self.store.list_audit(2000)
            if event["action"] == "remote_invite_denied"
        ]
        self.assertEqual(len(audit_events), 3)
        audit_blob = json.dumps(audit_events, ensure_ascii=False)
        for code in (dirty_owner, dirty_admin, dirty_admin_role):
            self.assertNotIn(code, audit_blob)
        self.assertNotIn("cltok_", audit_blob)
        # 被拒绝的脏邀请保持未兑换且未签发 Token
        self.assertTrue(
            all(
                invite["status"] == INVITE_STATUS_PENDING
                for invite in self.auth.list_invites()
            )
        )
        self.assertTrue(self.store.verify_audit_chain()["valid"])

    def test_claim_invite_rejects_non_normalized_target_user_id(self) -> None:
        users_before = self.store.list_users()
        bob_before = self.store.get_user("bob")
        admin_before = self.store.get_user("rootadmin")
        owner_b_before = self.store.get_user("owner_b")
        dirty_cases = [
            (" bob ", "owner"),
            (" rootadmin ", "member"),
            (" owner_b ", "owner"),
            (" fresh_clean ", "member"),
        ]
        codes = []
        for index, (raw_target, role) in enumerate(dirty_cases):
            code = f"clpair_dirty_ws_case_{index:04d}"
            self._insert_dirty_invite(
                target_user_id=raw_target, target_role=role, code=code
            )
            with self.assertRaises(PermissionDeniedError):
                self.auth.claim_invite(code)
            codes.append(code)

        # 拒绝后 users 表零变更：既有账号不被覆盖/提权，也不创建带空白的新账号
        self.assertEqual(self.store.list_users(), users_before)
        self.assertEqual(self.store.get_user("bob"), bob_before)
        self.assertEqual(self.store.get_user("rootadmin"), admin_before)
        self.assertEqual(self.store.get_user("owner_b"), owner_b_before)
        self.assertIsNone(self.store.get_user("fresh_clean"))
        self.assertIsNone(self.store.get_user(" fresh_clean "))
        self.assertEqual(self.auth.list_tokens(), [])
        self.assertTrue(
            all(
                invite["status"] == INVITE_STATUS_PENDING
                for invite in self.auth.list_invites()
            )
        )

        denied_events = [
            event
            for event in self.store.list_audit(2000)
            if event["action"] == "remote_invite_denied"
        ]
        self.assertEqual(len(denied_events), len(dirty_cases))
        audit_blob = json.dumps(denied_events, ensure_ascii=False)
        for code in codes:
            self.assertNotIn(code, audit_blob)
        self.assertNotIn("cltok_", audit_blob)
        self.assertTrue(self.store.verify_audit_chain()["valid"])

    def test_claim_join_request_rejects_non_normalized_bound_user_id(self) -> None:
        bob_before = self.store.get_user("bob")
        users_before = self.store.list_users()

        # 情况 1：approved_user_id 带首尾空白且伪造为 owner，必须在领取前阻断
        req1 = self.auth.create_join_request(
            "空白衣领甲", "测试脏 approved_user_id", requested_user_id="dirty_join_1"
        )
        self.auth.decide_join_request(
            "alice", req1["request_id"], "approve", role="member", clearance="AMBER"
        )
        with self.store.transaction():
            self.store.conn.execute(
                """UPDATE join_requests
                SET approved_user_id=?, approved_role=? WHERE id=?""",
                (" bob ", "owner", req1["request_id"]),
            )
        with self.assertRaises(PermissionDeniedError):
            self.auth.check_and_claim_join_request(
                req1["request_id"], req1["claim_secret"]
            )
        self.assertEqual(
            self.auth.get_join_request(req1["request_id"])["status"], JOIN_APPROVED
        )

        # 情况 2：approved_user_id 为空时回退 requested_user_id，同样拒绝非规范化值
        req2 = self.auth.create_join_request(
            "空白衣领乙", "测试脏 requested_user_id", requested_user_id="dirty_join_2"
        )
        self.auth.decide_join_request(
            "alice", req2["request_id"], "approve", role="member", clearance="AMBER"
        )
        with self.store.transaction():
            self.store.conn.execute(
                """UPDATE join_requests
                SET approved_user_id=NULL, requested_user_id=? WHERE id=?""",
                (" bob ", req2["request_id"]),
            )
        with self.assertRaises(PermissionDeniedError):
            self.auth.check_and_claim_join_request(
                req2["request_id"], req2["claim_secret"]
            )
        self.assertEqual(
            self.auth.get_join_request(req2["request_id"])["status"], JOIN_APPROVED
        )

        # 拒绝后 users 表零变更、无 Token 签发
        self.assertEqual(self.store.list_users(), users_before)
        self.assertEqual(self.store.get_user("bob"), bob_before)
        self.assertEqual(self.auth.list_tokens(), [])

    def test_existing_member_invite_never_elevates_role(self) -> None:
        # 既有普通成员可以被邀请绑定，但即使邀请声明 owner 也不得提权
        created = self.auth.create_invite("alice", "bob", role="owner")
        claimed = self.auth.claim_invite(created["code"])
        self.assertEqual(claimed["user"]["id"], "bob")
        self.assertEqual(claimed["user"]["role"], "member")
        self.assertEqual(self.store.get_user("bob")["role"], "member")

    # ------------------------------------------------------------ 场景 3：敲门建联身份边界

    def test_join_approve_rejects_existing_owner_and_admin(self) -> None:
        req_owner = self.auth.create_join_request(
            "冒充机主 B", "尝试绑定既有 owner", requested_user_id="owner_b"
        )
        with self.assertRaises(ValidationError):
            self.auth.decide_join_request(
                "alice", req_owner["request_id"], "approve", role="owner"
            )
        self.assertEqual(
            self.auth.get_join_request(req_owner["request_id"])["status"],
            JOIN_PENDING,
        )

        req_admin = self.auth.create_join_request(
            "冒充管理员", "尝试绑定既有 admin", requested_user_id="rootadmin"
        )
        with self.assertRaises(ValidationError):
            self.auth.decide_join_request(
                "alice", req_admin["request_id"], "approve", role="owner"
            )
        # 显式 user_id 覆盖同样拒绝
        with self.assertRaises(ValidationError):
            self.auth.decide_join_request(
                "alice", req_admin["request_id"], "approve", user_id="owner_b"
            )
        self.assertEqual(self.auth.list_tokens(), [])

    def test_join_approve_allows_new_user_and_existing_member(self) -> None:
        # 新建 member
        req_new_member = self.auth.create_join_request(
            "新成员甲", "新建 member 账号", requested_user_id="fresh_member"
        )
        self.auth.decide_join_request(
            "alice", req_new_member["request_id"], "approve", role="member"
        )
        claimed_member = self.auth.check_and_claim_join_request(
            req_new_member["request_id"], req_new_member["claim_secret"]
        )
        self.assertEqual(claimed_member["status"], JOIN_CLAIMED)
        self.assertEqual(claimed_member["user"]["role"], "member")

        # 新建 owner
        req_new_owner = self.auth.create_join_request(
            "新机主乙", "新建 owner 账号", requested_user_id="fresh_owner"
        )
        self.auth.decide_join_request(
            "alice",
            req_new_owner["request_id"],
            "approve",
            role="owner",
            clearance="AMBER",
        )
        claimed_owner = self.auth.check_and_claim_join_request(
            req_new_owner["request_id"], req_new_owner["claim_secret"]
        )
        self.assertEqual(claimed_owner["status"], JOIN_CLAIMED)
        self.assertEqual(claimed_owner["user"]["role"], "owner")

        # 既有普通 member 可正常绑定且不被提权
        req_existing_member = self.auth.create_join_request(
            "已有成员 Bob", "绑定既有 member", requested_user_id="bob"
        )
        self.auth.decide_join_request(
            "alice",
            req_existing_member["request_id"],
            "approve",
            role="owner",
            clearance="AMBER",
        )
        claimed_existing = self.auth.check_and_claim_join_request(
            req_existing_member["request_id"], req_existing_member["claim_secret"]
        )
        self.assertEqual(claimed_existing["status"], JOIN_CLAIMED)
        self.assertEqual(claimed_existing["user"]["id"], "bob")
        self.assertEqual(self.store.get_user("bob")["role"], "member")

    def test_claim_join_request_defensive_recheck_blocks_existing_owner(self) -> None:
        created = self.auth.create_join_request(
            "Tamper Owner", "领取前篡改为既有 owner", requested_user_id="tamper_owner"
        )
        rid = created["request_id"]
        secret = created["claim_secret"]
        self.auth.decide_join_request(
            "alice", rid, "approve", role="member", clearance="AMBER"
        )
        with self.store.transaction():
            self.store.conn.execute(
                """UPDATE join_requests
                SET approved_user_id=?, approved_role=?, approved_clearance=?
                WHERE id=?""",
                ("owner_b", "owner", "AMBER", rid),
            )
        with self.assertRaises(PermissionDeniedError):
            self.auth.check_and_claim_join_request(rid, secret)
        self.assertEqual(self.auth.list_tokens(), [])
        self.assertEqual(self.auth.get_join_request(rid)["status"], JOIN_APPROVED)

    # ------------------------------------------------------------ 场景 4：Token 吊销权限边界

    def test_revoke_token_owner_cannot_revoke_others_token(self) -> None:
        created_x = self.auth.create_invite("alice", "remote_x", role="member")
        claimed_x = self.auth.claim_invite(created_x["code"])
        token_x = claimed_x["token_id"]

        # 无关 owner_b 不能越权吊销 alice 创建的 Token
        with self.assertRaises(PermissionDeniedError):
            self.auth.revoke_token("owner_b", token_x, reason="越权尝试")
        self.assertEqual(
            self.auth.authenticate_token(claimed_x["token"])["token_id"], token_x
        )

        # 创建者 alice、admin、Token 归属本人可吊销
        revoked_by_creator = self.auth.revoke_token("alice", token_x, reason="创建者吊销")
        self.assertEqual(revoked_by_creator["status"], "REVOKED")
        self.assertEqual(revoked_by_creator["revoked_by"], "alice")
        with self.assertRaises(AuthenticationError):
            self.auth.authenticate_token(claimed_x["token"])

        created_y = self.auth.create_invite("alice", "remote_y", role="member")
        claimed_y = self.auth.claim_invite(created_y["code"])
        revoked_by_admin = self.auth.revoke_token(
            "rootadmin", claimed_y["token_id"], reason="管理员吊销"
        )
        self.assertEqual(revoked_by_admin["status"], "REVOKED")
        self.assertEqual(revoked_by_admin["revoked_by"], "rootadmin")

        # Token 绑定用户本人（既有 member bob）可吊销自己的 Token
        created_bob = self.auth.create_invite("alice", "bob", role="member")
        claimed_bob = self.auth.claim_invite(created_bob["code"])
        revoked_by_self = self.auth.revoke_token(
            "bob", claimed_bob["token_id"], reason="本人注销"
        )
        self.assertEqual(revoked_by_self["status"], "REVOKED")
        self.assertEqual(revoked_by_self["revoked_by"], "bob")

    # ------------------------------------------------------------ 场景 5：邀请 TTL 边界

    def test_create_invite_ttl_bounds_validation(self) -> None:
        target_index = 0
        for bad_ttl in (0, -1, 59, 86401):
            target_index += 1
            with self.assertRaises(ValidationError):
                self.auth.create_invite(
                    "alice", f"ttl_user_{target_index}", ttl_seconds=bad_ttl
                )
        for bad_token_ttl in (59, 31536001):
            target_index += 1
            with self.assertRaises(ValidationError):
                self.auth.create_invite(
                    "alice",
                    f"ttl_user_{target_index}",
                    token_ttl_seconds=bad_token_ttl,
                )
        self.assertEqual(self.auth.list_invites(), [])

        # 合法边界值可用
        low = self.auth.create_invite(
            "alice", "ttl_low", ttl_seconds=60, token_ttl_seconds=60
        )
        high = self.auth.create_invite(
            "alice",
            "ttl_high",
            ttl_seconds=86400,
            token_ttl_seconds=31536000,
        )
        self.assertEqual(low["status"], INVITE_STATUS_PENDING)
        self.assertEqual(high["status"], INVITE_STATUS_PENDING)

    # ------------------------------------------------------------ 场景 6：APPROVED 过期状态机

    def test_list_join_requests_expires_approved_past_expiry(self) -> None:
        created = self.auth.create_join_request(
            "Expire Approved", "批准后超过有效期未领取", requested_user_id="exp_guest",
            ttl_seconds=60,
        )
        rid = created["request_id"]
        self.auth.decide_join_request("alice", rid, "approve", role="member")
        self.assertEqual(self.auth.get_join_request(rid)["status"], JOIN_APPROVED)

        self.clock.advance(60)
        # 恰好到期（expires_at <= now）即由 list_join_requests 惰性置为 EXPIRED
        listed_approved = self.auth.list_join_requests(status=JOIN_APPROVED)
        self.assertEqual(listed_approved, [])
        listed_expired = self.auth.list_join_requests(status=JOIN_EXPIRED)
        self.assertEqual([row["id"] for row in listed_expired], [rid])
        self.assertEqual(self.auth.get_join_request(rid)["status"], JOIN_EXPIRED)

        expired_view = self.auth.check_and_claim_join_request(
            rid, created["claim_secret"], claim=True
        )
        self.assertEqual(expired_view["status"], JOIN_EXPIRED)
        self.assertNotIn("token", expired_view)
        self.assertEqual(self.auth.list_tokens(), [])


if __name__ == "__main__":
    unittest.main()
