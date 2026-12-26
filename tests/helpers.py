"""测试公共工具：临时数据库、可控时钟、演示服务构造。"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from clearlink.seed import seed_demo  # noqa: E402
from clearlink.service import ClearLinkService  # noqa: E402
from clearlink.store import Store  # noqa: E402


class FakeClock:
    def __init__(self, start: Optional[datetime] = None) -> None:
        self.now = start or datetime(2026, 12, 23, 8, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now = self.now + timedelta(seconds=seconds)


class DemoTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clearlink_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.db_path = self.tmpdir / "clearlink.db"
        self.store = Store(self.db_path)
        self.addCleanup(self.store.close)
        self.clock = FakeClock()
        self.seed = seed_demo(self.store, now=self.clock.now)
        self.alice = self.make_service("alice")
        self.bob = self.make_service("bob")
        self.carol = self.make_service("carol")

    def make_service(self, user_id: str, **kwargs: Any) -> ClearLinkService:
        kwargs.setdefault("clock", self.clock)
        return ClearLinkService(self.store, user_id, **kwargs)

    def approve_all(self, request_id: str, mode_overrides: Optional[Dict[str, str]] = None):
        mode_overrides = mode_overrides or {}
        detail = self.alice.list_approvals("PENDING")
        req = next(r for r in detail["requests"] if r["request_id"] == request_id)
        decisions = []
        for item in req["items"]:
            decisions.append(
                {
                    "item_id": item["item_id"],
                    "decision": "approve",
                    "approved_mode": mode_overrides.get(item["resource_id"], item["requested_mode"]),
                }
            )
        return self.alice.decide_batch(request_id, decisions)

    @staticmethod
    def dumps(obj: Any) -> str:
        return json.dumps(obj, ensure_ascii=False, sort_keys=True)

    def audit_blob(self) -> str:
        return self.dumps(self.store.list_audit(limit=1000))
