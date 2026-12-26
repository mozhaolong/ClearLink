#!/usr/bin/env python
"""ClearLink CLI 包装入口：无需安装或设置 PYTHONPATH，直接运行 `python scripts/clearlink.py ...`。"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from clearlink.cli import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
