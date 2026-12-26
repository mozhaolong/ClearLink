"""配置与本地环境变量加载（不记录、不打印密钥）。"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

_PACKAGE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = _PACKAGE_DIR.parents[1]


def load_dotenv(path: Optional[Path] = None) -> dict:
    """极简 .env 解析：仅补充尚未存在的环境变量，不覆盖外部显式设置。"""
    env_path = Path(path) if path else PROJECT_ROOT / ".env"
    loaded: dict = {}
    if not env_path.is_file():
        return loaded
    try:
        lines = env_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return loaded
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if not key:
            continue
        loaded[key] = value
        os.environ.setdefault(key, value)
    return loaded


def resolve_home(home: Optional[str | Path] = None) -> Path:
    """解析运行数据目录（绝对路径或相对项目根目录）。"""
    load_dotenv()
    raw = str(home) if home is not None else os.environ.get("CLEARLINK_HOME", "var")
    path = Path(raw)
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    path.mkdir(parents=True, exist_ok=True)
    return path


def get_db_path(home: Optional[str | Path] = None, db_path: Optional[str | Path] = None) -> Path:
    load_dotenv()
    if db_path is not None:
        path = Path(db_path)
        if not path.is_absolute():
            path = resolve_home(home) / path
        path.parent.mkdir(parents=True, exist_ok=True)
        return path
    env_db = os.environ.get("CLEARLINK_DB_PATH")
    if env_db:
        path = Path(env_db)
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        path.parent.mkdir(parents=True, exist_ok=True)
        return path
    return resolve_home(home) / "clearlink.db"


@dataclass
class Settings:
    request_ttl_seconds: int = 86400
    # 授权默认一周有效（7 * 24 * 3600 秒），有效期内不限兑换次数
    grant_ttl_seconds: int = 7 * 24 * 3600
    excerpt_max_chars: int = 600
    dlp_engine: str = "builtin"

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv()

        def _int(name: str, default: int) -> int:
            try:
                return int(os.environ.get(name, str(default)))
            except ValueError:
                return default

        return cls(
            request_ttl_seconds=_int("CLEARLINK_REQUEST_TTL_SECONDS", 86400),
            grant_ttl_seconds=_int("CLEARLINK_GRANT_TTL_SECONDS", 7 * 24 * 3600),
            excerpt_max_chars=_int("CLEARLINK_EXCERPT_MAX_CHARS", 600),
            dlp_engine=os.environ.get("CLEARLINK_DLP_ENGINE", "builtin").strip().lower() or "builtin",
        )


def llm_config() -> dict:
    """返回可选 LLM 配置（仅内存使用；不得打印 key）。"""
    load_dotenv()
    return {
        "provider": os.environ.get("CLEARLINK_LLM_PROVIDER", ""),
        "model": os.environ.get("CLEARLINK_LLM_MODEL", ""),
        "has_api_key": bool(os.environ.get("OPENCODE_API_KEY") or os.environ.get("OPENAI_API_KEY")),
    }
