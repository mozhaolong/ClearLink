"""配置与本地环境变量加载（不记录、不打印密钥）。"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from .errors import ValidationError

_PACKAGE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = _PACKAGE_DIR.parents[1]

# 配置边界（秒 / 字符数）
MIN_REQUEST_TTL_SECONDS = 60
MAX_REQUEST_TTL_SECONDS = 7 * 24 * 3600
DEFAULT_REQUEST_TTL_SECONDS = 86400
MIN_GRANT_TTL_SECONDS = 60
MAX_GRANT_TTL_SECONDS = 90 * 24 * 3600
DEFAULT_GRANT_TTL_SECONDS = 7 * 24 * 3600
MIN_EXCERPT_MAX_CHARS = 100
MAX_EXCERPT_MAX_CHARS = 100000
DEFAULT_EXCERPT_MAX_CHARS = 1200


def _coerce_int(value: Any, field: str) -> int:
    """把整数或纯数字字符串规范为 int，拒绝布尔值与非法文本。"""
    if isinstance(value, bool):
        raise ValidationError(f"{field} 必须是整数")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValidationError(f"{field} 必须是整数")
        try:
            return int(text, 10)
        except ValueError as exc:
            raise ValidationError(f"{field} 必须是整数") from exc
    raise ValidationError(f"{field} 必须是整数")


def _validate_range(
    value: Any, field: str, *, minimum: int, maximum: int, default: int, unit: str
) -> int:
    number = _coerce_int(value, field)
    if number < minimum or number > maximum:
        raise ValidationError(
            f"{field} 必须在 {minimum}~{maximum} {unit}之间（当前值 {number}）"
        )
    return number


def validate_request_ttl_seconds(value: Any) -> int:
    """校验审批请求默认有效期：60 秒 ~ 7 天。"""
    return _validate_range(
        value,
        "request_ttl_seconds",
        minimum=MIN_REQUEST_TTL_SECONDS,
        maximum=MAX_REQUEST_TTL_SECONDS,
        default=DEFAULT_REQUEST_TTL_SECONDS,
        unit="秒",
    )


def validate_grant_ttl_seconds(value: Any) -> int:
    """校验授权默认有效期：60 秒 ~ 90 天。"""
    return _validate_range(
        value,
        "grant_ttl_seconds",
        minimum=MIN_GRANT_TTL_SECONDS,
        maximum=MAX_GRANT_TTL_SECONDS,
        default=DEFAULT_GRANT_TTL_SECONDS,
        unit="秒",
    )


def validate_excerpt_max_chars(value: Any) -> int:
    """校验摘录最大字符数：100 ~ 100000。"""
    return _validate_range(
        value,
        "excerpt_max_chars",
        minimum=MIN_EXCERPT_MAX_CHARS,
        maximum=MAX_EXCERPT_MAX_CHARS,
        default=DEFAULT_EXCERPT_MAX_CHARS,
        unit="字符",
    )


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
    request_ttl_seconds: int = DEFAULT_REQUEST_TTL_SECONDS
    # 授权默认一周有效（7 * 24 * 3600 秒），有效期内不限兑换次数
    grant_ttl_seconds: int = DEFAULT_GRANT_TTL_SECONDS
    excerpt_max_chars: int = DEFAULT_EXCERPT_MAX_CHARS
    dlp_engine: str = "builtin"

    def __post_init__(self) -> None:
        self.request_ttl_seconds = validate_request_ttl_seconds(self.request_ttl_seconds)
        self.grant_ttl_seconds = validate_grant_ttl_seconds(self.grant_ttl_seconds)
        self.excerpt_max_chars = validate_excerpt_max_chars(self.excerpt_max_chars)

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv()

        def _env_int(name: str, default: int) -> int:
            raw = os.environ.get(name)
            if raw is None:
                return default
            return _coerce_int(raw, name)

        request_ttl = validate_request_ttl_seconds(
            _env_int("CLEARLINK_REQUEST_TTL_SECONDS", DEFAULT_REQUEST_TTL_SECONDS)
        )
        grant_ttl = validate_grant_ttl_seconds(
            _env_int("CLEARLINK_GRANT_TTL_SECONDS", DEFAULT_GRANT_TTL_SECONDS)
        )
        excerpt_max = validate_excerpt_max_chars(
            _env_int("CLEARLINK_EXCERPT_MAX_CHARS", DEFAULT_EXCERPT_MAX_CHARS)
        )
        return cls(
            request_ttl_seconds=request_ttl,
            grant_ttl_seconds=grant_ttl,
            excerpt_max_chars=excerpt_max,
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
