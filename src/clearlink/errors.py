"""ClearLink 统一异常类型。

所有异常只携带可安全展示的 message/details；禁止在错误中放入原文敏感值或密钥。
"""

from __future__ import annotations

from typing import Any, Dict, Optional


class ClearLinkError(Exception):
    """项目基础异常。"""

    code = "CLEARLINK_ERROR"
    http_status = 400

    def __init__(
        self,
        message: str,
        *,
        code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        http_status: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code
        if details is not None:
            self.details = details
        else:
            self.details = {}
        if http_status is not None:
            self.http_status = http_status

    def to_dict(self) -> Dict[str, Any]:
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "details": self.details,
            }
        }


class ValidationError(ClearLinkError):
    code = "VALIDATION_ERROR"
    http_status = 400


class AuthenticationError(ClearLinkError):
    code = "UNAUTHENTICATED"
    http_status = 401


class PermissionDeniedError(ClearLinkError):
    code = "PERMISSION_DENIED"
    http_status = 403


class NotFoundError(ClearLinkError):
    code = "NOT_FOUND"
    http_status = 404


class ApprovalRequiredError(ClearLinkError):
    code = "APPROVAL_REQUIRED"
    http_status = 403


class CompanyApprovalRequiredError(ClearLinkError):
    code = "COMPANY_APPROVAL_REQUIRED"
    http_status = 403


class InsufficientClearanceError(ClearLinkError):
    code = "INSUFFICIENT_CLEARANCE"
    http_status = 403


class InvalidStateError(ClearLinkError):
    code = "INVALID_STATE"
    http_status = 409


class GrantInvalidError(ClearLinkError):
    code = "GRANT_INVALID"
    http_status = 403


class StaleResourceError(ClearLinkError):
    code = "STALE_RESOURCE"
    http_status = 409
