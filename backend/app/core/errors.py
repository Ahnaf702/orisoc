"""Errors that are safe to show to API clients."""

from typing import Any


class AppError(Exception):
    status_code = 500
    code = "internal_error"

    def __init__(self, message: str, *, details: Any = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details


class BadRequestError(AppError):
    status_code = 400
    code = "bad_request"


class AuthenticationError(AppError):
    status_code = 401
    code = "not_authenticated"


class ForbiddenError(AppError):
    status_code = 403
    code = "forbidden"


class SecondFactorError(AuthenticationError):
    """The password is right, and a code is still missing."""

    code = "second_factor_required"


class EnrollmentError(ForbiddenError):
    code = "second_factor_setup_required"


class ProofError(ForbiddenError):
    code = "proof_required"


class NotFoundError(AppError):
    status_code = 404
    code = "not_found"


class ConflictError(AppError):
    status_code = 409
    code = "conflict"


class ApprovalNeededError(ConflictError):
    """A second person has to agree first. The console offers to ask."""

    code = "approval_required"


class PayloadTooLargeError(AppError):
    status_code = 413
    code = "payload_too_large"


class RateLimitedError(AppError):
    status_code = 429
    code = "rate_limited"


class UpstreamError(AppError):
    status_code = 502
    code = "ai_provider_error"


class DatabaseUnavailableError(AppError):
    status_code = 503
    code = "database_unavailable"


class QueryTimeoutError(AppError):
    status_code = 504
    code = "query_timeout"


class QueryLimitError(AppError):
    status_code = 422
    code = "query_limit_exceeded"


class QueryFailedError(AppError):
    status_code = 422
    code = "query_failed"
