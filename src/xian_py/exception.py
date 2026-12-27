from __future__ import annotations

from typing import Any


class XianException(Exception):
    def __init__(
        self,
        message_or_exception: str | Exception,
        *,
        cause: Exception | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        if isinstance(message_or_exception, Exception):
            message = str(message_or_exception)
            cause = cause or message_or_exception
        else:
            message = str(message_or_exception)
        super().__init__(message)
        self.ex_name = (
            type(cause).__name__
            if cause is not None
            else type(message_or_exception).__name__
            if isinstance(message_or_exception, Exception)
            else type(self).__name__
        )
        self.ex_msg = message
        self.ex = cause or (
            message_or_exception if isinstance(message_or_exception, Exception) else None
        )
        self.details = details or {}


class TransportError(XianException):
    pass


class ResponseTooLargeError(TransportError):
    """The response body is longer than the caller's limit; it was not read in full."""

    def __init__(self, limit: int, *, url: str | None = None) -> None:
        super().__init__(
            f"Response body exceeds the {limit}-byte limit",
            details={"limit": limit, "url": url},
        )


class RpcError(XianException):
    pass


class AbciError(XianException):
    pass


class SimulationError(AbciError):
    pass


class TokenNotFoundError(XianException):
    """The contract does not exist or keeps no balances."""


class TransactionError(XianException):
    pass


class TxTimeoutError(TransactionError):
    pass


class NonceReservationError(TransactionError):
    pass


class TxNotFoundError(TransactionError):
    """No committed block holds the transaction: it is pending or unknown, not failed."""


class AccountError(XianException, ValueError):
    """Why an account can't sign, in words for its holder. ``code`` names the reason for programs."""

    _TEXT = {
        "keys_replaced": "The keys of this account were changed, so the recovery phrase alone "
        "doesn't open it anymore. Open the backup file that was saved when they were changed.",
        "not_here": "This network doesn't support this kind of account. Nothing was sent. "
        "Don't use its address here.",
        "first_transaction_needed": "This account has not sent anything yet, so no contract can "
        "check its signature. Send any transaction first, then try again.",
    }

    def __init__(self, code: str) -> None:
        super().__init__(self._TEXT[code])
        self.code = code
