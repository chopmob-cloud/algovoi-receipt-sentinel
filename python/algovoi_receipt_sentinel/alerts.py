"""Alert data types for algovoi-receipt-sentinel."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

AlertCode = Literal["TAMPER_DETECTED", "REPLAY_DETECTED", "SCAN_DETECTED", "BURST_FAILURE"]


@dataclass(frozen=True)
class SentinelRule:
    alert_code: AlertCode
    error_codes: frozenset  # which error codes this rule watches
    threshold: int          # how many in window triggers alert
    window_seconds: int     # sliding window size


@dataclass(frozen=True)
class SentinelAlert:
    code: AlertCode
    source: str
    count: int
    window_seconds: int
    triggered_at: int             # unix timestamp
    error_codes_seen: frozenset   # error codes that contributed


# Webhook verifier error codes (6)
_WEBHOOK_ERROR_CODES: frozenset = frozenset({
    "INVALID_SIGNATURE",
    "MISSING_SIGNATURE",
    "STALE_SIGNATURE",
    "TAMPERED_SIGNATURE",
    "INVALID_JWS_FORMAT",
    "MALFORMED_SIGNATURE",
})

# Receipt verifier error codes (9)
_RECEIPT_ERROR_CODES: frozenset = frozenset({
    "MISSING_ENVELOPE",
    "INVALID_JWS_FORMAT",
    "INVALID_SIGNATURE",
    "STALE_SIGNATURE",
    "TAMPERED_SIGNATURE",
    "MISSING_SIGNATURE",
    "MALFORMED_SIGNATURE",
    "SCHEMA_INVALID",
    "ALGORITHM_MISMATCH",
})

_ALL_ERROR_CODES: frozenset = _WEBHOOK_ERROR_CODES | _RECEIPT_ERROR_CODES

DEFAULT_RULES: list[SentinelRule] = [
    SentinelRule(
        alert_code="TAMPER_DETECTED",
        error_codes=frozenset({"INVALID_SIGNATURE", "TAMPERED_SIGNATURE", "INVALID_JWS_FORMAT"}),
        threshold=5,
        window_seconds=60,
    ),
    SentinelRule(
        alert_code="REPLAY_DETECTED",
        error_codes=frozenset({"STALE_SIGNATURE"}),
        threshold=3,
        window_seconds=120,
    ),
    SentinelRule(
        alert_code="SCAN_DETECTED",
        error_codes=frozenset({"MISSING_SIGNATURE", "MISSING_ENVELOPE", "MALFORMED_SIGNATURE"}),
        threshold=10,
        window_seconds=30,
    ),
    SentinelRule(
        alert_code="BURST_FAILURE",
        error_codes=_ALL_ERROR_CODES,
        threshold=10,
        window_seconds=60,
    ),
]
