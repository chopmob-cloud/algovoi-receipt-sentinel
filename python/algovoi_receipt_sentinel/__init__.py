"""algovoi-receipt-sentinel — tenant-side monitoring layer for receipt/webhook verification events."""
from .alerts import (
    AlertCode,
    DEFAULT_RULES,
    SentinelAlert,
    SentinelRule,
)
from .sentinel import Sentinel

__all__ = [
    "AlertCode",
    "DEFAULT_RULES",
    "Sentinel",
    "SentinelAlert",
    "SentinelRule",
]

__version__ = "0.1.0"
