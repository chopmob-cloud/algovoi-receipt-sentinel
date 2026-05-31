"""Sentinel class — stateful abuse/attack pattern detector."""
from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Callable, Deque, Dict, Optional, Tuple

from .alerts import AlertCode, DEFAULT_RULES, SentinelAlert, SentinelRule


class Sentinel:
    """Monitors a stream of verification events and fires typed alerts."""

    def __init__(
        self,
        rules: Optional[list[SentinelRule]] = None,
        clock: Optional[Callable[[], int]] = None,
    ) -> None:
        self._rules: list[SentinelRule] = rules if rules is not None else list(DEFAULT_RULES)
        self._clock: Callable[[], int] = clock if clock is not None else lambda: int(time.time())
        # Key: (source, rule_index) -> deque of timestamps
        self._windows: Dict[Tuple[str, int], Deque[int]] = defaultdict(deque)
        # Key: (source, rule_index) -> set of error codes seen in current window
        self._codes_seen: Dict[Tuple[str, int], set] = defaultdict(set)

    def record(
        self,
        *,
        source: str,
        error_code: Optional[str],
        timestamp: Optional[int] = None,
    ) -> Optional[SentinelAlert]:
        """Record a verification event.

        Returns the first SentinelAlert fired, or None.
        """
        ts = timestamp if timestamp is not None else self._clock()

        # Success — clear counters for this source
        if error_code is None:
            self.reset(source)
            return None

        for idx, rule in enumerate(self._rules):
            if error_code not in rule.error_codes:
                continue

            key = (source, idx)
            window = self._windows[key]
            codes = self._codes_seen[key]

            # Append new event
            window.append(ts)
            codes.add(error_code)

            # Evict events outside the sliding window
            cutoff = ts - rule.window_seconds
            while window and window[0] <= cutoff:
                window.popleft()

            # Check threshold
            if len(window) >= rule.threshold:
                alert = SentinelAlert(
                    code=rule.alert_code,
                    source=source,
                    count=len(window),
                    window_seconds=rule.window_seconds,
                    triggered_at=ts,
                    error_codes_seen=frozenset(codes),
                )
                # Reset this rule's counters for this source
                self._windows[key] = deque()
                self._codes_seen[key] = set()
                return alert

        return None

    def reset(self, source: Optional[str] = None) -> None:
        """Clear counters.

        source=None clears all sources; otherwise clears the specified source.
        """
        if source is None:
            self._windows.clear()
            self._codes_seen.clear()
        else:
            keys_to_delete = [k for k in self._windows if k[0] == source]
            for k in keys_to_delete:
                del self._windows[k]
            keys_to_delete = [k for k in self._codes_seen if k[0] == source]
            for k in keys_to_delete:
                del self._codes_seen[k]
