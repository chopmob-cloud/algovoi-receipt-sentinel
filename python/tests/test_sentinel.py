"""Unit tests for the Sentinel class."""
from __future__ import annotations

import pytest

from algovoi_receipt_sentinel import DEFAULT_RULES, Sentinel, SentinelAlert, SentinelRule


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_sentinel(*rules: SentinelRule, clock_start: int = 1000) -> tuple[Sentinel, list[int]]:
    """Return a Sentinel with a controllable clock and the clock state list."""
    ts_store = [clock_start]

    def clock() -> int:
        return ts_store[0]

    return Sentinel(rules=list(rules), clock=clock), ts_store


TAMPER_RULE = SentinelRule(
    alert_code="TAMPER_DETECTED",
    error_codes=frozenset({"INVALID_SIGNATURE", "TAMPERED_SIGNATURE", "INVALID_JWS_FORMAT"}),
    threshold=5,
    window_seconds=60,
)
REPLAY_RULE = SentinelRule(
    alert_code="REPLAY_DETECTED",
    error_codes=frozenset({"STALE_SIGNATURE"}),
    threshold=3,
    window_seconds=120,
)
SCAN_RULE = SentinelRule(
    alert_code="SCAN_DETECTED",
    error_codes=frozenset({"MISSING_SIGNATURE", "MISSING_ENVELOPE", "MALFORMED_SIGNATURE"}),
    threshold=10,
    window_seconds=30,
)


# ---------------------------------------------------------------------------
# Default rules
# ---------------------------------------------------------------------------

class TestDefaultRules:
    def test_default_rules_present(self):
        assert len(DEFAULT_RULES) == 4

    def test_default_rules_alert_codes(self):
        codes = {r.alert_code for r in DEFAULT_RULES}
        assert codes == {"TAMPER_DETECTED", "REPLAY_DETECTED", "SCAN_DETECTED", "BURST_FAILURE"}

    def test_default_sentinel_uses_default_rules(self):
        s = Sentinel()
        assert len(s._rules) == 4


# ---------------------------------------------------------------------------
# Alert fires at exact threshold
# ---------------------------------------------------------------------------

class TestThreshold:
    def test_tamper_fires_at_threshold(self):
        s = Sentinel(rules=[TAMPER_RULE])
        alert = None
        for i in range(5):
            alert = s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1000 + i * 5)
        assert alert is not None
        assert alert.code == "TAMPER_DETECTED"
        assert alert.source == "a"
        assert alert.count == 5

    def test_replay_fires_at_threshold_3(self):
        s = Sentinel(rules=[REPLAY_RULE])
        alert = None
        for i in range(3):
            alert = s.record(source="a", error_code="STALE_SIGNATURE", timestamp=1000 + i * 30)
        assert alert is not None
        assert alert.code == "REPLAY_DETECTED"

    def test_alert_not_fired_below_threshold(self):
        s = Sentinel(rules=[TAMPER_RULE])
        results = []
        for i in range(4):
            results.append(s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1000 + i * 5))
        assert all(r is None for r in results)

    def test_alert_carries_correct_count(self):
        s = Sentinel(rules=[REPLAY_RULE])
        alert = None
        for i in range(3):
            alert = s.record(source="a", error_code="STALE_SIGNATURE", timestamp=1000 + i * 10)
        assert alert.count == 3

    def test_alert_carries_correct_window_seconds(self):
        s = Sentinel(rules=[REPLAY_RULE])
        alert = None
        for i in range(3):
            alert = s.record(source="a", error_code="STALE_SIGNATURE", timestamp=1000 + i * 10)
        assert alert.window_seconds == 120

    def test_alert_carries_triggered_at(self):
        s = Sentinel(rules=[REPLAY_RULE])
        alert = None
        for i in range(3):
            alert = s.record(source="a", error_code="STALE_SIGNATURE", timestamp=1000 + i * 10)
        assert alert.triggered_at == 1020

    def test_alert_error_codes_seen(self):
        s = Sentinel(rules=[TAMPER_RULE])
        for code in ["INVALID_SIGNATURE", "TAMPERED_SIGNATURE", "INVALID_SIGNATURE",
                     "INVALID_JWS_FORMAT", "TAMPERED_SIGNATURE"]:
            alert = s.record(source="a", error_code=code, timestamp=1000)
        assert "INVALID_SIGNATURE" in alert.error_codes_seen
        assert "TAMPERED_SIGNATURE" in alert.error_codes_seen
        assert "INVALID_JWS_FORMAT" in alert.error_codes_seen


# ---------------------------------------------------------------------------
# Window eviction
# ---------------------------------------------------------------------------

class TestWindowEviction:
    def test_old_events_evicted(self):
        s = Sentinel(rules=[TAMPER_RULE])
        # 4 events well before window
        for i in range(4):
            s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1000 + i * 5)
        # Jump 200s ahead — the 4 events are now outside 60s window
        for i in range(4):
            result = s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1300 + i * 5)
        # Only 4 events in current window — not enough
        assert result is None

    def test_exactly_on_boundary_is_evicted(self):
        # Event at T=1000, window=60s. At T=1060, cutoff is 1000. Event at exactly 1000 is evicted.
        s = Sentinel(rules=[TAMPER_RULE])
        for i in range(4):
            s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1000)
        # At T=1060, cutoff=1000, so all 4 events at T=1000 are evicted (window[0] <= cutoff)
        result = s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1060)
        assert result is None

    def test_just_inside_window_not_evicted(self):
        # Events at T=1001..1020. At T=1060, cutoff=1000. Events at 1001 are inside window.
        s = Sentinel(rules=[TAMPER_RULE])
        for i in range(4):
            s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1001 + i)
        # 5th event at T=1060 — all previous are still inside (1001 > 1000)
        result = s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1060)
        assert result is not None
        assert result.code == "TAMPER_DETECTED"


# ---------------------------------------------------------------------------
# Multiple sources
# ---------------------------------------------------------------------------

class TestMultipleSources:
    def test_sources_isolated(self):
        s = Sentinel(rules=[TAMPER_RULE])
        # Give "a" 5 events (fires) and "b" 4 events (does not fire)
        for i in range(5):
            s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1000 + i)
        for i in range(4):
            s.record(source="b", error_code="INVALID_SIGNATURE", timestamp=1000 + i)
        # "a" already fired and was reset; "b" has 4 — one more fires for b
        assert s.record(source="b", error_code="INVALID_SIGNATURE", timestamp=1010) is not None
        # After b fires, it is reset — another one should not fire immediately
        assert s.record(source="b", error_code="INVALID_SIGNATURE", timestamp=1011) is None

    def test_only_crossing_source_alerts(self):
        s = Sentinel(rules=[TAMPER_RULE])
        alerts = []
        for i in range(5):
            a = s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1000 + i)
            if a:
                alerts.append(a)
        for i in range(3):
            a = s.record(source="b", error_code="INVALID_SIGNATURE", timestamp=1000 + i)
            if a:
                alerts.append(a)
        assert len(alerts) == 1
        assert alerts[0].source == "a"


# ---------------------------------------------------------------------------
# reset()
# ---------------------------------------------------------------------------

class TestReset:
    def test_reset_single_source(self):
        s = Sentinel(rules=[TAMPER_RULE])
        for i in range(4):
            s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1000 + i)
        s.reset("a")
        # 4 more events — shouldn't fire since counter reset
        result = None
        for i in range(4):
            result = s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1010 + i)
        assert result is None

    def test_reset_none_clears_all(self):
        s = Sentinel(rules=[TAMPER_RULE])
        for i in range(4):
            s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1000 + i)
            s.record(source="b", error_code="INVALID_SIGNATURE", timestamp=1000 + i)
        s.reset(None)
        result_a = None
        result_b = None
        for i in range(4):
            result_a = s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1010 + i)
            result_b = s.record(source="b", error_code="INVALID_SIGNATURE", timestamp=1010 + i)
        assert result_a is None
        assert result_b is None

    def test_reset_does_not_affect_other_source(self):
        s = Sentinel(rules=[TAMPER_RULE])
        for i in range(4):
            s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1000 + i)
            s.record(source="b", error_code="INVALID_SIGNATURE", timestamp=1000 + i)
        s.reset("a")
        # b still has 4 events, one more should fire
        result = s.record(source="b", error_code="INVALID_SIGNATURE", timestamp=1010)
        assert result is not None
        assert result.source == "b"

    def test_success_event_clears_source(self):
        s = Sentinel(rules=[TAMPER_RULE])
        for i in range(4):
            s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1000 + i)
        # success
        s.record(source="a", error_code=None, timestamp=1010)
        # 4 more errors — should not fire
        result = None
        for i in range(4):
            result = s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1020 + i)
        assert result is None


# ---------------------------------------------------------------------------
# Timestamp parameter
# ---------------------------------------------------------------------------

class TestTimestamp:
    def test_explicit_timestamp_overrides_clock(self):
        s = Sentinel(rules=[TAMPER_RULE], clock=lambda: 9_999_999)
        # Clock says far future; we pass explicit timestamps close together
        alert = None
        for i in range(5):
            alert = s.record(source="a", error_code="INVALID_SIGNATURE", timestamp=1000 + i * 5)
        assert alert is not None
        assert alert.triggered_at == 1020

    def test_clock_used_when_no_timestamp(self):
        ts = [1000]
        s = Sentinel(rules=[REPLAY_RULE], clock=lambda: ts[0])
        alert = None
        for i in range(3):
            ts[0] = 1000 + i * 10
            alert = s.record(source="a", error_code="STALE_SIGNATURE")
        assert alert is not None
        assert alert.triggered_at == 1020


# ---------------------------------------------------------------------------
# Alert counter reset after fire
# ---------------------------------------------------------------------------

class TestPostAlertReset:
    def test_counters_reset_after_alert_fires(self):
        s = Sentinel(rules=[REPLAY_RULE])
        # Fire alert
        for i in range(3):
            s.record(source="a", error_code="STALE_SIGNATURE", timestamp=1000 + i * 10)
        # 2 more events — should not fire again immediately
        result = None
        for i in range(2):
            result = s.record(source="a", error_code="STALE_SIGNATURE", timestamp=1100 + i * 10)
        assert result is None


# ---------------------------------------------------------------------------
# SentinelAlert is frozen
# ---------------------------------------------------------------------------

class TestAlertFrozen:
    def test_alert_is_immutable(self):
        s = Sentinel(rules=[REPLAY_RULE])
        alert = None
        for i in range(3):
            alert = s.record(source="a", error_code="STALE_SIGNATURE", timestamp=1000 + i * 10)
        with pytest.raises((AttributeError, TypeError)):
            alert.code = "TAMPER_DETECTED"  # type: ignore
