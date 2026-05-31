#!/usr/bin/env python3
"""Generate the 13 test vectors for algovoi-receipt-sentinel."""
import json
import pathlib

OUT = pathlib.Path(__file__).parent

# ---------------------------------------------------------------------------
# Rule definitions (mirror DEFAULT_RULES for vectors)
# ---------------------------------------------------------------------------

TAMPER_RULE = {
    "alert_code": "TAMPER_DETECTED",
    "error_codes": ["INVALID_SIGNATURE", "TAMPERED_SIGNATURE", "INVALID_JWS_FORMAT"],
    "threshold": 5,
    "window_seconds": 60,
}
REPLAY_RULE = {
    "alert_code": "REPLAY_DETECTED",
    "error_codes": ["STALE_SIGNATURE"],
    "threshold": 3,
    "window_seconds": 120,
}
SCAN_RULE = {
    "alert_code": "SCAN_DETECTED",
    "error_codes": ["MISSING_SIGNATURE", "MISSING_ENVELOPE", "MALFORMED_SIGNATURE"],
    "threshold": 10,
    "window_seconds": 30,
}
BURST_RULE = {
    "alert_code": "BURST_FAILURE",
    "error_codes": [
        "INVALID_SIGNATURE",
        "MISSING_SIGNATURE",
        "STALE_SIGNATURE",
        "TAMPERED_SIGNATURE",
        "INVALID_JWS_FORMAT",
        "MALFORMED_SIGNATURE",
        "MISSING_ENVELOPE",
        "SCHEMA_INVALID",
        "ALGORITHM_MISMATCH",
    ],
    "threshold": 10,
    "window_seconds": 60,
}
ALL_RULES = [TAMPER_RULE, REPLAY_RULE, SCAN_RULE, BURST_RULE]

SOURCE_A = "10.0.0.1"
SOURCE_B = "10.0.0.2"
T0 = 1_000_000  # base timestamp


def ev(source: str, error_code, ts: int) -> dict:
    return {"source": source, "error_code": error_code, "timestamp": ts}


vectors = []

# ------------------------------------------------------------------
# f01: 5x INVALID_SIGNATURE in 60s -> TAMPER_DETECTED
# ------------------------------------------------------------------
vectors.append({
    "id": "f01",
    "description": "5x INVALID_SIGNATURE within 60s triggers TAMPER_DETECTED",
    "rules": ALL_RULES,
    "events": [ev(SOURCE_A, "INVALID_SIGNATURE", T0 + i * 10) for i in range(5)],
    "expected_alerts": [{"code": "TAMPER_DETECTED", "source": SOURCE_A}],
})

# ------------------------------------------------------------------
# f02: 3x STALE_SIGNATURE in 120s -> REPLAY_DETECTED
# ------------------------------------------------------------------
vectors.append({
    "id": "f02",
    "description": "3x STALE_SIGNATURE within 120s triggers REPLAY_DETECTED",
    "rules": ALL_RULES,
    "events": [ev(SOURCE_A, "STALE_SIGNATURE", T0 + i * 30) for i in range(3)],
    "expected_alerts": [{"code": "REPLAY_DETECTED", "source": SOURCE_A}],
})

# ------------------------------------------------------------------
# f03: 10x MISSING_SIGNATURE in 30s -> SCAN_DETECTED
# ------------------------------------------------------------------
vectors.append({
    "id": "f03",
    "description": "10x MISSING_SIGNATURE within 30s triggers SCAN_DETECTED",
    "rules": ALL_RULES,
    "events": [ev(SOURCE_A, "MISSING_SIGNATURE", T0 + i * 2) for i in range(10)],
    "expected_alerts": [{"code": "SCAN_DETECTED", "source": SOURCE_A}],
})

# ------------------------------------------------------------------
# f04: 10x mixed errors in 60s -> BURST_FAILURE
# ------------------------------------------------------------------
mixed_codes = [
    "INVALID_SIGNATURE", "STALE_SIGNATURE", "MISSING_SIGNATURE",
    "TAMPERED_SIGNATURE", "INVALID_JWS_FORMAT", "MALFORMED_SIGNATURE",
    "MISSING_ENVELOPE", "SCHEMA_INVALID", "ALGORITHM_MISMATCH", "INVALID_SIGNATURE",
]
vectors.append({
    "id": "f04",
    "description": "10x mixed error codes within 60s triggers BURST_FAILURE",
    "rules": [BURST_RULE],
    "events": [ev(SOURCE_A, mixed_codes[i], T0 + i * 5) for i in range(10)],
    "expected_alerts": [{"code": "BURST_FAILURE", "source": SOURCE_A}],
})

# ------------------------------------------------------------------
# f05: two sources, only SOURCE_A crosses threshold
# ------------------------------------------------------------------
events_f05 = [ev(SOURCE_A, "INVALID_SIGNATURE", T0 + i * 10) for i in range(5)]
events_f05 += [ev(SOURCE_B, "INVALID_SIGNATURE", T0 + i * 10) for i in range(4)]
vectors.append({
    "id": "f05",
    "description": "Two sources: SOURCE_A hits threshold, SOURCE_B does not — only one alert",
    "rules": ALL_RULES,
    "events": events_f05,
    "expected_alerts": [{"code": "TAMPER_DETECTED", "source": SOURCE_A}],
})

# ------------------------------------------------------------------
# f06: events spread beyond window; early ones evicted; late burst triggers
# ------------------------------------------------------------------
# First 4 events well outside 60s window, then 5 more that form a burst
events_f06 = [ev(SOURCE_A, "INVALID_SIGNATURE", T0 + i * 5) for i in range(4)]
# Jump to T0+200 so those 4 are outside the 60s window; then 5 rapid
events_f06 += [ev(SOURCE_A, "INVALID_SIGNATURE", T0 + 200 + i * 5) for i in range(5)]
vectors.append({
    "id": "f06",
    "description": "Early events evicted by window; late burst of 5 at threshold triggers TAMPER_DETECTED",
    "rules": ALL_RULES,
    "events": events_f06,
    "expected_alerts": [{"code": "TAMPER_DETECTED", "source": SOURCE_A}],
})

# ------------------------------------------------------------------
# f07: threshold exactly hit (not exceeded) — alert fires
# ------------------------------------------------------------------
vectors.append({
    "id": "f07",
    "description": "Exactly threshold=3 STALE_SIGNATURE events fire REPLAY_DETECTED",
    "rules": ALL_RULES,
    "events": [ev(SOURCE_A, "STALE_SIGNATURE", T0 + i * 10) for i in range(3)],
    "expected_alerts": [{"code": "REPLAY_DETECTED", "source": SOURCE_A}],
})

# ------------------------------------------------------------------
# f08: reset clears counters — no alert after reset
# ------------------------------------------------------------------
# We encode reset as a special "RESET" pseudo-event (null error_code = success = reset)
events_f08 = [ev(SOURCE_A, "INVALID_SIGNATURE", T0 + i * 5) for i in range(4)]
events_f08.append({"source": SOURCE_A, "error_code": None, "timestamp": T0 + 25})  # reset
events_f08 += [ev(SOURCE_A, "INVALID_SIGNATURE", T0 + 30 + i * 5) for i in range(4)]
vectors.append({
    "id": "f08",
    "description": "4 errors, then success (reset), then 4 more errors — never reaches threshold",
    "rules": ALL_RULES,
    "events": events_f08,
    "expected_alerts": [],
})

# ------------------------------------------------------------------
# q01: 4x INVALID_SIGNATURE — below threshold of 5
# ------------------------------------------------------------------
vectors.append({
    "id": "q01",
    "description": "4x INVALID_SIGNATURE in 60s — below threshold of 5, no alert",
    "rules": ALL_RULES,
    "events": [ev(SOURCE_A, "INVALID_SIGNATURE", T0 + i * 10) for i in range(4)],
    "expected_alerts": [],
})

# ------------------------------------------------------------------
# q02: 3x STALE_SIGNATURE spread beyond 120s window
# ------------------------------------------------------------------
vectors.append({
    "id": "q02",
    "description": "3x STALE_SIGNATURE but spread across >120s — window evicts oldest, no alert",
    "rules": ALL_RULES,
    "events": [
        ev(SOURCE_A, "STALE_SIGNATURE", T0),
        ev(SOURCE_A, "STALE_SIGNATURE", T0 + 65),
        ev(SOURCE_A, "STALE_SIGNATURE", T0 + 130),  # first is now outside window
    ],
    "expected_alerts": [],
})

# ------------------------------------------------------------------
# q03: mixed sources, none crosses threshold
# ------------------------------------------------------------------
events_q03 = []
for src in [SOURCE_A, SOURCE_B, "10.0.0.3"]:
    events_q03 += [ev(src, "INVALID_SIGNATURE", T0 + i * 10) for i in range(4)]
vectors.append({
    "id": "q03",
    "description": "Three sources each with 4 errors — none crosses threshold of 5",
    "rules": ALL_RULES,
    "events": events_q03,
    "expected_alerts": [],
})

# ------------------------------------------------------------------
# q04: success events only
# ------------------------------------------------------------------
vectors.append({
    "id": "q04",
    "description": "Only success events (error_code null) — no counters, no alert",
    "rules": ALL_RULES,
    "events": [{"source": SOURCE_A, "error_code": None, "timestamp": T0 + i * 10} for i in range(10)],
    "expected_alerts": [],
})

# ------------------------------------------------------------------
# q05: errors then reset(), then more errors — no alert
# ------------------------------------------------------------------
# First 4 errors, then a success (reset), then 4 more
events_q05 = [ev(SOURCE_A, "INVALID_SIGNATURE", T0 + i * 5) for i in range(4)]
events_q05.append({"source": SOURCE_A, "error_code": None, "timestamp": T0 + 25})
events_q05 += [ev(SOURCE_A, "INVALID_SIGNATURE", T0 + 30 + i * 5) for i in range(4)]
vectors.append({
    "id": "q05",
    "description": "Errors, then explicit reset (null error_code), then more errors — threshold never reached",
    "rules": ALL_RULES,
    "events": events_q05,
    "expected_alerts": [],
})

# ------------------------------------------------------------------
# Write files
# ------------------------------------------------------------------
for v in vectors:
    path = OUT / f"{v['id']}.json"
    path.write_text(json.dumps(v, indent=2))
    print(f"wrote {path}")

print(f"\nTotal: {len(vectors)} vectors ({sum(1 for v in vectors if v['expected_alerts'])} fires, {sum(1 for v in vectors if not v['expected_alerts'])} quiet)")
