"""Vector-driven tests — each JSON fixture is one test case."""
from __future__ import annotations

import json
import pathlib

import pytest

from algovoi_receipt_sentinel import Sentinel, SentinelAlert, SentinelRule

VECTORS_DIR = pathlib.Path(__file__).parent.parent.parent / "vectors"


def load_vectors():
    paths = sorted(VECTORS_DIR.glob("*.json"))
    return [(p.stem, p) for p in paths if not p.name.startswith("generate")]


def _build_rule(d: dict) -> SentinelRule:
    return SentinelRule(
        alert_code=d["alert_code"],
        error_codes=frozenset(d["error_codes"]),
        threshold=d["threshold"],
        window_seconds=d["window_seconds"],
    )


@pytest.mark.parametrize("vector_id,path", load_vectors())
def test_vector(vector_id: str, path: pathlib.Path):
    data = json.loads(path.read_text())
    rules = [_build_rule(r) for r in data["rules"]]
    sentinel = Sentinel(rules=rules)

    alerts: list[SentinelAlert] = []
    for event in data["events"]:
        result = sentinel.record(
            source=event["source"],
            error_code=event["error_code"],
            timestamp=event["timestamp"],
        )
        if result is not None:
            alerts.append(result)

    expected = data["expected_alerts"]

    if not expected:
        assert alerts == [], (
            f"[{vector_id}] Expected no alerts but got: {alerts}"
        )
    else:
        assert len(alerts) >= 1, (
            f"[{vector_id}] Expected at least one alert but got none"
        )
        for exp in expected:
            matched = any(
                a.code == exp["code"] and a.source == exp["source"]
                for a in alerts
            )
            assert matched, (
                f"[{vector_id}] Expected alert {exp} not found in {alerts}"
            )
