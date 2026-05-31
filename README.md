# algovoi-receipt-sentinel

Tenant-side monitoring layer that sits on top of `algovoi-receipt-verifier` and `algovoi-webhook-verifier`. Accepts a stream of verification events and fires typed alerts when attack or abuse patterns are detected.

Zero runtime dependencies. Pure stateful sliding-window logic.

## Alert types

| Code | Trigger |
|---|---|
| `TAMPER_DETECTED` | 5+ signature-tamper errors in 60s |
| `REPLAY_DETECTED` | 3+ stale-signature errors in 120s |
| `SCAN_DETECTED` | 10+ probe/missing errors in 30s |
| `BURST_FAILURE` | 10+ any errors in 60s |

## Python

```python
from algovoi_receipt_sentinel import Sentinel, DEFAULT_RULES

sentinel = Sentinel()  # uses DEFAULT_RULES

alert = sentinel.record(source="10.0.0.1", error_code="INVALID_SIGNATURE")
if alert:
    print(alert.code, alert.source, alert.count)
```

Install: `pip install algovoi-receipt-sentinel`

## TypeScript / Node

```typescript
import { Sentinel, DEFAULT_RULES } from "@algovoi/receipt-sentinel";

const sentinel = new Sentinel();

const alert = sentinel.record({ source: "10.0.0.1", errorCode: "INVALID_SIGNATURE" });
if (alert) {
  console.log(alert.code, alert.source, alert.count);
}
```

Install: `npm install @algovoi/receipt-sentinel`

## Custom rules

```python
from algovoi_receipt_sentinel import Sentinel, SentinelRule

rules = [
    SentinelRule(
        alert_code="TAMPER_DETECTED",
        error_codes=frozenset({"INVALID_SIGNATURE"}),
        threshold=3,
        window_seconds=30,
    )
]
sentinel = Sentinel(rules=rules)
```

## License

Apache 2.0. See [LICENSE](LICENSE).
