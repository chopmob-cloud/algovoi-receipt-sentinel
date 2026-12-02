# algovoi-receipt-sentinel

[![PyPI version](https://img.shields.io/pypi/v/algovoi-receipt-sentinel.svg)](https://pypi.org/project/algovoi-receipt-sentinel/)
[![npm version](https://img.shields.io/npm/v/@algovoi/receipt-sentinel.svg)](https://www.npmjs.com/package/@algovoi/receipt-sentinel)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Vectors](https://img.shields.io/badge/vectors-13%2F13-brightgreen)](vectors/)
[![Cross-validation](https://img.shields.io/badge/cross--validation-104%2F104%20%288%20langs%29-brightgreen)](_attestations/2026-05-31-8-impl-cross-validation.md)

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

## Cross-validation

The sentinel logic is independently validated across 8 languages against 13 shared test vectors (8 fire cases, 5 quiet cases).

| Language   | Tests   | Status |
|------------|---------|--------|
| Python     | 36/36   | PASS   |
| TypeScript | 35/35   | PASS   |
| Go         | 13/13   | PASS   |
| Rust       | 13/13   | PASS   |
| Java       | 13/13   | PASS   |
| PHP        | 13/13   | PASS   |
| .NET (C#)  | 13/13   | PASS   |
| Ruby       | 13/13   | PASS   |

**104/104 total.** Run all 8 with:

```bash
bash e2e/cross_validate.sh
```

See `_attestations/2026-05-31-8-impl-cross-validation.md` for full details.

## License

Apache 2.0. See [LICENSE](LICENSE).
## Attribution

This package is Apache-2.0. Use it freely and build whatever you are building on top of it. The only ask is the one the licence already makes: keep the NOTICE, and name who authored the substrate. To attribute it in your own product, add this to your NOTICE file:

```
This product includes the AlgoVoi substrate,
authored by Christopher Hopley / AlgoVoi (chopmob-cloud), Apache-2.0.
https://docs.algovoi.co.uk/canonicalisation-substrate
```

The full invitation is at https://docs.algovoi.co.uk/canonicalisation-substrate#adopt-the-substrate

## Related

<!-- related:begin -->
Part of the AlgoVoi **security** category — [browse the security category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Asecurity).

- [`algovoi-receipt-verifier`](https://github.com/chopmob-cloud/algovoi-receipt-verifier): the JWS compliance receipt verifier
- [`algovoi-webhook-verifier`](https://github.com/chopmob-cloud/algovoi-webhook-verifier): the webhook signature verifier, v1 HMAC and v2 HKDF/HMAC
- [`algovoi-audit-verifier`](https://github.com/chopmob-cloud/algovoi-audit-verifier): the standalone audit-bundle verifier behind verify.algovoi.co.uk
- [`algovoi-advisories`](https://github.com/chopmob-cloud/algovoi-advisories): Public security advisories for AlgoVoi software and services
- [`algovoi-agent-guard`](https://github.com/chopmob-cloud/algovoi-agent-guard): The budget your agent can't raise: human-signed spend mandates with offline-verifiable receipts
- [`algovoi-agent-guard-ts`](https://github.com/chopmob-cloud/algovoi-agent-guard-ts): The budget your agent can't raise - human-signed spend mandates with offline-verifiable receipts
- [`algovoi-agent-trust-bench`](https://github.com/chopmob-cloud/algovoi-agent-trust-bench): Open agentic payment security test suite for x402 agents
- [`algovoi-atb`](https://github.com/chopmob-cloud/algovoi-atb): AlgoVoi Agent Trust Bench client — run your AI agent through 166 adversarial x402 payment profiles and earn…
<!-- related:end -->
