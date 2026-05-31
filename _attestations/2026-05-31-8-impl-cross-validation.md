# 8-Language Cross-Validation Attestation

**Date:** 2026-05-31
**Package:** algovoi-receipt-sentinel
**Attestation:** 8-language sliding-window sentinel cross-validation

## Summary

The sentinel sliding-window logic was independently implemented and validated in 8 languages against a shared vector suite of 13 test cases (8 fire vectors, 5 quiet vectors).

## Results

| Language   | Vectors | Result  |
|------------|---------|---------|
| Python     | 36/36   | PASS    |
| TypeScript | 35/35   | PASS    |
| Go         | 13/13   | PASS    |
| Rust       | 13/13   | PASS    |
| Java       | 13/13   | PASS    |
| PHP        | 13/13   | PASS    |
| .NET (C#)  | 13/13   | PASS    |
| Ruby       | 13/13   | PASS    |

**Total cross-validation vectors passed: 104/104**

## Vector suite

Located at `vectors/` — 13 JSON files (f01–f08 fire cases, q01–q05 quiet cases).

### Fire vectors (8)
- f01: 5x INVALID_SIGNATURE within 60s → TAMPER_DETECTED
- f02: 3x STALE_SIGNATURE within 120s → REPLAY_DETECTED
- f03: 10x MISSING_SIGNATURE within 30s → SCAN_DETECTED
- f04: 10x mixed error codes within 60s → BURST_FAILURE
- f05: Two sources; only SOURCE_A hits threshold → one alert
- f06: Early events evicted by window; late burst triggers TAMPER_DETECTED
- f07: Exactly threshold=3 STALE_SIGNATURE events → REPLAY_DETECTED
- f08: 4 errors + success reset + 4 more → never reaches threshold

### Quiet vectors (5)
- q01: 4x INVALID_SIGNATURE below threshold of 5 → no alert
- q02: 3x STALE_SIGNATURE spread across >120s (window evicts) → no alert
- q03: Three sources each with 4 errors → none crosses threshold
- q04: Only success events (null error_code) → no alert
- q05: Errors, then explicit reset, then more errors → no alert

## Logic validated

1. Per-source, per-rule sliding-window deques
2. Append timestamp on matching error_code
3. Evict entries where `entry <= timestamp - window_seconds`
4. Fire alert when `len(deque) >= threshold`; clear deque on fire
5. Null error_code clears ALL deques for that source
6. Independent windows per source (multi-source isolation)

## Implementations

- `python/` — Python 3.10+ (pytest)
- `typescript/` — TypeScript/Node.js (vitest)
- `implementations/go/verify_vectors.go` — stdlib only
- `implementations/rust/src/main.rs` — serde + serde_json only
- `implementations/java/VerifyVectors.java` — Java 11+, no external deps
- `implementations/php/verify_vectors.php` — PHP 7.4+, ext-json
- `implementations/dotnet/VerifyVectors.cs` — .NET 9, System.Text.Json
- `implementations/ruby/verify_vectors.rb` — Ruby 2.7+, standard json library
