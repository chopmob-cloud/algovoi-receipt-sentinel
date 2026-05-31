import { describe, it, expect } from "vitest";
import {
  DEFAULT_RULES,
  Sentinel,
  SentinelAlert,
  SentinelRule,
} from "../src/index.js";
import { readFileSync, readdirSync } from "fs";
import { join } from "path";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const TAMPER_RULE: SentinelRule = {
  alertCode: "TAMPER_DETECTED",
  errorCodes: new Set(["INVALID_SIGNATURE", "TAMPERED_SIGNATURE", "INVALID_JWS_FORMAT"]),
  threshold: 5,
  windowSeconds: 60,
};

const REPLAY_RULE: SentinelRule = {
  alertCode: "REPLAY_DETECTED",
  errorCodes: new Set(["STALE_SIGNATURE"]),
  threshold: 3,
  windowSeconds: 120,
};

const SCAN_RULE: SentinelRule = {
  alertCode: "SCAN_DETECTED",
  errorCodes: new Set(["MISSING_SIGNATURE", "MISSING_ENVELOPE", "MALFORMED_SIGNATURE"]),
  threshold: 10,
  windowSeconds: 30,
};

const SOURCE_A = "10.0.0.1";
const SOURCE_B = "10.0.0.2";
const T0 = 1_000_000;

// ---------------------------------------------------------------------------
// Default rules
// ---------------------------------------------------------------------------

describe("DEFAULT_RULES", () => {
  it("has 4 rules", () => {
    expect(DEFAULT_RULES).toHaveLength(4);
  });

  it("contains all four alert codes", () => {
    const codes = new Set(DEFAULT_RULES.map((r) => r.alertCode));
    expect(codes.has("TAMPER_DETECTED")).toBe(true);
    expect(codes.has("REPLAY_DETECTED")).toBe(true);
    expect(codes.has("SCAN_DETECTED")).toBe(true);
    expect(codes.has("BURST_FAILURE")).toBe(true);
  });

  it("default sentinel uses default rules", () => {
    const s = new Sentinel();
    // @ts-expect-error accessing private
    expect(s.rules).toHaveLength(4);
  });
});

// ---------------------------------------------------------------------------
// Threshold
// ---------------------------------------------------------------------------

describe("Threshold", () => {
  it("fires TAMPER_DETECTED at threshold 5", () => {
    const s = new Sentinel([TAMPER_RULE]);
    let alert: SentinelAlert | null = null;
    for (let i = 0; i < 5; i++) {
      alert = s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + i * 5 });
    }
    expect(alert).not.toBeNull();
    expect(alert!.code).toBe("TAMPER_DETECTED");
    expect(alert!.source).toBe(SOURCE_A);
    expect(alert!.count).toBe(5);
  });

  it("fires REPLAY_DETECTED at threshold 3", () => {
    const s = new Sentinel([REPLAY_RULE]);
    let alert: SentinelAlert | null = null;
    for (let i = 0; i < 3; i++) {
      alert = s.record({ source: SOURCE_A, errorCode: "STALE_SIGNATURE", timestamp: T0 + i * 30 });
    }
    expect(alert).not.toBeNull();
    expect(alert!.code).toBe("REPLAY_DETECTED");
  });

  it("does not fire below threshold", () => {
    const s = new Sentinel([TAMPER_RULE]);
    for (let i = 0; i < 4; i++) {
      const result = s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + i });
      expect(result).toBeNull();
    }
  });

  it("alert carries correct count", () => {
    const s = new Sentinel([REPLAY_RULE]);
    let alert: SentinelAlert | null = null;
    for (let i = 0; i < 3; i++) {
      alert = s.record({ source: SOURCE_A, errorCode: "STALE_SIGNATURE", timestamp: T0 + i * 10 });
    }
    expect(alert!.count).toBe(3);
  });

  it("alert carries correct windowSeconds", () => {
    const s = new Sentinel([REPLAY_RULE]);
    let alert: SentinelAlert | null = null;
    for (let i = 0; i < 3; i++) {
      alert = s.record({ source: SOURCE_A, errorCode: "STALE_SIGNATURE", timestamp: T0 + i * 10 });
    }
    expect(alert!.windowSeconds).toBe(120);
  });

  it("alert carries triggeredAt", () => {
    const s = new Sentinel([REPLAY_RULE]);
    let alert: SentinelAlert | null = null;
    for (let i = 0; i < 3; i++) {
      alert = s.record({ source: SOURCE_A, errorCode: "STALE_SIGNATURE", timestamp: T0 + i * 10 });
    }
    expect(alert!.triggeredAt).toBe(T0 + 20);
  });

  it("alert errorCodesSeen contains all seen codes", () => {
    const s = new Sentinel([TAMPER_RULE]);
    let alert: SentinelAlert | null = null;
    for (const code of [
      "INVALID_SIGNATURE", "TAMPERED_SIGNATURE", "INVALID_SIGNATURE",
      "INVALID_JWS_FORMAT", "TAMPERED_SIGNATURE",
    ]) {
      alert = s.record({ source: SOURCE_A, errorCode: code, timestamp: T0 });
    }
    expect(alert!.errorCodesSeen.has("INVALID_SIGNATURE")).toBe(true);
    expect(alert!.errorCodesSeen.has("TAMPERED_SIGNATURE")).toBe(true);
    expect(alert!.errorCodesSeen.has("INVALID_JWS_FORMAT")).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Window eviction
// ---------------------------------------------------------------------------

describe("Window eviction", () => {
  it("evicts old events outside window", () => {
    const s = new Sentinel([TAMPER_RULE]);
    for (let i = 0; i < 4; i++) {
      s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + i * 5 });
    }
    // Jump forward; those 4 events are now outside 60s window
    let result: SentinelAlert | null = null;
    for (let i = 0; i < 4; i++) {
      result = s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + 300 + i * 5 });
    }
    expect(result).toBeNull();
  });

  it("exactly on boundary is evicted", () => {
    const s = new Sentinel([TAMPER_RULE]);
    for (let i = 0; i < 4; i++) {
      s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 });
    }
    // At T0+60, cutoff is T0. Events at T0 are evicted.
    const result = s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + 60 });
    expect(result).toBeNull();
  });

  it("events just inside window are not evicted", () => {
    const s = new Sentinel([TAMPER_RULE]);
    for (let i = 0; i < 4; i++) {
      s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + 1 + i });
    }
    // At T0+60, cutoff is T0. Events at T0+1..T0+4 are inside window.
    const result = s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + 60 });
    expect(result).not.toBeNull();
    expect(result!.code).toBe("TAMPER_DETECTED");
  });
});

// ---------------------------------------------------------------------------
// Multiple sources
// ---------------------------------------------------------------------------

describe("Multiple sources", () => {
  it("sources are isolated", () => {
    const s = new Sentinel([TAMPER_RULE]);
    for (let i = 0; i < 5; i++) {
      s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + i });
    }
    for (let i = 0; i < 4; i++) {
      s.record({ source: SOURCE_B, errorCode: "INVALID_SIGNATURE", timestamp: T0 + i });
    }
    // B has 4 — one more fires
    const r = s.record({ source: SOURCE_B, errorCode: "INVALID_SIGNATURE", timestamp: T0 + 10 });
    expect(r).not.toBeNull();
    expect(r!.source).toBe(SOURCE_B);
    // After B fires, reset; one more should not fire
    const r2 = s.record({ source: SOURCE_B, errorCode: "INVALID_SIGNATURE", timestamp: T0 + 11 });
    expect(r2).toBeNull();
  });

  it("only crossing source fires", () => {
    const s = new Sentinel([TAMPER_RULE]);
    const alerts: SentinelAlert[] = [];
    for (let i = 0; i < 5; i++) {
      const a = s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + i });
      if (a) alerts.push(a);
    }
    for (let i = 0; i < 3; i++) {
      const a = s.record({ source: SOURCE_B, errorCode: "INVALID_SIGNATURE", timestamp: T0 + i });
      if (a) alerts.push(a);
    }
    expect(alerts).toHaveLength(1);
    expect(alerts[0].source).toBe(SOURCE_A);
  });
});

// ---------------------------------------------------------------------------
// reset()
// ---------------------------------------------------------------------------

describe("reset()", () => {
  it("reset single source clears its counters", () => {
    const s = new Sentinel([TAMPER_RULE]);
    for (let i = 0; i < 4; i++) {
      s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + i });
    }
    s.reset(SOURCE_A);
    let result: SentinelAlert | null = null;
    for (let i = 0; i < 4; i++) {
      result = s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + 10 + i });
    }
    expect(result).toBeNull();
  });

  it("reset() with no args clears all", () => {
    const s = new Sentinel([TAMPER_RULE]);
    for (let i = 0; i < 4; i++) {
      s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + i });
      s.record({ source: SOURCE_B, errorCode: "INVALID_SIGNATURE", timestamp: T0 + i });
    }
    s.reset();
    let ra: SentinelAlert | null = null;
    let rb: SentinelAlert | null = null;
    for (let i = 0; i < 4; i++) {
      ra = s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + 10 + i });
      rb = s.record({ source: SOURCE_B, errorCode: "INVALID_SIGNATURE", timestamp: T0 + 10 + i });
    }
    expect(ra).toBeNull();
    expect(rb).toBeNull();
  });

  it("reset does not affect other source", () => {
    const s = new Sentinel([TAMPER_RULE]);
    for (let i = 0; i < 4; i++) {
      s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + i });
      s.record({ source: SOURCE_B, errorCode: "INVALID_SIGNATURE", timestamp: T0 + i });
    }
    s.reset(SOURCE_A);
    const r = s.record({ source: SOURCE_B, errorCode: "INVALID_SIGNATURE", timestamp: T0 + 10 });
    expect(r).not.toBeNull();
    expect(r!.source).toBe(SOURCE_B);
  });

  it("null errorCode clears source (success event)", () => {
    const s = new Sentinel([TAMPER_RULE]);
    for (let i = 0; i < 4; i++) {
      s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + i });
    }
    s.record({ source: SOURCE_A, errorCode: null, timestamp: T0 + 10 });
    let result: SentinelAlert | null = null;
    for (let i = 0; i < 4; i++) {
      result = s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + 20 + i });
    }
    expect(result).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Timestamp override / clock
// ---------------------------------------------------------------------------

describe("Timestamp / clock", () => {
  it("explicit timestamp overrides clock", () => {
    const s = new Sentinel([TAMPER_RULE], () => 9_999_999);
    let alert: SentinelAlert | null = null;
    for (let i = 0; i < 5; i++) {
      alert = s.record({ source: SOURCE_A, errorCode: "INVALID_SIGNATURE", timestamp: T0 + i * 5 });
    }
    expect(alert).not.toBeNull();
    expect(alert!.triggeredAt).toBe(T0 + 20);
  });

  it("clock is used when no timestamp provided", () => {
    let ts = T0;
    const s = new Sentinel([REPLAY_RULE], () => ts);
    let alert: SentinelAlert | null = null;
    for (let i = 0; i < 3; i++) {
      ts = T0 + i * 10;
      alert = s.record({ source: SOURCE_A, errorCode: "STALE_SIGNATURE" });
    }
    expect(alert).not.toBeNull();
    expect(alert!.triggeredAt).toBe(T0 + 20);
  });
});

// ---------------------------------------------------------------------------
// Counters reset after alert fires
// ---------------------------------------------------------------------------

describe("Post-alert counter reset", () => {
  it("does not re-fire immediately after alert", () => {
    const s = new Sentinel([REPLAY_RULE]);
    for (let i = 0; i < 3; i++) {
      s.record({ source: SOURCE_A, errorCode: "STALE_SIGNATURE", timestamp: T0 + i * 10 });
    }
    let result: SentinelAlert | null = null;
    for (let i = 0; i < 2; i++) {
      result = s.record({ source: SOURCE_A, errorCode: "STALE_SIGNATURE", timestamp: T0 + 100 + i * 10 });
    }
    expect(result).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Vector tests
// ---------------------------------------------------------------------------

interface VectorEvent {
  source: string;
  error_code: string | null;
  timestamp: number;
}

interface VectorExpected {
  code: string;
  source: string;
}

interface Vector {
  id: string;
  description: string;
  rules: Array<{
    alert_code: string;
    error_codes: string[];
    threshold: number;
    window_seconds: number;
  }>;
  events: VectorEvent[];
  expected_alerts: VectorExpected[];
}

function buildRule(d: Vector["rules"][0]): SentinelRule {
  return {
    alertCode: d.alert_code as SentinelAlert["code"],
    errorCodes: new Set(d.error_codes),
    threshold: d.threshold,
    windowSeconds: d.window_seconds,
  };
}

const VECTORS_DIR = join(__dirname, "../../vectors");

describe("Vectors", () => {
  const files = readdirSync(VECTORS_DIR)
    .filter((f) => f.endsWith(".json"))
    .sort();

  for (const file of files) {
    const v: Vector = JSON.parse(readFileSync(join(VECTORS_DIR, file), "utf8"));

    it(`${v.id}: ${v.description}`, () => {
      const rules = v.rules.map(buildRule);
      const sentinel = new Sentinel(rules);
      const alerts: SentinelAlert[] = [];

      for (const event of v.events) {
        const result = sentinel.record({
          source: event.source,
          errorCode: event.error_code,
          timestamp: event.timestamp,
        });
        if (result !== null) alerts.push(result);
      }

      if (v.expected_alerts.length === 0) {
        expect(alerts).toHaveLength(0);
      } else {
        expect(alerts.length).toBeGreaterThanOrEqual(1);
        for (const exp of v.expected_alerts) {
          const matched = alerts.some((a) => a.code === exp.code && a.source === exp.source);
          expect(matched, `Expected alert ${JSON.stringify(exp)} in ${JSON.stringify(alerts)}`).toBe(true);
        }
      }
    });
  }
});
