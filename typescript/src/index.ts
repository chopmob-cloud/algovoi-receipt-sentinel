/**
 * algovoi-receipt-sentinel — TypeScript implementation
 * Tenant-side monitoring layer: sliding-window attack/abuse pattern detection.
 * Zero runtime dependencies.
 */

export type AlertCode =
  | "TAMPER_DETECTED"
  | "REPLAY_DETECTED"
  | "SCAN_DETECTED"
  | "BURST_FAILURE";

export interface SentinelRule {
  readonly alertCode: AlertCode;
  readonly errorCodes: ReadonlySet<string>;
  readonly threshold: number;
  readonly windowSeconds: number;
}

export interface SentinelAlert {
  readonly code: AlertCode;
  readonly source: string;
  readonly count: number;
  readonly windowSeconds: number;
  readonly triggeredAt: number;
  readonly errorCodesSeen: ReadonlySet<string>;
}

// ---------------------------------------------------------------------------
// Built-in error code sets
// ---------------------------------------------------------------------------

const WEBHOOK_ERROR_CODES = new Set([
  "INVALID_SIGNATURE",
  "MISSING_SIGNATURE",
  "STALE_SIGNATURE",
  "TAMPERED_SIGNATURE",
  "INVALID_JWS_FORMAT",
  "MALFORMED_SIGNATURE",
]);

const RECEIPT_ERROR_CODES = new Set([
  "MISSING_ENVELOPE",
  "INVALID_JWS_FORMAT",
  "INVALID_SIGNATURE",
  "STALE_SIGNATURE",
  "TAMPERED_SIGNATURE",
  "MISSING_SIGNATURE",
  "MALFORMED_SIGNATURE",
  "SCHEMA_INVALID",
  "ALGORITHM_MISMATCH",
]);

const ALL_ERROR_CODES = new Set([...WEBHOOK_ERROR_CODES, ...RECEIPT_ERROR_CODES]);

// ---------------------------------------------------------------------------
// Default rules
// ---------------------------------------------------------------------------

export const DEFAULT_RULES: SentinelRule[] = [
  {
    alertCode: "TAMPER_DETECTED",
    errorCodes: new Set(["INVALID_SIGNATURE", "TAMPERED_SIGNATURE", "INVALID_JWS_FORMAT"]),
    threshold: 5,
    windowSeconds: 60,
  },
  {
    alertCode: "REPLAY_DETECTED",
    errorCodes: new Set(["STALE_SIGNATURE"]),
    threshold: 3,
    windowSeconds: 120,
  },
  {
    alertCode: "SCAN_DETECTED",
    errorCodes: new Set(["MISSING_SIGNATURE", "MISSING_ENVELOPE", "MALFORMED_SIGNATURE"]),
    threshold: 10,
    windowSeconds: 30,
  },
  {
    alertCode: "BURST_FAILURE",
    errorCodes: ALL_ERROR_CODES,
    threshold: 10,
    windowSeconds: 60,
  },
];

// ---------------------------------------------------------------------------
// Sentinel class
// ---------------------------------------------------------------------------

type WindowKey = string; // `${source}::${ruleIndex}`

function makeKey(source: string, ruleIndex: number): WindowKey {
  return `${source}::${ruleIndex}`;
}

export class Sentinel {
  private readonly rules: SentinelRule[];
  private readonly clock: () => number;
  private windows: Map<WindowKey, number[]>;
  private codesSeen: Map<WindowKey, Set<string>>;

  constructor(
    rules?: SentinelRule[],
    clock?: () => number,
  ) {
    this.rules = rules ?? [...DEFAULT_RULES];
    this.clock = clock ?? (() => Math.floor(Date.now() / 1000));
    this.windows = new Map();
    this.codesSeen = new Map();
  }

  /**
   * Record a verification event.
   * Returns the first SentinelAlert fired, or null.
   */
  record(opts: {
    source: string;
    errorCode: string | null;
    timestamp?: number;
  }): SentinelAlert | null {
    const { source, errorCode, timestamp } = opts;
    const ts = timestamp ?? this.clock();

    // Success — clear counters for this source
    if (errorCode === null) {
      this.reset(source);
      return null;
    }

    for (let idx = 0; idx < this.rules.length; idx++) {
      const rule = this.rules[idx];
      if (!rule.errorCodes.has(errorCode)) continue;

      const key = makeKey(source, idx);

      if (!this.windows.has(key)) this.windows.set(key, []);
      if (!this.codesSeen.has(key)) this.codesSeen.set(key, new Set());

      const window = this.windows.get(key)!;
      const codes = this.codesSeen.get(key)!;

      window.push(ts);
      codes.add(errorCode);

      // Evict entries outside the sliding window
      const cutoff = ts - rule.windowSeconds;
      let i = 0;
      while (i < window.length && window[i] <= cutoff) i++;
      if (i > 0) window.splice(0, i);

      // Check threshold
      if (window.length >= rule.threshold) {
        const alert: SentinelAlert = {
          code: rule.alertCode,
          source,
          count: window.length,
          windowSeconds: rule.windowSeconds,
          triggeredAt: ts,
          errorCodesSeen: new Set(codes),
        };
        // Reset this rule's counters
        this.windows.set(key, []);
        this.codesSeen.set(key, new Set());
        return alert;
      }
    }

    return null;
  }

  /**
   * Clear counters.
   * source=undefined clears all; otherwise clears the specified source.
   */
  reset(source?: string): void {
    if (source === undefined) {
      this.windows.clear();
      this.codesSeen.clear();
      return;
    }
    const prefix = `${source}::`;
    for (const key of [...this.windows.keys()]) {
      if (key.startsWith(prefix)) {
        this.windows.delete(key);
      }
    }
    for (const key of [...this.codesSeen.keys()]) {
      if (key.startsWith(prefix)) {
        this.codesSeen.delete(key);
      }
    }
  }
}
