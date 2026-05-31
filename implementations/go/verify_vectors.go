// AlgoVoi receipt-sentinel cross-validation — Go implementation
// Usage: go run verify_vectors.go ../../vectors
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// ── Data types ────────────────────────────────────────────────────────────────

type Rule struct {
	AlertCode     string   `json:"alert_code"`
	ErrorCodes    []string `json:"error_codes"`
	Threshold     int      `json:"threshold"`
	WindowSeconds int64    `json:"window_seconds"`
}

type Event struct {
	Source    string  `json:"source"`
	ErrorCode *string `json:"error_code"`
	Timestamp int64   `json:"timestamp"`
}

type ExpectedAlert struct {
	Code   string `json:"code"`
	Source string `json:"source"`
}

type Vector struct {
	ID             string          `json:"id"`
	Description    string          `json:"description"`
	Rules          []Rule          `json:"rules"`
	Events         []Event         `json:"events"`
	ExpectedAlerts []ExpectedAlert `json:"expected_alerts"`
}

type Alert struct {
	Code   string
	Source string
	Count  int
}

// ── Sentinel logic ────────────────────────────────────────────────────────────

type windowKey struct {
	source    string
	ruleIndex int
}

func replayVector(v Vector) []Alert {
	// windows: (source, ruleIndex) -> []timestamp
	windows := make(map[windowKey][]int64)
	var alerts []Alert

	// Build error_codes sets per rule
	errorCodeSets := make([]map[string]bool, len(v.Rules))
	for i, rule := range v.Rules {
		set := make(map[string]bool, len(rule.ErrorCodes))
		for _, ec := range rule.ErrorCodes {
			set[ec] = true
		}
		errorCodeSets[i] = set
	}

	for _, event := range v.Events {
		ts := event.Timestamp

		// Success (null error_code) — clear all windows for this source
		if event.ErrorCode == nil {
			for key := range windows {
				if key.source == event.Source {
					delete(windows, key)
				}
			}
			continue
		}

		ec := *event.ErrorCode

		for idx, rule := range v.Rules {
			if !errorCodeSets[idx][ec] {
				continue
			}

			key := windowKey{source: event.Source, ruleIndex: idx}
			win := windows[key]

			// Append
			win = append(win, ts)

			// Evict entries strictly older than window
			cutoff := ts - rule.WindowSeconds
			start := 0
			for start < len(win) && win[start] <= cutoff {
				start++
			}
			win = win[start:]

			// Check threshold
			if len(win) >= rule.Threshold {
				alerts = append(alerts, Alert{
					Code:   rule.AlertCode,
					Source: event.Source,
					Count:  len(win),
				})
				// Clear the window
				delete(windows, key)
			} else {
				windows[key] = win
			}
		}
	}

	return alerts
}

// ── Runner ────────────────────────────────────────────────────────────────────

func runVectors(dir string) (int, int) {
	entries, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(entries) == 0 {
		return 0, 0
	}
	sort.Strings(entries)

	pass, total := 0, 0
	for _, path := range entries {
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Printf("  ERROR reading %s: %v\n", filepath.Base(path), err)
			total++
			continue
		}

		var v Vector
		if err := json.Unmarshal(data, &v); err != nil {
			fmt.Printf("  ERROR parsing %s: %v\n", filepath.Base(path), err)
			total++
			continue
		}

		emitted := replayVector(v)

		// Check: every expected alert must appear in emitted
		matched := true
		for _, want := range v.ExpectedAlerts {
			found := false
			for _, got := range emitted {
				if got.Code == want.Code && got.Source == want.Source {
					found = true
					break
				}
			}
			if !found {
				matched = false
				break
			}
		}

		// Format got/want for display
		wantStr := formatAlerts(v.ExpectedAlerts)
		gotStr := formatEmitted(emitted)

		name := filepath.Base(path)
		total++
		if matched {
			pass++
			fmt.Printf("  PASS  %s\n", name)
		} else {
			fmt.Printf("  FAIL  %s  (want=%s got=%s)\n", name, wantStr, gotStr)
		}
	}
	return pass, total
}

func formatAlerts(alerts []ExpectedAlert) string {
	if len(alerts) == 0 {
		return "[]"
	}
	s := "["
	for i, a := range alerts {
		if i > 0 {
			s += ","
		}
		s += a.Code + "@" + a.Source
	}
	return s + "]"
}

func formatEmitted(alerts []Alert) string {
	if len(alerts) == 0 {
		return "[]"
	}
	s := "["
	for i, a := range alerts {
		if i > 0 {
			s += ","
		}
		s += a.Code + "@" + a.Source
	}
	return s + "]"
}

func main() {
	vectorsRoot := "../../vectors"
	if len(os.Args) > 1 {
		vectorsRoot = os.Args[1]
	}

	fmt.Println("AlgoVoi receipt-sentinel — Go cross-validation")
	fmt.Println()

	pass, total := runVectors(vectorsRoot)

	fmt.Printf("\nResult: %d/%d\n", pass, total)
	if pass != total {
		os.Exit(1)
	}
}
