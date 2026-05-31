<?php
/**
 * AlgoVoi receipt-sentinel cross-validation — PHP implementation
 * Usage: php verify_vectors.php ../../vectors
 * Requires: PHP 7.4+ with ext-json
 */

// ── Sentinel logic ─────────────────────────────────────────────────────────────

function replay_vector(array $vector): array {
    $rules   = $vector['rules'];
    $events  = $vector['events'];
    $windows = [];  // "$source:$ruleIndex" => array of timestamps
    $alerts  = [];

    // Build error_code sets per rule index
    $error_code_sets = [];
    foreach ($rules as $idx => $rule) {
        $error_code_sets[$idx] = array_flip($rule['error_codes']);
    }

    foreach ($events as $event) {
        $ts     = (int) $event['timestamp'];
        $source = $event['source'];
        $ec     = $event['error_code']; // null for success

        // Success — clear all windows for this source
        if ($ec === null) {
            foreach (array_keys($windows) as $key) {
                if (strpos($key, $source . ':') === 0) {
                    unset($windows[$key]);
                }
            }
            continue;
        }

        foreach ($rules as $idx => $rule) {
            if (!isset($error_code_sets[$idx][$ec])) continue;

            $key = $source . ':' . $idx;
            if (!isset($windows[$key])) $windows[$key] = [];

            // Append
            $windows[$key][] = $ts;

            // Evict strictly older than window
            $cutoff = $ts - (int) $rule['window_seconds'];
            $windows[$key] = array_values(array_filter(
                $windows[$key],
                fn($t) => $t > $cutoff
            ));

            // Check threshold
            if (count($windows[$key]) >= (int) $rule['threshold']) {
                $alerts[] = [
                    'code'   => $rule['alert_code'],
                    'source' => $source,
                    'count'  => count($windows[$key]),
                ];
                unset($windows[$key]);
            }
        }
    }

    return $alerts;
}

// ── Runner ─────────────────────────────────────────────────────────────────────

function run_vectors(string $dir): array {
    $files = glob($dir . '/*.json');
    if (!$files) return [0, 0];
    sort($files);

    $pass = $total = 0;
    foreach ($files as $path) {
        $vector  = json_decode(file_get_contents($path), true);
        $emitted = replay_vector($vector);

        // Check every expected alert appears in emitted
        $matched = true;
        foreach (($vector['expected_alerts'] ?? []) as $want) {
            $found = false;
            foreach ($emitted as $got) {
                if ($got['code'] === $want['code'] && $got['source'] === $want['source']) {
                    $found = true;
                    break;
                }
            }
            if (!$found) { $matched = false; break; }
        }

        $total++;
        $name = basename($path);
        if ($matched) {
            $pass++;
            echo "  PASS  $name\n";
        } else {
            $want_str = format_alerts($vector['expected_alerts'] ?? []);
            $got_str  = format_emitted($emitted);
            echo "  FAIL  $name  (want=$want_str got=$got_str)\n";
        }
    }
    return [$pass, $total];
}

function format_alerts(array $alerts): string {
    if (empty($alerts)) return '[]';
    $parts = array_map(fn($a) => $a['code'] . '@' . $a['source'], $alerts);
    return '[' . implode(',', $parts) . ']';
}

function format_emitted(array $alerts): string {
    if (empty($alerts)) return '[]';
    $parts = array_map(fn($a) => $a['code'] . '@' . $a['source'], $alerts);
    return '[' . implode(',', $parts) . ']';
}

// ── Main ───────────────────────────────────────────────────────────────────────

$vectors_root = $argv[1] ?? '../../vectors';

echo "AlgoVoi receipt-sentinel — PHP cross-validation\n\n";

[$pass, $total] = run_vectors($vectors_root);

echo "\nResult: $pass/$total\n";
exit($pass === $total ? 0 : 1);
