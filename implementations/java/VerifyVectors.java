// AlgoVoi receipt-sentinel cross-validation — Java implementation
// Usage: javac VerifyVectors.java && java VerifyVectors ../../vectors
// Requires: Java 11+, no external dependencies

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class VerifyVectors {

    // ── Data types ────────────────────────────────────────────────────────────

    static class Rule {
        String alertCode;
        Set<String> errorCodes;
        int threshold;
        long windowSeconds;
    }

    static class Event {
        String source;
        String errorCode; // null means success
        long timestamp;
    }

    static class ExpectedAlert {
        String code;
        String source;
    }

    static class Vector {
        String id;
        List<Rule> rules;
        List<Event> events;
        List<ExpectedAlert> expectedAlerts;
    }

    static class Alert {
        String code;
        String source;
        int count;
        Alert(String code, String source, int count) {
            this.code = code; this.source = source; this.count = count;
        }
    }

    // ── Sentinel logic ────────────────────────────────────────────────────────

    static List<Alert> replayVector(Vector v) {
        // windows: "source:ruleIndex" -> ArrayDeque<Long>
        Map<String, ArrayDeque<Long>> windows = new HashMap<>();
        List<Alert> alerts = new ArrayList<>();

        for (Event event : v.events) {
            long ts = event.timestamp;

            // Success (null error_code) — clear all windows for this source
            if (event.errorCode == null) {
                String prefix = event.source + ":";
                windows.entrySet().removeIf(e -> e.getKey().startsWith(prefix));
                continue;
            }

            for (int idx = 0; idx < v.rules.size(); idx++) {
                Rule rule = v.rules.get(idx);
                if (!rule.errorCodes.contains(event.errorCode)) continue;

                String key = event.source + ":" + idx;
                ArrayDeque<Long> win = windows.computeIfAbsent(key, k -> new ArrayDeque<>());

                // Append
                win.addLast(ts);

                // Evict strictly older than window
                long cutoff = ts - rule.windowSeconds;
                while (!win.isEmpty() && win.peekFirst() <= cutoff) {
                    win.pollFirst();
                }

                // Check threshold
                if (win.size() >= rule.threshold) {
                    alerts.add(new Alert(rule.alertCode, event.source, win.size()));
                    windows.remove(key);
                }
            }
        }

        return alerts;
    }

    // ── Runner ────────────────────────────────────────────────────────────────

    static int[] runVectors(Path dir) throws Exception {
        File[] files = dir.toFile().listFiles(f -> f.getName().endsWith(".json"));
        if (files == null) return new int[]{0, 0};
        Arrays.sort(files);

        int pass = 0, total = 0;
        for (File file : files) {
            String content = Files.readString(file.toPath(), StandardCharsets.UTF_8);
            Vector v = parseVector(content);

            List<Alert> emitted = replayVector(v);

            // Check every expected alert is in emitted
            boolean matched = true;
            for (ExpectedAlert want : v.expectedAlerts) {
                boolean found = false;
                for (Alert got : emitted) {
                    if (got.code.equals(want.code) && got.source.equals(want.source)) {
                        found = true;
                        break;
                    }
                }
                if (!found) { matched = false; break; }
            }

            total++;
            if (matched) {
                pass++;
                System.out.printf("  PASS  %s%n", file.getName());
            } else {
                System.out.printf("  FAIL  %s  (want=%s got=%s)%n",
                    file.getName(), formatExpected(v.expectedAlerts), formatEmitted(emitted));
            }
        }
        return new int[]{pass, total};
    }

    static String formatExpected(List<ExpectedAlert> alerts) {
        if (alerts.isEmpty()) return "[]";
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < alerts.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append(alerts.get(i).code).append("@").append(alerts.get(i).source);
        }
        return sb.append("]").toString();
    }

    static String formatEmitted(List<Alert> alerts) {
        if (alerts.isEmpty()) return "[]";
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < alerts.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append(alerts.get(i).code).append("@").append(alerts.get(i).source);
        }
        return sb.append("]").toString();
    }

    // ── Minimal JSON parser ───────────────────────────────────────────────────
    // No external dependencies: hand-rolled parser for the vector format.

    static Vector parseVector(String json) {
        Vector v = new Vector();
        v.rules = new ArrayList<>();
        v.events = new ArrayList<>();
        v.expectedAlerts = new ArrayList<>();

        // Extract "id"
        v.id = extractString(json, "id");

        // Extract rules array
        String rulesArr = extractArray(json, "rules");
        if (rulesArr != null) {
            for (String obj : splitObjects(rulesArr)) {
                Rule r = new Rule();
                r.alertCode = extractString(obj, "alert_code");
                r.threshold = (int) extractLong(obj, "threshold");
                r.windowSeconds = extractLong(obj, "window_seconds");
                r.errorCodes = new HashSet<>(extractStringArray(obj, "error_codes"));
                v.rules.add(r);
            }
        }

        // Extract events array
        String eventsArr = extractArray(json, "events");
        if (eventsArr != null) {
            for (String obj : splitObjects(eventsArr)) {
                Event e = new Event();
                e.source = extractString(obj, "source");
                e.errorCode = extractNullableString(obj, "error_code");
                e.timestamp = extractLong(obj, "timestamp");
                v.events.add(e);
            }
        }

        // Extract expected_alerts array
        String alertsArr = extractArray(json, "expected_alerts");
        if (alertsArr != null) {
            for (String obj : splitObjects(alertsArr)) {
                ExpectedAlert a = new ExpectedAlert();
                a.code = extractString(obj, "code");
                a.source = extractString(obj, "source");
                v.expectedAlerts.add(a);
            }
        }

        return v;
    }

    /** Extract a JSON string value for a key, or null if not found/null. */
    static String extractString(String json, String key) {
        String pat = "\"" + key + "\"";
        int idx = json.indexOf(pat);
        if (idx < 0) return null;
        int colon = json.indexOf(':', idx + pat.length());
        if (colon < 0) return null;
        int start = json.indexOf('"', colon + 1);
        if (start < 0) return null;
        int end = start + 1;
        while (end < json.length()) {
            char c = json.charAt(end);
            if (c == '\\') { end += 2; continue; }
            if (c == '"') break;
            end++;
        }
        return unescapeJson(json.substring(start + 1, end));
    }

    /** Like extractString but returns null if the value is JSON null. */
    static String extractNullableString(String json, String key) {
        String pat = "\"" + key + "\"";
        int idx = json.indexOf(pat);
        if (idx < 0) return null;
        int colon = json.indexOf(':', idx + pat.length());
        if (colon < 0) return null;
        // Skip whitespace
        int pos = colon + 1;
        while (pos < json.length() && Character.isWhitespace(json.charAt(pos))) pos++;
        if (json.startsWith("null", pos)) return null;
        // Otherwise parse string
        int start = json.indexOf('"', colon + 1);
        if (start < 0) return null;
        int end = start + 1;
        while (end < json.length()) {
            char c = json.charAt(end);
            if (c == '\\') { end += 2; continue; }
            if (c == '"') break;
            end++;
        }
        return unescapeJson(json.substring(start + 1, end));
    }

    static long extractLong(String json, String key) {
        String pat = "\"" + key + "\"";
        int idx = json.indexOf(pat);
        if (idx < 0) return 0;
        int colon = json.indexOf(':', idx + pat.length());
        if (colon < 0) return 0;
        int pos = colon + 1;
        while (pos < json.length() && Character.isWhitespace(json.charAt(pos))) pos++;
        int end = pos;
        while (end < json.length() && (Character.isDigit(json.charAt(end)) || json.charAt(end) == '-')) end++;
        try { return Long.parseLong(json.substring(pos, end)); } catch (NumberFormatException e) { return 0; }
    }

    /** Extract a JSON array (as raw content) for a key. */
    static String extractArray(String json, String key) {
        String pat = "\"" + key + "\"";
        int idx = json.indexOf(pat);
        if (idx < 0) return null;
        int bracket = json.indexOf('[', idx + pat.length());
        if (bracket < 0) return null;
        int depth = 0;
        int start = bracket;
        for (int i = bracket; i < json.length(); i++) {
            char c = json.charAt(i);
            if (c == '[') depth++;
            else if (c == ']') { depth--; if (depth == 0) return json.substring(start + 1, i); }
        }
        return null;
    }

    /** Extract an array of strings for a key (assumes simple string values). */
    static List<String> extractStringArray(String json, String key) {
        List<String> result = new ArrayList<>();
        String arr = extractArray(json, key);
        if (arr == null) return result;
        int i = 0;
        while (i < arr.length()) {
            int q1 = arr.indexOf('"', i);
            if (q1 < 0) break;
            int q2 = q1 + 1;
            while (q2 < arr.length()) {
                char c = arr.charAt(q2);
                if (c == '\\') { q2 += 2; continue; }
                if (c == '"') break;
                q2++;
            }
            result.add(unescapeJson(arr.substring(q1 + 1, q2)));
            i = q2 + 1;
        }
        return result;
    }

    /** Split a JSON array's inner content into individual object strings. */
    static List<String> splitObjects(String inner) {
        List<String> result = new ArrayList<>();
        int i = 0;
        while (i < inner.length()) {
            // Find next '{'
            int start = inner.indexOf('{', i);
            if (start < 0) break;
            int depth = 0;
            int end = start;
            for (int j = start; j < inner.length(); j++) {
                char c = inner.charAt(j);
                if (c == '"') {
                    // Skip string
                    j++;
                    while (j < inner.length()) {
                        char sc = inner.charAt(j);
                        if (sc == '\\') { j++; }
                        else if (sc == '"') break;
                        j++;
                    }
                } else if (c == '{') {
                    depth++;
                } else if (c == '}') {
                    depth--;
                    if (depth == 0) { end = j; break; }
                }
            }
            result.add(inner.substring(start, end + 1));
            i = end + 1;
        }
        return result;
    }

    static String unescapeJson(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        int i = 0;
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char next = s.charAt(i + 1);
                switch (next) {
                    case '"'  -> { sb.append('"');  i += 2; }
                    case '\\' -> { sb.append('\\'); i += 2; }
                    case '/'  -> { sb.append('/');  i += 2; }
                    case 'n'  -> { sb.append('\n'); i += 2; }
                    case 'r'  -> { sb.append('\r'); i += 2; }
                    case 't'  -> { sb.append('\t'); i += 2; }
                    case 'b'  -> { sb.append('\b'); i += 2; }
                    case 'f'  -> { sb.append('\f'); i += 2; }
                    case 'u'  -> {
                        if (i + 5 < s.length()) {
                            int cp = Integer.parseInt(s.substring(i + 2, i + 6), 16);
                            sb.appendCodePoint(cp);
                            i += 6;
                        } else { sb.append(c); i++; }
                    }
                    default -> { sb.append(c); i++; }
                }
            } else { sb.append(c); i++; }
        }
        return sb.toString();
    }

    // ── Main ──────────────────────────────────────────────────────────────────

    public static void main(String[] args) throws Exception {
        String vectorsRoot = args.length > 0 ? args[0] : "../../vectors";

        System.out.println("AlgoVoi receipt-sentinel — Java cross-validation");
        System.out.println();

        int[] result = runVectors(Path.of(vectorsRoot));

        int pass = result[0], total = result[1];
        System.out.printf("%nResult: %d/%d%n", pass, total);
        if (pass != total) System.exit(1);
    }
}
