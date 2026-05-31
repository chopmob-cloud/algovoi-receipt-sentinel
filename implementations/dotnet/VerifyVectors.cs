// AlgoVoi receipt-sentinel cross-validation — .NET / C# implementation
// Usage: dotnet run -- ../../vectors

using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;

static class VerifyVectors
{
    // ── Sentinel logic ────────────────────────────────────────────────────────

    record Alert(string Code, string Source, int Count);

    static List<Alert> ReplayVector(JsonElement v)
    {
        var rulesArr = v.GetProperty("rules");
        var eventsArr = v.GetProperty("events");

        // Build error_code sets per rule
        var errorCodeSets = new List<HashSet<string>>();
        foreach (var rule in rulesArr.EnumerateArray())
        {
            var set = new HashSet<string>();
            foreach (var ec in rule.GetProperty("error_codes").EnumerateArray())
                set.Add(ec.GetString()!);
            errorCodeSets.Add(set);
        }

        // windows: (source, ruleIndex) -> List<long>
        var windows = new Dictionary<(string, int), List<long>>();
        var alerts = new List<Alert>();

        foreach (var eventEl in eventsArr.EnumerateArray())
        {
            long ts = eventEl.GetProperty("timestamp").GetInt64();
            string source = eventEl.GetProperty("source").GetString()!;

            // error_code — may be null
            string? ec = null;
            if (eventEl.TryGetProperty("error_code", out var ecEl) &&
                ecEl.ValueKind != JsonValueKind.Null)
            {
                ec = ecEl.GetString();
            }

            // Success — clear all windows for this source
            if (ec == null)
            {
                var toRemove = new List<(string, int)>();
                foreach (var key in windows.Keys)
                    if (key.Item1 == source) toRemove.Add(key);
                foreach (var key in toRemove) windows.Remove(key);
                continue;
            }

            int ruleIdx = 0;
            foreach (var rule in rulesArr.EnumerateArray())
            {
                if (!errorCodeSets[ruleIdx].Contains(ec))
                { ruleIdx++; continue; }

                long windowSeconds = rule.GetProperty("window_seconds").GetInt64();
                int threshold = rule.GetProperty("threshold").GetInt32();
                string alertCode = rule.GetProperty("alert_code").GetString()!;

                var winKey = (source, ruleIdx);
                if (!windows.TryGetValue(winKey, out var win))
                {
                    win = new List<long>();
                    windows[winKey] = win;
                }

                // Append
                win.Add(ts);

                // Evict strictly older than window
                long cutoff = ts - windowSeconds;
                int start = 0;
                while (start < win.Count && win[start] <= cutoff) start++;
                if (start > 0) win.RemoveRange(0, start);

                // Check threshold
                if (win.Count >= threshold)
                {
                    alerts.Add(new Alert(alertCode, source, win.Count));
                    windows.Remove(winKey);
                }

                ruleIdx++;
            }
        }

        return alerts;
    }

    // ── Runner ────────────────────────────────────────────────────────────────

    static (int pass, int total) RunVectors(string dir)
    {
        var files = Directory.GetFiles(dir, "*.json");
        Array.Sort(files);

        int pass = 0, total = 0;
        foreach (var path in files)
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            var v = doc.RootElement;

            var emitted = ReplayVector(v);

            // Check every expected alert appears in emitted
            bool matched = true;
            var expectedArr = v.GetProperty("expected_alerts");
            foreach (var want in expectedArr.EnumerateArray())
            {
                string wantCode = want.GetProperty("code").GetString()!;
                string wantSource = want.GetProperty("source").GetString()!;
                bool found = false;
                foreach (var got in emitted)
                {
                    if (got.Code == wantCode && got.Source == wantSource)
                    { found = true; break; }
                }
                if (!found) { matched = false; break; }
            }

            total++;
            string name = Path.GetFileName(path);
            if (matched)
            {
                pass++;
                Console.WriteLine($"  PASS  {name}");
            }
            else
            {
                string wantStr = FormatExpected(expectedArr);
                string gotStr = FormatEmitted(emitted);
                Console.WriteLine($"  FAIL  {name}  (want={wantStr} got={gotStr})");
            }
        }
        return (pass, total);
    }

    static string FormatExpected(JsonElement arr)
    {
        var parts = new List<string>();
        foreach (var a in arr.EnumerateArray())
            parts.Add($"{a.GetProperty("code").GetString()}@{a.GetProperty("source").GetString()}");
        return parts.Count == 0 ? "[]" : $"[{string.Join(",", parts)}]";
    }

    static string FormatEmitted(List<Alert> alerts)
    {
        if (alerts.Count == 0) return "[]";
        var parts = alerts.ConvertAll(a => $"{a.Code}@{a.Source}");
        return $"[{string.Join(",", parts)}]";
    }

    static int Main(string[] args)
    {
        string vectorsRoot = args.Length > 0 ? args[0] : "../../vectors";

        Console.WriteLine("AlgoVoi receipt-sentinel — .NET cross-validation");
        Console.WriteLine();

        var (pass, total) = RunVectors(vectorsRoot);

        Console.WriteLine($"\nResult: {pass}/{total}");
        return pass == total ? 0 : 1;
    }
}
