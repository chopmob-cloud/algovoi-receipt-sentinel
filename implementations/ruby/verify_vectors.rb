#!/usr/bin/env ruby
# AlgoVoi receipt-sentinel cross-validation — Ruby implementation
# Usage: ruby verify_vectors.rb ../../vectors
# Requires: Ruby 2.7+

require 'json'

# ── Sentinel logic ─────────────────────────────────────────────────────────────

def replay_vector(vector)
  rules  = vector['rules']
  events = vector['events']

  # windows: "source:rule_index" => Array of timestamps
  windows = {}
  alerts  = []

  # Build error_code sets per rule index
  error_code_sets = rules.each_with_index.map { |r, _| r['error_codes'].to_set }

  events.each do |event|
    ts     = event['timestamp'].to_i
    source = event['source']
    ec     = event['error_code']  # nil for success

    # Success — clear all windows for this source
    if ec.nil?
      windows.delete_if { |key, _| key.start_with?("#{source}:") }
      next
    end

    rules.each_with_index do |rule, idx|
      next unless error_code_sets[idx].include?(ec)

      key = "#{source}:#{idx}"
      windows[key] ||= []

      # Append
      windows[key] << ts

      # Evict strictly older than window
      cutoff = ts - rule['window_seconds'].to_i
      windows[key].reject! { |t| t <= cutoff }

      # Check threshold
      if windows[key].length >= rule['threshold'].to_i
        alerts << { 'code' => rule['alert_code'], 'source' => source, 'count' => windows[key].length }
        windows.delete(key)
      end
    end
  end

  alerts
end

# ── Runner ─────────────────────────────────────────────────────────────────────

def run_vectors(dir)
  files = Dir.glob(File.join(dir, '*.json')).sort
  pass = total = 0

  files.each do |path|
    vector  = JSON.parse(File.read(path, encoding: 'utf-8'))
    emitted = replay_vector(vector)

    # Check every expected alert appears in emitted
    expected = vector['expected_alerts'] || []
    matched  = expected.all? do |want|
      emitted.any? { |got| got['code'] == want['code'] && got['source'] == want['source'] }
    end

    total += 1
    name = File.basename(path)
    if matched
      pass += 1
      puts "  PASS  #{name}"
    else
      want_str = format_alerts(expected)
      got_str  = format_emitted(emitted)
      puts "  FAIL  #{name}  (want=#{want_str} got=#{got_str})"
    end
  end

  [pass, total]
end

def format_alerts(alerts)
  return '[]' if alerts.empty?
  '[' + alerts.map { |a| "#{a['code']}@#{a['source']}" }.join(',') + ']'
end

def format_emitted(alerts)
  return '[]' if alerts.empty?
  '[' + alerts.map { |a| "#{a['code']}@#{a['source']}" }.join(',') + ']'
end

# ── Main ───────────────────────────────────────────────────────────────────────

vectors_root = ARGV[0] || '../../vectors'

puts "AlgoVoi receipt-sentinel — Ruby cross-validation"
puts

pass, total = run_vectors(vectors_root)

puts "\nResult: #{pass}/#{total}"
exit(pass == total ? 0 : 1)
