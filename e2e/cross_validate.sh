#!/usr/bin/env bash
# AlgoVoi receipt-sentinel — 8-language cross-validation runner
# Usage: bash e2e/cross_validate.sh [vectors_dir]
# Runs all 8 implementations against the shared vector suite.

set -euo pipefail

VECTORS="${1:-$(dirname "$0")/../vectors}"
VECTORS="$(realpath "$VECTORS")"

IMPL_ROOT="$(dirname "$0")/../implementations"
IMPL_ROOT="$(realpath "$IMPL_ROOT")"

PASS=0
FAIL=0
RESULTS=()

run_impl() {
    local lang="$1"
    local cmd="$2"
    echo "──────────────────────────────────────────"
    echo "[$lang]"
    if eval "$cmd" "$VECTORS"; then
        PASS=$((PASS + 1))
        RESULTS+=("  PASS  $lang")
    else
        FAIL=$((FAIL + 1))
        RESULTS+=("  FAIL  $lang")
    fi
    echo
}

echo "AlgoVoi receipt-sentinel — 8-language cross-validation"
echo "Vectors: $VECTORS"
echo

# ── Python ────────────────────────────────────────────────────────────────────
PYTHON_DIR="$(dirname "$0")/../python"
PYTHON_DIR="$(realpath "$PYTHON_DIR")"
VENV="$PYTHON_DIR/../.venv"
if [ -d "$VENV" ]; then
    PYTHON_BIN="$VENV/Scripts/python"
    [ -f "$PYTHON_BIN" ] || PYTHON_BIN="$VENV/bin/python"
else
    PYTHON_BIN="python"
fi

run_impl "Python" "$PYTHON_BIN -m pytest $PYTHON_DIR/tests/ -q --tb=short 2>&1 | tail -3; exit \${PIPESTATUS[0]}"

# ── TypeScript ────────────────────────────────────────────────────────────────
TS_DIR="$(dirname "$0")/../typescript"
TS_DIR="$(realpath "$TS_DIR")"
run_impl "TypeScript" "cd $TS_DIR && npm test --silent 2>&1 | tail -5; exit \${PIPESTATUS[0]}"

# ── Go ────────────────────────────────────────────────────────────────────────
run_impl "Go" "go run $IMPL_ROOT/go/verify_vectors.go"

# ── Rust ──────────────────────────────────────────────────────────────────────
run_impl "Rust" "cd $IMPL_ROOT/rust && cargo +stable-x86_64-pc-windows-gnu run --quiet --"

# ── Java ──────────────────────────────────────────────────────────────────────
JAVA_DIR="$IMPL_ROOT/java"
(cd "$JAVA_DIR" && javac VerifyVectors.java 2>/dev/null)
run_impl "Java" "cd $JAVA_DIR && java VerifyVectors"

# ── PHP ───────────────────────────────────────────────────────────────────────
run_impl "PHP" "php $IMPL_ROOT/php/verify_vectors.php"

# ── .NET ──────────────────────────────────────────────────────────────────────
run_impl ".NET" "cd $IMPL_ROOT/dotnet && dotnet run --"

# ── Ruby ──────────────────────────────────────────────────────────────────────
run_impl "Ruby" "ruby $IMPL_ROOT/ruby/verify_vectors.rb"

# ── Summary ───────────────────────────────────────────────────────────────────
echo "══════════════════════════════════════════"
echo "Cross-validation summary:"
for r in "${RESULTS[@]}"; do echo "$r"; done
echo
TOTAL=$((PASS + FAIL))
echo "Result: $PASS/$TOTAL languages passed"
echo

if [ "$FAIL" -gt 0 ]; then
    exit 1
fi
