#!/usr/bin/env bash
# WebSentinel CLI walkthrough for Linux/macOS.
#
# Usage:
#   ./examples/usage.sh https://your-authorized-target.example
#
# Only scan systems you own or have explicit written permission to test.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TARGET="${1:-https://example.com}"

if [[ "${WEBSENTINEL_CONFIRM:-0}" != "1" ]]; then
  echo "Target: $TARGET"
  echo "Only continue if you are authorized to test this system."
  read -r -p "Type 'yes' to continue: " answer
  if [[ "$answer" != "yes" ]]; then
    echo "Cancelled."
    exit 1
  fi
fi

run() {
  echo
  echo "==> python main.py $*"
  python main.py "$@" --yes --no-color
}

run scan "$TARGET" --no-probe-schemes
run ssl "$TARGET"
run headers "$TARGET"
run dns "$TARGET"
run tech "$TARGET"
run links "$TARGET" --max-pages 2 --max-links 20
run full "$TARGET" --report-dir ./reports

echo
echo "Reports written to ./reports"
