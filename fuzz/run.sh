#!/usr/bin/env bash
# Fuzzes every target for a short time each, starting from fuzz/seeds. Needs
# a nightly compiler and cargo-fuzz:
#
#	rustup toolchain install nightly && cargo install cargo-fuzz
#	fuzz/run.sh 600     # seconds per target; the default is 60
set -euo pipefail
cd "$(dirname "$0")/.."

seconds=${1:-60}
for target in $(cargo +nightly fuzz list); do
	mkdir -p "fuzz/corpus/$target"
	if [ -d "fuzz/seeds/$target" ]; then
		cp fuzz/seeds/"$target"/* "fuzz/corpus/$target/"
	fi
	echo "==> $target (${seconds}s)"
	cargo +nightly fuzz run "$target" -- -max_total_time="$seconds" -max_len=16384 -timeout=20 -print_final_stats=1 2>&1 |
		grep -E 'panicked|ERROR: |SUMMARY|^stat::number_of_executed_units|Test unit written' || true
	if ls "fuzz/artifacts/$target"/* >/dev/null 2>&1; then
		echo "$target failed; the input is in fuzz/artifacts/$target"
		exit 1
	fi
done
