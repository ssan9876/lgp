#!/bin/sh
# Runs fuzz targets for a time each, seeded from lgp-core's test fixtures and fuzz/seeds.
#
#   fuzz/run.sh <seconds> [target...]     (every target when none is named)
#
# Needs nightly and cargo-fuzz (cargo install cargo-fuzz). New inputs go to
# fuzz/corpus/<target>, a crash to fuzz/artifacts/<target>; the run stops at the
# first target that crashes, times out (-timeout, seconds per input) or runs out
# of memory. Extra libFuzzer flags: LIBFUZZER_FLAGS="-max_len=65536".
set -eu
cd "$(dirname "$0")"
seconds=$1
shift
targets=${*:-$(cargo +nightly fuzz list)}
fixtures=../crates/lgp-core/tests/fixtures
for target in $targets; do
	case $target in
	regpol | certblob) seeds=$fixtures/certs ;;
	inf) seeds=$fixtures/inf ;;
	gpp | gpp_xml) seeds=$fixtures/gpp ;;
	*) seeds= ;;
	esac
	if [ -d "seeds/$target" ]; then
		seeds="$seeds seeds/$target"
	fi
	mkdir -p "corpus/$target"
	echo "== $target: ${seconds}s"
	# shellcheck disable=SC2086 # seeds and flags are word lists
	cargo +nightly fuzz run "$target" "corpus/$target" $seeds -- \
		-max_total_time="$seconds" -timeout=10 -print_final_stats=1 ${LIBFUZZER_FLAGS:-}
done
