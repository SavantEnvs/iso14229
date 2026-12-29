#!/usr/bin/env bash
# Builds the sanitized fuzz harnesses (+ standalone reproducers) and the normal-flags selftest.
# iso14229 is an amalgamated library (root iso14229.c/.h); no network access is needed.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE COVERAGE_FLAGS

cd "$SRC"
DEFS="-DUDS_TP_ISOTP_MOCK -DUDS_CUSTOM_MILLIS -DUDS_LINES -DUDS_AUTOSELECT_TP=0U"
OUT=$(mktemp -d)


# 1) the project, sanitized
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -std=gnu11 $DEFS -I"$SRC" -c iso14229.c -o "$OUT/iso14229.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

# 2) harnesses: fuzzer + standalone
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -O1 $DEFS -I"$SRC" -c mayhem/fuzz_server.cc -o "$OUT/fuzz_server.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/fuzz_server.o" "$OUT/iso14229.o" "$OUT/lsan_off.o" -o /mayhem/fuzz_server
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/standalone_main.o" "$OUT/fuzz_server.o" "$OUT/iso14229.o" "$OUT/lsan_off.o" -o /mayhem/fuzz_server-standalone

for h in fuzz_server_sdu fuzz_client; do
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -std=gnu11 $DEFS -I"$SRC" -c "mayhem/$h.c" -o "$OUT/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/$h.o" "$OUT/iso14229.o" "$OUT/lsan_off.o" -o "/mayhem/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/standalone_main.o" "$OUT/$h.o" "$OUT/iso14229.o" "$OUT/lsan_off.o" -o "/mayhem/$h-standalone"
done

# 3) behavioral selftest with NORMAL flags (no sanitizers), for test.sh
$CC -O2 -std=gnu11 $COVERAGE_FLAGS $DEFS -I"$SRC" mayhem/selftest.c iso14229.c -o /mayhem/selftest
