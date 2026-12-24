#!/usr/bin/env bash
# Measures what a hook costs per call and how long the local channel takes, against the test
# target. "best" is the fastest batch of 1000 calls; "median" includes whatever else the
# machine was doing.
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/build.sh >/dev/null
B=$PWD/build
H=$B/runtime-hook
coproc T { LD_PRELOAD=$B/libruntime_hook.so "$B/target"; }
read -r -u "${T[0]}" ready
PID=${ready#*pid=}
say() { echo "$1" >&"${T[1]}"; read -r -t 120 -u "${T[0]}" line; echo "${line#bench }"; }
q() { timeout 20 "$H" "$@" >/dev/null; }
run() {
    local label=$1 calls=$2
    printf '%-17s' "$label"
    say "bench $calls"
}

run unhooked 2000000
q hook "$PID" bench_target --when arg1==999999999999
run filtered 2000000
q unhook "$PID" all
q hook "$PID" bench_target
"$H" events "$PID" >/dev/null &
READER=$!
run "entry event" 2000000
q unhook "$PID" all
q hook "$PID" bench_target --cap a=arg0 --cap b=arg1
run "two registers" 2000000
q unhook "$PID" all
q hook "$PID" bench_target --cap 'w=@g_world->+0:u32'
run "one memory read" 500000
q unhook "$PID" all
q hook "$PID" bench_target --ret u64
run "entry+return" 2000000
q unhook "$PID" all
kill "$READER"
wait "$READER" 2>/dev/null || true
printf '%-17s' "channel"
"$H" ping "$PID" --count 5000
echo quit >&"${T[1]}"
wait "$T_PID"
