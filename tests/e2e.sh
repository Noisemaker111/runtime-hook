#!/usr/bin/env bash
# Live proof against tests/target.c: every check compares the hook's account with what the
# target itself printed. Needs clang, jq and binutils.
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/build.sh >/dev/null
B=$PWD/build
H=$B/runtime-hook
T=$(mktemp -d /tmp/runtime-hook-e2e.XXXXXX)
TARGETS=()
cleanup() {
    for p in "${TARGETS[@]}"; do kill "$p" 2>/dev/null || true; done
    rm -rf "$T"
}
trap cleanup EXIT

checks=0
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { checks=$((checks + 1)); echo "ok   $*"; }

# start NAME [env..] -- [args..]: a target driven through two fifos.
start() {
    local name=$1; shift
    local envs=()
    while [[ ${1:-} != -- ]]; do envs+=("$1"); shift; done
    shift
    mkfifo "$T/$name.in" "$T/$name.out"
    env "${envs[@]}" "$B/target" "$@" <"$T/$name.in" >"$T/$name.out" &
    TARGETS+=($!)
    exec {IN}>"$T/$name.in" {OUT}<"$T/$name.out"
    local ready
    read -r -t 20 -u "$OUT" ready || fail "$name did not start"
    PID=${ready#*pid=}
}
say() { echo "$1" >&"$IN"; read -r -t 120 -u "$OUT" REPLY_LINE || fail "target did not answer '$1'"; }
tick() { say tick; TICK=$REPLY_LINE; }
field() { sed -E "s/.* $1=([^ ]*).*/\1/" <<<" $TICK "; }

h() { timeout 60 "$H" "$@"; }
# want JSON JQ-EXPRESSION MESSAGE
want() { jq -e "$2" <<<"$1" >/dev/null || fail "$3: $1"; ok "$3"; }
refused() {
    local needle=$1 message=$2; shift 2
    local out
    if out=$(h "$@"); then fail "$message was accepted: $out"; fi
    want "$out" ".ok == false and (.error | contains(\"$needle\"))" "refused loudly: $message"
}
events() { h events "$PID" --count "$1" --timeout 5000 | jq -s .; }
# Removes every hook and reads off what is still queued, so each section sees only its own.
release() { h unhook "$PID" all >/dev/null; h events "$PID" --timeout 200 >/dev/null; }

echo "== startup script: hooked before main, many targets, a call limit, no controller"
printf '%s\n' '{"cmd":"hook","targets":["packet_send","no_such_function"],"limit":1,"cap":["len=arg2:u32"]}' >"$T/script.jsonl"
start scripted "LD_PRELOAD=$B/libruntime_hook.so" "RUNTIME_HOOK_SCRIPT=$T/script.jsonl" "RUNTIME_HOOK_OUT=$T/script.out" RUNTIME_HOOK_PROGRAM=target --
tick; tick; echo quit >&"$IN"; wait "$!"
want "$(jq -s . "$T/script.out")" '(.[0] | .ok == false and .installed == 1 and (.hooks[1].error | length > 0))
    and ([.[] | select(.ev == "enter") | .values.len] == [10])
    and (.[-2].hooks[0] | .calls == 2 and .events == 1 and .dropped == 0)' "script output: refusal, one reported call, both counted"

echo "== preload: symbol, RVA and pattern hooks"
start main "LD_PRELOAD=$B/libruntime_hook.so" --
tick; BASE=$TICK
want "$(h ping "$PID" --count 500)" '.ok and .median_us < 1000' "local channel round trip median under 1 ms"

want "$(h hook "$PID" packet_send --cap 'socket=arg0->+0:u32' --cap 'peer=arg0->+16:cstr' \
    --cap 'len=arg2:u32' --cap 'data=arg1:hex[arg2]' --ret i32)" '.ok and .symbol == "packet_send" and .inbound_check == "full"' "hook by symbol"
tick
E=$(events 2)
want "$E" '.[0] | .ev == "enter" and .values == {socket: 9, peer: "10.0.0.2:7777", len: 10, data: "0102feff68656c6c6f00"}' "arguments and dereferenced struct fields"
want "$E" '.[1] | .ev == "leave" and .values.ret == 10' "return value"
want "$(h unhook "$PID" all)" '.ok and (.removed | length) == 1' "unhook"

RVA=$(h symbols "$PID" damage_player | jq -r '.symbols[] | select(.name == "damage_player") | .rva')
want "$(h hook "$PID" "+$RVA" --cap 'name=arg0->+20:cstr' --cap 'hp=arg0->+4:f32' --cap 'amount=farg0:f32' \
    --out 'hp_after=arg0->+4:f32' --ret f32)" '.ok and .symbol == "damage_player"' "hook by RVA ($RVA)"
tick
E=$(events 2)
want "$E" '.[0].values == {name: "Rexxar", hp: 100, amount: 12.5}' "float argument and struct before the call"
want "$E" '.[1].values == {ret: 87.5, hp_after: 87.5}' "float return and struct after the call"
release

PATTERN=$(h read "$PID" '@mat4_mul:hex[20]' | jq -r .value | sed 's/../& /g')
want "$(h hook "$PID" "pattern:$PATTERN" --name matrices --cap 'a=arg1:f32[16]' --out 'product=arg0:f32[16]')" '.ok' "hook by byte pattern"
tick
E=$(events 2)
want "$E" '.[0].values.a[3] == 10 and (.[1].values.product | length) == 16 and .[1].values.product[3] == 20' "4x4 matrices in and out"
release

echo "== live modification"
want "$(h hook "$PID" packet_send --cap len=arg2:u32 --set arg2=4 --set-out ret=999 --ret i32)" '.ok' "hook with writes"
tick
[[ $(field sent) == 999 ]] || fail "return was not rewritten: $TICK"
ok "the target saw the rewritten return value"
E=$(events 2)
want "$E" '.[0].set.arg2 == {old: 10, new: 4} and .[1].values.ret == 4 and .[1].set.ret == {old: 4, new: 999}' "argument rewrite reached the callee"
release
tick
[[ $(field sent) == 10 ]] || fail "unhook did not restore behaviour: $TICK"
ok "behaviour restored after unhook"

h hook "$PID" damage_player --set farg0:f32=50 >/dev/null
tick
[[ $(field hp) == 50.00 ]] || fail "float argument not rewritten: $TICK"
ok "float register rewrite"
release

h hook "$PID" sum10 --cap g=arg6:i32 --cap j=arg9:i32 --set arg9=1000 --ret i64 >/dev/null
tick
[[ $(field sum) == 10285 ]] || fail "stack argument not rewritten: $TICK"
want "$(events 2)" '.[0].values == {g: 7, j: 10} and .[1].values.ret == 10285' "stack arguments read and rewritten"
release

h hook "$PID" transform_point --set 'arg1->+0:f32=100' --out 'out=arg2:f32[3]' >/dev/null
tick
[[ $(field out) == 110.00,24.00,20.25 ]] || fail "struct write did not reach the transform: $TICK"
ok "struct memory rewrite"
release

echo "== control flow"
h hook "$PID" tail_outer --ret i32 >/dev/null
h hook "$PID" tail_inner --ret i32 >/dev/null
h hook "$PID" clamp_health --cap v=arg0:i32 --when 'arg0>100' --ret i32 >/dev/null
tick
[[ $(field tail) == 42 && $(field clamp) == 100 ]] || fail "hooked tail call broke results: $TICK"
want "$(events 6)" 'map(select(.ev == "leave")) | map(.values.ret) | sort == [42, 42, 100]' "tail call through two return hooks"
want "$(h list "$PID")" '.hooks | map({name, calls, filtered}) | any(.name == "clamp_health" and .filtered == 0 and .calls == 1)' "condition true counts as a call"
release
h hook "$PID" clamp_health --when 'arg0<100' >/dev/null
tick
want "$(h list "$PID")" '.hooks[0] | .filtered == 1 and .events == 0' "condition false emits nothing"
release
h hook "$PID" fib --cap n=arg0:u32 --ret u64 >/dev/null
tick
[[ $(field fib) == 8 ]] || fail "recursion broke: $TICK"
want "$(events 26)" '([.[] | select(.ev == "enter") | .values.n] | first == 6 and length == 13) and (last | .values.ret == 8)' "every real recursive call reported, innermost return first"
release

echo "== memory inspector"
want "$(h read "$PID" '@g_world->+0:u32')" '.value == 2' "read a global struct field"
want "$(h read "$PID" '@g_player_ptr->+0->+20:cstr')" '.value == "Blue \"Raptor\""' "follow a pointer chain"
want "$(h write "$PID" '@g_world->+0:u32=3')" '.value == {old: 2, new: 3}' "write memory"
want "$(h read "$PID" '@g_world->+0:u32')" '.value == 3' "the write landed"

echo "== C library functions"
want "$(h hook "$PID" malloc --cap size=arg0 --when 'arg0==12345' --ret ptr)" '.ok and (.module | startswith("libc"))' "hook libc malloc"
say "alloc 12345"
want "$(events 2)" '.[0].values.size == 12345 and (.[1].values.ret | startswith("0x"))' "malloc arguments and result"
want "$(h hook "$PID" memcpy --cap n=arg2)" '.ok' "indirect libc function resolves to its running implementation"
tick
want "$(h unhook "$PID" all)" '.ok' "release library hooks"
h events "$PID" --timeout 300 >/dev/null

echo "== refusals"
h hook "$PID" packet_send >/dev/null
refused "already hooked" "a second hook on one function" hook "$PID" packet_send
refused "no symbol" "an unknown symbol" hook "$PID" no_such_function
refused "too short" "a function with no room for a patch" hook "$PID" too_short
refused "matched 0" "a pattern that is not there" hook "$PID" "pattern:de ad be ef 13 37"
refused "every hook needs it" "a function the hooker stands on" hook "$PID" pthread_self
refused "memory access failed" "an unreadable address" read "$PID" '0x10:u64'
refused "memory access failed" "a write to code" write "$PID" '@packet_send:u8=0'
refused "no active hook" "removing a hook that is not there" unhook "$PID" 999
refused "is not argN" "a capture that names nothing" hook "$PID" damage_player --cap bogus
h events "$PID" --timeout 3000 >/dev/null &
READER=$!
sleep 0.5
refused "already reading" "a second event reader" events "$PID" --timeout 500
wait $READER
release

echo "== overload is reported, never silent"
h hook "$PID" bench_target >/dev/null
say "bench 20000"
want "$(h list "$PID")" '.dropped_total > 0 and (.hooks[0].dropped > 0)' "events lost to a full ring are counted"
want "$(h events "$PID" --count 3 --timeout 5000 | jq -s .)" 'any(.[]; .ev == "dropped" and .count > 0)' "and announced on the stream"
release

echo "== install and remove under four busy threads"
say hammer
for _ in $(seq 1 50); do
    h hook "$PID" hammer --cap x=arg0 --ret u64 >"$T/s.json" || fail "install under load: $(cat "$T/s.json")"
    h unhook "$PID" all >"$T/s.json" || fail "remove under load: $(cat "$T/s.json")"
done
say calm
[[ $REPLY_LINE == *" wrong=0" ]] || fail "results changed under hooking: $REPLY_LINE"
ok "50 install/remove cycles under load, every result correct ($REPLY_LINE)"
tick
[[ ${TICK#*hp=} == "${BASE#*hp=}" || $(field sent) == 10 ]] || fail "target state changed: $TICK"
want "$(h list "$PID")" '.hooks == [] and .abandoned_returns == 0' "nothing left installed"
echo quit >&"$IN"

echo "== attach to a process that is already running"
start late -- --allow-ptrace
want "$(h inject "$PID" | tail -1)" '.ok and .injected' "injected with ptrace + dlopen"
TRACE=$(h trace "$PID" next_sequence --ret u64 --count 1 --timeout 100 || true)
want "$(jq -s . <<<"$TRACE")" '.[0].ok and (.[-1].removed | length) == 1' "trace hooks, times out and unhooks"
"$H" trace "$PID" next_sequence --timeout 60000 >"$T/trace.out" &
TRACER=$!
for _ in $(seq 1 100); do grep -q '"ok":true' "$T/trace.out" && break; sleep 0.05; done
kill -9 "$TRACER"; wait "$TRACER" 2>/dev/null || true
for _ in $(seq 1 100); do [[ $(h list "$PID" | jq '.hooks | length') == 0 ]] && break; sleep 0.05; done
want "$(h list "$PID")" '.hooks == []' "a killed trace leaves no hook behind"
h hook "$PID" packet_send --cap len=arg2:u32 >/dev/null
tick
want "$(events 1)" '.[0].values.len == 10' "events from the injected library"
release
echo quit >&"$IN"

if [[ $(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo 0) != 0 && $(id -u) != 0 ]]; then
    start closed --
    refused "ptrace_scope" "attaching where the kernel forbids it" inject "$PID"
    echo quit >&"$IN"
else
    echo "note: ptrace is unrestricted here, the refusal path was not exercised"
fi

echo "== the hooking core used directly by a Blood library"
start plain --
tick; PLAIN=$(field crc)
echo quit >&"$IN"
start detoured "LD_PRELOAD=$B/libdetour_example.so" --
tick; SWAPPED=$(field crc)
[[ $((16#$PLAIN ^ 0xFFFF)) == $((16#$SWAPPED)) ]] || fail "detour did not replace and call through: $PLAIN $SWAPPED"
ok "Blood detour replaced a native function and called the original"
echo quit >&"$IN"

echo "PASS: $checks checks"
