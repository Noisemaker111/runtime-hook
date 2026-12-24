#!/usr/bin/env bash
# The Windows build of the same proof, cross-compiled here and run under Wine: the C shim must
# compile warning-free, then the .dll is injected into target.exe and driven by
# runtime-hook.exe. Needs an xwin SDK (XWIN), clang-cl, lld, wine and jq. Wine is not Windows.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/windows-env.sh
for tool in clang-cl wine jq blood; do
    command -v "$tool" >/dev/null || { echo "FAIL: $tool is not installed" >&2; exit 1; }
done
W=$PWD/build/windows
mkdir -p "$W"
export WINEPREFIX=${WINEPREFIX:-$PWD/build/wineprefix} WINEDEBUG=-all

checks=0
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { checks=$((checks + 1)); echo "ok   $*"; }

CL=(clang-cl --target=x86_64-pc-windows-msvc /nologo /W4 /WX -D_CRT_SECURE_NO_WARNINGS)
for f in core/platform.c library/host.c cli/client.c; do
    "${CL[@]}" -Icore /c "$f" "/Fo$W/$(basename "$f" .c).obj" || fail "$f does not compile cleanly"
    ok "$f compiles with /W4 /WX"
done
"${CL[@]}" -fuse-ld=lld /O2 tests/target.c "/Fe$W/target.exe" "/Fo$W/target.obj" || fail "target.c"
blood build library --emit cdylib --target x86_64-pc-windows-msvc -o "$W/runtime_hook.dll" >/dev/null
blood build runtime_hook_cli.main --target x86_64-pc-windows-msvc -o "$W/runtime-hook.exe" >/dev/null
ok "library, controller and target cross-build"

T=$(mktemp -d "${TMPDIR:-/tmp}/runtime-hook-windows.XXXXXX")
mkfifo "$T/in" "$T/out"
wine "$W/target.exe" <"$T/in" >"$T/out" &
TARGET=$!
trap 'kill "$TARGET" 2>/dev/null || true; rm -rf "$T"' EXIT
exec {IN}>"$T/in" {OUT}<"$T/out"
# Wine takes a while to create a prefix on the first run.
read -r -t 300 -u "$OUT" ready || fail "target.exe did not start"
ready=${ready%$'\r'}
PID=${ready#*pid=}

say() { echo "$1" >&"$IN"; read -r -t 120 -u "$OUT" LINE || fail "target did not answer '$1'"; LINE=${LINE%$'\r'}; }
tick() { say tick; TICK=$LINE; }
field() { sed -E "s/.* $1=([^ ]*).*/\1/" <<<" $TICK "; }
h() { timeout 120 wine "$W/runtime-hook.exe" "$@" | tr -d '\r'; }
want() { jq -e "$2" <<<"$1" >/dev/null || fail "$3: $1"; ok "$3"; }
events() { h events "$PID" --count "$1" --timeout 5000 | jq -s .; }
release() { h unhook "$PID" all >/dev/null; h events "$PID" --timeout 500 >/dev/null; }

tick
BASE_HP=$(field hp)
want "$(h inject "$PID" | jq -s '.[-1]')" '.ok' "inject with LoadLibraryW"
want "$(h ping "$PID" --count 500)" '.ok and .round_trips == 500' "named pipe answers"

want "$(h hook "$PID" packet_send --cap 'peer=arg0->+16:cstr' --cap 'data=arg1:hex[arg2]' --cap 'len=arg2:u32' \
    --set arg2=4 --set-out ret=999 --ret i32)" '.ok and .symbol == "packet_send" and .inbound_check == "full"' "hook by exported symbol"
tick
[[ $(field sent) == 999 ]] || fail "forced return not seen: $TICK"
ok "forced return value reaches the caller"
want "$(events 2)" '.[0].values == {peer: "10.0.0.2:7777", data: "0102feff68656c6c6f00", len: 10} and .[0].set.arg2.new == 4' \
    "arguments, struct field and rewrite reported"
release

RVA=$(h symbols "$PID" damage_player | jq -r '.symbols[] | select(.name == "damage_player") | .rva')
want "$(h hook "$PID" "target.exe+$RVA" --cap 'name=arg0->+20:cstr' --cap 'amount=farg1:f32' --set farg1:f32=50 --ret f32)" \
    '.ok' "hook by RVA ($RVA)"
tick
[[ $(field hp) == 50.00 ]] || fail "rewritten float argument not seen (was $BASE_HP): $TICK"
ok "float argument rewritten"
want "$(events 2)" '.[0].values == {name: "Rexxar", amount: 12.5} and .[1].values.ret == 50' "float argument, string and return"
release

want "$(h hook "$PID" sum10 --cap 'e=arg4:i32' --cap 'j=arg9:i32' --set arg9=1000 --ret i64)" '.ok' "hook a ten-argument function"
tick
[[ $(field sum) == 10285 ]] || fail "stack argument rewrite not seen: $TICK"
ok "stack argument rewritten"
want "$(events 2)" '.[0].values == {e: 5, j: 10} and .[1].values.ret == 10285' "stack arguments"
release

want "$(h read "$PID" '@g_world->+0:u32')" '.ok and .value == 2' "read memory"
want "$(h write "$PID" '@g_world->+0:u32=3')" '.ok' "write memory"
want "$(h read "$PID" '@g_world->+0:u32')" '.value == 3' "write is visible"
want "$(h read "$PID" '0x10:u64' || true)" '.ok == false' "unreadable address is refused"

say "bench 2000000"; echo "unhooked      $LINE"
h hook "$PID" bench_target --when arg1==999999999999 >/dev/null
say "bench 2000000"; echo "filtered      $LINE"
release
h hook "$PID" bench_target --cap a=arg0 --ret u64 >/dev/null
say "bench 2000000"; echo "entry+return  $LINE"
release

say hammer
for _ in $(seq 1 25); do
    h hook "$PID" hammer --cap x=arg0 --ret u64 >"$T/hook.json" || fail "hook under load: $(cat "$T/hook.json")"
    h unhook "$PID" all >"$T/unhook.json" || fail "unhook under load: $(cat "$T/unhook.json")"
done
say calm
[[ $LINE == *" wrong=0" ]] || fail "results changed under install/remove: $LINE"
ok "25 install/remove cycles under four threads: $LINE"
want "$(h list "$PID")" '.ok and (.hooks | length) == 0' "nothing left hooked"
tick
echo quit >&"$IN"
status=0; wait "$TARGET" || status=$?
[[ $status == 0 ]] || fail "target.exe exit $status"
ok "target.exe exits cleanly"
echo "PASS: $checks checks"
