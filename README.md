# runtime-hook

Hook functions in a running native program and watch live values: arguments, return values,
struct fields, matrices, packets. Change them, then take the hook out again. A library
(`libruntime_hook.so` / `runtime_hook.dll`) goes into the target; the `runtime-hook` command
drives it over a local channel and prints one JSON object per line. Written in Blood with a
small C11 shim for the parts that are the operating system or the CPU. No scripting engine.

x86-64-v3 only (AVX2). Works natively on Linux x86-64 and Windows x86-64.
Used on two large real targets on Linux: OpenJDK 21 booting a Minecraft server (600 native
methods hooked as the VM bound them, 67 million calls, none refused) and the 86 MB ARK: Survival
Evolved dedicated server (UE4), hooked before `main`. On Windows it has been injected into a
running ARK client, hooking its tick, network and script functions with no crash and no events
dropped ([cost](#in-a-windows-game)).

On Linux a hooked call that sends an event costs about 0.8 µs, and one its `--when` condition
rejects about 0.18 µs, on a busy machine ([details](#cost), with Frida beside it).

```sh
scripts/install.sh          # Linux: ~/.local/bin/runtime-hook and ~/.local/lib/runtime-hook/
```

```powershell
pwsh -File scripts/install.ps1   # Windows: %USERPROFILE%\.local\bin\runtime-hook.exe and ...\lib\runtime-hook\runtime_hook.dll
```

Needs Blood 0.0.19 and clang.

## Use

Load the library into a process, either already running or from the start:

```sh
runtime-hook inject PID
LD_PRELOAD=$(runtime-hook lib) ./program      # Linux
```

Then:

Or have the hooks in place before the program's `main`, with no controller and no race against
its startup: one command per line in a file, replies and events written to another.

```sh
cat > hooks.jsonl <<'END'
{"cmd":"hook","targets":["UWorld::Tick","UNetDriver::TickFlush"],"cap":["this=arg0:ptr"],"limit":3}
END
LD_PRELOAD=$(runtime-hook lib) RUNTIME_HOOK_SCRIPT=hooks.jsonl RUNTIME_HOOK_OUT=trace.jsonl ./program
```

`RUNTIME_HOOK_PROGRAM=name` runs the script only in that executable, so a shell or launcher that
starts it passes the script on. Programs it starts in turn are not traced. At exit the trace ends
with each hook's counters and the loaded modules (a program that calls `_exit` or crashes does
not write them). Linux only.

Code already inside the process, such as a JVM agent, can send a command without the channel:
`int64_t rhb_run(const uint8_t *line, size_t n, uint8_t *reply, size_t cap)`. The hook is in
place when it returns.

```sh
runtime-hook symbols PID damage
runtime-hook hook PID damage_player --cap 'name=arg0->+20:cstr' --cap 'amount=farg0:f32' \
    --out 'hp=arg0->+4:f32' --ret f32
runtime-hook events PID
runtime-hook read PID '@g_player_ptr->+0->+20:cstr'
runtime-hook unhook PID all
```

```json
{"ev":"enter","hook":1,"name":"damage_player","call":1,"tid":2440107,"ts_ns":868171978496775,"values":{"name":"Rexxar","amount":12.5},"set":{},"lag_us":4674}
{"ev":"leave","hook":1,"name":"damage_player","call":1,"tid":2440107,"ts_ns":868171978503197,"values":{"ret":87.5,"hp":87.5},"set":{},"lag_us":4708}
```

`trace PID TARGET ...` does hook, print, unhook in one go. A `trace` hook is removed even if
the command is killed. `runtime-hook --help` lists every command.

`hook` takes several targets at once (they share the options and the symbol tables, and each
refusal is listed against its target). `--limit N` reports only the first N calls of each and
keeps counting the rest, so a hot function can be left in a long trace.

**Where to hook** (`TARGET`): `symbol`, `Class::method`, `module!symbol`, `module+0xRVA`, `+0xRVA` (main
program), `0xADDRESS`, or `pattern:48 89 ?? e8` / `module!pattern:...`. A pattern must match
exactly once. `Class::method` names the one C++ symbol with that name (overloads are listed, not
guessed). A file `<module>.map` beside a module, one `hex-address hex-size name` per line, names
what the module itself does not, as for a shipped game server.

**What to read** (`EXPR`): start at `argN` (integer or pointer argument), `fargN` (float),
`ret`, `retf`, a register, `@symbol` or an address; each `->+OFF` follows a pointer; end with a
type: `u8`..`u64`, `i8`..`i64`, `f32`, `f64`, `ptr`, `bool`, `cstr[N]`, `str[N]`, `hex[N]`
(N may be an argument, `hex[arg2]`), or an array such as `f32[16]`. `@symbol` is the symbol's
address, so a global pointer takes two hops.

**Options:** `--cap` reads at entry, `--out` at return, `--ret TYPE` reads the result,
`--when 'arg1==7'` reports only matching calls, `--set 'arg2=4'` and `--set 'ret=999'` change a
value, `--set-out` writes memory after the function has run.

Anything that cannot be done is refused with `"ok":false` and a reason, and the exit status is
nonzero: unknown or ambiguous target, a function too short or unsafe to patch, a second hook on
the same code, unreadable memory, a protected page. Events that could not be queued are counted
and announced as `{"ev":"dropped",...}`.

## Attaching

- **Linux:** `inject` uses ptrace. It works as root, or when the target allows tracing (Yama
  `ptrace_scope` 0, or the target opted in). Otherwise start the target with `LD_PRELOAD`.
- **Windows:** `inject` uses `LoadLibraryW` from a remote thread; same user or higher.

The channel is local and owner-only: a Unix socket under `/tmp/runtime-hook-<uid>/`, or the
named pipe `\\.\pipe\runtime-hook-<pid>`. Anyone who can use it can read and write the
target's memory.

Events a removed hook already queued stay queued until read, so drain with `events` before a
new measurement.

## Cost

### On a live game server

![runtime-hook and tuned Frida hooking the same two hot functions of a running ARK server](scripts/bench_ark.png)

A disposable ARK: Survival Evolved dedicated server (UE4, idle and ticking), with
`AActor::Tick` and `UObject::ProcessEvent` hooked, about 16,000 calls a second, both pointer
arguments and one memory read per call, every call delivered. Medians of 6 alternating rounds
on a busy 8-thread machine:

| added by the hooks | runtime-hook | Frida, tuned |
|---|---|---|
| game thread, per call | 3.8 µs | 8.4 µs |
| whole server process, CPU per second | 115 ms | 131 ms |

runtime-hook takes less than half as much from the game thread; counted over the whole process
the two are close. The per-call figure is mostly the memory read. An earlier run of 3 clean
rounds also measured Frida's usual JavaScript hook, one message per call: 17.9 µs per call on
the game thread and 930 ms of process CPU per second, against 3.6 µs and 100 ms for
runtime-hook. It is not charted: in later runs it often failed to finish a window inside the
time limit. `scripts/bench_ark.py` repeats both; raw samples are in
`scripts/bench_ark.results.json` and `scripts/bench_ark_plain_frida.results.json`.

### On a test program

Against Frida 17.32.3, the same work per call, on a busy 8-thread Linux x86-64 machine (load
average 10 to 19). Medians of 9 alternating rounds; every run checked that no call and no event
was lost. "Frida, tuned" filters in a native CModule and sends one message per 2,000 calls.

| | runtime-hook | Frida | Frida, tuned |
|---|---|---|---|
| hooked thread, per call, two arguments sent | 0.83 µs | 27 µs | 5.8 µs |
| burst start to last event received, per event | 5.6 µs | 84 µs | 6.0 µs |
| hooked thread, per call the condition rejects | 0.18 µs | 6.5 µs | 0.33 µs |

`scripts/bench_frida.py` repeats it; raw samples are in `scripts/bench_frida.results.json`.

A hooked thread never waits for the reader. The queue holds 4,096 events; past that, events are
dropped and counted. In a run that called a hooked function 500,000 times as fast as it could,
489,380 events were dropped. `scripts/bench.py` calls at that rate, so its per-call figures
(about 0.14 to 0.37 µs) are mostly the cost of a call whose event is dropped:

| `scripts/bench.py`, events mostly dropped | ns per call |
|---|---|
| not hooked | 2 |
| hooked, filtered out by `--when` | 150 |
| entry event | 140 |
| two registers | 270 |
| entry and return | 370 |
| one memory read | 2300 |

Memory is read through the kernel, so a bad pointer is an error rather than a crash; that is
the price of a read. Attaching to a running process takes about 19 ms, installing or removing a
hook about 4 ms (95th percentile 11 ms), including starting the command. A `ping` round trip is
about 20 µs typical and under 1 ms at the 99th percentile even with the machine heavily loaded;
the worst single ones reach a few milliseconds. An event reaches a waiting reader in about 0.1 ms.

### In a Windows game

ARK: Survival Evolved client v361.7, injected while in a world. Network send and receive
functions traced for 10.7 s gave 4,223 events with no gap in the call numbers. `ping` over
2,000 round trips: median 15 µs, 99th percentile 36 µs, worst 377 µs.

Cost on `UObject::ProcessEvent`, about 257 calls a frame (48,000 a second), from game-thread
cycles per frame over 12 paired 4 s windows; 2.61 million calls, none dropped:

| hook | per call | per frame (4.31 ms game thread) |
|---|---|---|
| entry event and one `u32` read | 2.5 µs median (1.35 to 5.3) | +0.66 ms |
| rejected by `--when` | not measurable, noise about 2 µs | not measurable |

## Limits

- Hooks go on function entries only.
- A compiler that knows what a function does may not look at the value a hook changed, or may
  have inlined the call. Calls between modules and through pointers are safe.
- Reading a return value swaps the return address. A C++ exception or SEH unwinding through
  such a frame terminates the process, and fiber switching is not supported. Hooks without
  `--ret` / `--out` do neither.
- Installing and removing briefly stops the other threads; a blocking system call may return
  `EINTR`.
- The library stays loaded once injected.
- Calls made by the library's own threads are not reported.
- AVX-512 upper register state is not preserved.
- Windows symbols come from export tables; PDB files are not read. Use an RVA or a pattern for
  anything unexported.

## Writing a detour in Blood

The same core (`core/`, package `hooking`) is meant for hook DLLs written in Blood.
[example/](example) replaces a checksum function in the test program: a `@c_fn` detour,
installed by `hooking.install`, calling the original through `rhp_call6` (integer and pointer
arguments, up to six).

## Test

```sh
blood test            # core, decoder against objdump over libc, live end-to-end on Linux
tests/windows.sh      # cross-build and run under Wine (needs an xwin SDK)
pwsh -File tests/windows.ps1   # native Windows x64 live end-to-end verification
```

`tests/target.c` is the program being hooked. The end-to-end run needs jq and binutils.

## License

[MIT](LICENSE)
