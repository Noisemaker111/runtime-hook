#!/usr/bin/env python3
"""runtime-hook against Frida inside a live ARK: Survival Evolved dedicated server (UE4).

The server must be a disposable one in its own container, ticking, with the runtime-hook library
preloaded (idle in every window). Run inside that container as root:

    docker exec -u 0 SERVER python bench_ark.py --hook /path/runtime-hook --uid 1000 --out results.json

Each window hooks the same two hot functions (AActor::Tick and UObject::ProcessEvent), captures the
same three values per call (both pointer arguments and the object's vtable pointer, one memory read)
and delivers every call to the controller. Windows alternate: no hooks, runtime-hook, Frida, tuned
Frida (one message per 500 calls), in reverse order every other round. A lost event fails the run.

The cost of a hooked call is the game thread's extra on-CPU time per wall second over the same
round's unhooked window, divided by the hooked calls per second.
"""
import argparse, collections, hashlib, json, os, signal, statistics, subprocess, sys, threading, time

import frida

TARGETS = {"AActor::Tick": None, "UObject::ProcessEvent": None}
CAPTURES = ["this=arg0:ptr", "a=arg1:ptr", "vt=arg0->+0:ptr"]
BATCH = 500
SETTLE = 1  # seconds between hooks going in and the measured window


def game_thread_ns(pid):
    with open(f"/proc/{pid}/task/{pid}/schedstat") as f:
        return int(f.read().split()[0])


def process_ns(pid):
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) * 1_000_000_000 // os.sysconf("SC_CLK_TCK")


def resident_mb(pid):
    with open(f"/proc/{pid}/status") as f:
        return next(int(line.split()[1]) for line in f if line.startswith("VmRSS:")) // 1024


def window(pid, seconds):
    """Game thread and process on-CPU ms per wall second, and the server's peak resident MB."""
    start, cpu, all_cpu = time.monotonic(), game_thread_ns(pid), process_ns(pid)
    peak = resident_mb(pid)
    while time.monotonic() - start < seconds:
        time.sleep(0.25)
        peak = max(peak, resident_mb(pid))
    wall = time.monotonic() - start
    return (game_thread_ns(pid) - cpu) / 1e6 / wall, (process_ns(pid) - all_cpu) / 1e6 / wall, peak


class Nothing:
    def __init__(self, args):
        pass

    def stop(self):
        return 0


class RuntimeHook:
    def __init__(self, args):
        self.args = args
        caps = [x for c in CAPTURES for x in ("--cap", c)]
        self.reader = subprocess.Popen([args.hook, "events", str(args.pid)], stdout=subprocess.PIPE, text=True,
                                       user=args.uid)
        self.count, self.last = collections.Counter(), collections.Counter()
        self.bad = []

        def read():
            for line in self.reader.stdout:
                event = json.loads(line)
                if event.get("ev") != "enter":
                    self.bad.append(line)
                    continue
                self.count[event["hook"]] += 1
                self.last[event["hook"]] = max(self.last[event["hook"]], event["call"])

        self.thread = threading.Thread(target=read, daemon=True)
        self.thread.start()
        time.sleep(0.5)  # subscribed; `events` prints nothing until the first event
        self.command("hook", str(args.pid), *TARGETS.values(), *caps)

    def command(self, *a):
        done = subprocess.run([self.args.hook, *a], capture_output=True, text=True, timeout=60, user=self.args.uid)
        if done.returncode != 0:
            sys.exit(f"runtime-hook {a}: {done.stdout}{done.stderr}")
        return done.stdout

    def stop(self):
        self.command("unhook", str(self.args.pid), "all")
        settled = -1
        while settled != sum(self.count.values()):
            settled = sum(self.count.values())
            time.sleep(1)
        self.reader.kill()
        self.reader.wait()
        if self.bad or len(self.count) != len(TARGETS) or self.count != self.last:
            sys.exit(f"runtime-hook lost events: received {self.count}, numbered up to {self.last}, {self.bad[:3]}")
        return sum(self.count.values())


class Frida:
    body = ("Interceptor.attach(ptr(at), { onEnter(args) { seen++; "
            "send([args[0].toString(), args[1].toString(), args[0].readPointer().toString()]); } });")
    flush = ""

    def __init__(self, args):
        self.received, self.errors = 0, []
        self.session = frida.attach(args.pid)
        addresses = json.dumps([args.addresses[t] for t in TARGETS])
        self.script = self.session.create_script(
            f"let seen = 0; let batch = []; const hooks = []; for (const at of {addresses}) {{ {self.body} }}"
            f"rpc.exports = {{ stop() {{ Interceptor.detachAll(); Interceptor.flush(); }}, seen() {{ {self.flush} return seen; }} }};")
        self.script.on("message", self.message)
        self.script.load()

    def message(self, message, _):
        if message["type"] == "send":
            self.received += 1
        else:
            self.errors.append(message)

    def stop(self):
        self.script.exports_sync.stop()
        time.sleep(0.5)  # a call already in the hook when it came off counts itself; `seen` sends it too
        seen = self.script.exports_sync.seen()
        deadline = time.monotonic() + 120
        while self.received < seen and time.monotonic() < deadline:
            time.sleep(0.5)
        self.script.unload()
        self.session.detach()
        if self.errors or self.received != seen:
            sys.exit(f"frida lost events: {self.received} of {seen}, {self.errors[:3]}")
        return seen


class FridaTuned(Frida):
    body = ("Interceptor.attach(ptr(at), { onEnter(args) { seen++; "
            "batch.push(args[0].toString(), args[1].toString(), args[0].readPointer().toString()); "
            f"if (batch.length === {3 * BATCH}) {{ send(batch); batch = []; }} }} }});")
    flush = "if (batch.length) { send(batch); batch = []; }"

    def message(self, message, _):
        if message["type"] == "send":
            self.received += len(message["payload"]) // 3
        else:
            self.errors.append(message)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hook", required=True)
    ap.add_argument("--uid", type=int, required=True)
    ap.add_argument("--pid", type=int, default=1)
    ap.add_argument("--process-event", default="0x1d34e20", help="UObject::ProcessEvent in this build")
    ap.add_argument("--rounds", type=int, default=4)
    ap.add_argument("--seconds", type=float, default=4)
    ap.add_argument("--no-plain-frida", action="store_true",
                    help="only runtime-hook and tuned Frida: one message per call can fail to drain at this call rate")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    def resolve(spec):
        done = subprocess.run([args.hook, "resolve", str(args.pid), spec], capture_output=True, text=True, user=args.uid)
        return json.loads(done.stdout)["addr"]

    TARGETS["AActor::Tick"] = "AActor::Tick"
    TARGETS["UObject::ProcessEvent"] = args.process_event
    args.addresses = {name: resolve(spec) for name, spec in TARGETS.items()}
    with open(f"/proc/{args.pid}/exe", "rb") as f:
        binary = hashlib.file_digest(f, "sha256").hexdigest()

    tools = [Nothing, RuntimeHook] + ([] if args.no_plain_frida else [Frida]) + [FridaTuned]
    # A server is still loading for a while after it reports started; a window measured then is noise.
    signal.alarm(120)
    quiet = 0
    while quiet < 2:
        quiet = quiet + 1 if window(args.pid, 3)[0] < 200 else 0
    signal.alarm(0)
    rounds = []
    load_at_start = os.getloadavg()
    for i in range(args.rounds):
        got = {}
        for kind in tools if i % 2 == 0 else tools[::-1]:
            signal.alarm(120)  # a window that cannot drain fails the run instead of hanging it
            print(f"round {i + 1} {kind.__name__}", file=sys.stderr, flush=True)
            hook = kind(args)
            time.sleep(SETTLE)
            begin = time.monotonic()
            game_ms, process_ms, peak_mb = window(args.pid, args.seconds)
            counted = hook.stop()
            signal.alarm(0)
            # Events cover the time the hooks were in, a little longer than the measured window.
            got[kind.__name__] = {"game_thread_ms_per_s": round(game_ms, 2), "process_ms_per_s": round(process_ms, 2),
                                  "events_delivered": counted, "events_dropped": 0, "server_peak_mb": peak_mb,
                                  "hooked_s": round(SETTLE + time.monotonic() - begin, 2),
                                  "load": round(os.getloadavg()[0], 2)}
        rounds.append(got)
        print(json.dumps({"round": i + 1, **got}), flush=True)
        # Written after every complete round, so a later window that hangs does not lose these.
        report(args, rounds, binary, load_at_start)
    print(json.dumps(report(args, rounds, binary, load_at_start)["summary"], indent=1))


def report(args, rounds, binary, load_at_start):
    """Calls per second come from runtime-hook's lossless count; the server's rate is the same for all."""
    def spread(values):
        return {"median": round(statistics.median(values), 2), "samples": [round(v, 2) for v in values]}

    summary = {}
    calls_per_s = [r["RuntimeHook"]["events_delivered"] / (SETTLE + args.seconds) for r in rounds]
    for name in [n for n in rounds[0] if n != "Nothing"]:
        game = [r[name]["game_thread_ms_per_s"] - r["Nothing"]["game_thread_ms_per_s"] for r in rounds]
        process = [r[name]["process_ms_per_s"] - r["Nothing"]["process_ms_per_s"] for r in rounds]
        summary[name] = {"added_game_thread_ms_per_s": spread(game), "added_process_ms_per_s": spread(process),
                         "game_thread_us_per_call": spread([1000 * g / c for g, c in zip(game, calls_per_s)]),
                         "server_peak_mb": max(r[name]["server_peak_mb"] for r in rounds),
                         "events_delivered": sum(r[name]["events_delivered"] for r in rounds), "events_dropped": 0}
    result = {"target": "ShooterGameServer (ARK: Survival Evolved, Linux), TheIsland, idle and ticking", "binary_sha256": binary,
              "frida": frida.__version__, "hooks": args.addresses, "captures": CAPTURES, "window_s": args.seconds,
              "calls_per_s": round(statistics.median(calls_per_s)), "load_at_start": load_at_start,
              "load_at_end": os.getloadavg(), "threads": os.cpu_count(),
              "unhooked_game_thread_ms_per_s": [r["Nothing"]["game_thread_ms_per_s"] for r in rounds],
              "summary": summary, "rounds": rounds}
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
        f.write("\n")
    return result


if __name__ == "__main__":
    main()
