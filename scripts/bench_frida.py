#!/usr/bin/env python3
"""runtime-hook against Frida, doing the same work per call. Linux; needs `pip install frida`.

    scripts/build.sh && python3 -I scripts/bench_frida.py [--out results.json]

Two cases, alternated round by round on fresh targets:

  delivered  every call captures both arguments and they reach the controlling process. Calls come
             in bursts that fit runtime-hook's event queue, the next burst starts only when the
             controller holds every event, and each side must receive exactly as many as were made.
  filtered   a condition that is never true is checked in the target and nothing is sent. Each side
             must have seen every call.

Frida runs twice: `Frida` is the usual JavaScript hook (one message per call, condition in
JavaScript), `FridaTuned` filters in a native CModule and sends one message per burst.

A run that loses a single call fails. `target ns` is what the hooked thread pays per call;
`end to end us` is burst start to last event received, per event.
"""
import argparse, json, math, os, statistics, subprocess, sys, threading, time

import frida

BUILD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build")
BURST = 2000  # runtime-hook queues 4096 events; a burst never fills it
NEVER = 999999999999


class Target:
    def __init__(self, build):
        self.child = subprocess.Popen([os.path.join(build, "target"), "--allow-ptrace"], text=True,
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.pid = self.child.stdout.readline().strip().split("pid=")[1]

    def bench(self, calls):
        self.child.stdin.write(f"bench {calls}\n")
        self.child.stdin.flush()
        fields = dict(f.split("=") for f in self.child.stdout.readline().split()[1:])
        return float(fields["median_ns"])

    def close(self, may_hang):
        """True when the target exited. A target Frida has detached from sometimes never does."""
        self.child.stdin.write("quit\n")
        self.child.stdin.close()
        try:
            self.child.wait(timeout=10)
            return True
        except subprocess.TimeoutExpired:
            self.child.kill()
            self.child.wait()
            if not may_hang:
                sys.exit("the target did not exit after unhooking")
            return False


class Received:
    """Events the controller holds so far."""
    def __init__(self):
        self.count, self.more = 0, threading.Condition()

    def add(self, events=1):
        with self.more:
            self.count += events
            self.more.notify_all()

    def wait(self, count):
        with self.more:
            if not self.more.wait_for(lambda: self.count >= count, timeout=60):
                sys.exit(f"only {self.count} of {count} events arrived")


class RuntimeHook:
    def __init__(self, build, target, filtered, received):
        self.tool, self.pid = os.path.join(build, "runtime-hook"), target.pid
        self.command("inject", self.pid)
        when = ["--when", f"arg1=={NEVER}"] if filtered else []
        self.command("hook", self.pid, "bench_target", "--cap", "a=arg0", "--cap", "b=arg1", *when)
        self.reader = None
        if not filtered:
            self.reader = subprocess.Popen([self.tool, "events", self.pid], stdout=subprocess.PIPE, text=True)

            def read():
                for line in self.reader.stdout:
                    if '"ev":"enter"' in line:
                        received.add()

            threading.Thread(target=read, daemon=True).start()
            time.sleep(0.2)

    def command(self, *args):
        done = subprocess.run([self.tool, *args], capture_output=True, text=True, timeout=60)
        if done.returncode != 0:
            sys.exit(f"runtime-hook {args}: {done.stdout}{done.stderr}")
        return done.stdout

    def seen(self):
        """(calls the hook saw, events it dropped)."""
        hook = json.loads(self.command("list", self.pid))["hooks"][0]
        return hook["calls"], hook["dropped"]

    def close(self):
        self.command("unhook", self.pid, "all")
        if self.reader:
            self.reader.kill()
            self.reader.wait()


class Frida:
    def __init__(self, build, target, filtered, received):
        body = (f"seen++; if (args[1].equals(ptr('{NEVER}'))) send(1);" if filtered else
                "seen++; send({a: args[0].toString(), b: args[1].toString()});")
        self.session = frida.attach(int(target.pid))
        self.script = self.session.create_script(
            "let seen = 0;"
            "Interceptor.attach(DebugSymbol.fromName('bench_target').address, { onEnter(args) { " + body + " } });"
            "rpc.exports = { seen() { return seen; } };")
        errors = []

        def message(m, _):
            if m["type"] == "send":
                received.add()
            else:
                errors.append(m)

        self.script.on("message", message)
        self.script.load()
        if errors:
            sys.exit(f"frida: {errors}")

    def seen(self):
        return self.script.exports_sync.seen(), 0

    def close(self):
        self.script.unload()
        self.session.detach()


class FridaTuned:
    """Frida as a careful user writes a hot hook: the condition in native code (CModule), events
    gathered in the target and sent once per burst."""
    def __init__(self, build, target, filtered, received):
        if filtered:
            body = """
                const seen = Memory.alloc(8);
                const native = new CModule(`
                    #include <gum/guminterceptor.h>
                    extern volatile guint64 seen;
                    static volatile int matched;
                    void onEnter (GumInvocationContext * ic) {
                        seen++;
                        if (gum_invocation_context_get_nth_argument (ic, 1) == (gpointer) %d)
                            matched++;
                    }`, { seen });
                Interceptor.attach(at, native);
                rpc.exports = { seen() { return seen.readU64().toNumber(); } };""" % NEVER
        else:
            body = """
                let seen = 0, batch = [];
                Interceptor.attach(at, { onEnter(args) {
                    seen++;
                    batch.push(args[0].toString(), args[1].toString());
                    if (batch.length === %d) { send(batch); batch = []; }
                } });
                rpc.exports = { seen() { return seen; } };""" % (2 * BURST)
        self.session = frida.attach(int(target.pid))
        self.script = self.session.create_script("const at = DebugSymbol.fromName('bench_target').address;" + body)
        errors = []

        def message(m, _):
            if m["type"] == "send":
                received.add(len(m["payload"]) // 2)
            else:
                errors.append(m)

        self.script.on("message", message)
        self.script.load()
        if errors:
            sys.exit(f"frida: {errors}")

    seen = Frida.seen
    close = Frida.close


def one_round(kind, build, filtered, bursts):
    target = Target(build)
    received = Received()
    hook = kind(build, target, filtered, received)
    ns, seconds = [], []
    for i in range(bursts):
        start = time.perf_counter()
        ns.append(target.bench(BURST))
        if not filtered:
            received.wait((i + 1) * BURST)
        seconds.append(time.perf_counter() - start)
    calls, dropped = hook.seen()
    want = bursts * BURST
    if calls != want or dropped or received.count != (0 if filtered else want):
        sys.exit(f"{kind.__name__}: {calls} of {want} calls seen, {dropped} dropped, {received.count} received")
    hook.close()
    exited = target.close(may_hang=kind is not RuntimeHook)
    return {"exited": exited,"target_ns": statistics.median(ns), "end_to_end_us": 1e6 * statistics.median(seconds) / BURST,
            "calls_verified": want}


def spread(values):
    ordered = sorted(values)
    return {"n": len(ordered), "median": statistics.median(ordered),
            "p95": ordered[math.ceil(0.95 * len(ordered)) - 1], "samples": [round(v, 3) for v in ordered]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", default=BUILD)
    ap.add_argument("--rounds", type=int, default=9)
    ap.add_argument("--bursts", type=int, default=25)
    ap.add_argument("--out")
    args = ap.parse_args()
    result = {"frida": frida.__version__, "burst": BURST, "load_at_start": os.getloadavg(), "threads": os.cpu_count()}
    tools = [RuntimeHook, Frida, FridaTuned]
    for case in ("delivered", "filtered"):
        samples = {t.__name__: [] for t in tools}
        for i in range(args.rounds):
            for kind in tools if i % 2 == 0 else tools[::-1]:
                samples[kind.__name__].append(one_round(kind, args.build, case == "filtered", args.bursts))
        result[case] = {name: {"calls_verified": sum(s["calls_verified"] for s in got),
                               "targets_hung_on_exit": sum(not s["exited"] for s in got),
                               "target_ns": spread(s["target_ns"] for s in got),
                               **({} if case == "filtered" else {"end_to_end_us": spread(s["end_to_end_us"] for s in got)})}
                        for name, got in samples.items()}
    result["load_at_end"] = os.getloadavg()
    text = json.dumps(result, indent=1)
    print(text)
    if args.out:
        with open(args.out, "w") as f:
            f.write(text + "\n")


if __name__ == "__main__":
    main()
