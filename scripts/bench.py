#!/usr/bin/env python3
"""Paired benchmark of runtime-hook against its test target. Linux.

    scripts/build.sh && python3 -I scripts/bench.py [--out results.json]

Each round measures every hook kind once in the same process, unhooked first, so the kinds see
the same machine load. A per-call figure is the median 1000-call batch of a round; what is
reported is the median and p95 of the rounds. Command times include starting the command.
"""
import argparse, json, math, os, statistics, subprocess, sys, time

BUILD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build")
TOOL = os.path.join(BUILD, "runtime-hook")
LIBRARY = os.path.join(BUILD, "libruntime_hook.so")
TARGET = os.path.join(BUILD, "target")

KINDS = [  # label, hook options, calls per round
    ("unhooked", None, 2_000_000),
    ("filtered out", ["--when", "arg1==999999999999"], 2_000_000),
    ("entry event", [], 2_000_000),
    ("two registers", ["--cap", "a=arg0", "--cap", "b=arg1"], 2_000_000),
    ("one memory read", ["--cap", "w=@g_world->+0:u32"], 500_000),
    ("entry and return", ["--ret", "u64"], 2_000_000),
]


def spread(samples):
    ordered = sorted(samples)
    return {"n": len(ordered), "median": statistics.median(ordered),
            "p95": ordered[math.ceil(0.95 * len(ordered)) - 1], "min": ordered[0], "max": ordered[-1]}


def command(*args):
    """Milliseconds one runtime-hook command takes; it must succeed."""
    start = time.perf_counter()
    done = subprocess.run([TOOL, *args], capture_output=True, text=True, timeout=60)
    ms = 1000 * (time.perf_counter() - start)
    if done.returncode != 0:
        sys.exit(f"runtime-hook {' '.join(args)}: {done.stdout}{done.stderr}")
    return ms


class Target:
    def __init__(self, preload):
        env = dict(os.environ, **({"LD_PRELOAD": LIBRARY} if preload else {}))
        self.child = subprocess.Popen([TARGET, "--allow-ptrace"], env=env, text=True,
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.pid = self.child.stdout.readline().strip().split("pid=")[1]

    def bench(self, calls):
        self.child.stdin.write(f"bench {calls}\n")
        self.child.stdin.flush()
        fields = dict(f.split("=") for f in self.child.stdout.readline().split()[1:])
        return float(fields["median_ns"])

    def close(self):
        self.child.stdin.write("quit\n")
        self.child.stdin.close()
        self.child.wait(timeout=30)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=9)
    ap.add_argument("--attaches", type=int, default=20)
    ap.add_argument("--out")
    args = ap.parse_args()
    result = {"load_at_start": os.getloadavg(), "threads": os.cpu_count()}

    target = Target(preload=True)
    calls = {label: [] for label, _, _ in KINDS}
    install, remove, read = [], [], []
    for _ in range(args.rounds):
        for label, options, count in KINDS:
            reader = None
            if options is not None:
                install.append(command("hook", target.pid, "bench_target", *options))
                reader = subprocess.Popen([TOOL, "events", target.pid], stdout=subprocess.DEVNULL)
                time.sleep(0.2)
            calls[label].append(target.bench(count))
            if options is not None:
                remove.append(command("unhook", target.pid, "all"))
                reader.kill()
                reader.wait()
            time.sleep(0.05)
        read.append(command("read", target.pid, "@g_world->+0:u32"))
    result["ns_per_call"] = {label: spread(v) for label, v in calls.items()}
    result["ms"] = {"install a hook": spread(install), "remove it": spread(remove),
                    "read one value": spread(read)}
    target.close()

    attach, first = [], []
    for _ in range(args.attaches):
        late = Target(preload=False)
        attach.append(command("inject", late.pid))
        first.append(command("hook", late.pid, "bench_target"))
        command("unhook", late.pid, "all")
        late.close()
    result["ms"]["attach to a running process"] = spread(attach)
    result["ms"]["first hook after attach"] = spread(first)
    result["load_at_end"] = os.getloadavg()
    text = json.dumps(result, indent=1)
    print(text)
    if args.out:
        open(args.out, "w").write(text)


if __name__ == "__main__":
    main()
