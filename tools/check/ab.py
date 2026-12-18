#!/usr/bin/env python3
"""A/B of two linkers on a response file: is B slower than A?

  tools/check/ab.py A_CMD B_CMD [--rsp FILE] [-n RUNS] [--mode replace]

A_CMD and B_CMD are linker command prefixes (split with shlex; leading
VAR=VALUE words go to the linker's environment), run as
  PREFIX @RSP --threads=8 -o TMPFS/out APPEND
from inside the workload directory, pinned to one thread per physical P-core
(taskset -c 0,2,4,6,8,10,12,14), through tools/bench.py's runner. With
--mode replace every link replaces the output of the link before it (A's or
B's: they are the same file), as a rebuild does; the default deletes it.

1. User-space instruction counts (perf stat -e cpu_core/instructions/u; the
   kernel side is not readable at perf_event_paranoid=2), INSN_RUNS rounds of
   A, B, A. They are read first because they repeat far better than time: on
   this machine about 0.1-0.3% for a multi-threaded link, where wall time
   moves by several percent.
2. Wall time and max RSS without perf, RUNS (>= 15) rounds of A, B, A. Wall
   time is spawn to exit status; "wall + tail" adds the time until the
   processes the linker left behind are gone, and is judged too: a change
   that only moves work behind the exit status does not count as faster.

A is run twice per round, so each metric has 2N runs of A next to N runs of
B. "B vs A" compares B with the first A of each round. The noise floor of a
metric is what A against A shows with the same arithmetic: the largest
difference among 500 random splits of A's 2N runs into two halves of N. A
difference inside the floor is reported as "same".

Estimators: median for instructions and RSS, minimum for wall time (the
median is printed too).

Exit status: 0 B is not slower than A beyond noise, 1 B is slower (more
instructions, or more wall time, than the noise floor explains), 2 usage,
3 a linker failed, timed out or wrote no output (a linker that refuses the
link would otherwise look fast).

Examples:
  tools/check/ab.py build/pre/auld build/release/auld
  tools/check/ab.py /tmp/out/custom1/bin/ld.lld build/release/auld \\
      --rsp tools/bench/clang-release-static.rsp
Only /data/tmp/bench/clang-release style workloads: *-debug ones are refused
(they need the memory of the whole box).
"""
import argparse
import ctypes
import os
import random
import shlex
import shutil
import statistics
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import bench  # noqa: E402  tools/bench.py

EVENTS = ("cpu_core/instructions/u", "instructions:u")


def perf_event():
    """The first event perf can count here, or (None, why)."""
    why = "perf is not installed"
    for ev in EVENTS:
        try:
            p = subprocess.run(["perf", "stat", "-x,", "-e", ev, "--", "true"],
                               capture_output=True, text=True)
        except OSError:
            break
        if p.returncode == 0 and p.stderr.split(",")[0].isdigit():
            return ev, None
        why = (p.stderr.strip().splitlines() or ["perf stat failed"])[0]
    return None, why


def noise_floor(runs, est, n):
    """Largest |est(half)/est(other half) - 1| over random splits of runs."""
    rng = random.Random(0)
    worst = 0.0
    for _ in range(500):
        s = runs[:]
        rng.shuffle(s)
        worst = max(worst, abs(est(s[:n]) / est(s[n:]) - 1))
    return worst


def compare(label, unit, a, a2, b, est):
    """Prints one metric; returns (B vs A, noise floor)."""
    floor = noise_floor(a + a2, est, len(a))
    d_aa, d_ba = est(a2) / est(a) - 1, est(b) / est(a) - 1
    spread = (max(a + a2) - min(a + a2)) / statistics.median(a + a2)
    word = "same" if abs(d_ba) <= floor else "B SLOWER" if d_ba > 0 else "B faster"
    if label == "max RSS":
        word = word.replace("SLOWER", "larger").replace("faster", "smaller")
    print(f"{label} ({unit}), {len(b)} runs of B, {2 * len(a)} of A, judged by the"
          f" {'minimum' if est is min else 'median'}:")
    for name, runs in (("A", a), ("A again", a2), ("B", b)):
        print(f"  {name:8} median {statistics.median(runs):16,.1f}   min {min(runs):16,.1f}")
    print(f"  A against A {d_aa:+.2%}, noise floor {floor:.2%}, run-to-run spread of A {spread:.2%}")
    print(f"  B against A {d_ba:+.2%}: {word}")
    return d_ba, floor


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("a", metavar="A_CMD", help="reference linker command prefix")
    ap.add_argument("b", metavar="B_CMD", help="candidate linker command prefix")
    ap.add_argument("-w", "--workload", default="clang-release",
                    help=f"directory, or a name under {bench.BENCH_ROOT} (default clang-release)")
    ap.add_argument("--rsp", help="response file (default: response.txt in the workload dir)")
    ap.add_argument("-n", "--runs", type=int, default=15, help="wall-time rounds (default 15, at least 15)")
    ap.add_argument("--insn-runs", type=int, default=7, help="instruction-count rounds (default 7)")
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--cpus", default="0,2,4,6,8,10,12,14",
                    help="CPUs to pin to (default: one thread per physical P-core)")
    ap.add_argument("--timeout", type=float, default=60, help="seconds per link (default 60)")
    ap.add_argument("--mode", choices=("fresh", "replace"), default="fresh",
                    help="replace: each link replaces the output of the one before it")
    ap.add_argument("--append", type=shlex.split, default=[], metavar="ARGS",
                    help="options for both linkers after the response file")
    a = ap.parse_args()
    if a.runs < 15 or a.insn_runs < 3:
        ap.error("need -n >= 15 and --insn-runs >= 3")
    if "/" not in a.workload:
        a.workload = os.path.join(bench.BENCH_ROOT, a.workload)
    a.workload = os.path.realpath(a.workload)
    if "-debug" in a.workload:
        ap.error(f"{a.workload}: *-debug workloads are not to be linked here")
    a.rsp = os.path.abspath(a.rsp) if a.rsp else "response.txt"
    if not os.path.isfile(os.path.join(a.workload, a.rsp)):
        ap.error(f"no response file {os.path.join(a.workload, a.rsp)}")
    prefix = {}
    for name, cmd in (("A", a.a), ("B", a.b)):
        words = shlex.split(cmd)
        env, words = bench.split_env(words)
        exe = shutil.which(words[0]) if words else None
        if not exe:
            ap.error(f"{name}: {cmd!r} is not an executable")
        prefix[name] = env + [os.path.abspath(exe)] + words[1:]
    a.out_dir = f"/tmp/t/auld-ab-{os.getpid()}"
    os.makedirs(a.out_dir)
    os.chdir(a.workload)
    cpus = set()
    for part in a.cpus.split(","):
        lo, _, hi = part.partition("-")
        cpus.update(range(int(lo), int(hi or lo) + 1))
    os.sched_setaffinity(0, cpus)
    ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER
    sys.stdout.reconfigure(line_buffering=True)

    b = bench.Bench(a)
    order = (("A", "A"), ("B", "B"), ("A2", "A"))  # label, linker
    load = " ".join(f"{x:.2f}" for x in os.getloadavg())
    print(f"workload {a.workload}, rsp {a.rsp}, --threads={a.threads}, cpus {a.cpus},"
          f" mode {a.mode}, load average {load}")
    for name in "AB":
        print(f"{name}: {b.shell_line('out', prefix[name], a.threads)}")
    rc = 0
    try:
        digest = {n: b.run("out", prefix[n], a.threads, want_hash=True)[5] for n in "AB"}
        print("outputs of A and B: " + ("byte-identical" if digest["A"] == digest["B"]
                                         else "DIFFERENT (not what this script judges)"))
        verdicts = []
        event, why = perf_event()
        if event:
            perf_out = a.out_dir + "/perf"
            insn = {label: [] for label, _ in order}
            for rnd in range(a.insn_runs + 1):
                for label, name in order:
                    env, cmd = bench.split_env(prefix[name])
                    b.run("out", env + ["/usr/bin/env", "perf", "stat", "-x,", "-o", perf_out, "-e",
                                        event, "--"] + cmd, a.threads)
                    with open(perf_out) as f:
                        count = [ln.split(",")[0] for ln in f if event in ln][0]
                    if rnd:
                        insn[label].append(int(count))
            verdicts.append(("instructions",) + compare(
                "instructions", event, insn["A"], insn["A2"], insn["B"], statistics.median))
        else:
            print(f"instruction counts: not available ({why}); judging by wall time alone")
        rows = {label: [] for label, _ in order}
        for rnd in range(a.runs + 1):
            for label, name in order:
                r = b.run("out", prefix[name], a.threads)
                if rnd:
                    rows[label].append(r)
        wall = {k: [r[0] / 1e6 for r in v] for k, v in rows.items()}
        both = {k: [(r[0] + r[1]) / 1e6 for r in v] for k, v in rows.items()}
        rss = {k: [r[3] / 1024 for r in v] for k, v in rows.items()}
        verdicts.append(("wall time",) + compare("wall time", "ms", wall["A"], wall["A2"],
                                                  wall["B"], min))
        verdicts.append(("wall + tail",) + compare("wall + tail", "ms", both["A"], both["A2"],
                                                    both["B"], min))
        compare("max RSS", "MiB", rss["A"], rss["A2"], rss["B"], statistics.median)
        slower = [f"{m} {d:+.2%}, noise floor {f:.2%}" for m, d, f in verdicts if d > f]
        print(f"load average {' '.join(f'{x:.2f}' for x in os.getloadavg())}")
        if slower:
            print("verdict: B is SLOWER than A beyond noise (" + "; ".join(slower) + ")")
            rc = 1
        else:
            print("verdict: B is not slower than A beyond noise ("
                  + "; ".join(f"{m} {d:+.2%}, noise floor {f:.2%}" for m, d, f in verdicts) + ")")
    except bench.LinkerFailed as e:
        print(f"ab.py: {e}", file=sys.stderr)
        rc = 3
    except KeyboardInterrupt:
        rc = 130
    finally:
        b.kill()
        shutil.rmtree(a.out_dir, ignore_errors=True)
    sys.exit(rc)


if __name__ == "__main__":
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
    import heavy  # one heavy job at a time, inside a memory-capped scope
    heavy.enter()
    main()
