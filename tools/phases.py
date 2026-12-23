#!/usr/bin/env python3
"""Median time of each phase: phases.py [-n RUNS] [--threads N] [--link pie|nopie] [--mode new|replace] LINKER..."""
import argparse, collections, ctypes, os, statistics, subprocess, tempfile, time

p = argparse.ArgumentParser()
p.add_argument("-n", type=int, default=15)
p.add_argument("--threads", type=int, default=8)
p.add_argument("--link", default="pie")
p.add_argument("--mode", default="new")
p.add_argument("linkers", nargs="+")
a = p.parse_args()
rsp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../tests/bench", a.link + ".rsp")
linkers = [os.path.abspath(l) for l in a.linkers]
ctypes.CDLL(None).prctl(41, 0, 0, 0, 0)  # PR_SET_THP_DISABLE may be inherited
os.sched_setaffinity(0, range(0, 16, 1 if a.threads > 8 else 2))  # hyper-threads only above 8
times = [collections.defaultdict(list) for _ in linkers]
with tempfile.TemporaryDirectory() as d:
    for run in range(a.n + 1):
        for i, l in enumerate(linkers):
            out = f"{d}/{i}"
            if a.mode == "new" and os.path.exists(out):
                os.unlink(out)
            start = time.monotonic()
            r = subprocess.run([l, "@" + rsp, f"--threads={a.threads}", "-o", out],
                               cwd="/data/tmp/bench/clang-release", env={**os.environ, "BOLD_TIME": "1"},
                               stderr=subprocess.PIPE, text=True, check=True, timeout=60)
            wall = (time.monotonic() - start) * 1000
            if run:
                total = 0
                for line in r.stderr.splitlines():
                    name, ms = line.rsplit(None, 2)[:2]
                    times[i][name].append(float(ms))
                    total += float(ms)
                times[i]["outside"].append(wall - total)
                times[i]["wall"].append(wall)
for name in dict.fromkeys(n for t in times for n in t):
    print(f"{name:12}", *(f"{statistics.median(t[name]):8.2f}" if t[name] else "       -" for t in times))
