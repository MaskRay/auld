#!/usr/bin/env python3
# Per-phase profile of lld (or any linker that implements --time-trace) on a
# workload: median ms over several links. Usage: tools/bench/lld-phases.py --help
import argparse, collections, json, os, statistics, subprocess, tempfile, time

ap = argparse.ArgumentParser(
    description='Median per-phase times from --time-trace: main-thread events nested by'
    ' containment, same-named siblings summed. "(rest)" is time in a phase outside its'
    ' sub-phases; "outside ExecuteLinker" is the taskset and timeout wrappers, process'
    ' start-up, writing the trace and exit: use bench.py for wall time.')
ap.add_argument('-w', '--workload', default='clang-release',
                help='directory, or a name under /data/tmp/bench (default clang-release)')
ap.add_argument('--rsp', help='response file (default: response.txt in the workload dir)')
ap.add_argument('-n', '--runs', type=int, default=7, help='links (default 7)')
ap.add_argument('--threads', type=int, default=8)
ap.add_argument('--cpus', default='0,2,4,6,8,10,12,14', help='as for taskset -c')
ap.add_argument('--depth', type=int, default=3, help='nesting levels to print (default 3)')
ap.add_argument('--min-ms', type=float, default=0.3, help='hide shorter phases (default 0.3)')
ap.add_argument('linker', nargs='*', default=['/tmp/out/custom1/bin/ld.lld'],
                help='linker command prefix (default /tmp/out/custom1/bin/ld.lld)')
a = ap.parse_args()
workload = a.workload if '/' in a.workload else os.environ.get('AULD_BENCH', '/data/tmp/bench') + '/' + a.workload
rsp = os.path.abspath(a.rsp) if a.rsp else 'response.txt'
a.linker[0] = os.path.abspath(a.linker[0])

samples = collections.defaultdict(list)
with tempfile.TemporaryDirectory(prefix='auld-phases-', dir='/tmp/t') as tmp:
    cmd = ['taskset', '-c', a.cpus, 'timeout', '60', *a.linker, '@' + rsp,
           f'--threads={a.threads}', '-o', tmp + '/out',
           '--time-trace=' + tmp + '/trace.json', '--time-trace-granularity=0']
    print(f'cd {workload} && ' + ' '.join(cmd))
    for run in range(a.runs + 1):
        t0 = time.monotonic_ns()
        subprocess.run(cmd, cwd=workload, check=True)
        wall = (time.monotonic_ns() - t0) / 1e3
        if run == 0:
            continue  # warm-up
        events = json.load(open(tmp + '/trace.json'))['traceEvents']
        main = [e for e in events if e['ph'] == 'X' and e['tid'] == e['pid']
                and not e['name'].startswith('Total ')]
        main.sort(key=lambda e: (e['ts'], -e['dur']))
        dur = collections.Counter()
        stack = []  # (end, path) of the enclosing events
        for e in main:
            while stack and e['ts'] >= stack[-1][0]:
                stack.pop()
            path = (stack[-1][1] if stack else ()) + (e['name'],)
            dur[path] += e['dur']
            stack.append((e['ts'] + e['dur'], path))
        for path, d in list(dur.items()):
            if len(path) > 1:
                dur[path[:-1] + ('(rest)',)] -= d
            if any(len(p) == len(path) + 1 and p[:-1] == path for p in dur):
                dur[path + ('(rest)',)] += d
        dur['wall',] = wall
        dur['outside ExecuteLinker',] = wall - dur['ExecuteLinker',]
        for path, d in dur.items():
            samples[path].append(d)

med = {p: statistics.median(v + [0] * (a.runs - len(v))) / 1e3 for p, v in samples.items()}


def show(parent):
    kids = [p for p in med if p[:-1] == parent]
    for p in sorted(kids, key=lambda p: -med[p]):
        if len(p) <= a.depth and (med[p] >= a.min_ms or len(p) == 1):
            print(f'{med[p]:8.1f}  {"  " * (len(p) - 1)}{p[-1]}')
            show(p)


print(f'median of {a.runs} links, ms')
show(())
