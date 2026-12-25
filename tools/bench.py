#!/usr/bin/env python3
# Interleaved A/B/C timing of linkers on an unpacked --reproduce workload.
# Usage: tools/bench.py --help; self-test: tools/bench/selftest.sh
import argparse, ctypes, hashlib, os, re, shlex, shutil, signal, statistics, sys, time

BENCH_ROOT = os.environ.get('AULD_BENCH', '/data/tmp/bench')
LINUX = sys.platform == 'linux'
RSS_UNIT = 1 if LINUX else 1024  # ru_maxrss: KiB on Linux, bytes on macOS
EPILOG = '''\
Each NAME=LINKER_CMD_PREFIX is split with shlex and run from inside the
workload dir as
  LINKER_CMD_PREFIX @RSP --threads=N -o OUTDIR/NAME APPEND
(a later -o wins over the one in the response file). Pass linker-specific
flags in the prefix: bin/lld needs "-flavor gnu"; auld, mold and wild need
"--no-fork", or wall leaves out the time to free their memory; extra link
options go there too. Leading VAR=VALUE words of the prefix are set in the
linker's environment (LLD_TIME=1 build/auld).

Timing: one uncounted warm-up round, then RUNS rounds in the given order
(A B C A B C ...). wall = spawn..exit of the linker process, in ns.
Processes the linker leaves behind (fork or clone helpers) are reaped before
the next run starts: tail is how long that took, w+tail the sum, which is
what the machine paid for the link; cpu and rss include them. w+mem is wall
+ the time until the anonymous memory of this script's cgroup is back to
what it was before the link (memory.stat, within 32 MiB): the kernel can
tear an address space down after wait() has returned the exit status, and
then neither wall nor tail shows it ("-" outside a cgroup v2). The command
line printed for each linker is the shell equivalent: bench.py pins itself
(linkers inherit the affinity) and enforces the timeout itself, so neither
taskset nor timeout runs inside the timed region. To re-run a printed line by
hand, pass --out-dir DIR: the default out dir is removed at exit.

--mode fresh (default): the output file does not exist when a link starts; it
is deleted outside the timed region. --mode replace: every link replaces the
output that linker's previous run left, as a rebuild does (the warm-up round
writes the first one); each linker keeps one output on tmpfs meanwhile.

--verify links each linker twice at --threads=N and once at --threads=1 and
compares sha256 and permission bits of the outputs, hashed as soon as the
linker process exits. In replace mode the second link replaces the first
one's output overwritten with 0xff bytes and grown by an eighth, the third a
file of 0xff bytes an eighth smaller: a byte the linker leaves as it found it
shows up as a difference.

Exit status: 0 ok, 1 --verify found a difference, 2 usage, 3 a linker
failed or timed out (its stderr is shown).

Examples:
  tools/bench.py lld=/tmp/out/custom1/bin/ld.lld \\
      'auld=build/release/auld --no-fork'
  tools/bench.py -w godot-debug -n 5 lld=/tmp/out/custom1/bin/ld.lld \\
      'auld=build/release/auld --no-fork' \\
      'mold=/data/code/mold/target/release/mold --no-fork'
  tools/bench.py --rsp tools/bench/clang-release-static.rsp --verify -n 0 \\
      lld=/tmp/out/custom1/bin/ld.lld auld=build/release/auld
  tools/bench.py --mode replace --append=--build-id=none \\
      lld=/tmp/out/custom1/bin/ld.lld 'auld=build/release/auld --no-fork' \\
      fork=build/release/auld
'''


class LinkerFailed(Exception):
    pass


# The leading VAR=VALUE words of a command prefix, and the rest.
def split_env(prefix):
    n = 0
    while n < len(prefix) - 1 and re.match(r'[A-Za-z_][A-Za-z0-9_]*=', prefix[n]):
        n += 1
    return prefix[:n], prefix[n:]


# Makes the file at path num/den of its size, every byte 0xff.
def scribble(path, num, den):
    size = os.path.getsize(path) * num // den
    chunk = b'\xff' * (1 << 20)
    with open(path, 'r+b') as f:
        f.truncate(size)
        for off in range(0, size, len(chunk)):
            f.write(chunk[:size - off])


def pin(cpu_list):
    """Pins this process and its children to the CPUs of a taskset -c list."""
    cpus = set()
    for part in cpu_list.split(','):
        lo, _, hi = part.partition('-')
        cpus.update(range(int(lo), int(hi or lo) + 1))
    os.sched_setaffinity(0, cpus)


class Bench:
    def __init__(self, args):
        self.args = args
        self.pgid = 0
        self.timed_out = False
        self.warned = set()
        self.replace = getattr(args, 'mode', 'fresh') == 'replace'
        signal.signal(signal.SIGALRM, self.on_alarm)
        self.memstat = None
        try:
            with open('/proc/self/cgroup') as f:
                path = [ln.split(':', 2)[2].strip() for ln in f if ln.startswith('0::')][0]
            self.memstat = open(f'/sys/fs/cgroup{path}/memory.stat', 'rb', buffering=0)
            self.anon()
        except (OSError, IndexError, ValueError):
            self.memstat = None

    # Bytes of anonymous memory charged to this cgroup.
    def anon(self):
        self.memstat.seek(0)
        return int(self.memstat.read(64).split(None, 2)[1])

    def on_alarm(self, signum, frame):
        self.timed_out = True
        self.kill()

    def kill(self):
        if self.pgid:
            try:
                os.killpg(self.pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def argv(self, name, prefix, threads):
        return split_env(prefix)[1] + ['@' + self.args.rsp, f'--threads={threads}',
                         '-o', os.path.join(self.args.out_dir, name)] + self.args.append

    def shell_line(self, name, prefix, threads):
        a = self.args
        pin = f'taskset -c {a.cpus} ' if a.cpus else ''
        env = ''.join(w + ' ' for w in split_env(prefix)[0])
        return (f'cd {shlex.quote(a.workload)} && {env}{pin}timeout {a.timeout:g} '
                + shlex.join(self.argv(name, prefix, threads)))

    # Runs one link. Returns wall ns, tail ns, cpu s, max RSS KiB, output size,
    # if want_hash sha256 and mode of the output, else None, and the ns from
    # the exit status until the cgroup's anonymous memory is back (or None).
    # The output is deleted, or in replace mode left for the next run of `name`.
    def run(self, name, prefix, threads, want_hash=False):
        a = self.args
        argv = self.argv(name, prefix, threads)
        env = dict(os.environ, **dict(w.split('=', 1) for w in split_env(prefix)[0]))
        out, err = os.path.join(a.out_dir, name), os.path.join(a.out_dir, name + '.stderr')
        acts = [(os.POSIX_SPAWN_OPEN, 0, '/dev/null', os.O_RDONLY, 0),
                (os.POSIX_SPAWN_OPEN, 1, err, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644),
                (os.POSIX_SPAWN_DUP2, 1, 2)]
        self.timed_out = False
        anon0 = self.anon() if self.memstat else 0
        signal.setitimer(signal.ITIMER_REAL, a.timeout)
        t0 = time.monotonic_ns()
        try:
            pid = os.posix_spawn(argv[0], argv, env, file_actions=acts, setpgroup=0)
        except OSError as e:
            signal.setitimer(signal.ITIMER_REAL, 0)
            raise LinkerFailed(f'{name}: cannot run {argv[0]}: {e.strerror}')
        self.pgid = pid
        _, status, ru = os.wait4(pid, 0)
        t1 = time.monotonic_ns()
        cpu, rss = ru.ru_utime + ru.ru_stime, ru.ru_maxrss // RSS_UNIT
        code = os.waitstatus_to_exitcode(status)
        ok = code == 0 and not self.timed_out
        size = digest = None
        if ok and os.path.exists(out):
            size = os.path.getsize(out)
            if want_hash:
                with open(out, 'rb') as f:
                    digest = (hashlib.sha256(f.read()).hexdigest()
                              + f' {os.fstat(f.fileno()).st_mode & 0o7777:o}')
        # Reap what the linker left behind so it cannot disturb the next run.
        tail_signal = 0
        while True:
            try:
                _, st, ru = os.wait4(-1, 0)
            except ChildProcessError:
                break
            cpu, rss = cpu + ru.ru_utime + ru.ru_stime, max(rss, ru.ru_maxrss // RSS_UNIT)
            if os.WIFSIGNALED(st) and not self.timed_out:
                tail_signal = os.WTERMSIG(st)
        t2 = t3 = time.monotonic_ns()
        if self.memstat and not want_hash:
            while self.anon() > anon0 + (32 << 20) and t3 - t2 < 2_000_000_000:
                t3 = time.monotonic_ns()
        signal.setitimer(signal.ITIMER_REAL, 0)
        self.pgid = 0
        if os.path.exists(out) and not (self.replace and ok):
            os.unlink(out)
        with open(err, errors='replace') as f:
            stderr = f.read()
        os.unlink(err)
        if not ok or size is None or self.timed_out or tail_signal:
            why = (f'timed out after {a.timeout:g} s' if self.timed_out else
                   f'a process it left behind was killed by signal {tail_signal}' if ok and size is not None else
                   f'killed by signal {-code}' if code < 0 else
                   f'exit status {code}' if code else 'wrote no output file')
            raise LinkerFailed(f'{name}: {why}\n  {self.shell_line(name, prefix, threads)}\n'
                               + ''.join(f'  | {l}\n' for l in stderr.splitlines()[-40:]))
        if stderr and name not in self.warned:
            self.warned.add(name)
            lines = stderr.splitlines()
            print(f'{name}: exit 0 but printed {len(lines)} lines:')
            for l in lines[:10]:
                print(f'  | {l}')
        return t1 - t0, t2 - t1, cpu, rss, size, digest, t3 - t1 if self.memstat else None

    def cleanup(self, linkers):
        for name, _ in linkers:
            out = os.path.join(self.args.out_dir, name)
            if os.path.exists(out):
                os.unlink(out)

    def verify(self, linkers):
        n = self.args.threads
        runs = [('a', n), ('b', n), ('1', 1)]
        digest = {}
        print(f'\nverify: sha256 and mode of the output (two links at --threads={n}, one at --threads=1)'
              + ('; the 2nd and 3rd replace a larger and a smaller file of 0xff bytes'
                 if self.replace else ''))
        for name, prefix in linkers:
            for key, threads in runs:
                if self.replace and key != 'a':
                    scribble(os.path.join(self.args.out_dir, name), *((9, 8) if key == 'b' else (7, 8)))
                size, d = self.run(name, prefix, threads, want_hash=True)[4:6]
                digest[name, key] = d
                print(f'  {name:<10} --threads={threads:<3} {size:>12}  {d}')
        bad = []
        for name, _ in linkers:
            if digest[name, 'a'] != digest[name, 'b']:
                bad.append(f'{name}: not deterministic (two links at --threads={n} differ)')
            if digest[name, 'a'] != digest[name, '1']:
                bad.append(f'{name}: --threads=1 and --threads={n} differ')
        for key, threads in runs[1:]:
            for i, (x, _) in enumerate(linkers):
                for y, _ in linkers[i + 1:]:
                    if digest[x, key] != digest[y, key]:
                        bad.append(f'{x} and {y} differ at --threads={threads}')
        self.cleanup(linkers)
        for b in bad:
            print(f'verify: DIFFER: {b}')
        print('verify: ' + ('FAILED' if bad else 'OK: all outputs are byte-identical'))
        return not bad

    def time(self, linkers):
        a = self.args
        rows = {name: [] for name, _ in linkers}
        for rnd in range(a.runs + 1):
            for name, prefix in linkers:
                r = self.run(name, prefix, a.threads)
                if rnd:
                    rows[name].append(r)
        self.cleanup(linkers)
        print(f'\n{a.mode}: ' + ('each link replaces the output of its previous run'
                                 if self.replace else 'no output file exists when a link starts'))
        print(f'{"":<10} {"min":>8} {"median":>8} {"mean":>8} {"stddev":>7} {"cpu":>8} {"tail":>6}'
              f' {"w+tail":>8} {"w+tail":>8} {"w+mem":>8} {"w+mem":>8} {"rss":>7} {"out":>7}'
              f' {"min/1st":>8} {"med/1st":>8}')
        print(f'{"":<10} {"ms":>8} {"ms":>8} {"ms":>8} {"ms":>7} {"ms":>8} {"ms":>6}'
              f' {"min":>8} {"median":>8} {"min":>8} {"median":>8} {"MiB":>7} {"MiB":>7}')
        base = None
        for name, _ in linkers:
            rs = rows[name]
            wall = [r[0] / 1e6 for r in rs]
            both = [(r[0] + r[1]) / 1e6 for r in rs]
            mem = [(r[0] + r[6]) / 1e6 for r in rs if r[6] is not None]
            mem = f'{min(mem):8.2f} {statistics.median(mem):8.2f}' if mem else f'{"-":>8} {"-":>8}'

            lo, med = min(wall), statistics.median(wall)
            base = base or (lo, med)
            sd = statistics.stdev(wall) if len(wall) > 1 else 0
            print(f'{name:<10} {lo:8.2f} {med:8.2f} {statistics.fmean(wall):8.2f} {sd:7.2f}'
                  f' {statistics.median(r[2] for r in rs) * 1e3:8.1f}'
                  f' {statistics.median(r[1] for r in rs) / 1e6:6.1f}'
                  f' {min(both):8.2f} {statistics.median(both):8.2f} {mem}'
                  f' {max(r[3] for r in rs) / 1024:7.0f} {rs[-1][4] / 2**20:7.1f}'
                  f' {lo / base[0]:8.3f} {med / base[1]:8.3f}')
        print('wall (spawn to exit status): min/median/mean/stddev; cpu: median user+sys; tail:'
              ' median time\nuntil the processes the linker left behind are gone; w+tail: wall'
              ' + tail of each run; w+mem: wall + time\nuntil the cgroup has its anonymous'
              ' memory back; rss: max')


def main():
    ap = argparse.ArgumentParser(
        description='Interleaved timing of linkers on an unpacked --reproduce workload.',
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('-w', '--workload', default='clang-release',
                    help=f'directory, or a name under {BENCH_ROOT} (default clang-release)')
    ap.add_argument('--rsp', help='response file (default: response.txt in the workload dir)')
    ap.add_argument('-n', '--runs', type=int, default=15,
                    help='timed rounds (default 15); 0 skips timing')
    ap.add_argument('--threads', type=int, default=8, help='--threads=N for the linkers (default 8)')
    ap.add_argument('--append', type=shlex.split, default=[], metavar='ARGS',
                    help='options for every linker after the response file, where they win over'
                    ' it, e.g. --append=--build-id=none')
    ap.add_argument('--cpus', default='0,2,4,6,8,10,12,14' if LINUX else '',
                    help='CPU list to pin to, as for taskset -c (default: one thread per'
                    ' physical P-core; none but on Linux); "" disables pinning')
    ap.add_argument('--timeout', type=float, default=60, help='seconds per link (default 60)')
    ap.add_argument('--out-dir', help='where outputs go; must be tmpfs'
                    ' (default: /tmp/t/auld-bench-<pid>, removed at exit)')
    ap.add_argument('--mode', choices=('fresh', 'replace'), default='fresh',
                    help='fresh: no output exists when a link starts (default); replace: each'
                    ' link replaces the output of its previous run')
    ap.add_argument('--verify', action='store_true',
                    help='check outputs are byte-identical across linkers, thread counts and runs')
    ap.add_argument('linkers', nargs='+', metavar='NAME=LINKER_CMD_PREFIX')
    a = ap.parse_args()

    linkers = []
    for spec in a.linkers:
        name, eq, cmd = spec.partition('=')
        prefix = shlex.split(cmd)
        if not eq or not name or '/' in name or not prefix:
            ap.error(f'expected NAME=LINKER_CMD_PREFIX, got {spec!r}')
        env, cmd = split_env(prefix)
        exe = shutil.which(cmd[0])
        if not exe:
            ap.error(f'{name}: {cmd[0]} is not an executable')
        linkers.append((name, env + [os.path.abspath(exe)] + cmd[1:]))
    if len({n for n, _ in linkers}) != len(linkers):
        ap.error('linker names must be unique')
    if '/' not in a.workload:
        a.workload = os.path.join(BENCH_ROOT, a.workload)
    a.workload = os.path.abspath(a.workload)
    a.rsp = os.path.abspath(a.rsp) if a.rsp else 'response.txt'
    if not os.path.isfile(os.path.join(a.workload, a.rsp)):
        ap.error(f'no response file {os.path.join(a.workload, a.rsp)}')
    own_dir = not a.out_dir
    a.out_dir = os.path.abspath(a.out_dir or f'/tmp/t/auld-bench-{os.getpid()}')
    os.makedirs(a.out_dir, exist_ok=True)
    os.chdir(a.workload)
    if a.cpus:
        pin(a.cpus)
    # PR_SET_CHILD_SUBREAPER: processes orphaned by a linker become our children.
    if LINUX:
        ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0)

    sys.stdout.reconfigure(line_buffering=True)
    for sig in signal.SIGTERM, signal.SIGHUP:
        signal.signal(sig, lambda signum, frame: sys.exit(128 + signum))
    b = Bench(a)
    load = lambda: ' '.join(f'{x:.2f}' for x in os.getloadavg())
    print(f'workload {a.workload}, rsp {a.rsp}, {a.runs} runs, mode {a.mode}, load average {load()}')
    for name, prefix in linkers:
        print(f'{name}: {b.shell_line(name, prefix, a.threads)}')
    rc = 0
    try:
        if a.verify and not b.verify(linkers):
            rc = 1
        if a.runs > 0:
            b.time(linkers)
        print(f'load average {load()}')
    except LinkerFailed as e:
        print(f'bench.py: {e}', file=sys.stderr)
        rc = 3
    except KeyboardInterrupt:
        rc = 130
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        b.kill()
        b.cleanup(linkers)
        if own_dir:
            shutil.rmtree(a.out_dir, ignore_errors=True)
    sys.exit(rc)


if __name__ == '__main__':
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '.'))
    import heavy  # one heavy job at a time, inside a memory-capped scope
    heavy.enter()
    main()
