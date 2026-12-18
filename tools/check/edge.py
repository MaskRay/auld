#!/usr/bin/env python3
"""Differential links of small hand-written inputs: auld against the oracle.

  tools/check/edge.py --linker build/release/auld [NAME.test ...]

lit covers what lld's tests check; these cover paths they leave out (undefined
weak references, TLS relaxations, the ADRP relaxations at their range limits,
PLT variants, error order), on AArch64, which has no benchmark link.

A test (tools/check/edge/*.test) is a split-file: `#--- NAME.s` parts are
assembled with llvm-mc -triple=aarch64 (or the one a `# TRIPLE: T` line
names), and its header lines are
  # PRE: CMD         shell command; $LD is the oracle (builds .so inputs) and
                     $TOOLS the directory of the llvm tools, $LLVM_SRC the
                     llvm-project checkout
  # LINK: ARGS       a link; %o is the output
  # XFAIL-LINK: ARGS a link of a feature the linker may still refuse: equal to
                     the oracle's, or an "is not supported yet" error
  # SELF-LINK: ARGS [=> TEXT]...  a link the oracle cannot serve as reference
                     for (it crashes or runs into undefined behaviour): the
                     linker alone must exit 0 or 1, alike at each --threads,
                     and print each TEXT
  # EXEC: ARGS       a LINK of an x86-64 Linux executable; on such a host the
                     linker's output must also run right after the link (no
                     ETXTBSY), new and replacing its previous output, with and
                     without LLD_NO_FAST_EXIT
  # ORACLE-THREADS: N  the oracle's --threads (default 1; lld's parallelSort
                     is another algorithm at 1, so ties can come out otherwise),
                     or `same`: the linker's value, for an output that records
                     the command line
Each link runs with the oracle and with the linker at --threads=1 and 8
(--threads); exit status, diagnostics and output bytes must be equal. Tests run -j at a time.
--x32 runs the x86-64 tests as x32 links: their objects (also those PRE lines
assemble for x86_64) get -triple=x86_64-gnux32, and every link may be refused.
--be runs the AArch64 tests as aarch64_be links in the same way; their EXEC
lines are only compared.
Scratch files go to /tmp/t/auld-edge-<pid> (or --scratch) and are removed.
-v prints the oracle's verdict for every link. The last line is
"edge: N links, F failures, R not yet"; exit status 1 if a link fails.
"""
import argparse, collections, concurrent.futures, hashlib, os, platform, re, shutil, subprocess, sys

HERE = os.path.dirname(os.path.realpath(__file__))
TOOLS = os.environ.get("AULD_LLVM_TOOLS", "/data/code/auld/build-llvm-tools/bin")
ORACLE = os.environ.get("AULD_ORACLE", "/tmp/out/custom1/bin/ld.lld")
LLVM_SRC = os.environ.get("AULD_LLVM_SRC", "/data/llvm")
CAN_EXEC = sys.platform == "linux" and platform.machine() == "x86_64"
NOT_YET = re.compile(r"error: (.*) (?:is|are) not supported yet")
TEMP_OUTPUT = re.compile(r"\.tmp[0-9a-f]{7}$")


def sh(cmd, cwd):
    return subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True, text=True,
                          timeout=60, errors="replace")


def link(ld, args, cwd, threads, env=None, keep=False):
    """(exit status, diagnostics, sha256 of the output or None); keep leaves
    an existing output to be replaced, and the new one in place."""
    out = cwd + "/out"
    if os.path.exists(out) and not keep:
        os.unlink(out)
    r = subprocess.run(f"exec -a ld.lld {ld} {args.replace('%o', 'out')} --threads={threads}",
                       shell=True, cwd=cwd, capture_output=True, timeout=60, executable="/bin/bash",
                       env=env)
    # A temporary output file left behind ("<output>.tmp<7 hex digits>").
    for n in os.listdir(cwd):
        try:
            if TEMP_OUTPUT.search(n):
                os.unlink(cwd + "/" + n)
                r.stderr += b"\n(left the temporary file " + TEMP_OUTPUT.sub(".tmp*", n).encode() + b")"
        except FileNotFoundError:  # a delete-on-close file under wine goes late
            pass
    digest = None
    if os.path.exists(out) and not keep:
        digest = hashlib.sha256(open(out, "rb").read()).hexdigest()
        os.unlink(out)
    return r.returncode, (r.stdout + r.stderr).decode(errors="replace"), digest


def exec_after_link(ld, args, cwd, threads):
    """Runs the output right after each link; how the failed runs ended."""
    bad = []
    for env in {}, {"LLD_NO_FAST_EXIT": "1"}:
        if os.path.exists(cwd + "/out"):
            os.unlink(cwd + "/out")
        for how in "new", "replace":
            try:
                code = (link(ld, args, cwd, threads, {**os.environ, **env}, keep=True)[0]
                        or subprocess.run([cwd + "/out"], cwd=cwd, timeout=60).returncode)
            except OSError as e:
                code = e.strerror
            if code:
                bad.append(" ".join([how] + [f"{k}={v}" for k, v in env.items()]) + f": {code}")
    os.unlink(cwd + "/out")
    return bad


# --x32 and --be: the architecture of the tests they run, and its new name.
RETARGET = {"x32": ("x86_64", "x86_64-gnux32"), "be": ("aarch64", "aarch64_be")}


def run_test(name, linker, root, verbose, threads, mc_flags, retarget):
    """(links, failures, refusal reasons, report lines, manifest lines) of one test file."""
    lines, manifest = [], []
    total = fails = 0
    refused = []
    text = open(HERE + "/edge/" + name).read()
    parts = re.split(r"^#--- (\S+)\n", text, flags=re.M)
    triple = re.search(r"^# TRIPLE: (\S+)$", parts[0], flags=re.M)
    triple = triple.group(1) if triple else "aarch64"
    if retarget:
        arch, new = RETARGET[retarget]
        if triple.split("-")[0] != arch or ("-" in new and triple != arch):
            return 0, 0, [], [], []
        triple = new + triple[len(arch):]
    d = root + "/" + name
    os.makedirs(d)
    oracle_threads = re.search(r"^# ORACLE-THREADS: (\d+|same)$", parts[0], flags=re.M)
    oracle_threads = oracle_threads.group(1) if oracle_threads else "1"
    for i in range(1, len(parts), 2):
        open(d + "/" + parts[i], "w").write(parts[i + 1])
        if not parts[i].endswith(".s"):
            continue
        r = sh(f"{TOOLS}/llvm-mc -filetype=obj -triple={triple} {mc_flags} {parts[i]} -o {parts[i][:-2]}.o", d)
        if r.returncode:
            raise RuntimeError(f"{name}: llvm-mc {parts[i]}: {r.stderr}")
    for m in re.finditer(r"^# (PRE|LINK|XFAIL-LINK|SELF-LINK|EXEC): (.*)$", parts[0], flags=re.M):
        kind, args = m.groups()
        if kind == "PRE":
            if retarget:
                args = re.sub(f"-triple={arch}(?=[ -])", f"-triple={new}", args)
            r = sh(args.replace("$LD", ORACLE).replace("$TOOLS", TOOLS).replace("$LLVM_SRC", LLVM_SRC), d)
            if r.returncode:
                if retarget:  # e.g. a helper that reads ELF64 records
                    return total, fails, refused, lines + [f"  {name}: skipped, PRE failed: {args}"], manifest
                raise RuntimeError(f"{name}: PRE {args}: {r.stderr}")
            continue
        total += 1
        if kind == "SELF-LINK":
            args, *want = args.split(" => ")
            got = [link(linker, args, d, t) for t in threads]
            bad = [w for w, ok in (("exit status", got[0][0] in (0, 1)),
                                   ("diagnostics", all(t in got[0][1] for t in want)),
                                   ("thread counts", all(g == got[0] for g in got))) if not ok]
            if bad:
                fails += 1
                lines.append(f"FAIL {name}: {args}\n  " + ", ".join(bad) + "\n  linker: "
                             + got[0][1].strip()[:600].replace("\n", "\n          "))
            elif verbose:
                lines.append(f"  {name}: {args}: linker exit {got[0][0]} {got[0][1].strip().splitlines()[:1]}")
            continue
        ref = link(ORACLE, args, d, threads[0] if oracle_threads == "same" else oracle_threads)
        if verbose:
            lines.append(f"  {name}: {args}: oracle exit {ref[0]} {ref[1].strip().splitlines()[:1]}")
        for t in threads:
            if oracle_threads == "same" and t != threads[0]:
                ref = link(ORACLE, args, d, t)
            got = link(linker, args, d, t)
            manifest.append(f"{name}\t{args}\t{t}\t{got[0]}\t{got[2]}\n")
            diffs = [what for what, x, y in zip(("exit status", "diagnostics", "output"), ref, got) if x != y]
            if kind == "EXEC" and not retarget and not diffs and CAN_EXEC:
                diffs = exec_after_link(linker, args, d, t)
            if not diffs:
                continue
            if (kind == "XFAIL-LINK" or retarget) and got[0] and (m := NOT_YET.search(got[1])):
                refused.append(m.group(1))
                break
            fails += 1
            lines.append(f"FAIL {name} --threads={t}: {args}\n  " + ", ".join(diffs))
            if "diagnostics" in diffs:
                for who, x in (("oracle", ref), ("linker", got)):
                    lines.append(f"  {who}: " + x[1].strip()[:600].replace("\n", "\n          "))
            break
    return total, fails, refused, lines, manifest


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--linker", required=True)
    ap.add_argument("-j", "--jobs", type=int, default=8, help="tests at a time (default 8)")
    ap.add_argument("--mc-flags", default="",
                    help="more llvm-mc flags for the #--- parts: -crel runs the tests with SHT_CREL input")
    ap.add_argument("--threads", default="1,8", help="the linker's --threads values (default 1,8)")
    ap.add_argument("--skip", default="", metavar="LIST",
                    help="comma-separated test files to leave out")
    ap.add_argument("--scratch", help="scratch directory (default /tmp/t/auld-edge-<pid>)")
    ap.add_argument("--x32", action="store_const", const="x32", dest="retarget",
                    help="the x86-64 tests as x32 links")
    ap.add_argument("--be", action="store_const", const="be", dest="retarget",
                    help="the AArch64 tests as aarch64_be links")
    ap.add_argument("--manifest", metavar="FILE",
                    help="write the linker's exit status and output sha256 of each link, to"
                    " compare hosts")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("tests", nargs="*")
    a = ap.parse_args()
    linker = os.path.abspath(a.linker)
    names = [os.path.basename(t) for t in a.tests] or \
        sorted(f for f in os.listdir(HERE + "/edge") if f.endswith(".test"))
    names = [n for n in names if n not in a.skip.split(",")]
    root = a.scratch or f"/tmp/t/auld-edge-{os.getpid()}"
    threads = [int(t) for t in a.threads.split(",")]
    total = fails = 0
    reasons = collections.Counter()
    manifest = []
    try:
        with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool:
            for n, f, r, lines, m in pool.map(lambda name: run_test(name, linker, root, a.verbose,
                                                                    threads, a.mc_flags, a.retarget),
                                              names):
                total, fails = total + n, fails + f
                reasons.update(r)
                manifest += m
                for ln in lines:
                    print(ln)
    except RuntimeError as e:
        sys.exit(str(e))
    finally:
        shutil.rmtree(root, ignore_errors=True)
    if a.manifest:
        with open(a.manifest, "w") as f:
            f.writelines(manifest)
    if a.retarget or a.verbose:
        for why, n in reasons.most_common():
            print(f"  not yet {n:5}: {why}")
    print(f"edge: {total} links, {fails} failures, {sum(reasons.values())} not yet")
    sys.exit(1 if fails else 0)


main()
