#!/usr/bin/env python3
"""The gate every agent runs before merging: exit status 0 only if every
selected part passes.

  build     cmake --build BUILD_DIR. Every linker the gate runs, the sanitizer
            and variant builds too, loads BUILD_DIR/auld-lto.so, else the main
            checkout's build/release/auld-lto.so (LLD_LTO_PLUGIN); the part
            fails if neither exists
  unit      ctest in BUILD_DIR
  lit       lld/test/ELF with the linker as ld.lld (tools/lit/run.py): no test
            of the baseline pass list may stop passing
  diff      the same suite under tools/difflink: every link runs the oracle
            and the linker; a link that differs must be one the linker refuses
            with "error: ... is not supported yet"
  bench     /data/tmp/bench/clang-release, response.txt and the static
            variant: byte-identical to the oracle at --threads=8 and 1, as a
            new file and when replacing an existing one (the oracle's output
            of the other link, so a larger and a smaller file get replaced)
  variants  the option variants of that link in tools/bench/variants
            (list.txt says what each covers), at the --threads values listed
  edge      tools/check/edge.py: the small hand-written links of
            tools/check/edge/*.test, each equal to the oracle's at --threads=1
            and 8 (an XFAIL-LINK may be refused as not supported yet)
  x32       the x86-64 edge links as x32 links (edge.py --x32): each equal to
            the oracle's or refused as not supported yet
  aarch64be the AArch64 edge links as aarch64_be links (edge.py --be), alike;
            asan, poison, transcode and shuffle run them too
  asan      optional: lit and the edge links again with the ASan+UBSan build
            build/asan (`cmake --preset asan` configures it), which the part
            builds first; a sanitizer report fails it and is kept in
            <report>/asan/. It runs when --only names it, and by default if
            build/asan is configured and no --linker is given.
  poison    optional, under the same rule with build/poison (`cmake --preset
            poison`): lit, diff and edge again with a linker whose output
            buffers start as 0xaa bytes (LLD_ELF_POISON_OUTPUT). A link that
            takes over the pages of the file it replaces relies on every
            writer writing all of its bytes, and only the two bench links
            are large enough to do that: this part is what tests the rest.
  transcode optional, under the same rule with build/transcode (`cmake
            --preset transcode`): lit, diff and edge again with a linker that
            converts ELF64LE inputs as it converts inputs of other kinds
            (LLD_ELF_FORCE_TRANSCODE), so the x86-64 and AArch64 tests test
            the converter.
  shuffle   optional, under the same rule with build/shuffle (`cmake
            --preset shuffle`): lit, diff and edge again with a linker that
            leaves a gap of random size before each arena object
            (LLD_ELF_ARENA_SHUFFLE), with a new seed per process, so output
            that depends on pointer order differs from the oracle's.

bench and variants compare exit status, stdout, stderr, and the bytes and
permission bits of every file the link writes (output, map file). A link the
linker refuses with a not-supported error counts as "not yet", unless
tools/check/must-match.txt lists it: then it fails. Any other difference
fails. must-match.txt and the lit baseline only grow: --update-baseline, which
tools/check/merge.sh passes, adds the links that are identical now and
replaces the pass list if the new one is a superset.

Without a baseline file (nobody has committed one yet) the lit part cannot see
regressions: it reports the pass count and passes; --update-baseline creates
the file.

Output: one line per part, details of what failed, and SUMMARY.json in the
report directory /tmp/t/auld-check-<name> (default name: the checkout's
directory name), which also keeps the small result files:
  lit/, diff/   run.py's lists, results.json and lit.log
  diff/links.tsv  one line per differing link: refused|mismatch, test,
                  feature or what differed, command
  (tools/check/worklist.py lit/ or diff/ turns them into a work queue)
Outputs, lit's work directories and difflink's records live on tmpfs under
pid-unique names and are removed when the gate ends, also when it fails;
--keep leaves the two sides of failed bench and variant links.

At most 3 gates run at once on this box (a lock file per slot under /tmp/t):
twelve at once would fill /tmp and oversubscribe the cores. One gate per
checkout at a time, or pass --name.

Exit status: 0 pass, 1 a part failed, 2 usage or infrastructure (tmpfs full,
the oracle failed on a link, lit wrote no results).

Examples:
  tools/check/check.py                       # the whole gate on build/release
  tools/check/check.py --only bench,variants --links 'gc|icf'
  tools/check/check.py --only lit,diff -j 8
  tools/check/check.py --linker /tmp/out/custom1/bin/ld.lld --only lit,diff,bench,variants
                                             # oracle against itself: all green
Measured here with the oracle as the linker: build 0.1 s, unit 0.4 s, lit 4 s,
diff 13 s (dominates), bench 3 s, variants 9 s, edge 9 s. asan, with auld's
build/asan: 13 s when it is up to date, 22 s after a change to a common header.
"""
import argparse
import collections
import concurrent.futures
import fcntl
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
ORACLE = os.environ.get("AULD_ORACLE", "/tmp/out/custom1/bin/ld.lld")
WORKLOAD = os.environ.get("AULD_BENCH", "/data/tmp/bench") + "/clang-release"
RUN_LIT = ROOT + "/tools/lit/run.py"
NONGOAL = ROOT + "/tools/lit/reference/nongoal.txt"
COUNTLINK = HERE + "/countlink.py"
EDGE = HERE + "/edge.py"
MAIN_PLUGIN = "/data/code/auld/build/release/auld-lto.so"  # untracked: not in worktrees
VARIANTS = ROOT + "/tools/bench/variants"
MUST_MATCH = HERE + "/must-match.txt"
PARTS = ("build", "unit", "lit", "diff", "bench", "variants", "edge", "x32", "aarch64be")
OPTIONAL = ("asan", "poison", "transcode", "shuffle")
SLOTS = 3
UNSUPPORTED = re.compile(r"error: (?:.*: )?(.+?) (?:is|are) not supported yet")
children = set()


class Infra(Exception):
    """The gate itself could not run: not a verdict on the linker."""


def unsupported_feature(text):
    """The feature of the first "<feature> is not supported yet" error, or None."""
    if isinstance(text, bytes):
        text = text.decode(errors="replace")
    m = UNSUPPORTED.search(text)
    return m[1] if m else None


def short(path):
    """path relative to the checkout if it is inside."""
    return os.path.relpath(path, ROOT) if path.startswith(ROOT + "/") else path


def read_list(path):
    with open(path) as f:
        return {ln.strip() for ln in f if ln.strip() and not ln.startswith("#")}


def run(cmd, timeout=None, **kw):
    """subprocess.run in its own process group, killed with the gate."""
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=kw.pop("stderr", subprocess.STDOUT), start_new_session=True, **kw)
    children.add(p)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        kill(p)
        out, err = p.communicate()
        p.returncode = "timeout"
    finally:
        children.discard(p)
    return p.returncode, out, err


def kill(p):
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def gate_slot():
    """Blocks until one of the SLOTS lock files is free; the lock dies with us."""
    os.makedirs("/tmp/t", exist_ok=True)
    fds = [os.open(f"/tmp/t/auld-check.slot{i}", os.O_CREAT | os.O_RDWR, 0o666)
           for i in range(SLOTS)]
    start = time.time()
    while True:
        for fd in fds:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return time.time() - start
            except OSError:
                pass
        if time.time() - start < 1:
            print(f"waiting: {SLOTS} gates already run on this box", flush=True)
        time.sleep(1)


# ---- build, unit ----

def part_build(a):
    if not os.path.exists(a.build_dir + "/CMakeCache.txt"):
        return {"status": "fail", "detail": f"{a.build_dir} is not configured: run"
                " `cmake --preset release` in the checkout (it pins the compiler)"}
    code, out, _ = run(["cmake", "--build", a.build_dir])
    r = {"status": "pass" if code == 0 else "fail", "detail": ""}
    if code:
        r["detail"] = "cmake --build failed"
        r["lines"] = out.decode(errors="replace").splitlines()[-40:]
    elif not set_plugin(a):
        r = {"status": "fail", "detail": f"no auld-lto.so in {a.build_dir} or {MAIN_PLUGIN}:"
             " configure with -DAULD_LLVM_DIR (the release preset sets it)"}
    return r


def set_plugin(a):
    """Points LLD_LTO_PLUGIN, unless it is set, at the build's auld-lto.so or else
    the main checkout's; False if neither exists."""
    own = a.build_dir + "/auld-lto.so"
    plugin = own if os.path.exists(own) else MAIN_PLUGIN
    if not os.path.exists(plugin):
        return False
    os.environ.setdefault("LLD_LTO_PLUGIN", plugin)
    return True


def part_unit(a):
    code, out, _ = run(["ctest", "--test-dir", a.build_dir, "-j", str(a.jobs),
                        "--output-on-failure"])
    text = out.decode(errors="replace")
    m = re.search(r"tests passed(?:, (\d+) tests failed)? out of (\d+)", text)
    if code == 0 and m and not int(m[1] or 0):
        return {"status": "pass", "detail": f"{m[2]} ctest tests", "tests": int(m[2])}
    return {"status": "fail", "detail": f"{m[1]} of {m[2]} ctest tests failed" if m
            else "ctest ran no tests", "lines": text.splitlines()[-40:]}


# ---- lit, diff ----

def lit_run(a, mode, env=None):
    """Runs tools/lit/run.py; returns (work dir, out dir, lists by kind)."""
    name = f"check-{a.name}-{os.getpid()}-{mode}"
    work = "/tmp/t/auld-lit-" + name
    out = f"{a.out}/{'lit' if mode == 'plain' else 'diff'}"
    a.cleanup.append(work)
    shutil.rmtree(work, ignore_errors=True)
    shutil.rmtree(out, ignore_errors=True)
    linker = a.linker
    if mode == "diff":  # countlink.py counts the links and execs the linker
        os.makedirs(work)
        with open(work + "/check-linker", "w") as f:
            f.write(a.linker)
        linker = COUNTLINK
    code, text, _ = run([sys.executable, RUN_LIT, "--linker", linker, "--mode", mode,
                         "--name", name, "-j", str(a.jobs), "--out", out], env=env)
    text = text.decode(errors="replace")
    if "warning: SIGBUS or no space" in text:
        raise Infra("/tmp is full or over quota (df /tmp; du -sh /tmp/t/*): the lit run is"
                    " not reliable; free space and rerun")
    if not os.path.exists(out + "/pass.txt"):
        raise Infra(f"tools/lit/run.py wrote no results (exit status {code}):\n{text}")
    lists = {k: read_list(f"{out}/{k}.txt") for k in ("pass", "fail", "unsupported", "xfail")}
    return work, out, lists


def part_lit(a, env=None):
    _, out, lists = lit_run(a, "plain", env)
    now = lists["pass"]
    ran = set().union(*lists.values())
    if sys.platform != "linux":  # REQUIRES: system-linux is no regression there
        ran -= lists["unsupported"]
    r = {"status": "pass", "pass": len(now), "fail": len(lists["fail"]), "baseline": None,
         "lists": out, "now": now, "ran": ran}
    if not os.path.exists(a.baseline):
        r["detail"] = (f"{len(now)} pass, {len(lists['fail'])} fail; no baseline yet"
                       f" ({short(a.baseline)} is missing), so regressions"
                       " cannot be seen; --update-baseline creates it")
        return r
    base = read_list(a.baseline)
    regressions = sorted((base & ran) - now)
    r.update(baseline=a.baseline, baseline_size=len(base), regressions=regressions,
             progressions=sorted(now - base), not_run=sorted(base - ran))
    r["detail"] = (f"{len(now)} pass; {len(regressions)} regressions,"
                   f" {len(now - base)} progressions against {len(base)} in"
                   f" {short(a.baseline)}")
    if regressions:
        r["status"] = "fail"
        r["lines"] = ["REGRESSION " + t for t in regressions[:50]]
    return r


def part_diff(a):
    work, out, lists = lit_run(a, "diff")
    try:
        with open(work + "/check-links") as f:
            compared = sum(1 for _ in f)
    except OSError:
        compared = 0
    nongoal = {ln.split("\t")[0] for ln in read_list(NONGOAL)} if os.path.exists(NONGOAL) else set()
    rows = []
    logdir = work + "/difflink"
    for d in sorted(os.listdir(logdir)):
        try:
            with open(f"{logdir}/{d}/record", errors="surrogateescape") as f:
                rec = f.readline().rstrip("\n").split("\t")
        except OSError:
            continue
        test, cwd, cmd, what = (rec + [""] * 4)[:4]
        text = b""
        for name in ("test.stderr", "test.stdout"):  # 2>&1 puts the error on stdout
            try:
                with open(f"{logdir}/{d}/{name}", "rb") as f:
                    text += f.read()
            except OSError:
                pass
        feature = unsupported_feature(text)
        if feature and not re.search(r"exit status \S+ vs 0\b", what):
            rows.append(("refused", test, feature, cmd))
        else:
            rows.append(("mismatch", test, what, cmd))
    rows.sort()
    with open(out + "/links.tsv", "w", errors="surrogateescape") as f:
        f.writelines("\t".join(r) + "\n" for r in rows)
    refused = collections.Counter(r[2] for r in rows if r[0] == "refused")
    bad = [r for r in rows if r[0] == "mismatch"]
    r = {"status": "fail" if bad or not compared else "pass", "links": compared,
         "identical": compared - len(rows), "refused": sum(refused.values()),
         "refused_by_feature": dict(refused.most_common()), "mismatching": len(bad),
         "mismatching_in_nongoal_tests": sum(r[1] in nongoal for r in bad),
         "mismatches": [{"test": t, "what": w, "command": c} for _, t, w, c in bad[:200]],
         "pass": len(lists["pass"]), "lists": out}
    r["detail"] = (f"{compared} links compared: {r['identical']} identical, {r['refused']}"
                   f" refused as not supported yet, {len(bad)} mismatching")
    if not compared:
        r["detail"] += " (no link ran: is the linker executable?)"
    r["lines"] = [f"refused {n:5}  {feat}" for feat, n in refused.most_common(12)]
    r["lines"] += [f"MISMATCH {t}: {w}" for _, t, w, _ in bad[:20]]
    if len(bad) > 20:
        r["lines"].append(f"... {len(bad) - 20} more in {out}/links.tsv")
    return r


# ---- bench, variants ----

class Link:
    def __init__(self, name, rsp, link_args="", threads=(8, 1), covers=""):
        self.name, self.rsp, self.link_args = name, rsp, link_args
        self.threads, self.covers = list(threads), covers
        self.key = re.sub(r"\W+", "-", name)

    def argv(self, linker, threads, dir):
        extra = self.link_args.replace("{out}", dir + "/o/out").replace("{dir}", VARIANTS)
        return ([linker, "@" + self.rsp, f"--threads={threads}", "-o", dir + "/o/out"]
                + shlex.split(extra))

    def shell(self, threads):
        return f"cd {WORKLOAD} && timeout 60 " + shlex.join(self.argv("$LD", threads, "$O")).replace("'", "")


def all_links():
    bench = [Link("clang-release/response.txt", WORKLOAD + "/response.txt"),
             Link("tools/bench/clang-release-static.rsp",
                  ROOT + "/tools/bench/clang-release-static.rsp")]
    variants = []
    with open(VARIANTS + "/list.txt") as f:
        for ln in f:
            if not ln.startswith("#"):
                name, threads, link_args, covers = ln.rstrip("\n").split("\t")
                variants.append(Link(f"tools/bench/variants/{name}.rsp", f"{VARIANTS}/{name}.rsp",
                                     link_args, map(int, threads.split(",")), covers))
    return bench, variants


def link_once(link, linker, threads, dir):
    """One link into dir/o; (exit status, stdout, stderr)."""
    os.makedirs(dir + "/o", exist_ok=True)
    return run(link.argv(linker, threads, dir), timeout=60, cwd=WORKLOAD,
               stderr=subprocess.PIPE)


def file_diff(x, y):
    """None if the files have the same bytes and mode, else what differs."""
    sx, sy = os.stat(x), os.stat(y)
    what = []
    with open(x, "rb") as fx, open(y, "rb") as fy:
        off = 0
        while True:
            bx, by = fx.read(1 << 22), fy.read(1 << 22)
            if bx != by:
                n = next((i for i, (p, q) in enumerate(zip(bx, by)) if p != q),
                         min(len(bx), len(by)))
                what.append(f"differs at offset {off + n:#x} (sizes {sx.st_size} vs {sy.st_size})")
                break
            if not bx:
                break
            off += len(bx)
    if sx.st_mode != sy.st_mode:
        what.append(f"mode {sx.st_mode & 0o7777:o} vs {sy.st_mode & 0o7777:o}")
    return ", ".join(what) or None


def oracle_ref(link, dir):
    """Links with the oracle into dir/ref; the reference (status, stdout, stderr)."""
    shutil.rmtree(dir, ignore_errors=True)
    ref = link_once(link, ORACLE, link.threads[0], dir)
    if ref[0] != 0 or not os.path.exists(dir + "/o/out"):
        raise Infra(f"the oracle failed on {link.name} (exit status {ref[0]}):\n  "
                    + shlex.join(link.argv(ORACLE, link.threads[0], dir)) + "\n"
                    + ref[2].decode(errors="replace")[-2000:])
    os.rename(dir + "/o", dir + "/ref")
    return ref


def test_link(a, link, dir, ref, modes, old=None):
    """Links with the linker under test once per mode and compares with dir/ref."""
    res = {"name": link.name, "status": "identical", "detail": "", "covers": link.covers,
           "modes": [f"{how} --threads={t}" for how, t in modes]}
    for how, threads in modes:
        shutil.rmtree(dir + "/o", ignore_errors=True)
        os.makedirs(dir + "/o")
        if how == "replace":
            shutil.copyfile(old, dir + "/o/out")
        code, out, err = link_once(link, a.test_ld, threads, dir)
        if a.manifest is not None:
            for f in sorted(os.listdir(dir + "/o")):
                with open(f"{dir}/o/{f}", "rb") as fo:
                    a.manifest.append(f"{link.name}\t{how} --threads={threads}\t{f}\t{code}\t"
                                      f"{hashlib.sha256(fo.read()).hexdigest()}\n")
        feature = unsupported_feature(err + out) if code != 0 else None
        if feature:
            listed = link.name in a.must_match
            res.update(status="FAIL" if listed else "not yet", feature=feature,
                       detail=f"refused: {feature} is not supported yet"
                       + (", but tools/check/must-match.txt lists the link" if listed else ""))
            break
        diffs = []
        if code != ref[0]:
            diffs.append(f"exit status {ref[0]} vs {code}")
        for label, x, y in (("stdout", ref[1], out), ("stderr", ref[2], err)):
            if x != y:
                first = y.decode(errors="replace").strip().splitlines()[:1]
                diffs.append(f"{label} differs" + (f" ({first[0][:150]})" if first else ""))
        for f in sorted(set(os.listdir(dir + "/ref")) | set(os.listdir(dir + "/o"))):
            if not os.path.exists(f"{dir}/o/{f}"):
                diffs.append(f"{f}: only the oracle wrote it")
            elif not os.path.exists(f"{dir}/ref/{f}"):
                diffs.append(f"{f}: only the linker wrote it")
            else:
                d = file_diff(f"{dir}/ref/{f}", f"{dir}/o/{f}")
                if d:
                    diffs.append(f"{f}: {d}")
        if diffs:
            res.update(status="FAIL", detail=f"{how} --threads={threads}: " + "; ".join(diffs),
                       rerun=link.shell(threads) + ("  # with the oracle's output of the other"
                                                    " bench link as $O/o/out" if how == "replace" else ""))
            break
    if res["status"] == "FAIL" and a.keep and "rerun" in res:
        res["kept"] = dir
    else:
        shutil.rmtree(dir + "/o", ignore_errors=True)
    return res


def links_result(results):
    n = collections.Counter(r["status"] for r in results)
    r = {"status": "fail" if n["FAIL"] else "pass", "links": results,
         "detail": f"{len(results)} links: {n['identical']} identical, {n['not yet']} not yet,"
                   f" {n['FAIL']} failed"}
    r["lines"] = []
    not_yet = collections.defaultdict(list)
    for x in results:
        if x["status"] == "FAIL":
            if sum(ln.startswith("FAIL") for ln in r["lines"]) == 8:
                continue
            r["lines"].append(f"FAIL {x['name']}: {x['detail']}"
                              + (f" (both sides kept in {x['kept']})" if "kept" in x else ""))
            if "rerun" in x and not any("$LD" in ln for ln in r["lines"]):
                r["lines"].append(f"  rerun, LD={ORACLE} or the linker, O=a new tmpfs directory"
                                  f" with o/ in it: {x['rerun']}")
        elif x["status"] == "not yet":
            not_yet[x["feature"]].append(os.path.basename(x["name"]).removesuffix(".rsp"))
    if n["FAIL"] > 8:
        r["lines"].append(f"... {n['FAIL'] - 8} more failed links in SUMMARY.json")
    r["lines"] += [f"not yet, {feat} is not supported yet: {', '.join(names)}"
                   for feat, names in not_yet.items()]
    return r


def part_bench(a):
    links = [l for l in a.bench if a.selected(l)]
    if not links:
        return {"status": "skip", "detail": "no link selected"}
    refs = {l.name: oracle_ref(l, f"{a.scratch}/{l.key}") for l in links}
    results = []
    for i, l in enumerate(links):
        modes = [("new", 8), ("new", 1), ("replace", 8), ("replace", 1)]
        old = f"{a.scratch}/{links[i - 1].key}/ref/out"  # the other link's, or its own
        results.append(test_link(a, l, f"{a.scratch}/{l.key}", refs[l.name], modes, old))
    for l, x in zip(links, results):
        if "kept" not in x:
            shutil.rmtree(f"{a.scratch}/{l.key}", ignore_errors=True)
    return links_result(results)


def part_variants(a):
    links = [l for l in a.variants if a.selected(l)]
    if not links:
        return {"status": "skip", "detail": "no link selected"}

    def one(l):
        dir = f"{a.scratch}/{l.key}"
        x = test_link(a, l, dir, oracle_ref(l, dir), [("new", t) for t in l.threads])
        if "kept" not in x:
            shutil.rmtree(dir, ignore_errors=True)
        return x

    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        return links_result(list(pool.map(one, links)))


# ---- edge ----

def part_edge(a, linker=None, scratch="/edge", env=None, extra=()):
    code, out, _ = run([sys.executable, EDGE, "--linker", linker or a.test_ld, "-j", str(a.jobs),
                        "--threads", a.edge_threads, "--skip", a.edge_skip,
                        "--scratch", a.scratch + scratch, *extra], env=env)
    text = out.decode(errors="replace")
    m = re.search(r"^edge: (\d+) links, (\d+) failures, (\d+) not yet$", text, flags=re.M)
    if not m or code not in (0, 1):
        raise Infra(f"tools/check/edge.py gave no verdict (exit status {code}):\n{text[-2000:]}")
    n, fails, refused = map(int, m.groups())
    r = {"status": "fail" if code or fails or not n else "pass", "links": n, "failures": fails,
         "refused": refused,
         "detail": f"{n} links: {n - fails - refused} identical, {refused} not yet, {fails} failed"}
    if fails:
        r["lines"] = text.splitlines()[:40]
    return r


def part_asan(a):
    if not os.path.exists(a.asan_dir + "/CMakeCache.txt"):
        return {"status": "fail", "detail": f"{a.asan_dir} is not configured: run"
                " `cmake --preset asan` in the checkout"}
    code, out, _ = run(["cmake", "--build", a.asan_dir, "-j", str(a.jobs), "--target", "auld"])
    if code:
        return {"status": "fail", "detail": "cmake --build failed",
                "lines": out.decode(errors="replace").splitlines()[-40:]}
    logs = a.out + "/asan"
    shutil.rmtree(logs, ignore_errors=True)
    os.makedirs(logs)
    env = dict(os.environ)
    for var in "ASAN_OPTIONS", "UBSAN_OPTIONS":
        env[var] = ":".join(filter(None, [env.get(var), f"log_path={logs}/report"]))
    r = part_edge(a, a.asan_dir + "/auld", "/asan-edge", env)
    saved = a.linker, a.out
    a.linker, a.out = a.asan_dir + "/auld", a.out + "/asan-run"
    try:
        lit = part_lit(a, env)
    finally:
        a.linker, a.out = saved
    r["detail"] = f"lit: {lit['detail']}; edge: {r['detail']}"
    if lit["status"] == "fail":
        r["status"] = "fail"
        r["lines"] = lit.get("lines", []) + r.get("lines", [])
    be = part_edge(a, a.asan_dir + "/auld", "/asan-be", env, ["--be"])
    r["detail"] += f"; aarch64_be: {be['detail']}"
    if be["status"] == "fail":
        r["status"] = "fail"
        r["lines"] = r.get("lines", []) + be.get("lines", [])
    reports = sorted(os.listdir(logs))
    if reports:
        r["status"] = "fail"
        with open(f"{logs}/{reports[0]}", errors="replace") as f:
            r["lines"] = [f"{short(logs)}/{reports[0]}:"] + f.read().splitlines()[:12]
    r["reports"] = len(reports)
    r["detail"] += f"; {len(reports)} sanitizer reports"
    return r


def part_poison(a):
    return lit_diff_edge(a, "poison")


def part_transcode(a):
    return lit_diff_edge(a, "transcode")


def part_shuffle(a):
    return lit_diff_edge(a, "shuffle")


def lit_diff_edge(a, name):
    """lit, diff and edge with the linker of build/<name> (preset <name>)."""
    d = a.opt_dirs[name]
    if not os.path.exists(d + "/CMakeCache.txt"):
        return {"status": "fail", "detail": f"{d} is not configured: run"
                f" `cmake --preset {name}` in the checkout"}
    code, out, _ = run(["cmake", "--build", d, "-j", str(a.jobs), "--target", "auld"])
    if code:
        return {"status": "fail", "detail": "cmake --build failed",
                "lines": out.decode(errors="replace").splitlines()[-40:]}
    saved = a.linker, a.test_ld, a.out
    a.linker, a.out = d + "/auld", a.out + "/" + name
    a.test_ld = f"{a.scratch}/{name}-ld/ld.lld"
    os.makedirs(os.path.dirname(a.test_ld), exist_ok=True)
    os.symlink(a.linker, a.test_ld)
    try:
        rs = {"lit": part_lit(a), "diff": part_diff(a), "edge": part_edge(a, scratch=f"/{name}-edge"),
              "aarch64be": part_edge(a, scratch=f"/{name}-be", extra=["--be"])}
    finally:
        a.linker, a.test_ld, a.out = saved
    r = {"status": "fail" if any(x["status"] == "fail" for x in rs.values()) else "pass",
         "detail": "; ".join(f"{k}: {x['detail']}" for k, x in rs.items()),
         "lines": [ln for x in rs.values() if x["status"] == "fail" for ln in x.get("lines", [])]}
    for x in rs.values():  # sets, for update_baseline only
        x.pop("now", None), x.pop("ran", None)
    r["parts"] = rs
    return r


# ---- baseline ----

def update_baseline(a, parts):
    """Grows the lit pass list and must-match.txt; returns messages, or raises."""
    skipped = [p for p in PARTS if parts.get(p, {}).get("status") != "pass"]
    if skipped or a.links:
        raise Infra("--update-baseline needs the whole gate to pass (not run or failed: "
                    + (", ".join(skipped) or "--links given") + ")")
    lit = parts["lit"]
    msgs = []
    old = read_list(a.baseline) if os.path.exists(a.baseline) else set()
    if old - lit["now"]:
        raise Infra(f"the new pass list is not a superset of {a.baseline}: "
                    f"{len(old - lit['now'])} of its tests did not pass or did not run, e.g. "
                    + ", ".join(sorted(old - lit["now"])[:5]))
    if lit["now"] != old:
        os.makedirs(os.path.dirname(a.baseline), exist_ok=True)
        with open(a.baseline, "w") as f:
            f.writelines(t + "\n" for t in sorted(lit["now"]))
        msgs.append(f"{short(a.baseline)}: {len(old)} -> {len(lit['now'])} tests")
    new = sorted(x["name"] for p in ("bench", "variants") for x in parts[p]["links"]
                 if x["status"] == "identical" and x["name"] not in a.must_match)
    if new:
        with open(a.must_match_file, "a") as f:
            f.writelines(n + "\n" for n in new)
        msgs.append(f"{short(a.must_match_file)}: added {', '.join(new)}")
    return msgs or ["baseline and must-match.txt are up to date"]


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build-dir", help="CMake build directory (default: build/release in"
                    " this checkout, unless --linker is given: then build and unit are skipped)")
    ap.add_argument("--linker", help="linker under test (default: BUILD_DIR/auld)")
    ap.add_argument("--only", help="comma-separated parts to run: " + ",".join(PARTS + OPTIONAL))
    ap.add_argument("--skip", help="comma-separated parts to leave out")
    ap.add_argument("--links", metavar="REGEX",
                    help="bench and variants: only the links whose name matches")
    ap.add_argument("--baseline", default=ROOT + "/tools/lit/baseline/pass.txt",
                    help="lit pass list (default: tools/lit/baseline/pass.txt)")
    ap.add_argument("--must-match", dest="must_match_file", default=MUST_MATCH,
                    help="list of links that must be identical (default:"
                    " tools/check/must-match.txt; another file is for selftest.py)")
    ap.add_argument("--update-baseline", action="store_true",
                    help="after a pass of the whole gate: write the pass list (only if it is a"
                    " superset of the old one) and add the identical links to must-match.txt")
    ap.add_argument("--edge-threads", default="1,8", metavar="LIST",
                    help="edge: the linker's --threads values (default 1,8; selftest.py passes 1"
                    " for the oracle, whose order of diagnostics varies at 8)")
    ap.add_argument("--edge-skip", default="", metavar="LIST",
                    help="edge: test files to leave out (selftest.py: those whose oracle runs"
                    " at another --threads than the oracle as the linker does)")
    ap.add_argument("-j", "--jobs", type=int, default=8,
                    help="lit, ctest and edge workers (default 8)")
    ap.add_argument("--name", help="report directory /tmp/t/auld-check-NAME"
                    " (default: the checkout's directory name)")
    ap.add_argument("--keep", action="store_true",
                    help="keep both outputs of failed bench and variant links")
    ap.add_argument("--manifest", metavar="FILE",
                    help="bench and variants: write the linker's exit status and output sha256"
                    " of each link, to compare hosts")
    ap.add_argument("-v", "--verbose", action="store_true", help="list every bench and variant link")
    a = ap.parse_args()
    manifest_file, a.manifest = a.manifest, [] if a.manifest else None

    asan_dir = os.path.dirname(os.path.abspath(a.build_dir or ROOT + "/build/release")) + "/asan"
    opt_dirs = {p: os.path.dirname(asan_dir) + "/" + p for p in OPTIONAL}
    selected = list(PARTS + OPTIONAL)
    for part, d in opt_dirs.items():
        if a.linker or not os.path.exists(d + "/CMakeCache.txt"):
            selected.remove(part)
    for opt, keep in ((a.only, True), (a.skip, False)):
        if opt:
            names = opt.split(",")
            if set(names) - set(PARTS + OPTIONAL):
                ap.error(f"unknown part in {opt!r}; parts: {','.join(PARTS + OPTIONAL)}")
            selected = [p for p in PARTS + OPTIONAL
                        if (p in names if keep else p in selected and p not in names)]
    if a.linker and not a.build_dir:
        selected = [p for p in selected if p not in ("build", "unit")]
    a.build_dir = os.path.abspath(a.build_dir or ROOT + "/build/release")
    a.asan_dir, a.opt_dirs = asan_dir, opt_dirs
    a.linker = os.path.abspath(a.linker or a.build_dir + "/auld")
    if "build" not in selected:
        set_plugin(a)
    a.baseline = os.path.abspath(a.baseline)
    a.name = a.name or os.path.basename(ROOT)
    a.out = "/tmp/t/auld-check-" + a.name
    a.scratch = f"{a.out}/links-{os.getpid()}"
    a.cleanup = [] if a.keep else [a.scratch]
    a.bench, a.variants = all_links()
    a.must_match_file = os.path.abspath(a.must_match_file)
    a.must_match = read_list(a.must_match_file) if os.path.exists(a.must_match_file) else set()
    unknown = a.must_match - {l.name for l in a.bench + a.variants}
    if unknown:
        ap.error(f"{a.must_match_file} names no known link: {', '.join(sorted(unknown))}")
    try:
        pattern = re.compile(a.links or "")
    except re.error as e:
        ap.error(f"--links: {e}")
    a.selected = lambda l: pattern.search(l.name)

    for sig in signal.SIGTERM, signal.SIGHUP:
        signal.signal(sig, lambda signum, frame: sys.exit(128 + signum))
    sys.stdout.reconfigure(line_buffering=True)
    funcs = {"build": part_build, "unit": part_unit, "lit": part_lit, "diff": part_diff,
             "bench": part_bench, "variants": part_variants, "edge": part_edge,
             "x32": lambda a: part_edge(a, scratch="/x32", extra=["--x32"]),
             "aarch64be": lambda a: part_edge(a, scratch="/aarch64be", extra=["--be"]),
             "asan": part_asan, "poison": part_poison, "transcode": part_transcode,
             "shuffle": part_shuffle}
    parts, status, waited = {}, 0, 0
    start = time.time()
    try:
        waited = gate_slot()
        start = time.time()
        os.makedirs(a.scratch, exist_ok=True)
        # The linkers print argv[0]'s name in diagnostics: run ours as ld.lld too.
        a.test_ld = a.scratch + "/ld.lld"
        os.symlink(a.linker, a.test_ld)
        print(f"gate: linker {a.linker}, report {a.out}")
        for p in PARTS + OPTIONAL:
            if p not in selected:
                if p in PARTS:
                    parts[p] = {"status": "skip", "detail": ""}
                continue
            t0 = time.time()
            if p != "build" and not os.access(a.linker, os.X_OK):
                r = {"status": "fail", "detail": f"{a.linker} is not an executable"}
            elif p != "build" and \
                    parts.get("build", {}).get("status") == "fail":
                r = {"status": "skip", "detail": "the build failed"}
                status = 1
            else:
                r = funcs[p](a)
            r["seconds"] = round(time.time() - t0, 1)
            parts[p] = r
            print(f"{p:9} {r['status'].upper():5} {r['seconds']:6.1f}s  {r['detail']}")
            for ln in r.get("lines", []):
                print("    " + ln)
            if a.verbose and "links" in r and isinstance(r["links"], list):
                for x in r["links"]:
                    print(f"    {x['status']:9} {x['name']}  [{', '.join(x['modes'])}]")
            status |= r["status"] == "fail"
        msgs = update_baseline(a, parts) if a.update_baseline and not status else []
        if a.update_baseline and status:
            msgs = ["--update-baseline: nothing written, the gate failed"]
        for m in msgs:
            print(m)
    except Infra as e:
        print(f"check.py: {e}", file=sys.stderr)
        status = 2
    except KeyboardInterrupt:
        status = 130
    finally:
        for p in list(children):
            kill(p)
        for d in a.cleanup:
            shutil.rmtree(d, ignore_errors=True)
    total = round(time.time() - start, 1)
    for r in parts.values():  # sets, for update_baseline only
        r.pop("now", None), r.pop("ran", None)
    summary = {"ok": status == 0, "exit_status": status, "linker": a.linker, "seconds": total,
               "waited_for_slot": round(waited, 1), "partial": [p for p in selected if p in PARTS] != list(PARTS) or bool(a.links),
               "parts": parts}
    os.makedirs(a.out, exist_ok=True)
    with open(a.out + "/SUMMARY.json", "w") as f:
        json.dump(summary, f, indent=1)
    if manifest_file:
        with open(manifest_file, "w") as f:
            f.writelines(sorted(a.manifest))
    not_run = [p for p in PARTS if parts.get(p, {}).get("status", "skip") == "skip"]
    verdict = ("PASS" if status == 0 else "FAIL" if status == 1 else "ERROR")
    print(f"gate: {verdict} in {total:.1f}s"
          + (f" (not run: {', '.join(not_run)})" if not_run else "")
          + (f" (links matching {a.links!r} only)" if a.links else "")
          + f"; {a.out}/SUMMARY.json")
    sys.exit(status)


if __name__ == "__main__":
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
    import heavy  # one heavy job at a time, inside a memory-capped scope
    heavy.enter()
    main()
