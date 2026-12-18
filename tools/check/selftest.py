#!/usr/bin/env python3
"""Validates tools/check itself; run it after changing anything there.

  tools/check/selftest.py [merge] [gate] [ab]     (default: all, about 6 min)

merge  merge.sh in scratch clones under /tmp/t (never the real main), with a
       dummy gate: two concurrent merges are serialised and both land; a
       conflict, a failing gate, a dirty main, a main that moved and a
       shrunken baseline merge nothing and release the lock; a stale lock is
       taken over; a live or a fresh one is not; SIGTERM to a waiter leaves
       the holder's lock alone.
gate   check.py with the oracle as the linker under test (all green,
       including --update-baseline into scratch files; needs a configured
       build/release in this checkout for the build and unit parts) and with
       the broken linkers of tools/check/fake (each must be flagged where it
       is broken and nowhere else); worklist.py on one of the results. The
       edge part: green with the oracle, every link red with fake/stderr.
ab     ab.py: oracle against oracle is "not slower", fake/slow is "slower" as
       B and "not slower" as A, a linker that fails is exit status 3.
Exit status 1 if a check fails.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
ORACLE = os.environ.get("AULD_ORACLE", "/tmp/out/custom1/bin/ld.lld")
TMP = f"/tmp/t/auld-check-selftest-{os.getpid()}"
failures = []


def check(what, ok, detail=""):
    print(f"  {'ok  ' if ok else 'FAIL'} {what}" + (f": {detail}" if detail and not ok else ""),
          flush=True)
    if not ok:
        failures.append(what)


def sh(cmd, cwd=None, env=None, **kw):
    return subprocess.run(cmd, shell=isinstance(cmd, str), cwd=cwd, text=True,
                          capture_output=True, env={**os.environ, **(env or {})}, **kw)


# ---- merge.sh ----

DUMMY_GATE = '''#!/usr/bin/env python3
import os, subprocess, sys, time
branch = subprocess.check_output(["git", "rev-parse", "--abbrev-ref", "HEAD"], text=True).strip()
def log(what):
    with open(os.environ["SELFTEST_LOG"], "a") as f:
        f.write(f"{what} {branch} {time.time():.3f}\\n")
log("start")
time.sleep(float(os.environ.get("SELFTEST_SLEEP", "0.5")))
log("end")
if os.path.exists("GATE_FAILS"):
    sys.exit(1)
os.makedirs("tools/lit/baseline", exist_ok=True)
with open("tools/lit/baseline/pass.txt", "w" if os.path.exists("BASELINE_SHRINKS") else "a") as f:
    f.write(f"ELF/{branch}.s\\n")
'''


def test_merge():
    print("merge.sh (scratch clones)")
    t = TMP + "/merge"
    m, lock = t + "/m", t + "/m/.git/auld-merge.lock"
    os.makedirs(m + "/tools/check")
    shutil.copy(HERE + "/merge.sh", m + "/tools/check/merge.sh")
    with open(m + "/tools/check/check.py", "w") as f:
        f.write(DUMMY_GATE)
    with open(m + "/shared", "w") as f:
        f.write("base\n")
    git = "git -c user.name=selftest -c user.email=selftest@example.invalid"
    sh(f"git init -q -b main . && git add -A && {git} commit -q -m base", cwd=m)
    env = {"AULD_MAIN_DIR": m, "AULD_MERGE_POLL": "1", "SELFTEST_LOG": t + "/log",
           "GIT_AUTHOR_NAME": "selftest", "GIT_AUTHOR_EMAIL": "selftest@example.invalid",
           "GIT_COMMITTER_NAME": "selftest", "GIT_COMMITTER_EMAIL": "selftest@example.invalid"}

    def branch(name, edit):
        sh(f"git worktree add -q ../{name} -b {name} main", cwd=m)
        r = sh(f"{edit} && git add -A && {git} commit -q -m {name}", cwd=f"{t}/{name}")
        assert r.returncode == 0, r.stderr

    def merge(name, **extra):
        return subprocess.Popen(["tools/check/merge.sh", name], cwd=f"{t}/{name}", text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env={**os.environ, **env, **extra})

    def head():
        return sh("git rev-parse main", cwd=m).stdout.strip()

    def clean():
        return not os.path.exists(lock) and not sh("git status --porcelain", cwd=m).stdout

    def fake_lock(pid, age):
        os.makedirs(lock)
        with open(lock + "/owner", "w") as f:
            f.write(f"branch other\npid {pid}\nstart then\nworktree elsewhere\n")
        os.utime(lock, (time.time() - age,) * 2)

    for b in ("b1", "b2", "b5"):
        branch(b, f"echo {b} > f-{b}")
    branch("b3", "echo theirs > shared")
    branch("b4", "touch GATE_FAILS")
    branch("b8", "touch BASELINE_SHRINKS")

    # Two at once: serialised, both land, the baseline holds both lines.
    ps = [merge(b, SELFTEST_SLEEP="2") for b in ("b1", "b2")]
    outs = [p.communicate()[0] for p in ps]
    log = [ln.split() for ln in open(t + "/log")]
    order = [ln[0] for ln in log]
    check("two concurrent merges both exit 0", [p.returncode for p in ps] == [0, 0], outs)
    check("their gates did not overlap", order == ["start", "end", "start", "end"], order)
    check("one of them waited for the lock", sum("waiting for" in o for o in outs) == 1, outs)
    files = set(os.listdir(m))
    check("main has both branches' files", {"f-b1", "f-b2"} <= files, files)
    base = open(m + "/tools/lit/baseline/pass.txt").read().split()
    check("main's baseline has both lines", sorted(base) == ["ELF/b1.s", "ELF/b2.s"], base)
    check("lock released, main's checkout clean", clean())

    sh(f"echo ours > shared && git add -A && {git} commit -q -m ours", cwd=m)
    for name, why, text in (("b3", "a conflict with main", "stopped (conflict?)"),
                            ("b4", "a failing gate", "the gate failed"),
                            ("b8", "a baseline that lost lines", "only grows")):
        before = head()
        p = merge(name)
        out = p.communicate()[0]
        check(f"{why}: exit 1, says why, main unchanged, lock released",
              p.returncode == 1 and text in out and head() == before and not os.path.exists(lock),
              out)

    dead = subprocess.Popen(["true"])
    dead.wait()
    live = subprocess.Popen(["sleep", "300"])
    try:
        for pid, age, what in ((live.pid, 3600, "an old lock whose owner is alive"),
                               (dead.pid, 5, "a fresh lock whose owner is gone")):
            fake_lock(pid, age)
            p = merge("b5", AULD_MERGE_WAIT="3")
            out = p.communicate()[0]
            check(f"{what} is not taken over (exit 75, lock intact)",
                  p.returncode == 75 and f"pid {pid}\n" in open(lock + "/owner").read(), out)
            shutil.rmtree(lock)
        fake_lock(live.pid, 3600)
        p = merge("b5")
        time.sleep(1.5)
        p.send_signal(signal.SIGTERM)
        out = p.communicate()[0]
        check("SIGTERM to a waiter: exit 143, the holder's lock intact",
              p.returncode == 143 and os.path.exists(lock + "/owner"), (p.returncode, out))
        shutil.rmtree(lock)
    finally:
        live.kill()
    fake_lock(dead.pid, 3600)
    before = head()
    p = merge("b5")
    out = p.communicate()[0]
    check("a stale lock (old, owner gone) is taken over and the merge lands",
          p.returncode == 0 and "taking over a stale lock" in out and head() != before and clean(),
          out)

    branch("b6", "echo b6 > f-b6")
    sh("echo dirty >> shared", cwd=m)
    before = head()
    p = merge("b6")
    out = p.communicate()[0]
    check("uncommitted change in main's checkout: nothing merged",
          p.returncode == 1 and "uncommitted changes" in out and head() == before, out)
    sh("git checkout -q shared", cwd=m)
    p = merge("b6", SELFTEST_SLEEP="3")
    time.sleep(1.5)
    sh(f"echo moved > f-moved && git add -A && {git} commit -q -m moved", cwd=m)
    out = p.communicate()[0]
    check("main moved while the gate ran: nothing merged, lock released",
          p.returncode == 1 and "cannot be fast-forwarded" in out and not os.path.exists(lock), out)
    p = merge("b6")
    out = p.communicate()[0]
    check("rerun after main moved lands", p.returncode == 0 and clean(), out)
    r = sh(["tools/check/merge.sh", "b1"], cwd=t + "/b2", env=env)
    check("wrong branch name is refused", r.returncode == 1 and "not on b1" in r.stderr, r.stderr)
    r = sh(["tools/check/merge.sh", "main"], cwd=m, env=env)
    check("main's own checkout is refused", r.returncode == 1, r.stderr)


# ---- check.py ----

def gate(name, linker, *args):
    """Runs check.py; (exit status, SUMMARY.json parts, output)."""
    r = sh([HERE + "/check.py", "--linker", linker, "--name", f"selftest-{os.getpid()}-{name}",
            "--must-match", TMP + "/must-match.txt"] + list(args))
    report = f"/tmp/t/auld-check-selftest-{os.getpid()}-{name}"
    try:
        with open(report + "/SUMMARY.json") as f:
            parts = json.load(f)["parts"]
    except OSError:
        parts = {}
    return r.returncode, parts, r.stdout + r.stderr, report


def statuses(parts):
    return {k: v["status"] for k, v in parts.items() if v["status"] != "skip"}


def link_status(parts):
    return {os.path.basename(x["name"]): x["status"]
            for p in ("bench", "variants") for x in parts.get(p, {}).get("links", [])}


def test_gate():
    print("check.py")
    ref = ROOT + "/tools/lit/reference/pass.txt"
    base = TMP + "/pass.txt"
    fake = HERE + "/fake/"
    reports = []

    code, parts, out, rep = gate("oracle", ORACLE, "--build-dir", ROOT + "/build/release",
                                 "--baseline", base, "--update-baseline", "--edge-threads", "1",
                                 # lld's own output differs between --threads=1 and 8 there.
                                 "--edge-skip", "sort-ties-big.test")
    reports.append(rep)
    check("oracle as the linker: every part passes",
          code == 0 and set(statuses(parts).values()) == {"pass"} and len(statuses(parts)) == 9, out)
    e = parts.get("edge", {})
    check("oracle: every edge link identical",
          e.get("links", 0) > 500 and not e.get("failures") and not e.get("refused"), e.get("detail"))
    d = parts.get("diff", {})
    check("oracle: every lit link identical", d.get("links", 0) > 3000 and
          d.get("identical") == d.get("links") and not d.get("refused"), d.get("detail"))
    links = link_status(parts)
    check("oracle: every bench and variant link identical",
          len(links) >= 10 and set(links.values()) == {"identical"}, links)
    check("--update-baseline wrote the reference pass list and every link",
          os.path.exists(base) and open(base).read() == open(ref).read()
          and len(open(TMP + "/must-match.txt").read().split()) == len(links), out)
    slow = {p: v["seconds"] for p, v in parts.items()}
    print(f"       seconds by part: {slow}")

    with open(base, "a") as f:
        f.write("ELF/lto/comdat2.ll\n")  # fails with the oracle too
    code, parts, out, rep = gate("regress", ORACLE, "--only", "lit", "--baseline", base)
    check("a baseline test that fails is a regression: exit 1",
          code == 1 and parts["lit"].get("regressions") == ["ELF/lto/comdat2.ll"], out)
    code, parts, out, rep = gate("regress", ORACLE, "--build-dir", ROOT + "/build/release",
                                 "--baseline", base, "--update-baseline")
    check("--update-baseline writes nothing when the gate fails",
          code == 1 and "ELF/lto/comdat2.ll" in open(base).read(), out)
    shutil.rmtree(TMP + "/must-match.txt", ignore_errors=True)
    if os.path.exists(TMP + "/must-match.txt"):
        os.unlink(TMP + "/must-match.txt")

    code, parts, out, rep = gate("flip", fake + "flip-output", "--baseline", ref)
    d = parts.get("diff", {})
    check("flip-output: lit, diff, bench, variants, edge, x32 and aarch64be all fail",
          code == 1 and statuses(parts) == dict.fromkeys(("lit", "diff", "bench", "variants", "edge",
                                                          "x32", "aarch64be"), "fail")
          and parts["edge"]["failures"] > 300
          and d["mismatching"] > 1000 and d["refused"] == 0
          and set(link_status(parts).values()) == {"FAIL"}, out)

    code, parts, out, rep = gate("stderr", fake + "stderr", "--only", "diff,bench,variants,edge")
    d, e = parts.get("diff", {}), parts.get("edge", {})
    check("stderr: every link of diff, bench, variants and edge fails",
          # lld's own "R_AARCH64_AUTH_IRELATIVE is not supported yet" counts as refused.
          code == 1 and d["identical"] == 0 and d["refused"] <= 2 and d["mismatching"] > 3000
          and set(link_status(parts).values()) == {"FAIL"}
          and e.get("status") == "fail" and e["failures"] == e["links"] > 500, out)

    code, parts, out, rep = gate("no-gc", fake + "no-gc", "--only", "diff,bench,variants")
    reports.append(rep)
    d, links = parts.get("diff", {}), link_status(parts)
    gc = sorted(k for k, v in links.items() if v == "not yet")
    check("no-gc: refusals are 'not yet', nothing fails",
          code == 0 and d["mismatching"] == 0 and d["refused"] > 50
          and list(d["refused_by_feature"]) == ["--gc-sections"]
          and {"gc.rsp", "pie-gc-icf-map.rsp"} <= set(gc)
          and set(links.values()) == {"identical", "not yet"}, out)
    r = sh([HERE + "/worklist.py", rep + "/diff", "--all"])
    check("worklist.py clusters its failing tests under the feature",
          "not supported yet: --gc-sections" in r.stdout, r.stdout[:2000])
    with open(TMP + "/must-match.txt", "w") as f:
        f.write("# selftest\ntools/bench/variants/gc.rsp\n")
    code, parts, out, rep = gate("no-gc", fake + "no-gc", "--only", "variants", "--links", "gc")
    links = link_status(parts)
    check("no-gc: a refused link listed in must-match fails",
          code == 1 and links.get("gc.rsp") == "FAIL"
          and links.get("pie-gc-icf-map.rsp") == "not yet", out)
    code, parts, out, rep = gate("no-gc", fake + "no-gc", "--only", "lit", "--baseline", ref)
    check("no-gc: the lit tests it breaks are regressions",
          code == 1 and len(parts["lit"].get("regressions", [])) > 20, out)
    os.unlink(TMP + "/must-match.txt")

    code, parts, out, rep = gate("stale", fake + "stale-tail", "--only", "bench")
    x = {os.path.basename(l["name"]): l for l in parts["bench"]["links"]}
    check("stale-tail: only replacing a larger file fails",
          code == 1 and x["response.txt"]["status"] == "identical"
          and x["clang-release-static.rsp"]["detail"].startswith("replace --threads=8"), out)
    code, parts, out, rep = gate("threads1", fake + "threads1", "--only", "bench,variants")
    bad = [l for p in ("bench", "variants") for l in parts[p]["links"] if l["status"] == "FAIL"]
    ok = [os.path.basename(l["name"]) for p in ("bench", "variants") for l in parts[p]["links"]
          if l["status"] == "identical"]
    check("threads1: fails at --threads=1 and only there",
          code == 1 and all(l["detail"].startswith("new --threads=1:") for l in bad)
          and "threads3.rsp" in ok and len(bad) > 10, out)
    left = [d for d in os.listdir("/tmp/t") if d.startswith(f"auld-lit-check-selftest-{os.getpid()}")]
    check("no lit work directory or link output is left behind", not left and not any(
        d.startswith("links-") for r in reports for d in os.listdir(r)), left)
    for d in os.listdir("/tmp/t"):
        if d.startswith(f"auld-check-selftest-{os.getpid()}-"):
            shutil.rmtree("/tmp/t/" + d)


# ---- ab.py ----

def test_ab():
    print("ab.py")
    slow = HERE + "/fake/slow"
    for a, b, want, what in ((ORACLE, ORACLE, 0, "oracle against oracle: not slower"),
                             (ORACLE, slow, 1, "fake/slow as B: slower"),
                             (slow, ORACLE, 0, "fake/slow as A: not slower"),
                             (ORACLE, "false", 3, "a linker that fails: exit status 3")):
        r = sh([HERE + "/ab.py", a, b])
        verdict = [ln for ln in r.stdout.splitlines() if ln.startswith("verdict")]
        print(f"       {(verdict or r.stderr.strip().splitlines()[:1] or ['?'])[0]}")
        check(what, r.returncode == want, r.stdout[-1500:] + r.stderr[-500:])


def main():
    if set(sys.argv[1:]) - {"merge", "gate", "ab"}:
        sys.exit(__doc__)
    os.makedirs(TMP)
    try:
        for name, fn in (("merge", test_merge), ("gate", test_gate), ("ab", test_ab)):
            if name in sys.argv[1:] or not sys.argv[1:]:
                fn()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"selftest: {'FAIL: ' + '; '.join(failures) if failures else 'PASS'}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
    import heavy  # one heavy job at a time, inside a memory-capped scope
    heavy.enter()
    main()
