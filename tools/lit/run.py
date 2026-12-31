#!/usr/bin/env python3
"""Run lld/test/ELF with a chosen linker installed as ld.lld.

Everything is written under the per-run directory /tmp/t/auld-lit-<name>
(tmpfs): tools/ (ld.lld -> the linker; the other lld names and any tool the
llvm tools dir lacks -> the oracle's), obj/ (lit's exec root, one private
directory per test: obj/test/<test>.dir, kept without its files over 32 MiB
if the test failed or had a diff-mode mismatch) and, in diff mode, difflink/
(mismatch records). Nothing is written into the oracle's build tree or the
llvm source tree.

A run needs tmpfs space while it runs: with -j 8 about 1 GiB in plain mode and
2.5 GiB in diff mode, more with more workers (the aarch64 thunk tests write
files of 100-400 MiB, and diff mode holds up to three copies). /tmp has a
per-user quota; once it is used up linkers die of SIGBUS and tests fail at
random. run.py warns when it sees that; rerun with a smaller -j or free space.

Result lists (<out>/pass.txt, fail.txt, unsupported.txt, xfail.txt) hold test
names relative to lld/test, sorted, one per line. fail.txt holds FAIL, XPASS,
UNRESOLVED and TIMEOUT. <out>/results.json is lit's own report (it has the
output of every failed test), <out>/lit.log is lit's stdout and stderr,
<out>/info.txt says what was run.

--baseline FILE compares with a pass list: a regression is a test of FILE that
ran now and did not pass (exit status 1); tests that were not selected do not
count. Exit status 2: a path selected no test, or lit wrote no results.
tools/lit/reference/ holds the oracle's own lists (the ceiling) and
nongoal.txt (tools/lit/nongoal.py), which the "goal tests" line is based on.

--mode diff installs tools/difflink/difflink.py as ld.lld: every link runs the
oracle and then the linker, and each mismatch becomes a line of <out>/diff.txt
(test, cwd, command, what differed). lit still judges the linker alone. Tests
that the oracle fails (reference/fail.txt: LTO for AArch64, RISC-V, ARM and
PowerPC, which the oracle's host-only LLVM cannot compile) are not compared. Non-goal tests
are compared; the summary counts their mismatches separately, since a link of
another machine always mismatches.

Examples:
  run.py --linker build/release/auld --baseline tools/lit/reference/pass.txt
  run.py --linker build/release/auld ELF/basic.s ELF/linkerscript
  run.py --linker build/release/auld --mode diff --filter 'ELF/x86-64-'
Regenerate the reference after the oracle, the tests or the tools change:
  run.py --linker /tmp/out/custom1/bin/ld.lld --name ref &&
    cp /tmp/t/auld-lit-ref/{pass,fail,unsupported,xfail,info}.txt tools/lit/reference/

A run name is reused (and its directory wiped) by the next run with the same
linker path and mode; pass --name to run the same linker twice at once.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
ORACLE = os.environ.get("AULD_ORACLE", "/tmp/out/custom1/bin/ld.lld")
ORACLE_SITE_CFG = os.path.dirname(os.path.dirname(ORACLE)) + "/tools/lld/test/lit.site.cfg.py"
LLVM_SRC = os.environ.get("AULD_LLVM_SRC", "/data/llvm")
LIT = LLVM_SRC + "/llvm/utils/lit/lit.py"
TEST_ROOT = LLVM_SRC + "/lld/test"
AARCH64_TOOLS = os.environ.get("AULD_LLVM_TOOLS", "/data/code/auld/build-llvm-tools/bin")  # untracked: not in worktrees
DIFFLINK = os.path.normpath(HERE + "/../difflink/difflink.py")
NONGOAL = HERE + "/reference/nongoal.txt"
ORACLE_FAILS = HERE + "/reference/fail.txt"
FAIL_CODES = {"FAIL", "XPASS", "UNRESOLVED", "TIMEOUT"}
PASS_CODES = {"PASS", "FLAKYPASS"}
NOSPACE = re.compile(r"exit status: -7\b|No space left on device|Disk quota exceeded")


def site_config(args, work, tools):
    """The oracle build's site config with every path made absolute, the three
    per-run directories substituted, and our test format appended."""
    base = os.path.dirname(ORACLE_SITE_CFG)
    text = open(ORACLE_SITE_CFG).read()
    real = lambda rel: os.path.realpath(os.path.join(base, rel))
    # The oracle's source tree, which AULD_LLVM_SRC replaces.
    src = os.path.dirname(real(re.search(r'llvm_src_root = path\(r"([^"]*)"\)', text)[1]))
    text = re.sub(
        r'path\(r"([^"]*)"\)',
        lambda m: repr(re.sub("^" + re.escape(src) + "(?=/|$)", LLVM_SRC, real(m[1]))
                       if m[1] else ""),
        text,
    )
    for key, value in (
        ("llvm_tools_dir", args.llvm_tools_dir),
        ("lld_tools_dir", tools),
        ("lld_obj_root", work + "/obj"),
    ):
        text, n = re.subn(
            rf"^config\.{key} = .*$", f"config.{key} = {value!r}", text, flags=re.M
        )
        assert n == 1, key
    text += f"\nimport sys\nsys.path.insert(0, {HERE!r})\nimport litformat\n"
    skip = ORACLE_FAILS if os.path.exists(ORACLE_FAILS) else None
    log = work + "/difflink" if args.mode == "diff" else None
    text += f"config.test_format = litformat.PrivateDirShTest({log!r}, {skip!r}, {args.keep})\n"
    if "LLD_LTO_PLUGIN" in os.environ:  # lit passes no other environment through
        text += f"config.environment['LLD_LTO_PLUGIN'] = {os.environ['LLD_LTO_PLUGIN']!r}\n"
    if args.mode == "diff":
        for key, value in (
            ("DIFFLINK_ORACLE", ORACLE),
            ("DIFFLINK_TEST", args.linker),
            ("DIFFLINK_LOG", work + "/difflink"),
        ):
            text += f"config.environment[{key!r}] = {value!r}\n"
    return text


def install_tools(args, tools):
    os.makedirs(tools)
    os.symlink(DIFFLINK if args.mode == "diff" else args.linker, tools + "/ld.lld")
    oracle_bin = os.path.dirname(ORACLE)
    have = set(os.listdir(args.llvm_tools_dir)) | {"ld.lld"}
    for tool in sorted(set(os.listdir(oracle_bin)) - have):
        os.symlink(oracle_bin + "/" + tool, tools + "/" + tool)


def read_list(path):
    with open(path) as f:
        return {ln.strip() for ln in f if ln.strip() and not ln.startswith("#")}


def main():
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--linker", required=True, help="linker under test")
    p.add_argument("--name", help="run name (default: derived from linker path and mode)")
    p.add_argument("--mode", choices=("plain", "diff"), default="plain",
                   help="diff: install tools/difflink as ld.lld; it runs the oracle and"
                   " the linker on every link and logs mismatches to <out>/diff.txt")
    p.add_argument("--llvm-tools-dir", default=None,
                   help=f"llvm-mc, FileCheck, ... (default: {AARCH64_TOOLS} if it exists,"
                   f" else {os.path.dirname(ORACLE)}, which is x86 only)")
    p.add_argument("--filter", help="only run tests whose path matches REGEX")
    p.add_argument("-j", type=int, default=8, help="lit workers (default 8)")
    p.add_argument("--timeout", type=int, default=120, help="per-test timeout in seconds")
    p.add_argument("--keep", action="store_true",
                   help="keep the whole directory of every test, not only the small"
                   " files of failed or mismatching ones (can take 2 GB of tmpfs)")
    p.add_argument("--baseline", help="pass list to compare with; regressions exit 1")
    p.add_argument("--out", help="directory for result lists (default: the run directory)")
    p.add_argument("tests", nargs="*", help="paths relative to lld/test (default: ELF)")
    args = p.parse_args()

    args.linker = os.path.abspath(args.linker)
    if not os.access(args.linker, os.X_OK):
        sys.exit(f"run.py: {args.linker}: not executable")
    if args.llvm_tools_dir is None:
        ok = os.path.exists(AARCH64_TOOLS + "/llvm-mc")
        args.llvm_tools_dir = AARCH64_TOOLS if ok else os.path.dirname(ORACLE)
    args.llvm_tools_dir = os.path.abspath(args.llvm_tools_dir)
    name = args.name or "%s-%s-%s" % (
        os.path.basename(args.linker),
        hashlib.sha1(args.linker.encode()).hexdigest()[:6],
        args.mode,
    )
    work = "/tmp/t/auld-lit-" + name
    out = os.path.abspath(args.out) if args.out else work
    for sub in ("tools", "obj", "difflink"):
        shutil.rmtree(work + "/" + sub, ignore_errors=True)
    exec_root = work + "/obj/test"
    os.makedirs(exec_root)
    os.makedirs(work + "/difflink")
    os.makedirs(out, exist_ok=True)
    for f in ("results.json", "pass.txt", "fail.txt", "unsupported.txt", "xfail.txt",
              "info.txt", "diff.txt"):  # a run that dies must not report the last one
        if os.path.exists(f"{out}/{f}"):
            os.unlink(f"{out}/{f}")
    install_tools(args, work + "/tools")
    with open(exec_root + "/lit.site.cfg.py", "w") as f:
        f.write(site_config(args, work, work + "/tools"))

    # lit maps a path under the exec root to the test of the same relative path.
    tests = []
    for t in args.tests or ["ELF"]:
        t = os.path.abspath(t) if os.path.exists(t) else t
        tests.append(os.path.join(exec_root, os.path.relpath(t, TEST_ROOT) if os.path.isabs(t) else t))
    # -B: no __pycache__ in the llvm source tree when lit's is stale.
    cmd = [sys.executable, "-B", LIT, "-s", "-o", out + "/results.json",
           "--timeout", str(args.timeout)]
    if args.j:
        cmd += ["-j", str(args.j)]
    if args.filter:
        cmd += ["--filter", args.filter]
    start = time.time()
    with open(out + "/lit.log", "w") as log:
        subprocess.run(cmd + tests, stdout=log, stderr=subprocess.STDOUT)
    elapsed = time.time() - start
    status = 0
    for ln in open(out + "/lit.log"):
        if "contained no tests" in ln:  # a misspelt path must not read as success
            print("run.py: " + ln.split("warning: ")[-1].strip())
            status = 2
    try:
        results = json.load(open(out + "/results.json"))["tests"]
    except (OSError, ValueError):
        print(f"run.py: lit produced no results; see {out}/lit.log")
        sys.exit(2)

    lists = {"pass": [], "fail": [], "unsupported": [], "xfail": []}
    for t in results:
        test, code = t["name"].split(" :: ", 1)[1], t["code"]
        kind = ("pass" if code in PASS_CODES else "fail" if code in FAIL_CODES
                else "xfail" if code == "XFAIL" else "unsupported")
        lists[kind].append(test)
    for kind, names in lists.items():
        names.sort()
        with open(f"{out}/{kind}.txt", "w") as f:
            f.writelines(n + "\n" for n in names)
    with open(out + "/info.txt", "w") as f:
        f.write(f"linker: {args.linker}\nmode: {args.mode}\n"
                f"llvm_tools_dir: {args.llvm_tools_dir}\n"
                f"selection: {' '.join(args.tests) or 'ELF'}"
                f"{' --filter ' + args.filter if args.filter else ''}\n"
                + "".join(f"{k}: {len(v)}\n" for k, v in lists.items()))
    print(f"{args.linker} ({args.mode}, tools {args.llvm_tools_dir}): "
          + ", ".join(f"{k} {len(v)}" for k, v in lists.items())
          + f"; {elapsed:.1f}s; lists in {out}")
    nospace = sum(bool(NOSPACE.search(t.get("output", ""))) for t in results)
    nongoal = set()
    if os.path.exists(NONGOAL):
        nongoal = {ln.split("\t")[0] for ln in read_list(NONGOAL)}
        ran = [n for v in lists.values() for n in v if n not in nongoal]
        print(f"goal tests: pass {len(set(lists['pass']) - nongoal)} of {len(ran)} run")

    if args.mode == "diff":
        recs = []
        logdir = work + "/difflink"
        for d in os.listdir(logdir):
            try:
                recs.append(open(f"{logdir}/{d}/record").read())
            except OSError:
                pass
        recs.sort()
        with open(out + "/diff.txt", "w") as f:
            f.writelines(recs)
        names = [r.split("\t")[0] for r in recs]
        nospace += sum("\texit status -7 vs " in r for r in recs)  # the oracle got SIGBUS
        print(f"diff: {len(recs)} mismatching links in {len(set(names))} tests"
              f" ({sum(n in nongoal for n in names)} links in non-goal tests); {out}/diff.txt"
              f" (oracle side of each mismatch under {logdir})")

    if nospace:
        print(f"warning: SIGBUS or no space in {nospace} tests or oracle links: if /tmp is full"
              " or over quota (df; du -sh /tmp/t/*), the failures and mismatches of this run"
              " are not reliable; rerun with a smaller -j")
    if args.baseline:
        base = read_list(args.baseline)
        try:  # a list made with other test tools supports other tests
            info = open(os.path.dirname(os.path.abspath(args.baseline)) + "/info.txt").read()
            if f"llvm_tools_dir: {args.llvm_tools_dir}\n" not in info:
                print("warning: the baseline was made with another --llvm-tools-dir")
        except OSError:
            pass
        now = set(lists["pass"])
        ran = {n for v in lists.values() for n in v}
        if sys.platform != "linux":  # REQUIRES: system-linux is no regression there
            ran -= set(lists["unsupported"])
        regressions = sorted((base & ran) - now)
        progressions = sorted(now - base)
        for n in regressions:
            print("REGRESSION " + n)
        for n in progressions:
            print("PROGRESSION " + n)
        print(f"baseline {args.baseline}: {len(regressions)} regressions,"
              f" {len(progressions)} progressions")
        status = 1 if regressions else status
    sys.exit(status)


if __name__ == "__main__":
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
    import heavy  # beside builds and tests, inside a memory-capped scope
    heavy.enter(shared=True)
    main()
