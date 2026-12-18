#!/usr/bin/env python3
"""Differential links of lld's lit inputs, assembled with other llvm-mc flags.

  tools/check/mcsweep.py --linker build/release/auld [--mc-flags=-crel]

lit links each input the way its test says; this links every input in every
output kind. Each lld/test/ELF/**/*.s that `llvm-mc -triple=TRIPLE MC_FLAGS`
assembles as one file is linked alone with each of MODES: by the oracle at
--threads=1 and by the linker at --threads=1 and 8. Exit status, diagnostics
and output bytes must be equal; a link the linker refuses with "is not
supported yet" is counted apart. The default flag -crel gives the inputs
SHT_CREL relocation sections.

One process at a time, the whole run inside a memory-capped systemd scope.
Scratch files go to /tmp/t/auld-mcsweep-<pid> and are removed. Exit status 1
if a link disagrees.
"""
import argparse
import collections
import glob
import hashlib
import os
import re
import shutil
import subprocess
import sys

ORACLE = os.environ.get("AULD_ORACLE", "/tmp/out/custom1/bin/ld.lld")
TOOLS = os.environ.get("AULD_LLVM_TOOLS", "/data/code/auld/build-llvm-tools/bin")
TESTS = os.environ.get("AULD_LLVM_SRC", "/data/llvm") + "/lld/test/ELF"
MODES = ["", "-pie", "-shared", "-r", "--emit-relocs", "--gc-sections",
         "-shared --gc-sections --emit-relocs"]


def link(ld, args, cwd, threads):
    """(exit status, diagnostics, sha256 of the output or None)"""
    out = cwd + "/out"
    if os.path.exists(out):
        os.unlink(out)
    try:
        r = subprocess.run(f"exec -a ld.lld {ld} {args} -o out --threads={threads}", shell=True,
                           cwd=cwd, capture_output=True, timeout=30, executable="/bin/bash")
    except subprocess.TimeoutExpired:
        return "timeout", "", None
    digest = None
    if os.path.exists(out):
        digest = hashlib.sha256(open(out, "rb").read()).hexdigest()
    return r.returncode, (r.stdout + r.stderr).decode(errors="replace"), digest


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--linker", required=True)
    ap.add_argument("--mc-flags", default="-crel")
    ap.add_argument("--triple", default="x86_64")
    ap.add_argument("--filter", default="", help="regex on the test path")
    ap.add_argument("-v", "--verbose", action="store_true", help="print the diagnostics of a failing link and each refusal")
    a = ap.parse_args()
    if "AULD_MCSWEEP" not in os.environ:
        os.environ["AULD_MCSWEEP"] = "1"
        os.execvp("systemd-run", ["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=2G",
                                  "-p", "MemorySwapMax=0", sys.executable] + sys.argv)
    linker = os.path.realpath(a.linker)
    d = f"/tmp/t/auld-mcsweep-{os.getpid()}"
    os.makedirs(d)
    inputs = links = fails = 0
    refused = collections.Counter()
    try:
        for src in sorted(glob.glob(TESTS + "/**/*.s", recursive=True)):
            if a.filter and not re.search(a.filter, src):
                continue
            r = subprocess.run(f"{TOOLS}/llvm-mc -filetype=obj -triple={a.triple} {a.mc_flags} {src} -o a.o",
                               shell=True, cwd=d, capture_output=True, timeout=60)
            if r.returncode:
                continue
            inputs += 1
            for mode in MODES:
                links += 1
                ref = link(ORACLE, f"a.o {mode}", d, 1)
                for t in (1, 8):
                    got = link(linker, f"a.o {mode}", d, t)
                    if got == ref:
                        continue
                    if m := re.search(r"error: (.*) is not supported yet", got[1]):
                        refused[m.group(1)] += 1
                        if a.verbose:
                            print(f"refused {os.path.relpath(src, TESTS)}: {mode}: {m.group(1)}", flush=True)
                        break
                    fails += 1
                    what = [w for w, x, y in zip(("exit status", "diagnostics", "output"), ref, got) if x != y]
                    print(f"FAIL {os.path.relpath(src, TESTS)} --threads={t}: {mode}: {', '.join(what)}", flush=True)
                    if a.verbose and "diagnostics" in what:
                        for who, x in (("oracle", ref), ("linker", got)):
                            print(f"  {who}: " + x[1].strip()[:600].replace("\n", "\n          "))
                    break
    finally:
        shutil.rmtree(d, ignore_errors=True)
    for why, n in refused.most_common():
        print(f"  refused {n:5}: {why}")
    print(f"mcsweep: {inputs} inputs, {links} links, {sum(refused.values())} refused, {fails} failures")
    sys.exit(1 if fails else 0)


main()
