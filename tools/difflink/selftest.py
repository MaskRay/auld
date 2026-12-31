#!/usr/bin/env python3
"""Validate difflink over lld/test/ELF (about a minute): oracle against oracle
must log no mismatch, each broken linker of tools/difflink/fake must be flagged
on exactly the links it broke, and lit's pass list in diff mode must equal the
plain run's for all of them. The crash-* linkers run ELF/crash-report.test
alone: a crash report with another signal, other text before the stack frames
or a line after them that is no frame must be flagged, other frames must not.
Run it after changing difflink.py or tools/lit.
Arguments are passed on to run.py (-j 6 when /tmp is short of space).
Exit status 1 if a check fails."""
import collections
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
RUN = os.path.normpath(HERE + "/../lit/run.py")
ORACLE = os.environ.get("AULD_ORACLE", "/tmp/out/custom1/bin/ld.lld")
# flip-output and stderr cannot be seen where file content or streams are not
# compared (difflink.py). crash-frames changes what difflink tolerates.
CRASH = "ELF/crash-report.test"
UNSEEN = {"flip-output": collections.Counter({"ELF/gnu-ifunc-plt.s": 1,
                                              "ELF/lto/lto-partitions-cache.ll": 1}),
          "stderr": collections.Counter({"ELF/lto/timepasses.ll": 1}),
          "crash-frames": collections.Counter({CRASH: 1})}
# DTLTO names its files after the linker's pid, which difflink knows; a fake
# linker's oracle runs as a child with a pid of its own.
PIDS = collections.Counter({"ELF/dtlto/archive-thin.test": 2, "ELF/dtlto/files.test": 4,
                            "ELF/dtlto/options.test": 1, "ELF/dtlto/partitions.test": 1})


def run(linker, name, tests=()):
    """Plain and diff run; (links broken, mismatches) per test, same pass lists."""
    lists = []
    for mode in ("plain", "diff"):
        work = f"/tmp/t/auld-lit-selftest-{name}-{mode}"
        subprocess.run([sys.executable, RUN, "--linker", linker, "--mode", mode,
                        "--name", f"selftest-{name}-{mode}"] + sys.argv[1:] + list(tests),
                       stdout=subprocess.DEVNULL)
        with open(work + "/pass.txt") as f:
            lists.append(f.read())
        if mode == "diff":
            with open(work + "/diff.txt") as f:
                records = collections.Counter(ln.split("\t")[0] for ln in f)
            broken = collections.Counter()
            mdir = work + "/difflink/.mutations"
            for f in os.listdir(mdir) if os.path.isdir(mdir) else []:
                with open(f"{mdir}/{f}") as fh:
                    broken[fh.read().split("\t")[0]] += 1
        shutil.rmtree(work)  # before the next run: failed tests keep 1-2 GB
    return broken, records, lists[0] == lists[1]


def main():
    _, records, same = run(ORACLE, "oracle")
    print(f"oracle vs oracle: {sum(records.values())} mismatching links (want 0);"
          f" pass list {'same as' if same else 'DIFFERS from'} plain")
    ok = not records and same
    for mode in ("flip-output", "stderr", "exit", "drop-map",
                 "crash-signal", "crash-text", "crash-tail", "crash-frames"):
        broken, records, same = run(f"{HERE}/fake/{mode}", mode,
                                    [CRASH] if mode.startswith("crash-") else ())
        missed = broken - records - UNSEEN.get(mode, collections.Counter())
        extra = records - broken - PIDS
        print(f"{mode}: broke {sum(broken.values())} links, {sum(records.values())} flagged,"
              f" {sum(missed.values())} missed, {sum(extra.values())} flagged but not broken;"
              f" pass list {'same as' if same else 'DIFFERS from'} plain")
        for label, c in (("missed", missed), ("not broken", extra)):
            for test, n in sorted(c.items()):
                print(f"  {label}: {test} x{n}")
        ok &= bool(broken) and not missed and not extra and same
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
