#!/usr/bin/env python3
"""Work queue from a lit run: the failing goal tests, clustered by cause.

  tools/check/worklist.py DIR [--all] [-v] [--cluster REGEX]

DIR is a result directory of tools/lit/run.py (/tmp/t/auld-lit-<name>, or its
--out) or of the gate (/tmp/t/auld-check-<name>/lit or .../diff): it holds
fail.txt and results.json, and after a diff-mode gate links.tsv.

Each failing test goes into one cluster, named after the first of
  1. not supported yet: FEATURE   the first "FEATURE is not supported yet"
     error in the test's output, or (links.tsv) of its first refused link:
     the hand-off lines of checkUnsupported() are the work queue;
  2. link differs: WHAT           (links.tsv) its first link that the linker
     did not refuse but that differs from the oracle's;
  3. TOOL fails: ...              the tool of the first failing RUN line,
     with the linker's first error if that tool is ld.lld.
Clusters are printed largest first, each test as PATH:LINE of that RUN line.
Tests of tools/lit/reference/nongoal.txt (other targets, LTO, ...) are left
out unless --all is given.
"""
import argparse
import collections
import json
import os
import re
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
from check import NONGOAL, read_list, unsupported_feature  # noqa: E402

RUN_LINE = re.compile(r"^# RUN: at line (\d+)$", re.M)
EXECUTED = re.compile(r"^# executed command: (.*)$", re.M)


def failing_run_line(output):
    """(line number, cluster name) of the RUN line lit stopped at."""
    lines = RUN_LINE.findall(output)
    cmds = EXECUTED.findall(output)
    if not lines or not cmds:
        return "?", "no RUN line ran: " + (output.strip().splitlines() or ["no output"])[-1][:80]
    words = [w for w in cmds[-1].split() if "=" not in w.split("/")[0]]
    while words and words[0] in ("not", "env", "!", "--crash"):
        words.pop(0)
    tool = os.path.basename(words[0]) if words else "?"
    name = f"{tool} fails"
    if tool == "ld.lld":
        m = re.search(r"^# \| (?:ld\.lld|auld): (error: .*)$", output, re.M)
        if m:  # paths and numbers differ per test: keep the wording
            name += ": " + re.sub(r"\d+", "N", re.sub(r"\S*/\S*", "PATH", m[1]))[:90]
    return lines[-1], name


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dir", metavar="DIR")
    ap.add_argument("--all", action="store_true", help="include the non-goal tests")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="list every test of a cluster (default: the first 8)")
    ap.add_argument("--cluster", metavar="REGEX", help="only the clusters whose name matches")
    a = ap.parse_args()
    try:
        fails = read_list(a.dir + "/fail.txt")
        with open(a.dir + "/results.json") as f:
            output = {t["name"].split(" :: ", 1)[1]: t.get("output", "")
                      for t in json.load(f)["tests"]}
    except (OSError, ValueError) as e:
        sys.exit(f"worklist.py: {a.dir} is not a lit result directory: {e}")
    nongoal = set()
    if not a.all and os.path.exists(NONGOAL):
        nongoal = {ln.split("\t")[0] for ln in read_list(NONGOAL)}
    first_link = {}  # test -> its first refused link, else its first mismatching one
    if os.path.exists(a.dir + "/links.tsv"):
        with open(a.dir + "/links.tsv", errors="surrogateescape") as f:
            for ln in f:
                kind, test, what = ln.rstrip("\n").split("\t")[:3]
                if test not in first_link or (kind, first_link[test][0]) == ("refused", "mismatch"):
                    first_link[test] = kind, what

    clusters = collections.defaultdict(list)
    for test in sorted(fails - nongoal):
        out = output.get(test, "")
        line, name = failing_run_line(out)
        feature = unsupported_feature(out)
        kind, what = first_link.get(test, (None, None))
        if not feature and kind == "refused":
            feature = what
        if feature:
            name = f"not supported yet: {feature}"
        elif kind == "mismatch":
            what = re.sub(r"file [^:;]*: ", "file ", re.sub(r" at offset \S+ \(.*?\)", "", what))
            name = f"link differs: {what}"
        clusters[name].append(f"{test}:{line}")
    if a.cluster:
        clusters = {k: v for k, v in clusters.items() if re.search(a.cluster, k)}
    total = sum(map(len, clusters.values()))
    print(f"{total} failing {'tests' if a.all else 'goal tests'} in {len(clusters)} clusters"
          f" ({a.dir})")
    for name, tests in sorted(clusters.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        print(f"\n{len(tests):5}  {name}")
        shown = tests if a.verbose else tests[:8]
        for t in shown:
            print(f"         {t}")
        if len(tests) > len(shown):
            print(f"         ... {len(tests) - len(shown)} more (-v)")


if __name__ == "__main__":
    main()
