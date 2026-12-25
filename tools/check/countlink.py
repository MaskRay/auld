#!/usr/bin/python3 -IS
"""check.py's linker for tools/lit/run.py --mode diff: difflink only records
the links that differ, so this logs every link it is asked to compare (one line
per link in <run dir>/check-links) and execs the linker named in
<run dir>/check-linker with the argv[0] lit used. Not for use by hand."""
import os
import sys

run_dir = os.path.dirname(os.environ["DIFFLINK_LOG"])
if "DIFFLINK_SKIP" not in os.environ:  # LTO tests are not compared
    fd = os.open(run_dir + "/check-links", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    os.write(fd, (os.environ.get("DIFFLINK_NAME", "?") + "\n").encode())
    os.close(fd)
with open(run_dir + "/check-linker") as f:
    linker = f.read()
# A script cannot see its own argv[0]; lit always runs <run dir>/tools/ld.lld.
os.execv(linker, [run_dir + "/tools/ld.lld"] + sys.argv[1:])
