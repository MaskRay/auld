#!/usr/bin/python3 -IS
"""Deliberately broken linkers that prove tools/check goes red (selftest.sh).

Invoked through one of the symlinks next to this file; each runs the oracle
and then breaks one thing:
  flip-output  flips one byte in the middle of the -o file
  stderr       prints one more warning line
  no-gc        refuses --gc-sections: "--gc-sections is not supported yet"
  stale-tail   replacing a larger file keeps the old size and tail bytes
  threads1     flips one byte of the -o file at --threads=1 only
  slow         correct output, about 4% more instructions and 10% more time
"""
import os
import subprocess
import sys

ORACLE = os.environ.get("DIFFLINK_ORACLE") or os.environ.get("AULD_ORACLE", "/tmp/out/custom1/bin/ld.lld")
mode = os.path.basename(sys.argv[0])
if mode == "ld.lld":  # ld.lld -> <mode> -> fake.py
    mode = os.path.basename(os.readlink(sys.argv[0]))
args = sys.argv[1:]
# The name the caller used; a script cannot see its own argv[0] (run.py's layout).
log = os.environ.get("DIFFLINK_LOG")
argv0 = os.path.dirname(log) + "/tools/ld.lld" if log else "ld.lld"

out = "a.out"
for i, a in enumerate(args):
    if a in ("-o", "--output") and i + 1 < len(args):
        out = args[i + 1]
    elif a.startswith("--output="):
        out = a[9:]
    elif a.startswith("-o") and not a.startswith(("-omagic", "-optimize", "-orphan")):
        out = a[2:]


def flip():
    if os.path.isfile(out) and not os.path.islink(out) and os.path.getsize(out):
        with open(out, "r+b") as f:
            f.seek(os.path.getsize(out) // 2)
            byte = f.read(1)
            f.seek(-1, 1)
            f.write(bytes([byte[0] ^ 1]))


options = list(args)
for a in args:
    if a.startswith("@") and os.path.isfile(a[1:]):
        with open(a[1:]) as f:
            options += f.read().split()
if mode == "no-gc" and "--gc-sections" in options:
    sys.stderr.write("ld.lld: error: --gc-sections is not supported yet\n")
    sys.exit(1)
old = None
if mode == "stale-tail" and os.path.isfile(out) and not os.path.islink(out):
    with open(out, "rb") as f:
        old = f.read()
code = subprocess.run([argv0] + args, executable=ORACLE).returncode
if mode == "flip-output" or mode == "threads1" and "--threads=1" in args:
    flip()
elif mode == "stderr":
    sys.stderr.write("ld.lld: warning: fake linker\n")
elif mode == "stale-tail" and old and os.path.isfile(out) and len(old) > os.path.getsize(out):
    with open(out, "ab") as f:
        f.write(old[os.path.getsize(out):])
elif mode == "slow":
    for _ in range(50000):
        pass
if code < 0:  # die of the oracle's signal, as the oracle would
    import resource, signal
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(-code, signal.SIG_DFL)
    os.kill(os.getpid(), -code)
sys.exit(code)
