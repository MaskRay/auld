#!/usr/bin/python3 -IS
"""Deliberately broken linkers that prove difflink goes red.

Invoked through one of the symlinks next to this file; each runs the oracle and
then breaks one thing:
  flip-output  flips one byte of the -o file (if it is a non-empty regular file)
  stderr       changes one character of a non-empty stderr
  exit         exits with a different status
  drop-map     removes -Map/--Map from the command line
and four that act only on a link the oracle dies in by a signal after a stack
dump (difflink tolerates other stack frames there and nothing else):
  crash-signal  dies of another signal
  crash-text    changes one character of the "Program arguments" line
  crash-tail    appends a line that is not a stack frame
  crash-frames  prints other stack frames (must not be flagged)
Every link that was really broken leaves a file in $DIFFLINK_LOG/.mutations,
so the number of mismatch records can be checked against it:
  tools/lit/run.py --mode diff --linker tools/difflink/fake/flip-output
  ls /tmp/t/auld-lit-<name>/difflink/.mutations | wc -l    # == mismatching links
"""
import os
import subprocess
import sys

ORACLE = os.environ.get("DIFFLINK_ORACLE") or os.environ.get("AULD_ORACLE", "/tmp/out/custom1/bin/ld.lld")
mode = os.path.basename(sys.argv[0])
if mode == "ld.lld":  # plain mode of run.py: ld.lld -> <mode> -> fake.py
    mode = os.path.basename(os.readlink(sys.argv[0]))
args = sys.argv[1:]
mutated = False
crash = mode.startswith("crash-")

if mode == "drop-map":
    kept, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a in ("-Map", "--Map"):
            skip = mutated = True
        elif a.startswith(("-Map=", "--Map=")):
            mutated = True
        else:
            kept.append(a)
    args = kept

# The name lit invoked (run.py's layout); a script cannot see its own argv[0].
log = os.environ.get("DIFFLINK_LOG")
argv0 = os.path.dirname(log) + "/tools/ld.lld" if log else sys.argv[0]
p = subprocess.run([argv0] + args, executable=ORACLE,
                   stderr=subprocess.PIPE if mode == "stderr" or crash else None)
code = p.returncode

if mode == "flip-output":
    out = "a.out"
    for i, a in enumerate(args):
        if a in ("-o", "--output") and i + 1 < len(args):
            out = args[i + 1]
        elif a.startswith("--output="):
            out = a[9:]
        elif a.startswith("-o") and not a.startswith(("-omagic", "-optimize", "-orphan")):
            out = a[2:]
    if os.path.isfile(out) and not os.path.islink(out) and os.path.getsize(out):
        with open(out, "r+b") as f:
            f.seek(os.path.getsize(out) // 2)
            byte = f.read(1)
            f.seek(-1, 1)
            f.write(bytes([byte[0] ^ 1]))
        mutated = True
elif mode == "stderr":
    err = p.stderr
    if err:
        err = bytes([err[0] ^ 1]) + err[1:]
        mutated = True
    os.write(2, err)
elif mode == "exit":
    code = 0 if code else 1
    mutated = True
elif crash:
    err = p.stderr
    head, sep, frames = err.partition(b"\n0.\tProgram arguments: ")
    if code < 0 and sep and frames.count(b"\n") > 1:
        line, _, frames = frames.partition(b"\n")
        if mode == "crash-signal":
            code = -11 if code != -11 else -4
        elif mode == "crash-text":
            line = line[:-1] + bytes([line[-1] ^ 1])
        elif mode == "crash-tail":
            frames += b"error: not a frame\n"
        elif mode == "crash-frames":
            frames = b"".join(b"#%d 0x%016x other (/bin/other+0x%x)\n" % (i, i, i) for i in range(3))
        else:
            sys.exit(f"fake.py: unknown mode {mode}; see the header comment")
        err = head + sep + line + b"\n" + frames
        mutated = True
    os.write(2, err)
elif mode != "drop-map":
    sys.exit(f"fake.py: unknown mode {mode}; see the header comment")

if mutated and log and not os.environ.get("DIFFLINK_SKIP"):
    os.makedirs(log + "/.mutations", exist_ok=True)
    with open(f"{log}/.mutations/{os.getpid()}.{os.times().elapsed}", "w") as f:
        f.write(os.environ.get("DIFFLINK_NAME", "?") + "\t" + " ".join(sys.argv[1:]) + "\n")
if code < 0:  # die like the oracle did, without a core dump of python
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.kill(os.getpid(), -code)
sys.exit(code)
