#!/usr/bin/env python3
"""Run a memory-heavy job (build, lit, gate, benchmark, large link) safely.

A machine-wide reader/writer lock (flock on <git common dir>/auld-heavy.lock).
A job that measures time takes it exclusively and has the machine for itself.
Builds and tests share it, as long as their memory caps fit in SHARED_GIB
together. Jobs start in the order they came: one that waits holds back those
behind it, so builds cannot starve a benchmark.

Each job runs inside a systemd scope with a memory cap, so a runaway linker is
killed by the cgroup and not by the kernel's global OOM killer. tmpfs pages
written by the job are charged to the scope as well. Without systemd-run
(macOS) the job runs uncapped.

  tools/heavy.py CMD ARGS...            run CMD alone: benchmarks
  tools/heavy.py --shared CMD ARGS...   beside other shared jobs: builds, tests
  import heavy; heavy.enter(shared=...) re-exec the calling script the same way

Nested use is free: the environment variable AULD_HEAVY marks a process tree
that already holds the lock. An exclusive job inside a shared one is an error.
AULD_HEAVY_MEM overrides the cap (default 16G).
"""
import fcntl
import os
import re
import shutil
import subprocess
import sys
import time

LOCK_NAME = "auld-heavy.lock"
SHARED_GIB = 32


def _lock_path():
    here = os.path.dirname(os.path.abspath(__file__))
    out = subprocess.run(["git", "-C", here, "rev-parse", "--git-common-dir"],
                         capture_output=True, text=True)
    d = out.stdout.strip() if out.returncode == 0 else ""
    if not d:
        return os.path.join("/tmp", LOCK_NAME)
    return os.path.join(d if os.path.isabs(d) else os.path.join(here, d), LOCK_NAME)


def _lock(path, op):
    """Returns the locked file, or None if op has LOCK_NB and it is taken."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o666)
    try:
        fcntl.flock(fd, op)
    except BlockingIOError:
        os.close(fd)
        return None
    return fd


def _reserve(path, gib):
    """Waits until gib of the SHARED_GIB files that stand for 1 GiB are free."""
    fds = []
    while True:
        for i in range(SHARED_GIB):
            fd = _lock(f"{path}.gib{i}", fcntl.LOCK_EX | fcntl.LOCK_NB)
            if fd is not None:
                fds.append(fd)
                if len(fds) == gib:
                    return fds
        for fd in fds:
            os.close(fd)
        fds.clear()
        time.sleep(0.2)


def _exec_locked(cmd, shared):
    """Takes the lock, then execs cmd in a capped scope; cmd inherits the lock."""
    mem = os.environ.get("AULD_HEAVY_MEM", "16G")
    m = re.fullmatch(r"([1-9]\d*)G", mem)
    if not m or shared and int(m[1]) > SHARED_GIB:
        sys.exit(f"heavy.py: AULD_HEAVY_MEM={mem}: want <n>G, at most {SHARED_GIB}G if shared")
    os.environ["AULD_HEAVY"] = "shared" if shared else "exclusive"
    path = _lock_path()
    # Held while waiting for the others: the queue.
    queue = _lock(path + ".queue", fcntl.LOCK_EX)
    fds = [_lock(path, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)]
    if shared:
        fds += _reserve(path, int(m[1]))
    os.close(queue)
    for fd in fds:
        os.set_inheritable(fd, True)
    if shutil.which("systemd-run"):
        cmd = ["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=" + mem,
               "-p", "MemorySwapMax=0", "--"] + cmd
    os.execvp(cmd[0], cmd)


def _held(shared):
    """Whether this process tree holds the lock already."""
    held = os.environ.get("AULD_HEAVY")
    if held == "shared" and not shared:
        sys.exit("heavy.py: a job that needs the machine for itself runs inside a --shared one")
    return bool(held)


def enter(shared=False):
    """Re-exec the running script under the lock and the cap, once."""
    if not _held(shared):
        _exec_locked([sys.executable] + sys.argv, shared)


def main():
    cmd = sys.argv[1:]
    shared = cmd[:1] == ["--shared"]
    if shared:
        cmd = cmd[1:]
    if not cmd or cmd[0].startswith("-"):
        sys.exit(__doc__)
    if _held(shared):
        os.execvp(cmd[0], cmd)
    _exec_locked(cmd, shared)


if __name__ == "__main__":
    main()
