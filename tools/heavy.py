#!/usr/bin/env python3
"""Run a memory-heavy job (lit, gate, benchmark, large link) safely.

One job at a time machine-wide (flock on <git common dir>/auld-heavy.lock),
inside a systemd scope with a memory cap, so a runaway linker is killed by the
cgroup and not by the kernel's global OOM killer. tmpfs pages written by the
job are charged to the scope as well. Without systemd-run (macOS) the job runs
uncapped.

  tools/heavy.py CMD ARGS...        run CMD under the lock and the cap
  import heavy; heavy.enter()       re-exec the calling script the same way

Nested use is free: the environment variable AULD_HEAVY marks a process tree
that already holds the lock. AULD_HEAVY_MEM overrides the cap (default 16G).
"""
import fcntl
import os
import shutil
import subprocess
import sys

LOCK_NAME = "auld-heavy.lock"


def _lock_path():
    here = os.path.dirname(os.path.abspath(__file__))
    out = subprocess.run(["git", "-C", here, "rev-parse", "--git-common-dir"],
                         capture_output=True, text=True)
    d = out.stdout.strip() if out.returncode == 0 else ""
    if not d:
        return os.path.join("/tmp", LOCK_NAME)
    return os.path.join(d if os.path.isabs(d) else os.path.join(here, d), LOCK_NAME)


def _exec_locked(cmd):
    """Takes the lock, then execs cmd in a capped scope; cmd inherits the lock."""
    os.environ["AULD_HEAVY"] = "1"
    fd = os.open(_lock_path(), os.O_RDWR | os.O_CREAT, 0o666)
    fcntl.flock(fd, fcntl.LOCK_EX)
    os.set_inheritable(fd, True)
    if shutil.which("systemd-run"):
        mem = os.environ.get("AULD_HEAVY_MEM", "16G")
        cmd = ["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=" + mem,
               "-p", "MemorySwapMax=0", "--"] + cmd
    os.execvp(cmd[0], cmd)


def enter():
    """Re-exec the running script under the lock and the cap, once."""
    if not os.environ.get("AULD_HEAVY"):
        _exec_locked([sys.executable] + sys.argv)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    if os.environ.get("AULD_HEAVY"):
        os.execvp(sys.argv[1], sys.argv[1:])
    _exec_locked(sys.argv[1:])


if __name__ == "__main__":
    main()
