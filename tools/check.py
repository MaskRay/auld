#!/usr/bin/env python3
"""Compare LINKER with ld.lld on the clang links: status, stdout, stderr, files, bytes and mode.

  tools/check.py [--linker build/bold] [--links pie,nopie] [--threads 1,8,16] [--modes new,replace] [--stop N]
"""
import argparse, filecmp, os, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORACLE = os.environ.get("BOLD_ORACLE", "/tmp/out/custom1/bin/ld.lld")
WORKLOAD = os.environ.get("BOLD_WORKLOAD", "/data/tmp/bench/clang-release")
OTHER = {"pie": "nopie", "nopie": "pie"}


def link(ld, name, threads, d, extra=(), timeout=300):
    cmd = [ld, "@%s/tests/bench/%s.rsp" % (ROOT, name), "--threads=%d" % threads,
           "--dependency-file", d + "/link.d", "-o", d + "/out", *extra]
    p = subprocess.run(cmd, cwd=WORKLOAD, capture_output=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def reference(name, cache, d):
    """Links with ld.lld once and keeps the result; link.d names the output, so all links use directory d."""
    ref = cache + "/" + name
    stamp = "%s %d" % (ORACLE, os.stat(ORACLE).st_mtime_ns)
    if not os.path.exists(ref + "/stamp") or open(ref + "/stamp").read() != stamp:
        shutil.rmtree(ref, ignore_errors=True)
        os.makedirs(ref)
        clean(d)
        rc, out, err = link(ORACLE, name, 8, d)
        if rc or out or err:
            sys.exit("reference link failed: %d\n%s%s" % (rc, out.decode(), err.decode()))
        for f in ("out", "link.d"):
            shutil.move(d + "/" + f, ref + "/" + f)
        open(ref + "/stamp", "w").write(stamp)
    return ref


def clean(d):
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--linker", default=ROOT + "/build/bold")
    a.add_argument("--links", default="pie,nopie")
    a.add_argument("--threads", default="1,8,16")
    a.add_argument("--modes", default="new,replace")
    a.add_argument("--extra", default="", help="options for LINKER only")
    a.add_argument("--cache", default=tempfile.gettempdir() + "/bold-check")
    a = a.parse_args()
    d = a.cache + "/work"
    refs = {n: reference(n, a.cache, d) for n in OTHER}
    bad = 0
    for name in a.links.split(","):
        for t in map(int, a.threads.split(",")):
            for mode in a.modes.split(","):
                clean(d)
                if mode == "replace":
                    # Nothing of the old contents may survive. The size is that of the other link.
                    with open(d + "/out", "wb") as f:
                        for left in range(os.path.getsize(refs[OTHER[name]] + "/out"), 0, -(1 << 20)):
                            f.write(b"\xff" * min(left, 1 << 20))
                rc, out, err = link(os.path.abspath(a.linker), name, t, d, a.extra.split())
                ref, why = refs[name], []
                if rc:
                    why.append("exit status %d" % rc)
                if out or err:
                    why.append((out + err).decode(errors="replace")[:2000])
                if sorted(os.listdir(d)) != ["link.d", "out"]:
                    why.append("files: %s" % sorted(os.listdir(d)))
                for f in ("out", "link.d"):
                    p = d + "/" + f
                    if os.path.exists(p):
                        if not filecmp.cmp(p, ref + "/" + f, shallow=False):
                            why.append(f + " differs")
                        if os.stat(p).st_mode != os.stat(ref + "/" + f).st_mode:
                            why.append(f + " mode differs")
                result = "FAIL " + "; ".join(why) if why else "identical"
                print("%-5s %2dT %-7s %s" % (name, t, mode, result), flush=True)
                if why:
                    bad += 1
    if not bad:
        shutil.rmtree(d)
    sys.exit(bad != 0)


main()
