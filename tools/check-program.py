#!/usr/bin/env python3
"""Links tests/program (exceptions, TLS, a shared library) with ld.lld and LINKER, compares the files and runs them.

usage: check-program.py [--linker build/bold] [--reference LD.LLD] [--cc CLANG++]"""
import argparse, concurrent.futures, filecmp, os, subprocess, tempfile

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../tests/program")
VARIANTS = {  # compiler options, linker options
    "pie-O0": ("-O0 -fPIE", "-pie"),
    "pie-gc": ("-O2 -fPIE -ffunction-sections -fdata-sections", "-pie -Wl,--gc-sections"),
    "ibt": ("-O2 -fPIE -fcf-protection", "-pie -Wl,--gc-sections"),
    "global-dynamic": ("-O2 -fPIC -ftls-model=global-dynamic", "-pie"),
    "no-plt": ("-O2 -fPIC -fno-plt -ftls-model=global-dynamic", "-pie"),
    "local-dynamic": ("-O2 -fPIC -ftls-model=local-dynamic", "-pie"),
    "no-pie": ("-O2 -fPIC", "-no-pie"),
    "no-pie-gc": ("-O1 -fPIC -fno-plt -ftls-model=global-dynamic", "-no-pie -Wl,--gc-sections"),
}


def run(*cmd, **kw):
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, **kw)


def check(a, d, name):
    cflags, ldflags = (s.split() for s in VARIANTS[name])
    d = os.path.join(d, name)
    os.mkdir(d)
    objs = [f"{d}/{s}.o" for s in ("main", "other")]
    for o in objs:
        r = run(a.cc, *cflags, "-c", f"{SRC}/{os.path.basename(o)[:-2]}.cpp", "-o", o)
        if r.returncode:
            return r.stderr
    outputs = []
    linker, extra = os.path.abspath(a.linker), ["-Wl," + a.extra] if a.extra else []
    for ld, extra, old in (a.reference, [], 0), (linker, extra, 0), (linker, extra, 1 << 20):
        # The same path each time, because the output may contain it. The last link replaces a file of 0xff bytes.
        if old:
            with open(d + "/out", "wb") as f:
                f.write(b"\xff" * old)
        r = run(a.cc, f"--ld-path={ld}", *ldflags, "-Wl,-z,pack-relative-relocs", *objs, d + "/../lib.so",
                f"-Wl,-rpath,{d}/..", *extra, "-o", d + "/out")
        if r.returncode:
            return r.stderr
        out = f"{d}/{len(outputs)}"
        os.rename(d + "/out", out)
        r = run(out)
        outputs.append((r.returncode, r.stdout, r.stderr))
    for i, how in (1, "new"), (2, "replaced"):
        if not filecmp.cmp(d + "/0", f"{d}/{i}", shallow=False):
            return how + " file differs"
    if outputs[0] != outputs[1] or outputs[0][0] or "unwind" not in outputs[0][1]:
        return f"programs differ or fail: {outputs}"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--linker", default="build/bold")
    p.add_argument("--reference", default="/tmp/out/custom1/bin/ld.lld")
    p.add_argument("--cc", default="/home/ray/Stable/bin/clang++")
    p.add_argument("--extra", default="", help="options for LINKER only")
    a = p.parse_args()
    with tempfile.TemporaryDirectory() as d:
        subprocess.run([a.cc, "-O1", "-fPIC", "-shared", SRC + "/lib.cpp", "-fuse-ld=lld", "-o", d + "/lib.so"],
                       check=True)
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            results = list(pool.map(lambda n: check(a, d, n), VARIANTS))
    for name, error in zip(VARIANTS, results):
        print(f"{name:15} {error or 'identical'}")
    raise SystemExit(any(results))


main()
