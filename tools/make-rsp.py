#!/usr/bin/env python3
"""Derives the two benchmark links from an unpacked clang tarball.

  tools/make-rsp.py WORKLOAD_DIR OUT_DIR   writes OUT_DIR/{pie,nopie}.rsp

Kept from response.txt: inputs, -L, -l, --as-needed and -rpath. The tarball has
only the PIC crt files; the no-pie link takes crt1.o, crtbegin.o and crtend.o
of the host's GCC by relative path (--chroot rewrites absolute ones)."""
import os, subprocess, sys

OPTIONS = ("--chroot . -z relro --hash-style gnu --eh-frame-hdr -m elf_x86_64 "
           "-dynamic-linker /lib64/ld-linux-x86-64.so.2 -z pack-relative-relocs "
           "--color-diagnostics=always").split()
MODES = {"pie": ["-pie", "--gc-sections"], "nopie": ["--no-pie", "--no-gc-sections"]}
NOPIE_CRT = {"Scrt1.o": "crt1.o", "crtbeginS.o": "crtbegin.o", "crtendS.o": "crtend.o"}


def host(name):
    p = subprocess.run(["gcc", "-print-file-name=" + name], capture_output=True, text=True, check=True)
    return os.path.relpath(os.path.realpath(p.stdout.strip()), workload)


workload, out = os.path.realpath(sys.argv[1]), sys.argv[2]
kept = []
it = iter(open(workload + "/response.txt").read().split())
for a in it:
    if a == "-rpath":
        kept += [a, next(it)]
    elif a in ("-m", "-dynamic-linker", "-z", "-rpath-link", "-o"):
        next(it)
    elif a.startswith(("-L", "-l")) or a == "--as-needed" or not a.startswith("-"):
        kept.append(a)
os.makedirs(out, exist_ok=True)
for mode, opts in MODES.items():
    args = OPTIONS + opts + [host(NOPIE_CRT[os.path.basename(a)])
                             if mode == "nopie" and os.path.basename(a) in NOPIE_CRT else a
                             for a in kept]
    with open(f"{out}/{mode}.rsp", "w") as f:
        f.write("\n".join(args) + "\n")
