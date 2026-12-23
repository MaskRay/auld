#!/usr/bin/env python3
"""Links small assembly files with ld.lld and LINKER and compares the files, or the messages if ld.lld fails.

usage: check-asm.py [--linker build/bold] [--reference LD.LLD] [--cc CLANG]"""
import argparse, os, subprocess, tempfile

START = '.file "a.c"\n.globl _start\n_start: ret\n'
MERGE = START + """.section .rodata.str1.1,"aMS",@progbits,1
.asciz "abc"
.asciz "de"
local:
.globl global
global:
.section .rodata.cst8,"aM",@progbits,8
.quad 5
.quad 6
local8:
.data
.p2align 3
"""
N = 5000  # enough to notice quadratic time in the sanitizer builds
CASES = {  # the files to link
    # Symbols and offsets at the end of a merge section and past it.
    "merge-end-section": [MERGE + ".quad .rodata.str1.1+7\n.quad .rodata.cst8+16\n"],
    "merge-end-symbol": [MERGE + ".quad local\n.quad global\n.quad local8\n.quad global+100\n"],
    "merge-past-section": [MERGE + ".quad .rodata.str1.1+8\n"],
    # .eh_frame takes the alignment of its inputs; each FDE has its own CIE.
    "eh-frame-cies": [START + '.section .eh_frame,"a",@unwind\n' + "".join(
        f'c{i}: .long 12\n.long 0\n.byte 1\n.asciz "R"\n.byte 1,120,16,27\n.byte 0\n'
        f".long 16\n.long .-c{i}\n.long _start-.\n.long 1\n.long 0\n" for i in range(N))],
    "init-array": [START + "".join(
        f'.section .init_array.{i * 7919 % N},"aw",@init_array\n.p2align 3\n.quad _start+{i}\n' for i in range(N))],
    "duplicate": [".globl _start\n_start: ret\nfoo: nop\n.globl foo\n", ".globl foo\n.data\n.quad 1\nfoo: .quad 2\n"],
}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--linker", default="build/bold")
    p.add_argument("--reference", default="/tmp/out/custom1/bin/ld.lld")
    p.add_argument("--cc", default="/home/ray/Stable/bin/clang")
    a = p.parse_args()
    failed = False
    for name, files in CASES.items():
        with tempfile.TemporaryDirectory() as d:
            for i, text in enumerate(["", *files]):
                subprocess.run([a.cc, "-c", "-x", "assembler", "-", "-o", f"{d}/{i}.o"], input=text, text=True,
                               check=True)
            # A link with -no-pie and no shared library would be static.
            subprocess.run([a.reference, "-shared", "-soname=lib.so", "0.o", "-o", "lib.so"], cwd=d, check=True)
            inputs = [f"{i + 1}.o" for i in range(len(files))] + ["lib.so"]
            for opts in ["-pie"], ["-pie", "--gc-sections"], ["-no-pie"], ["-no-pie", "--gc-sections"]:
                results = []
                for ld in a.reference, os.path.abspath(a.linker):
                    cmd = [ld, "--hash-style=gnu", "--eh-frame-hdr", "-z", "pack-relative-relocs", "-o", "out", *opts, *inputs]
                    r = subprocess.run(cmd, cwd=d, capture_output=True, text=True, timeout=60)
                    output = None
                    if os.path.exists(d + "/out"):
                        with open(d + "/out", "rb") as f:
                            output = f.read()
                        os.unlink(d + "/out")
                    results.append((r.returncode, r.stderr.replace(os.path.basename(ld) + ": ", ""), output))
                same = results[0] == results[1]
                failed |= not same
                print(f"{name:20} {' '.join(opts):22}", "same" if same else f"DIFFERENT: {[r[:2] for r in results]}")
    raise SystemExit(failed)


main()
