#!/usr/bin/env python3
"""comdat-growth.py DIR: writes the inputs of the COMDAT-table growth reproducer.

a.o names big.a in .deplibs, so the archive is loaded after the symbol tables
were sized. big.a has 16 members with 800 COMDAT groups each; every one of the
6400 signatures is in two members. Link in DIR: ld.lld a.o --threads=16.
"""
import subprocess
import sys

TOOLS = "/tmp/out/custom1/bin/"
MEMBERS, GROUPS = 16, 400


def group(n):
    return f'.section .text.g{n},"axG",@progbits,g{n},comdat\n.globl g{n}\ng{n}: ret\n'


def assemble(d, name, text):
    with open(f"{d}/{name}.s", "w") as f:
        f.write(text)
    subprocess.run([TOOLS + "llvm-mc", "-filetype=obj", "-triple=x86_64", f"{d}/{name}.s",
                    "-o", f"{d}/{name}.o"], check=True)
    return f"{d}/{name}.o"


def main(d):
    members = []
    for i in range(MEMBERS):
        text = f".globl entry{i}\n.text\nentry{i}: ret\n"
        for j in range(GROUPS):
            text += group(GROUPS * i + j) + group((GROUPS * (i + 1) + j) % (MEMBERS * GROUPS))
        members.append(assemble(d, f"m{i}", text))
    assemble(d, "a", ".globl _start\n_start:\n"
             + "".join(f" call entry{i}\n" for i in range(MEMBERS))
             + '.section .deplibs,"MS",@llvm_dependent_libraries,1\n.asciz "big.a"\n')
    subprocess.run([TOOLS + "llvm-ar", "rc", f"{d}/big.a"] + members, check=True)


if __name__ == "__main__":
    main(sys.argv[1])
