#!/usr/bin/env python3
"""Classify lld/test/ELF tests that auld can never pass (the brief's non-goals).

Writes tools/lit/reference/nongoal.txt (test<TAB>categories) and prints the
census. The rules are textual and conservative: a test is non-goal only if one
of these matches; everything else stays a goal.

  target   A REQUIRES clause is false when no target but x86, aarch64, riscv,
           arm and ppc is built (REQUIRES: mips, loongarch, ...).
  machine  The test selects another machine itself: a -triple/-mtriple/
           --triple of such an arch (mips, sparcv9, ...), an ld.lld -m
           emulation other than elf_x86_64/elf_amd64/elf32_x86_64/elf_i386/
           elf_iamcu/aarch64elf[b]/aarch64linux[b]/elf{32,64}lriscv/
           armelf[b][_linux_eabi]/elf32[l]ppc[linux]/elf64[l]ppc, or YAML with
           ELFDATA2MSB not of AArch64, ARM or PowerPC, ELFCLASS32 not of i386,
           RISC-V, ARM or PowerPC, or the Machine of another
           lld target (EM_MIPS, EM_S390, ...), also through yaml2obj -DBITS=32
           (without -DMACHINE=386) or -DMACHINE=. One such RUN line is enough,
           because a test passes
           only if every RUN line does. Except REJECTED_INPUT: tests whose
           only such object or emulation is one that a link must reject.
           Also an ld.lld line without "not" that names a prebuilt
           %p/Inputs or %S/Inputs ELF file that is not ELF64LE
           x86-64/aarch64/riscv/ppc64, ELF64BE aarch64/ppc64, ELF32LE
           i386/riscv/arm/ppc or ELF32BE arm/ppc.
  bp       A RUN line passes a --bp-* option.
  debug    The test uses .debug_llvm_dyndbg sections (dynamic debugging).

Not detected (stays a goal): options that only need another target when
combined with certain inputs. LTO is a goal: auld-lto.so links bitcode.

With --check DIR (default: the reference directory, if it has pass.txt) the
census is crossed with that run's lists, to audit the rules: a goal test that
is unsupported there, or a target test that ran, needs an explanation.
"""
import argparse
import collections
import os
import re
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
TEST_ROOT = os.environ.get("AULD_LLVM_SRC", "/data/llvm") + "/lld/test"
SUFFIXES = (".test", ".s", ".ll", ".bat", ".yaml")  # ELF/lit.local.cfg
ORDER = ("target", "machine", "bp", "debug")

OTHER_TARGETS = {"amdgpu", "avr", "hexagon", "loongarch", "mips", "msp430",
                 "nvptx", "sparc", "systemz", "wasm"}
GOAL_ARCH = re.compile(r"(x86_64|amd64|aarch64|aarch64_be|arm64|i[3-6]86|riscv(32|64)"
                       r"|arm(v\w+|eb)?|thumb\w*|(powerpc|ppc)(32|64)?(le)?)$")
NONGOAL_ARCH = re.compile(
    r"(aarch64_32|arm64_32"
    r"|riscv\w*be|mips\w*|loongarch\w*|s390x|systemz|hexagon|sparc\w*|avr|msp430|amdgpu\w*"
    r"|nvptx\w*|wasm\w*)$")
TRIPLE = re.compile(r"(?:-m?triple|--triple|--?target)[= ]+([A-Za-z0-9_.+-]+)")
EMULATION = re.compile(r"(?:^|\s)-m\s*((?:elf|aarch64|arm|hexagon|msp430|avr)[a-z0-9_]*)")
GOAL_EMULATIONS = {"elf_x86_64", "elf_amd64", "elf32_x86_64", "elf_i386", "elf_iamcu",
                   "aarch64elf", "aarch64linux", "aarch64elfb", "aarch64linuxb",
                   "elf64lriscv", "elf32lriscv", "armelf", "armelfb",
                   "armelf_linux_eabi", "armelfb_linux_eabi", "elf32ppc",
                   "elf32ppclinux", "elf32lppc", "elf32lppclinux", "elf64ppc",
                   "elf64lppc"}
OTHER_MACHINES = {"MIPS", "LOONGARCH",
                  "SPARCV9", "S390", "HEXAGON", "MSP430", "AVR", "AMDGPU"}
YAML_MACRO = re.compile(r"-D ?(?:BITS=32|MACHINE=(\w+))")
# The i686 object is lazy or follows an x86-64 archive, or the emulation is
# another target's: "is incompatible".
REJECTED_INPUT = {"ELF/incompatible-ar-first.s", "ELF/incompatible.s",
                  "ELF/lazy-arch-conflict.s"}
PREBUILT = re.compile(r"%[pS]/(Inputs/[\w.+-]+)")


def foreign_elf(path):
    """True for an ELF file that is not ELF64LE x86-64, aarch64, riscv or ppc64,
    ELF64BE aarch64 or ppc64, ELF32LE i386, riscv, arm or ppc, or ELF32BE arm or ppc."""
    try:
        with open(path, "rb") as f:
            h = f.read(20)
    except OSError:
        return False
    if h[:4] != b"\x7fELF":
        return False
    if h[4:6] == b"\1\1":
        return h[18:20] not in (b"\3\0", b"\xf3\0", b"\x28\0", b"\x14\0")
    if h[4:6] == b"\1\2":
        return h[18:20] not in (b"\0\x28", b"\0\x14")
    if h[4:6] == b"\2\2":
        return h[18:20] not in (b"\0\xb7", b"\0\x15")
    return h[4:6] != b"\2\1" or h[18:20] not in (b"\x3e\0", b"\xb7\0", b"\xf3\0", b"\x15\0")


def run_lines(text):
    """RUN lines with continuations joined."""
    lines, cur = [], ""
    for m in re.finditer(r"RUN:(.*)", text):
        s = m[1].strip()
        if s.endswith("\\"):
            cur += s[:-1] + " "
        else:
            lines.append(cur + s)
            cur = ""
    return lines


def requires_false(text, absent):
    """True if a REQUIRES clause cannot hold without the features in absent."""
    for m in re.finditer(r"REQUIRES:(.*)", text):
        for clause in m[1].split(","):
            expr = re.sub(r"[A-Za-z0-9_.+-]+",
                          lambda t: str(t[0] not in absent), clause)
            expr = expr.replace("&&", " and ").replace("||", " or ").replace("!", " not ")
            try:
                if expr.strip() and not eval(expr, {"__builtins__": {}}):
                    return True
            except SyntaxError:  # not a boolean expression we understand
                pass
    return False


def nongoal_triple(triple):
    arch = triple.split("-")[0]
    if GOAL_ARCH.match(arch):
        return bool(re.search(r"ilp32", triple))
    return bool(NONGOAL_ARCH.match(arch))


def classify(rel, text):
    cats = set()
    runs = run_lines(text)
    if requires_false(text, OTHER_TARGETS):
        cats.add("target")
    if ".debug_llvm_dyndbg" in text:
        cats.add("debug")
    for line in runs:
        if any(nongoal_triple(t) for t in TRIPLE.findall(line)) and rel not in REJECTED_INPUT:
            cats.add("machine")
        if any((m[0] == "-DBITS=32" and "MACHINE=386" not in line) or m[1] in OTHER_MACHINES
               for m in YAML_MACRO.finditer(line)):
            cats.add("machine")
        if "ld.lld" in line and not re.search(r"\bnot +ld\.lld", line):
            if any(foreign_elf(f"{TEST_ROOT}/{os.path.dirname(rel)}/{m}")
                   for m in PREBUILT.findall(line)):
                cats.add("machine")
        if "ld.lld" in line and rel not in REJECTED_INPUT:
            for emu in EMULATION.findall(line):
                if emu.removesuffix("_fbsd") not in GOAL_EMULATIONS:
                    cats.add("machine")
        if re.search(r"(^|\s)--?bp-", line):
            cats.add("bp")
    elf32 = re.search(r"Machine:\s*EM_(386|IAMCU|RISCV|ARM|PPC)\b", text)
    msb = re.search(r"Machine:\s*EM_(AARCH64|ARM|PPC|PPC64)\b", text)
    if (re.search(r"Class:\s*ELFCLASS32", text) and not elf32
            or re.search(r"Data:\s*ELFDATA2MSB", text) and not msb
            or OTHER_MACHINES & set(re.findall(r"Machine:\s*EM_(\w+)", text))):
        cats.add("machine")
    return [c for c in ORDER if c in cats]


def read_list(path):
    with open(path) as f:
        return {ln.strip() for ln in f if ln.strip()}


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", default=HERE + "/reference/nongoal.txt")
    p.add_argument("--check", default=HERE + "/reference",
                   help="directory with pass.txt/fail.txt/unsupported.txt to cross-check")
    args = p.parse_args()

    result = {}
    for d, dirs, files in os.walk(TEST_ROOT + "/ELF"):
        dirs[:] = [x for x in dirs if x != "Inputs"]
        for f in files:
            if f.endswith(SUFFIXES):
                path = os.path.join(d, f)
                rel = os.path.relpath(path, TEST_ROOT)
                with open(path, errors="replace") as fh:
                    result[rel] = classify(rel, fh.read())
    nongoal = {t: c for t, c in result.items() if c}
    with open(args.out, "w") as f:
        f.writelines(f"{t}\t{','.join(c)}\n" for t, c in sorted(nongoal.items()))

    first = collections.Counter(c[0] for c in nongoal.values())
    anycat = collections.Counter(x for c in nongoal.values() for x in c)
    print(f"total {len(result)}, non-goal {len(nongoal)}, goal {len(result) - len(nongoal)}")
    for c in ORDER:
        print(f"  {c:8} {first[c]:5}  (matching the rule at all: {anycat[c]})")
    print(f"wrote {args.out}")

    if os.path.exists(args.check + "/pass.txt"):
        lists = {k: read_list(f"{args.check}/{k}.txt") for k in ("pass", "fail", "unsupported")}
        goal = set(result) - set(nongoal)
        print(f"against {args.check}:")
        for k, names in lists.items():
            print(f"  {k:12} goal {len(names & goal):5}  non-goal {len(names - goal):5}")
        for t in sorted(lists["unsupported"] & goal):
            print("  goal but unsupported: " + t)
        ran = lists["pass"] | lists["fail"]
        for t in sorted(t for t in ran if "target" in nongoal.get(t, ())):
            print("  target but ran: " + t)
        for t in sorted(lists["fail"] & goal):
            print("  goal but fails: " + t)
    return 0


if __name__ == "__main__":
    sys.exit(main())
