#!/usr/bin/env python3
"""Tests the conversion of input records of other kinds (src/Transcode.cpp).

Each yaml below is built by yaml2obj as ELF64LE, ELF32LE, ELF32BE and ELF64BE.
auld-transcode-dump prints the records auld reads from each: the
ELF64LE file is read in place, the others through their converted copies, and
the four printouts must be equal (the e_machine aside). Then one table at a
time is made malformed: the dump's error must be ld.lld's for the same file.

  transcode-test.py --dump build/release/auld-transcode-dump
"""
import argparse, os, re, shutil, subprocess, sys, tempfile

KINDS = [("ELFCLASS64", "ELFDATA2LSB", "EM_X86_64", "64le"),
         ("ELFCLASS32", "ELFDATA2LSB", "EM_386", "32le"),
         ("ELFCLASS32", "ELFDATA2MSB", "EM_PPC", "32be"),
         ("ELFCLASS64", "ELFDATA2MSB", "EM_PPC64", "64be")]

OBJ = """--- !ELF
FileHeader:
  Class:   [[CLASS]]
  Data:    [[DATA]]
  Type:    ET_REL
  Machine: [[MACHINE]]
  EShEntSize: [[SHENT=<none>]]
Sections:
  - Name:    .text
    Type:    SHT_PROGBITS
    Flags:   [ SHF_ALLOC, SHF_EXECINSTR ]
    AddressAlign: 16
    Content: 0011223344556677
  - Name:    .text.foo
    Type:    SHT_PROGBITS
    Flags:   [ SHF_ALLOC, SHF_EXECINSTR, SHF_GROUP ]
    Content: 8899
  - Name:    .data
    Type:    SHT_PROGBITS
    Flags:   [ SHF_ALLOC, SHF_WRITE ]
    Address: 0x80000000
    Content: 0102030405060708
  - Name:    .group
    Type:    SHT_GROUP
    Info:    foo
    ShSize:  [[GROUPSIZE=<none>]]
    Members:
      - SectionOrType: GRP_COMDAT
      - SectionOrType: .text.foo
  - Name:    .rel.text
    Type:    SHT_REL
    Info:    .text
    Relocations:
      - Offset: 0x4
        Symbol: foo
        Type:   1
      - Offset: 0xfffffffc
        Symbol: bar
        Type:   0xfe
  - Name:    .rela.data
    Type:    SHT_RELA
    Info:    .data
    Relocations:
      - Offset: 0x0
        Symbol: local1
        Type:   2
        Addend: -4
      - Offset: 0x4
        Symbol: x
        Type:   3
        Addend: 0x7fffffff
      - Offset: 0x8
        Type:   0
        Addend: -2147483648
  - Name:    .llvm.call-graph-profile
    Type:    SHT_LLVM_CALL_GRAPH_PROFILE
    Flags:   [ SHF_EXCLUDE ]
    Link:    .symtab
    Entries:
      - Weight: 10
      - Weight: 0x123456789abcdef0
  - Name:    .symtab_shndx
    Type:    SHT_SYMTAB_SHNDX
    Link:    .symtab
    ShOffset: [[SHNDXOFF=<none>]]
    Entries: [ 0, 0, 0, 0, 3, 0 ]
  - Name:    .symtab
    Type:    SHT_SYMTAB
    EntSize: [[SYMENT=<none>]]
Symbols:
  - Name:    local1
    Type:    STT_OBJECT
    Section: .data
    Value:   0x10
    Size:    4
  - Name:    .text
    Type:    STT_SECTION
    Section: .text
  - Name:    foo
    Type:    STT_FUNC
    Section: .text.foo
    Binding: STB_GLOBAL
    Value:   0xfffffff0
    Size:    0x20
    Other:   [ STV_HIDDEN ]
  - Name:    x
    Index:   SHN_XINDEX
    Binding: STB_GLOBAL
    Type:    STT_TLS
  - Name:    bar
    Binding: STB_WEAK
"""

SHARED = """--- !ELF
FileHeader:
  Class:   [[CLASS]]
  Data:    [[DATA]]
  Type:    ET_DYN
  Machine: [[MACHINE]]
  Entry:   0x1000
Sections:
  - Name:    .gnu.version
    Type:    SHT_GNU_versym
    EntSize: [[VERSYMENT=<none>]]
    Flags:   [ SHF_ALLOC ]
    Address: 0x200
    Entries: [ 0, 1, 2, 0x8003, 4 ]
  - Name:    .gnu.version_d
    Type:    SHT_GNU_verdef
    Flags:   [ SHF_ALLOC ]
    AddressAlign: 4
    Entries:
      - Version:    1
        Flags:      1
        VersionNdx: 1
        Hash:       0x12345678
        Names:      [ libx.so ]
      - VersionNdx: 2
        Hash:       0xfedcba98
        Names:      [ V2, V1 ]
      - VersionNdx: 3
        Names:      [ V3 ]
  - Name:    .gnu.version_r
    Type:    SHT_GNU_verneed
    Flags:   [ SHF_ALLOC ]
    AddressAlign: 4
    Dependencies:
      - Version: 1
        File:    liby.so
        Entries:
          - Name:  W1
            Hash:  0x87654321
            Flags: 2
            Other: 4
          - Name:  W2
            Hash:  7
            Flags: 0
            Other: 5
      - Version: 1
        File:    libz.so
        Entries:
          - Name:  Z1
            Hash:  9
            Flags: 0
            Other: 6
  - Name:    .text
    Type:    SHT_PROGBITS
    Flags:   [ SHF_ALLOC, SHF_EXECINSTR ]
    Address: 0x1000
    Content: c3
  - Name:    .dynamic
    Type:    SHT_DYNAMIC
    Flags:   [ SHF_ALLOC, SHF_WRITE ]
    Address: 0x2000
    ShOffset: [[DYNOFF=<none>]]
    Entries:
      - Tag:   DT_NEEDED
        Value: 1
      - Tag:   DT_SONAME
        Value: 9
      - Tag:   DT_FLAGS_1
        Value: 0x8000001
      - Tag:   0x7ffffffd
        Value: 0xffffffff
      - Tag:   DT_NULL
        Value: 0
  - Name:    .dynsym
    Type:    SHT_DYNSYM
    ShSize:  [[DYNSYMSIZE=<none>]]
    Flags:   [ SHF_ALLOC ]
    Address: 0x3000
  - Name:    .dynstr
    Type:    SHT_STRTAB
    Flags:   [ SHF_ALLOC ]
    Address: 0x3100
DynamicSymbols:
  - Name:    f1
    Type:    STT_FUNC
    Section: .text
    Binding: STB_GLOBAL
    Value:   0x1000
    Size:    1
  - Name:    f2
    Type:    STT_OBJECT
    Section: .dynamic
    Binding: STB_WEAK
    Value:   0x2000
  - Name:    u1
    Binding: STB_GLOBAL
  - Name:    u2
    Binding: STB_GLOBAL
ProgramHeaders:
  - Type:     PT_LOAD
    Flags:    [ PF_R ]
    VAddr:    0x0
    Align:    0x1000
    FirstSec: .gnu.version
    LastSec:  .gnu.version_r
  - Type:     PT_LOAD
    Flags:    [ PF_R, PF_X ]
    VAddr:    0x1000
    FirstSec: .text
    LastSec:  .text
  - Type:     PT_DYNAMIC
    Flags:    [ PF_R, PF_W ]
    VAddr:    0x2000
    MemSize:  0x100
    FirstSec: .dynamic
    LastSec:  .dynamic
  - Type:     PT_GNU_STACK
    Flags:    [ PF_R, PF_W ]
"""

# (yaml, macro): one malformed table each, in every kind.
MALFORMED = [
    (OBJ, "SHENT=50"),           # the section header table
    (OBJ, "SYMENT=20"),          # symtab: wrong sh_entsize
    (OBJ, "GROUPSIZE=6"),        # group: not a multiple of 4
    (OBJ, "SHNDXOFF=0xfff0"),    # symtab_shndx: past the end
    (SHARED, "DYNSYMSIZE=0x3000"),   # dynsym: past the end
    (SHARED, "VERSYMENT=4"),     # versym: wrong sh_entsize
    (SHARED, "DYNOFF=0xfffffff0"),   # dynamic: wraps in a 32-bit file
]


def run(cmd, **kw):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          errors="replace", **kw)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dump", required=True)
    ap.add_argument("--tools", default=os.environ.get(
        "AULD_LLVM_TOOLS", "/data/code/auld/build-llvm-tools/bin"))
    ap.add_argument("--oracle", default=os.environ.get(
        "AULD_ORACLE", "/tmp/out/custom1/bin/ld.lld"))
    a = ap.parse_args()
    a.dump = os.path.abspath(a.dump)
    os.makedirs("/tmp/t", exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="auld-transcode-", dir="/tmp/t")
    failures = 0

    def build(yaml, kind, macro, name):
        path = f"{tmp}/{name}"
        with open(path + ".yaml", "w") as f:
            f.write(yaml)
        cls, data, machine, _ = kind
        cmd = [a.tools + "/yaml2obj", f"-DCLASS={cls}", f"-DDATA={data}",
               f"-DMACHINE={machine}", path + ".yaml", "-o", path]
        if macro:
            cmd.insert(1, "-D" + macro)
        r = run(cmd)
        if r.returncode:
            sys.exit(f"{' '.join(cmd)}: {r.stderr}")
        return path

    def dump(path):
        r = run([a.dump, os.path.basename(path)], cwd=tmp)
        if r.returncode:
            sys.exit(f"{a.dump} {path}: exit {r.returncode}: {r.stderr}")
        return r.stdout.splitlines()[1:]

    try:
        for label, yaml in ("relocatable", OBJ), ("shared", SHARED):
            ref = None
            for kind in KINDS:
                lines = dump(build(yaml, kind, None, f"{label}-{kind[3]}"))
                lines = [re.sub(r" machine=\d+", "", l) for l in lines]
                errors = [l for l in lines if l.startswith("error: ")]
                if ref is None:
                    ref = lines
                if errors or lines != ref:
                    failures += 1
                    print(f"FAIL {label} {kind[3]}: differs from 64le" +
                          (f" ({errors[0]})" if errors else ""))
                    for x, y in zip(ref, lines):
                        if x != y:
                            print(f"  64le: {x}\n  {kind[3]}: {y}")
                            break
            print(f"{label}: {len(ref)} lines, equal in {len(KINDS)} kinds")

        for yaml, macro in MALFORMED:
            for kind in KINDS:
                name = f"bad-{macro.split('=')[0].lower()}-{kind[3]}"
                path = build(yaml, kind, macro, name)
                ours = [l[7:] for l in dump(path) if l.startswith("error: ")]
                r = run([a.oracle, os.path.basename(path), "-o", name + ".out"], cwd=tmp)
                theirs = [l.split("error: ", 1)[1] for l in r.stderr.splitlines()
                          if "error: " in l]
                if not ours or not theirs or ours[0] != theirs[0]:
                    failures += 1
                    print(f"FAIL {name}:\n  auld: {ours[:1]}\n  ld.lld:  {theirs[:1]}")
                else:
                    print(f"{name}: {ours[0]}")
    finally:
        shutil.rmtree(tmp)
    if failures:
        sys.exit(f"transcode-test: {failures} failures")
    print("transcode-test: passed")


if __name__ == "__main__":
    main()
