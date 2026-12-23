#!/usr/bin/env python3
"""Compare two ELF files section by section: tools/elfcmp.py REFERENCE OUTPUT [-n DIFFS]"""
import mmap, struct, sys


class Elf:
    def __init__(self, path):
        f = open(path, "rb")
        self.b = b = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        self.ehdr = b[:64]
        phoff, shoff = struct.unpack_from("<QQ", b, 32)
        phnum, _, shnum, strndx = struct.unpack_from("<HHHH", b, 56)
        self.ph = [struct.unpack_from("<IIQQQQQQ", b, phoff + 56 * i) for i in range(phnum)]
        sh = [struct.unpack_from("<IIQQQQIIQQ", b, shoff + 64 * i) for i in range(shnum)]
        st = sh[strndx][4]
        self.sh = [(b[st + s[0]:b.find(b"\0", st + s[0])].decode(),) + s[1:] for s in sh]

    def data(self, s):
        return b"" if s[1] == 8 else self.b[s[4]:s[4] + s[5]]

    def funcs(self):
        syms = []
        tab = next((s for s in self.sh if s[1] == 2), None)
        if tab:
            st = self.sh[tab[6]][4]
            for i in range(tab[5] // 24):
                n, info, _, shndx, v, size = struct.unpack_from("<IBBHQQ", self.b, tab[4] + 24 * i)
                if size:
                    syms.append((v, size, n + st))
        return sorted(syms)


F = "name type flags addr offset size link info align entsize".split()


def first_diffs(x, y, limit):
    out, i, n = [], 0, min(len(x), len(y))
    while i < n and len(out) < limit:
        if x[i:i + 65536] == y[i:i + 65536]:
            i += 65536
            continue
        e = min(i + 65536, n)
        while i < e and len(out) < limit:
            if x[i] != y[i]:
                i &= ~7
                out.append((i, x[i:i + 16].hex(" "), y[i:i + 16].hex(" ")))
                i += 16
            else:
                i += 1
    return out


def main():
    a, b = Elf(sys.argv[1]), Elf(sys.argv[2])
    limit = int(sys.argv[4]) if len(sys.argv) > 4 else 5
    bad = 0
    if a.ehdr != b.ehdr:
        bad = 1
        print("ELF header\n  %s\n  %s" % (a.ehdr.hex(" "), b.ehdr.hex(" ")))
    for i in range(max(len(a.ph), len(b.ph))):
        x, y = (e.ph[i] if i < len(e.ph) else None for e in (a, b))
        if x != y:
            bad = 1
            print("program header %d\n  %s\n  %s" % (i, *(p and " ".join("%x" % v for v in p) for p in (x, y))))
    na, nb = [s[0] for s in a.sh], [s[0] for s in b.sh]
    if na != nb:
        bad = 1
        missing, extra = [n for n in na if n not in nb], [n for n in nb if n not in na]
        print("section names\n  missing %s\n  extra %s" % (missing, extra))
    other = {s[0]: s for s in b.sh}
    syms = None
    for s in a.sh:
        t = other.get(s[0])
        if not t:
            continue
        for f, x, y in zip(F[1:], s[1:], t[1:]):
            if x != y:
                bad = 1
                print("%s: %s %#x, got %#x" % (s[0], f, x, y))
        for off, x, y in first_diffs(a.data(s), b.data(t), limit):
            bad = 1
            where = ""
            if s[2] & 2:
                syms = a.funcs() if syms is None else syms
                import bisect
                va = s[3] + off
                k = bisect.bisect(syms, (va + 1,)) - 1
                if k >= 0 and va < syms[k][0] + syms[k][1]:
                    n = syms[k][2]
                    where = " in %s+%#x" % (a.b[n:a.b.find(b"\0", n)].decode(), va - syms[k][0])
            print("%s+%#x%s\n  %s\n  %s" % (s[0], off, where, x, y))
    if not bad:
        same = len(a.b) == len(b.b) and first_diffs(a.b, b.b, 1) == []
        print("identical" if same else
              "sections equal, but bytes outside them differ: %s" % first_diffs(a.b, b.b, limit))
        bad = not same
    sys.exit(bad)


main()
