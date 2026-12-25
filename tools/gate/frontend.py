#!/usr/bin/env python3
"""Front-end regression gate: auld against the oracle while auld writes no output.

  frontend.py [--auld build/release/auld] [--quick] [--baseline tools/gate/baseline]
  frontend.py --freeze tools/gate/baseline RUN_DIR RUN_DIR...

Parts (--only takes a comma separated subset):
  matrix     Option variants of clang-release and, without --quick, godot-debug
             (one link at a time), each at --threads=1 and 8 with --trace
             --why-extract --print-archive-stats -o /dev/null (no --cref:
             lld writes the table after layout, which a link that auld
             refuses does not reach). Compared:
             exit status, stdout (hashed as it streams, never stored), stderr
             and the two files. A auld run is judged against the oracle's run
             at either thread count: the oracle's own order of some diagnostics
             depends on its thread count.
  threads    clang-release with --trace -y malloc --warn-backrefs at
             --threads=1,4,8,28, three times: all twelve auld runs must agree.
  symvector  The symbol table's symVector against the global symbols of the
             oracle's .symtab, which lld emits in symVector order: an inversion
             is a .symtab global that auld has before its predecessor. Checked
             on the benchmarks and on every link of the lit sweep whose oracle
             output has a .symtab. auld cannot print symVector, so the working
             tree is copied to <out>/symdump, symdump.patch is applied and the
             copy is built with the release preset. What the patch must add
             is in HOOK below; if it no longer applies or builds, the gate
             says so and exits 2.
  lit        tools/lit/run.py over the x86-64 goal tests (the oracle's pass
             list minus nongoal.txt minus tests that only mention aarch64) with
             a shadow wrapper as ld.lld: each invocation first runs auld with
             the same argv, cwd, environment and stdin, then the oracle, whose
             streams and exit status the test sees. So every link of a test is
             compared, not only those before the first that auld cannot do.
             Works only while auld writes no file a test reads back.
  repro      Bugs found in review, 30 runs each at --threads=16 with a 5 s
             timeout: dup-group (two SHT_GROUP sections with one signature in
             one object) and comdat-growth (the COMDAT table grows while
             workers use it). The verdict is that of the worst run.

Verdicts, best first:
  identical  exit status and every compared stream and file are equal.
  prefix     auld's stderr ends with "... is not supported yet" errors; without
             them it is a prefix of the oracle's stderr, auld's stdout is a
             prefix of the oracle's (equal, in the matrix) and the files are
             equal. The note says how many bytes the oracle printed beyond.
  DIFFERENT  anything else, a timeout included.
A lit test has the worst verdict of its links; its note has one letter per link.

Result directory (default /tmp/t/auld-gate-<name>): summary.json and
verdicts.txt, one line per item: key, verdict, size, digest, note (tab
separated). size counts what auld reproduced (bytes of output, matched
symbols, agreeing runs); digest is of auld's own output with the run's
directories replaced, so both compare across runs.

--baseline DIR compares with DIR/verdicts.txt, items of this run only:
  REGRESSION  a worse verdict (of a lit test or of one of its links), or the
              same verdict with a smaller size
  PROGRESS    the opposite
  CHANGED     still DIFFERENT, but auld's output is not what it was
  XFAIL       a reproducer that is DIFFERENT in the baseline and still is
Exit status: 1 if there is a regression, else 2 if a part could not run, else
3 if an item changed (the gate cannot tell better from worse there: look,
then refresh the baseline), else 0.
--freeze writes a baseline from several runs: an item on which they disagree
(the oracle is not deterministic there) becomes "unstable" and is never
compared. Refresh:
  for i in 1 2 3; do frontend.py --name b$i; done
  frontend.py --freeze tools/gate/baseline /tmp/t/auld-gate-b{1,2,3}
"""
import bisect
import hashlib
import mmap
import os
import re
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.realpath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
ORACLE = os.environ.get("AULD_ORACLE", "/tmp/out/custom1/bin/ld.lld")
TOOLS = os.path.dirname(ORACLE)
BENCH = "/data/tmp/bench"
LLD_TEST = os.environ.get("AULD_LLVM_SRC", "/data/llvm") + "/lld/test"
RANK = {"DIFFERENT": 0, "prefix": 1, "identical": 2}
PARTS = ("matrix", "threads", "symvector", "lit", "repro")
HOOK = """\
tools/gate/symdump.patch must add, after symbol resolution and before the back
end (at 79d8485: between writeMapAndCref(ctx) and writeResult(ctx) in
src/Driver.cpp), code that does this when the environment variable
LLD_DUMP_SYMS is set: write to the file it names the name of every symbol in
the symbol table's symVector, in symVector order, one per line. The name only:
no version suffix, no other field."""


# Comparison, shared by the matrix, the reproducers and the lit wrapper.

def strip_not_supported(err):
    """err without its trailing "is not supported yet" errors; None if it has none."""
    lines = err.splitlines(keepends=True)
    n = len(lines)
    while n and b"error: " in lines[n - 1] and lines[n - 1].endswith(b" is not supported yet\n"):
        n -= 1
    return b"".join(lines[:n]) if n < len(lines) else None


def size(stream):
    """A stream is its bytes, or (sha256, length) if it was hashed as it came."""
    return len(stream) if isinstance(stream, bytes) else stream[1]


def classify(o, w):
    """(verdict, bytes of the oracle's output that auld reproduced)."""
    same_files = o.get("files") == w.get("files")
    if same_files and all(o[k] == w[k] for k in ("rc", "out", "err")):
        return "identical", size(w["out"]) + len(w["err"])
    err = strip_not_supported(w["err"])
    out_prefix = (o["out"].startswith(w["out"]) if isinstance(w["out"], bytes)
                  else o["out"] == w["out"])
    if err is not None and same_files and out_prefix and o["err"].startswith(err):
        return "prefix", size(w["out"]) + len(err)
    return "DIFFERENT", 0


def fingerprint(run):
    err = hashlib.sha256(run["err"]).hexdigest()
    return hashlib.sha256(repr((run["rc"], run["out"], err, run.get("files"))).encode()).hexdigest()[:12]


def symtab_globals(path):
    """Names of the global symbols in an ELF64LE file's .symtab, in order; None without one."""
    try:
        with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ) as d:
            if d[:6] != b"\x7fELF\x02\x01":
                return None
            shoff = struct.unpack_from("<Q", d, 0x28)[0]
            shentsize, shnum = struct.unpack_from("<HH", d, 0x3A)
            for sh in range(shoff, shoff + shnum * shentsize, shentsize):
                typ, off, sz, link, info = struct.unpack_from("<4xI16xQQII", d, sh)
                if typ != 2:  # SHT_SYMTAB
                    continue
                strtab = struct.unpack_from("<Q", d, shoff + link * shentsize + 0x18)[0]
                names = []
                for sym in range(off + info * 24, off + sz, 24):
                    start = strtab + struct.unpack_from("<I", d, sym)[0]
                    names.append(d[start:d.find(b"\0", start)])
                return names
    except (OSError, ValueError, struct.error):
        pass
    return None


def order_check(symvector, globals_):
    """(matched, missing, inversions) of .symtab's globals against symVector."""
    where = {}
    for i, name in enumerate(symvector):
        where.setdefault(name, []).append(i)  # foo and foo@v1 are two symbols named foo
    last, matched, missing, inversions = -1, 0, 0, 0
    for name in globals_:
        at = where.get(name) or where.get(name.split(b"@")[0])
        if not at:
            missing += 1  # made by the back end
            continue
        matched += 1
        k = bisect.bisect_right(at, last)  # the next symbol of that name after the last match
        if k == len(at):
            inversions += 1
        else:
            last = at[k]
    return matched, missing, inversions


def read_names(path):
    try:
        with open(path, "rb") as f:
            names = f.read().split(b"\n")[:-1]
        os.unlink(path)
        return names
    except OSError:
        return None


# The lit sweep's ld.lld.

def shadow_link(auld, dump, log, work):
    """Runs auld (recorded), the dump build if any, then the oracle, which the test sees."""
    argv = sys.argv
    # The test's private directory is the cwd, or after cd %p part of an argument.
    m = re.search(re.escape(work) + r"/obj/test/(.*?)\.dir/",
                  "\0".join([os.getcwd() + "/"] + argv))
    test = m[1] if m else "unknown"
    try:  # lit closes a stdin that is not redirected, so this ends
        piped = os.fstat(0).st_mode & 0o170000 in (0o010000, 0o100000)
        stdin = sys.stdin.buffer.read() if piped else b""
    except OSError:
        stdin = b""
    merged = os.path.samestat(os.fstat(1), os.fstat(2))  # 2>&1: one stream, order included

    def run(exe, timeout=None, env=None):
        try:
            p = subprocess.run(argv, executable=exe, input=stdin, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT if merged else subprocess.PIPE,
                               timeout=timeout, env=env)
        except subprocess.TimeoutExpired:
            return {"rc": "timeout", "out": b"", "err": b""}
        return {"rc": p.returncode, "out": b"" if merged else p.stdout,
                "err": p.stdout if merged else p.stderr}

    def norm(r):
        return dict(r, out=r["out"].replace(work.encode(), b"@"),
                    err=r["err"].replace(work.encode(), b"@"))

    w = norm(run(auld, 20))
    syms = f"{log}/{os.getpid()}.syms"
    if dump:
        run(dump, 20, dict(os.environ, LLD_DUMP_SYMS=syms))
    o = run(ORACLE)
    verdict, matched_bytes = classify(norm(o), w)
    order = "- - -"
    names = read_names(syms)
    if names is not None and o["rc"] == 0:
        out = "a.out"
        for i, a in enumerate(argv):
            if a in ("-o", "--output") and i + 1 < len(argv):
                out = argv[i + 1]
            elif a.startswith("--output="):
                out = a[9:]
            elif a.startswith("-o") and len(a) > 2:
                out = a[2:]
        globals_ = symtab_globals(out)
        if globals_ is not None:
            order = "%d %d %d" % order_check(names, globals_)
    with open(f"{log}/{test.replace('/', '+')}", "a") as f:
        f.write(f"{verdict[0].upper()} {matched_bytes} {fingerprint(w)} {order}\n")
    for fd, data in ((1, o["out"]), (2, o["err"])):
        try:
            while data:
                data = data[os.write(fd, data):]
        except OSError:  # the reader is gone
            pass
    if o["rc"] < 0:
        os.kill(os.getpid(), -o["rc"])
    os._exit(o["rc"])


# The parts. Each returns rows (key, verdict, size, digest, note).

def response(bench):
    with open(f"{BENCH}/{bench}/response.txt") as f:
        toks = [t for t in f.read().split("\n") if t]
    assert toks[-2] == "-o", bench
    return toks[:-2]


def hash_stream(f, token):
    """(sha256, length) of a stream in which token is replaced by @."""
    h, n, tail = hashlib.sha256(), 0, b""
    keep = len(token) - 1
    while True:
        chunk = f.read(1 << 20)
        if not chunk:
            break
        data = (tail + chunk).replace(token, b"@")
        data, tail = data[:-keep], data[-keep:]
        h.update(data)
        n += len(data)
    h.update(tail)
    return h.hexdigest(), n + len(tail)


def link(exe, args, bench, tmp, out, env=None):
    """One benchmark link as ld.lld to /dev/null; nothing of it stays on disk."""
    files = [f"{tmp}.why", f"{tmp}.stats"]
    cmd = ["ld.lld"] + args + [f"--why-extract={files[0]}", f"--print-archive-stats={files[1]}",
                               "-o", "/dev/null"]
    with open(tmp + ".err", "w+b") as errf:
        p = subprocess.Popen(cmd, executable=exe, cwd=f"{BENCH}/{bench}", env=env,
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errf)
        timer = threading.Timer(300, p.kill)
        timer.start()
        stdout = hash_stream(p.stdout, out.encode())
        rc = p.wait()
        timer.cancel()
        errf.seek(0)
        err = errf.read().replace(out.encode(), b"@")
    os.unlink(tmp + ".err")
    hashes = []
    for path in files:
        try:
            with open(path, "rb") as f:
                hashes.append(hashlib.sha256(f.read()).hexdigest())
            os.unlink(path)
        except OSError:
            hashes.append(None)
    return {"rc": rc, "out": stdout, "err": err, "files": hashes}


def variants(bench, toks, aux):
    """{name: (tokens, options)}: the implementer's variants (i-*, any benchmark) and
    the behavior verifier's (named files of one benchmark)."""
    V = {}

    def add(name, t, *options):
        V[name] = (t, list(options))

    def around(t, i, n, before, after):
        return t[:i] + [before] + t[i:i + n] + [after] + t[i + n:]

    def without(t, *drop):
        return [x for x in t if x not in drop]

    def before(t, anchor, *new):
        i = t.index(anchor)
        return t[:i] + list(new) + t[i:]

    def auxfile(name, text):
        with open(f"{aux}/{bench}-{name}", "w") as f:
            f.write(text)
        return f"{aux}/{bench}-{name}"

    WA, NWA, SL, EL = "--whole-archive", "--no-whole-archive", "--start-lib", "--end-lib"
    objs = [i for i, x in enumerate(toks) if x.endswith(".o") and "crt" not in os.path.basename(x)]
    archives = [i for i, x in enumerate(toks) if x.endswith(".a")]
    add("base", toks)
    add("backrefs", toks, "--warn-backrefs")
    add("gc", toks, "--gc-sections")
    add("shared", ["-shared" if x == "-pie" else x for x in toks])
    add("no-as-needed", ["--no-as-needed" if x == "--as-needed" else x for x in toks])
    add("i-startlib", around(toks, objs[0], objs[-1] - objs[0] + 1, SL, EL))
    add("i-whole", around(toks, archives[len(archives) // 2], 3, WA, NWA))
    add("i-undef", toks, "-u", "pthread_create", "-u", "_ZN4llvm3sys7Process4ExitEib",
        "-u", "no_such_symbol_xyz")
    add("i-wrap", toks, "--wrap=malloc")
    add("i-tracesym", toks, "-y", "malloc", "-y", "memcpy")
    add("i-noasneeded", without(toks, "--as-needed"))
    add("i-static", [x for x in without(toks, "-lrt", "-ldl", "-lstdc++", "-lm", "-lgcc_s", "-lc",
                                        "-lpthread", "-pie", "--export-dynamic", "-export-dynamic")
                     if not x.endswith(".so")], "--unresolved-symbols=ignore-all")
    add("i-undefglob", toks, "--undefined-glob=*Target*Info*")

    if bench == "clang-release":
        L = "src/llvm-project/build-release/lib/libLLVM"
        DRV = "src/llvm-project/build-release/tools/clang/tools/driver/CMakeFiles/clang.dir/driver.cpp.o"
        LINK = "_ZN4llvm7remarks12RemarkLinker4linkENS_9StringRefENS0_6FormatE"
        PARSE = "_ZN4llvm7remarks11parseFormatENS_9StringRefE"
        DLANG = "_ZN4llvm13dlangDemangleESt17basic_string_viewIcSt11char_traitsIcEE"
        drv = toks.index(DRV)
        t = list(toks)
        a, b = t.index(L + "MC.a"), t.index(L + "Support.a")
        t[a], t[b] = t[b], t[a]
        add("swap", t)
        moved = [L + "Remarks.a", L + "Support.a", L + "Demangle.a"]
        front = before(without(toks, *moved), L + "AArch64CodeGen.a", *moved)
        add("front", front, "--warn-backrefs")
        add("front-fatal", front, "--warn-backrefs", "--fatal-warnings")
        add("front-exclude", front, "--warn-backrefs", "--warn-backrefs-exclude=*Support.a",
            "--warn-backrefs-exclude=*/libLLVMRem[a-z]rks.a")
        add("startlib", around(toks, drv, 5, SL, EL))
        t = around(toks, toks.index("usr/lib/x86_64-linux-gnu/Scrt1.o"), 3, SL, EL)
        add("startlib-all", around(t, t.index(DRV), 5, SL, EL))
        add("whole", around(toks, toks.index(L + "BinaryFormat.a"), 1, WA, NWA))
        core2 = [i for i, x in enumerate(toks) if x == L + "Core.a"][1]
        add("whole-dup", around(toks, core2, 1, WA, NWA))
        add("u-late", toks, "-u", LINK, "-u", "no_such_symbol_xyz", "--undefined=" + DLANG)
        add("u-glob", toks, "--undefined-glob=_ZN4llvm7remarks12RemarkLinker*",
            "--undefined-glob=_ZN4llvm6object[A-E]*")
        add("wrap", toks, "--wrap=malloc", "--wrap=" + PARSE, "--wrap", "no_such_symbol_xyz")
        add("y", toks, "-y", "malloc", "-y", PARSE, "--trace-symbol=no_such_symbol_xyz",
            "-y", DLANG, "-y", "_ZTVN4llvm3cl6OptionE", "-y", "environ")
        add("y-wrap", toks, "-y", "malloc", "-y", "__wrap_malloc", "-y", "__real_malloc",
            "--wrap=malloc")
        add("bstatic", before(toks, "-lrt", "-Bstatic"))
        add("bstatic-mid", before(before(toks, "-lstdc++", "-Bstatic"), "-lm", "-Bdynamic"))
        add("exclude-libs", toks,
            "--exclude-libs=libLLVMSupport.a:libLLVMDemangle.a,libclangBasic.a")
        add("exclude-libs-all", toks, "--exclude-libs", "ALL")
        add("defsym", toks, "--defsym=auld_foo=0x1000", "--defsym", "auld_bar=main")
        add("drop", without(toks, L + "Demangle.a"))
        add("drop-zdefs", without(toks, L + "Demangle.a", "-lm"), "-z", "defs", "--error-limit=5")
        add("drop-ignore", without(toks, L + "Demangle.a"), "--unresolved-symbols=ignore-all")
        dup = toks[:drv + 3] + ["./" + toks[drv], "./" + toks[drv + 1]] + toks[drv + 3:]
        add("dup", dup)
        add("dup-nolimit", dup, "--error-limit=0")
        add("dup-allow", dup, "--allow-multiple-definition")
        a = toks.index(L + "Remarks.a")
        add("dup-whole", toks[:a] + [WA, toks[a], "./" + toks[a], NWA] + toks[a + 1:],
            "--error-limit=0")
        missing = toks[:40] + ["no/such/file.o", "-lnosuchlib", "-l:nosuch.a"] + toks[40:]
        add("missing", missing + ["another-missing.a"])
        add("missing-limit1", missing, "--error-limit=1")
        add("unknown", toks, "--no-as-neded", "--trace-symbl=foo", "--thread=4", "-z", "nwo",
            "--hash-style=gun", "--exclude-lib=x", "-zrelro-foo", "--warn-backref",
            "--undefined-globb=x")
        add("unknown2", toks, "--whole-archiv", "--build-id=foo", "-O9", "--icf=some",
            "--sort-section=bogus", "--compress-debug-sections=bz2", "--no-pie-x", "-m",
            "elf_x86_65")
        add("no-demangle", toks, "--no-demangle")
        add("r-pie", toks, "-r")
        add("verscript", toks, "--version-script=" + auxfile(
            "v.ver", 'V1 { global: extern "C++" { "llvm::remarks::parseFormat(llvm::StringRef)";'
            " llvm::cl::*; }; _ZN4llvm3sys*; main; local: _ZN5clang4Sema*; };\n"
            "V2 { global: no_such_sym; LLVMInitializeX86*; } V1;\n"))
        add("verscript-noundef", toks, "--no-undefined-version", "--version-script=" + auxfile(
            "v2.ver", "V1 { global: no_such_sym; main; malloc; local: *; };\nV1 { global: foo; };\n"))
        dynlist = auxfile("d.list", '{ main; extern "C++" { "llvm::remarks::parseFormat'
                          '(llvm::StringRef)"; }; _ZN4llvm2cl*; };\n')
        add("dynlist", without(toks, "--export-dynamic"), "--dynamic-list=" + dynlist,
            "--export-dynamic-symbol=LLVMInitializeX86Target",
            "--export-dynamic-symbol-list=" + dynlist)
        libz, libzstd = "usr/lib/x86_64-linux-gnu/libz.so", "usr/lib/x86_64-linux-gnu/libzstd.so"
        add("script-input", before(without(toks, libz, libzstd, L + "Remarks.a"), "-lrt", auxfile(
            "in.lds", f"/* c */ INPUT({libz})\nGROUP( AS_NEEDED ( {libzstd} -lm ) {L}Remarks.a )\n"
            f"OUTPUT_FORMAT(elf64-x86-64)\nSEARCH_DIR(usr/lib)\nEXTERN({LINK})\n")))
        add("script-bad", before(toks, "-lrt", auxfile(
            "bad.lds", f"INPUT({libz})\nGROUP(nosuchlib.a -lnosuch2)\nFOO(bar)\n")))
        add("static-pie", without(toks, "--export-dynamic"), "-static")
        add("entry", toks, "-e", LINK, "--warn-backrefs", "-y", "_start")
        add("zopts", toks, "-z", "muldefs", "-z", "nodelete", "-z", "max-page-size=0x1001",
            "-z", "stack-size=abc", "--image-base=0x123")
        add("symordering", toks, "--warn-symbol-ordering", "--symbol-ordering-file=" + auxfile(
            "order.txt", f"main\nno_such_fn\n{PARSE}\n"))
        add("retain", toks, "--no-allow-shlib-undefined", "--no-gnu-unique",
            "--retain-symbols-file=" + auxfile("retain.txt", "main\nno_such_fn\n"))
    else:
        M, SFX = "src/godot/bin/obj/", ".linuxbsd.editor.dev.x86_64"
        ICU = f"{M}modules/text_server_adv/libicu_builtin{SFX}.a"
        CORE, SCENE, MAIN = (f"{M}{x}/lib{x}{SFX}.a" for x in ("core", "scene", "main"))
        FT = f"{M}modules/freetype/libfreetype_builtin{SFX}.a"
        OBJ0 = f"{M}platform/linuxbsd/crash_handler_linuxbsd{SFX}.o"
        NEXT = "_ZN12icu_78_godot9BytesTrie8Iterator4nextER10UErrorCode"
        FREE = "_ZN6Memory11free_staticEPvb"
        obj0, ft = toks.index(OBJ0), toks.index(FT)
        t = list(toks)
        a, b = t.index(CORE), t.index(SCENE)
        t[a], t[b] = t[b], t[a]
        add("swap", t)
        add("front", before(without(toks, CORE, ICU), MAIN, CORE, ICU), "--warn-backrefs")
        add("startlib", around(toks, obj0, toks.index(MAIN) - obj0, SL, EL))
        add("whole", around(toks, ft, 1, WA, NWA))
        add("u-late", toks, "-u", NEXT, "-u", "no_such_symbol_xyz")
        add("wrap", toks, "--wrap=" + FREE, "--wrap=uprv_free_78_godot", "--wrap=malloc")
        add("y", toks, "-y", FREE, "-y", "uprv_free_78_godot", "-y", "malloc", "-y", NEXT,
            "-y", "nope")
        add("bstatic", without(toks, "-Bdynamic"))
        add("exclude-libs", toks, f"--exclude-libs=libcore{SFX}.a,libstdc++.a")
        add("drop", without(toks, FT))
        add("dup", toks[:obj0 + 2] + ["./" + OBJ0] + toks[obj0 + 2:])
        add("dup-nolimit", toks[:obj0 + 2] + ["./" + OBJ0, "./" + toks[obj0 + 1]] + toks[obj0 + 2:],
            "--error-limit=0")
        add("dup-whole", toks[:ft] + [WA, FT, "./" + FT, NWA] + toks[ft + 1:], "--error-limit=0")
        add("missing", toks[:30] + ["no/such/file.o", "-lnosuchlib"] + toks[30:])
        add("unknown", toks, "--no-as-neded", "--exportdynamic", "-z", "nwo")
        add("verscript", toks, "--version-script=" + auxfile(
            "v.ver", 'V1 { global: extern "C++" { "Memory::free_static(void*, bool)";'
            " CrashHandler::*; }; uprv_*; local: _ZN4Node*; };\n"))
        add("u-glob", toks, "--undefined-glob=_ZN12icu_78_godot9BytesTrie8Iterator*")
    seen = {}
    return {name: v for name, v in V.items() if seen.setdefault(repr(v), name) == name}


def matrix(bench, auld, out, jobs):
    from concurrent.futures import ThreadPoolExecutor

    def one(item):
        name, (toks, options) = item
        rsp = f"{out}/aux/{bench}-{name}.rsp"
        with open(rsp, "w") as f:
            f.write("\n".join(toks) + "\n")
        runs = {(who, t): link(exe, ["@" + rsp, "--trace", f"--threads={t}"] + options,
                               bench, f"{out}/tmp/{bench}-{name}-{who}{t}", out)
                for who, exe in (("w", auld), ("o", ORACLE)) for t in (1, 8)}
        rows = []
        for t, other in ((1, 8), (8, 1)):
            w = runs["w", t]
            o = max((runs["o", t], runs["o", other]), key=lambda o: RANK[classify(o, w)[0]])
            verdict, matched = classify(o, w)
            note = f"rc={o['rc']}/{w['rc']}"
            if verdict == "prefix":
                note += f" oracle+{size(o['out']) + len(o['err']) - matched}"
            if verdict == "DIFFERENT":
                err = strip_not_supported(w["err"])
                parts = [k for k in ("out", "files") if o[k] != w[k]]
                parts += ["err"] * (not o["err"].startswith(w["err"] if err is None else err))
                note += " differs: " + ",".join(parts or ["rc"])
            if runs["o", 1] != runs["o", 8]:
                note += " (oracle: t1 != t8)"
            rows.append((f"matrix/{bench}/{name}/t{t}", verdict, matched, fingerprint(w), note))
        return rows

    with ThreadPoolExecutor(jobs) as pool:
        return [r for rows in pool.map(one, variants(bench, response(bench), out + "/aux").items())
                for r in rows]


def threads(auld, out):
    args = response("clang-release") + ["--trace", "-y", "malloc", "--warn-backrefs"]
    prints = [fingerprint(link(auld, args + [f"--threads={t}"], "clang-release",
                               f"{out}/tmp/threads", out))
              for _ in range(3) for t in (1, 4, 8, 28)]
    same = prints.count(prints[0])
    return [("threads/clang-release", "identical" if same == len(prints) else "DIFFERENT", same,
             prints[0], f"{len(prints)} runs, {len(set(prints))} distinct outputs")]


def build_dump(out):
    """The working tree with symdump.patch, built in <out>/symdump; None if that fails."""
    import shutil
    tree = out + "/symdump"
    shutil.copytree(ROOT, tree, ignore=shutil.ignore_patterns("build*", ".git", ".omc"))
    # -F0: the context must match, or patch would put the hunk at its old line number.
    for cmd in (["patch", "-p1", "-F0", "-i", HERE + "/symdump.patch"],
                ["cmake", "--preset", "release"],
                ["cmake", "--build", "--preset", "release", "--target", "auld"]):
        p = subprocess.run(cmd, cwd=tree, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if p.returncode:
            print(f"symvector: `{' '.join(cmd)}` failed in {tree}:\n{p.stdout[-2000:]}\n{HOOK}")
            return None
    return tree + "/build/release/auld"


def symvector(bench, dump, out):
    toks, tmp = response(bench) + ["--threads=8"], f"{out}/tmp/{bench}"
    link(dump, toks, bench, tmp, out, dict(os.environ, LLD_DUMP_SYMS=tmp + ".syms"))
    names = read_names(tmp + ".syms")
    subprocess.run(["ld.lld"] + toks + ["-o", tmp + ".out"], executable=ORACLE,
                   cwd=f"{BENCH}/{bench}", stdin=subprocess.DEVNULL, timeout=300)
    globals_ = symtab_globals(tmp + ".out")
    os.unlink(tmp + ".out")
    if names is None or globals_ is None:
        return [(f"symvector/{bench}", "DIFFERENT", 0, "-", "no symVector dump or no .symtab")]
    matched, missing, inversions = order_check(names, globals_)
    return [(f"symvector/{bench}", "DIFFERENT" if inversions else "identical", matched, "-",
             f"symVector={len(names)} globals={len(globals_)} missing={missing}"
             f" inversions={inversions}")]


def lit_tests():
    ref = ROOT + "/tools/lit/reference/"
    with open(ref + "nongoal.txt") as f:
        nongoal = {ln.split("\t")[0] for ln in f}
    tests = []
    with open(ref + "pass.txt") as f:
        for test in f.read().split():
            with open(f"{LLD_TEST}/{test}", errors="replace") as t:
                text = t.read()
            other = re.search("aarch64|arm64", text, re.I) and not re.search("x86[_-]64", text)
            if test not in nongoal and not other:
                tests.append(test)
    return tests


def lit(auld, dump, out, name):
    import shutil
    work, log = f"/tmp/t/auld-lit-gate-{name}", out + "/lit/log"
    os.makedirs(log)
    wrapper = out + "/lit/ld.lld"
    with open(wrapper, "w") as f:
        f.write(f"#!{sys.executable} -IS\nimport sys\nsys.path.insert(0, {HERE!r})\n"
                f"import frontend\nfrontend.shadow_link({auld!r}, {dump!r}, {log!r}, {work!r})\n")
    os.chmod(wrapper, 0o755)
    p = subprocess.run([sys.executable, ROOT + "/tools/lit/run.py", "--linker", wrapper, "--name",
                        "gate-" + name, "--out", out + "/lit"] + lit_tests(),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print("lit: " + p.stdout.strip().replace("\n", "\nlit: "))
    shutil.rmtree(work, ignore_errors=True)
    rows = []
    for entry in sorted(os.listdir(log)):
        with open(f"{log}/{entry}") as f:
            links = [ln.split() for ln in f]
        test = entry.replace("+", "/")
        letters = "".join(ln[0] for ln in links)
        verdict = next(v for v in RANK if v[0].upper() in letters)  # RANK lists the worst first
        digest = hashlib.sha256("".join(ln[2] for ln in links).encode()).hexdigest()[:12]
        rows.append((f"lit/{test}", verdict, sum(int(ln[1]) for ln in links), digest, letters))
        checked = [[int(x) for x in ln[3:]] for ln in links if ln[3] != "-"]
        if checked:
            matched, missing, inversions = (sum(c[i] for c in checked) for i in range(3))
            rows.append((f"symvector-lit/{test}", "DIFFERENT" if inversions else "identical",
                         matched, "-",
                         f"links={len(checked)} missing={missing} inversions={inversions}"))
    return rows, p.returncode


def repro(auld, out):
    rows = []
    for name, build, args in (
            ("dup-group", [TOOLS + "/yaml2obj", HERE + "/repro/dup-group.yaml", "-o", "dup.o"],
             ["dup.o", "--cref", "-y", "inb"]),
            ("comdat-growth", [sys.executable, HERE + "/repro/comdat-growth.py", "."], ["a.o"])):
        d = f"{out}/repro/{name}"
        os.makedirs(d)
        subprocess.run(build, cwd=d, check=True)

        def run(exe):
            try:
                p = subprocess.run(["ld.lld"] + args + ["-o", "/dev/null", "--threads=16"],
                                   executable=exe, cwd=d, stdin=subprocess.DEVNULL,
                                   capture_output=True, timeout=5)
            except subprocess.TimeoutExpired:
                return {"rc": "timeout", "out": b"", "err": b""}
            return {"rc": p.returncode, "out": p.stdout, "err": p.stderr}

        o = run(ORACLE)
        runs = [run(auld) for _ in range(30)]
        verdicts = [classify(o, w)[0] for w in runs]
        note = ", ".join(f"{verdicts.count(v)} {v}" for v in RANK if v in verdicts)
        note += f" ({sum(w['rc'] == 'timeout' for w in runs)} timeouts) of 30 runs"
        rows.append((f"repro/{name}", min(verdicts, key=RANK.get), 0, "-", note))
    return rows


# Result files and the baseline.

def read_rows(d):
    with open(d + "/verdicts.txt") as f:
        return {r[0]: (r[1], int(r[2]), r[3], r[4])
                for r in (ln.rstrip("\n").split("\t") for ln in f)}


def write_rows(d, rows):
    with open(d + "/verdicts.txt", "w") as f:
        f.writelines("\t".join(map(str, (key,) + rows[key])) + "\n" for key in sorted(rows))


def group(key):
    return "/".join(key.split("/")[:2 if key.startswith("matrix/") else 1])


def counts(rows):
    out = {}
    for key, row in rows.items():
        c = out.setdefault(group(key), {"identical": 0, "prefix": 0, "DIFFERENT": 0})
        c[row[0]] = c.get(row[0], 0) + 1
    return out


def compare(rows, base):
    """{kind: [line]} of this run's items against the baseline's."""
    found = {"REGRESSION": [], "PROGRESS": [], "CHANGED": [], "XFAIL": []}
    for key in sorted(rows.keys() & base.keys()):
        b, r = base[key], rows[key]
        if b[0] == "unstable":
            continue
        worse_link = key.startswith("lit/") and len(r[3]) == len(b[3]) and any(
            "DPI".index(x) < "DPI".index(y) for x, y in zip(r[3], b[3]))
        delta = RANK[r[0]] - RANK[b[0]] or -worse_link or r[1] - b[1]
        kind = ("REGRESSION" if delta < 0 else "PROGRESS" if delta > 0
                else "XFAIL" if r[0] == "DIFFERENT" and key.startswith("repro/")
                else "CHANGED" if r[0] == "DIFFERENT" and r[2] != b[2] else None)
        if kind:
            found[kind].append(f"{key}: {b[0]} {b[1]} ({b[3]}) -> {r[0]} {r[1]} ({r[3]})")
    return found


def freeze(dst, runs):
    import json
    tables = [read_rows(d) for d in runs]
    rows = {}
    for key in set().union(*tables):
        seen = [t.get(key) for t in tables]
        if all(s is not None and s[:3] == seen[0][:3] for s in seen):
            rows[key] = seen[0]
        else:
            rows[key] = ("unstable", 0, "-", " | ".join(
                "not run" if s is None else f"{s[0]} {s[1]} {s[2]}" for s in seen))
    os.makedirs(dst, exist_ok=True)
    write_rows(dst, rows)
    with open(runs[0] + "/summary.json") as f:
        summary = json.load(f)
    summary.pop("compare", None)
    summary.update(frozen_from=len(runs), counts=counts(rows), expected_fail=sorted(
        k for k, r in rows.items() if k.startswith("repro/") and r[0] == "DIFFERENT"))
    with open(dst + "/summary.json", "w") as f:
        json.dump(summary, f, indent=1, sort_keys=True)
        f.write("\n")
    unstable = sorted(k for k, r in rows.items() if r[0] == "unstable")
    print(f"{dst}: {len(rows)} items from {len(runs)} runs, {len(unstable)} unstable")
    for key in unstable:
        print(f"unstable {key}: {rows[key][3]}")


def main():
    import argparse
    import json
    import shutil
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--auld", default=ROOT + "/build/release/auld", help="linker under test")
    p.add_argument("--quick", action="store_true", help="skip godot-debug")
    p.add_argument("--name", default="run", help="result directory /tmp/t/auld-gate-NAME")
    p.add_argument("--only", default=",".join(PARTS), help="parts to run: " + ",".join(PARTS))
    p.add_argument("--baseline", metavar="DIR", help="compare with DIR/verdicts.txt")
    p.add_argument("--freeze", nargs="+", metavar="DIR",
                   help="write the baseline DIR from the result directories that follow")
    args = p.parse_args()
    if args.freeze:
        return freeze(args.freeze[0], args.freeze[1:])
    only = args.only.split(",")
    if set(only) - set(PARTS):
        p.error("--only: unknown part")
    auld = os.path.abspath(args.auld)
    out = "/tmp/t/auld-gate-" + args.name
    shutil.rmtree(out, ignore_errors=True)
    for sub in ("aux", "tmp"):
        os.makedirs(f"{out}/{sub}")
    benches = ["clang-release"] + ["godot-debug"] * (not args.quick)
    git = lambda *a: subprocess.run(("git", "-C", ROOT) + a, capture_output=True, text=True).stdout
    summary = {"head": git("rev-parse", "HEAD").strip(),
               "dirty": bool(git("status", "--porcelain", "--untracked-files=no")),
               "auld": auld, "oracle": ORACLE, "benchmarks": benches, "parts": only, "seconds": {}}
    with open(auld, "rb") as f:
        summary["auld_sha256"] = hashlib.sha256(f.read()).hexdigest()
    rows, failed, start = {}, [], time.time()

    def part(name, fn, *a):
        t = time.time()
        got = fn(*a)
        summary["seconds"][name] = round(time.time() - t, 1)
        return got

    def add(got):
        rows.update({r[0]: r[1:] for r in got})

    dump = None
    if "symvector" in only:
        dump = part("symdump build", build_dump, out)
        if not dump:
            failed.append("symvector")
    if "lit" in only:
        got, status = part("lit", lit, auld, dump, out, args.name)
        add(got)
        if status or not got:
            failed.append("lit")
    if "matrix" in only:
        add(part("matrix/clang-release", matrix, "clang-release", auld, out, 4))
    if "threads" in only:
        add(part("threads", threads, auld, out))
    if "repro" in only:
        add(part("repro", repro, auld, out))
    for bench in benches:  # godot-debug: last and one link at a time, 6.5 GB each
        if dump:
            add(part("symvector/" + bench, symvector, bench, dump, out))
        if "matrix" in only and bench != "clang-release":
            add(part("matrix/" + bench, matrix, bench, auld, out, 1))
    shutil.rmtree(out + "/tmp")
    summary["seconds"]["total"] = round(time.time() - start, 1)
    summary["counts"] = counts(rows)
    summary["failed_parts"] = failed
    write_rows(out, rows)
    for name, c in sorted(summary["counts"].items()):
        print(f"{name}: " + ", ".join(f"{k} {v}" for k, v in c.items()))
    summary["items"] = {k: [r[0], r[3]] for k, r in rows.items()
                        if k.startswith(("symvector/", "threads/", "repro/"))}
    for key, (verdict, note) in sorted(summary["items"].items()):
        print(f"{key}: {verdict} ({note})")
    status = 2 if failed else 0
    if failed:
        print("could not run: " + ", ".join(failed))
    if args.baseline:
        base = read_rows(args.baseline)
        found = compare(rows, base)
        for kind, lines in found.items():
            for ln in lines:
                print(f"{kind} {ln}")
        unstable = sum(base[k][0] == "unstable" for k in rows.keys() & base.keys())
        print(f"baseline {args.baseline}: " + ", ".join(f"{len(v)} {k}" for k, v in found.items())
              + f"; {unstable} unstable and {len(base.keys() - rows.keys())} baseline items not"
              f" compared, {len(rows.keys() - base.keys())} new items")
        summary["compare"] = found
        status = 1 if found["REGRESSION"] else status or 3 * bool(found["CHANGED"])
    with open(out + "/summary.json", "w") as f:
        json.dump(summary, f, indent=1, sort_keys=True)
        f.write("\n")
    print(f"{summary['seconds']['total']} s; {out}/summary.json, verdicts.txt")
    sys.exit(status)


if __name__ == "__main__":
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
    import heavy  # beside builds and tests, inside a memory-capped scope
    heavy.enter(shared=True)
    main()
