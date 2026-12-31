#!/usr/bin/python3 -IS
"""difflink: install as ld.lld to run two linkers on every link and compare.

Environment:
  DIFFLINK_TEST    linker under test (required)
  DIFFLINK_ORACLE  reference linker (default $AULD_ORACLE, else
                   /tmp/out/custom1/bin/ld.lld)
  DIFFLINK_LOG     directory for mismatch records (required)
  DIFFLINK_SCOPE   directory whose files are compared (the test's private
                   directory; tools/lit/run.py --mode diff sets it per test)
  DIFFLINK_NAME    test name for the record (optional)
  DIFFLINK_SKIP    if set, just exec the linker under test (run.py sets it for
                   the tests the oracle fails)

Each link runs the oracle, then the linker under test, with the argv
(including argv[0]), cwd, environment and stdin bytes this wrapper got
(stdin is relayed through a pipe as it arrives and replayed to the second).
The wrapper's exit status (or fatal signal), stdout and stderr are those of
the linker under test, so lit judges the linker under test alone. Both
linkers get pipes as fds 1 and 2, never lit's redirect target (-o - > file);
the test linker's bytes are forwarded when it has exited.
Compared: exit status, stdout, stderr (byte for byte; one merged stream when
fds 1 and 2 are the same file, as with 2>&1) and the final state of every path
under DIFFLINK_SCOPE that either linker created, changed or removed: type,
permission bits and content.

Produced files are found by a directory snapshot, not by parsing options, so
-Map, --reproduce, LLD_REPRODUCE, OUTPUT(), split outputs etc. need no rule:
  1. stat everything under the scope and copy every regular file aside;
  2. run the oracle; move what it changed aside and put the copies back, so
     the scope is as it was (same content, mode, mtime; new inode);
  3. run the linker under test; stat again; compare the two final states.
Blind spots: paths outside the scope (lit tests write only %t and cwd, both
inside); files inside a directory the wrapper cannot list; a redirection
target of the wrapper's own stdin/stdout/stderr (skipped, lit owns it); files
another stage of the same pipeline creates while the link runs (none in
lld/test/ELF: ld.lld is always the first stage and no later stage writes a
file); a rewrite that keeps inode, size, mtime and ctime (needs a kernel
without multigrain timestamps). With LLD_IN_TEST=2 the oracle links twice in
one process; only the state after the second link is seen.

Tolerated, because the oracle differs from itself there (found by running
oracle against oracle over lld/test/ELF) and nothing else:
  - The order of "undefined symbol" / "relocation refers to a discarded
    section" diagnostics among themselves, and of the ">>> referenced by"
    entries inside one. lld collects them from the parallel relocation scan
    (ctx.undefErrs), so their order across input files is a race
    (ELF/undef.s, ELF/hidden-shared-err.s). Every other line must match in
    place, and the diagnostics must be the same set. Only if that order
    differs, their spelling hints (">>> did you mean", ">>> defined in: ")
    are ignored as well: lld gives hints to the first two diagnostics.
  - With --build-id=uuid on the command line: one run of at most 16 differing
    bytes in a file of equal size (the random build ID; ELF/build-id.s).
  - With --shuffle-sections=<glob>=0 (random seed): file content
    (ELF/gnu-ifunc-plt.s).
  - With --lto-emit-llvm and --lto-partitions=N, N > 1: file content. Every
    partition writes its bitcode to the output file and the last one wins
    (ELF/lto/lto-partitions-cache.ll; about 1 oracle run in 30 differs).
  - Bytes inside the intersection of the two ranges of a "file range overlaps
    with" diagnostic of the oracle: the sections are written in parallel to
    the same bytes (ELF/linkerscript/overlapping-sections.s).
  - Time traces: a file or stdout that starts with {"traceEvents":[ on both
    sides is not compared further (pids and durations; ELF/time-trace.s).
  - The stack frames of a crash report, which are the program's own: if both
    linkers died of the same signal, a stream on which both printed
    "Stack dump:" and "0.<tab>Program arguments: ..." matches if it is
    identical through that line and the rest is, on each side, what
    llvm::sys::PrintStackTrace prints: one or more lines
    "#<n> 0x<16 hex digits>[ [<function> ](<module>+0x<hex>)]", or the line
    "Stack dump without symbol names (...):" (no llvm-symbolizer on PATH, as
    under lit) and one or more lines
    "<n> <module> 0x<16 hex digits>[ <function> + <offset>]"; <n> counts
    from 0 (FORCE_LLD_DIAGNOSTICS_CRASH; ELF/crash-report.test).
  - The linker's pid as ".<pid>." in the names of the files it creates and in
    their content and in its streams: DTLTO's temporary files and
    distributor JSON (ELF/dtlto/*.test).
  - With -time-passes on the command line (directly or in a response file):
    stdout and stderr, which hold timings (ELF/lto/timepasses.ll).
  - With --thinlto-cache-policy: which llvmcache-* files exist; pruning by
    size or count picks among entries of equal age
    (ELF/lto/thinlto-cache-warnings.ll).
  - With -pass-remarks*: the order of the lines of stdout and stderr; the
    ThinLTO backends print remarks in parallel
    (ELF/lto/devirt_split_unit_localize.ll).
  - On a stream where both linkers printed "R12 setup stub offset is out of
    range": the order of the diagnostics. lld reports it while it writes the
    sections in parallel (ELF/ppc64-pcrel-call-to-toc-error.s; the oracle's
    order differs in about 1 run in 5, never at --threads=1).
  - The 8 bytes after the .branch_lt section of a PPC64 output that has a
    __toc_save_ symbol: lld's R2 save stub that is out of 34-bit range adds
    its entry while the sections are written, past the section's end, racing
    with the writer of those bytes
    (ELF/ppc64-toc-call-to-pcrel-long-jump.s; about 1 oracle run in 60 differs).

A mismatch creates DIFFLINK_LOG/<id>/ with `record` (one line: test name, cwd,
command, differences; tab separated), the two stdout/stderr captures and the
oracle's version of each differing file that occupies at most 16 MiB.
"""
import os
import re
import select
import struct
import sys
import time

ORACLE = os.environ.get("AULD_ORACLE", "/tmp/out/custom1/bin/ld.lld")
DIR, REG, LNK = 0o040000, 0o100000, 0o120000
TRACE = b'{"traceEvents":['


def kind(mode):
    return mode & 0o170000


def snapshot(scope, skip):
    """{path: sig} of everything below scope; sig[0] is d, f, l or o."""
    snap = {}
    stack = [scope]
    while stack:
        try:
            it = os.scandir(stack.pop())
        except OSError:
            continue
        with it:
            for e in it:
                st = e.stat(follow_symlinks=False)
                k = kind(st.st_mode)
                if (st.st_dev, st.st_ino) in skip:
                    continue
                if k == DIR:
                    stack.append(e.path)
                    sig = ("d", st.st_mode)
                elif k == REG:
                    sig = ("f", st.st_mode, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
                elif k == LNK:
                    sig = ("l", os.readlink(e.path))
                else:
                    sig = ("o", st.st_mode)
                snap[e.path] = sig
    return snap


def extents(fd, st):
    """Data extents of a file; one extent unless the file is sparse."""
    size = st.st_size
    if st.st_blocks * 512 >= size:
        return [(0, size)]
    out, off = [], 0
    while off < size:
        try:
            start = os.lseek(fd, off, os.SEEK_DATA)
        except OSError:  # ENXIO: only a hole is left
            break
        off = os.lseek(fd, start, os.SEEK_HOLE)
        out.append((start, off))
    return out


def copy(src, dst):
    """Copy content, keeping holes; return the source's stat."""
    fi = os.open(src, os.O_RDONLY | getattr(os, "O_NOATIME", 0))
    fo = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        st = os.fstat(fi)
        for off, end in extents(fi, st):
            os.lseek(fo, off, os.SEEK_SET)
            while off < end:
                if sys.platform == "linux":
                    n = os.sendfile(fo, fi, off, end - off)
                else:  # macOS sendfile writes to sockets only
                    n = os.write(fo, os.pread(fi, min(end - off, 1 << 20), off))
                if n == 0:
                    break
                off += n
        os.ftruncate(fo, st.st_size)
        return st
    finally:
        os.close(fi)
        os.close(fo)


def move(src, dst):
    try:
        os.rename(src, dst)
    except OSError:  # other filesystem
        copy(src, dst)
        os.unlink(src)


def first_diff(a, b, start=0):
    """Offset of the first differing byte at or after start, or -1."""
    fa, fb = os.open(a, os.O_RDONLY), os.open(b, os.O_RDONLY)
    try:
        sa, sb = os.fstat(fa), os.fstat(fb)
        if sa.st_size == sb.st_size:
            # Holes read as zeros; only ranges with data on either side matter.
            ranges = sorted(extents(fa, sa) + extents(fb, sb))
        else:
            ranges = [(0, min(sa.st_size, sb.st_size))]
        done = start
        for off, end in ranges:
            off = max(off, done)
            while off < end:
                n = min(end - off, 1 << 20)
                x, y = os.pread(fa, n, off), os.pread(fb, n, off)
                if x != y:
                    lo, hi = 0, min(len(x), len(y))
                    while lo < hi:  # x[:lo] == y[:lo]
                        mid = (lo + hi) // 2
                        if x[lo:mid + 1] == y[lo:mid + 1]:
                            lo = mid + 1
                        else:
                            hi = mid
                    return off + lo
                off += n
            done = max(done, end)
        return -1 if sa.st_size == sb.st_size else min(sa.st_size, sb.st_size)
    finally:
        os.close(fa)
        os.close(fb)


def is_undef(line):
    return ((b"error: undefined " in line or b"warning: undefined " in line)
            and b"symbol: " in line) or b": relocation refers to a " in line


def canon(data, hints):
    """Lines of a diagnostic stream with the racy order (see above) sorted, and
    the undefined-symbol diagnostics in their original order."""
    lines = data.split(b"\n")
    out, slots, blocks, order = [], [], [], []
    i = 0
    while i < len(lines):
        if not is_undef(lines[i]):
            out.append([lines[i]])
            i += 1
            continue
        head = lines[i]
        refs, rest = [], []
        i += 1
        while i < len(lines) and lines[i].startswith(b">>> "):
            if lines[i].startswith(b">>> referenced by "):
                refs.append([lines[i]])
            elif lines[i].startswith(b">>>   ") and refs and not rest:
                refs[-1].append(lines[i])
            elif hints or not lines[i].startswith((b">>> did you mean", b">>> defined in: ")):
                rest.append(lines[i])
            i += 1
        slots.append(len(out))
        out.append(None)
        blocks.append([head] + [x for r in sorted(refs) for x in r] + rest)
        order.append(head)
    for slot, block in zip(slots, sorted(blocks)):
        out[slot] = block
    return out, order


NO_SYMBOLS = (b"Stack dump without symbol names (ensure you have llvm-symbolizer in your PATH or set "
              b"the environment var `LLVM_SYMBOLIZER_PATH` to point to it):")


def crash_head(data):
    """A crash report up to its stack frames; None if data is not just that."""
    import re
    m = re.match(rb"(?s)(.*?\nStack dump:\n0\.\tProgram arguments: [^\n]*\n)(.+\n)\Z", data)
    if not m:
        return None
    frames = m[2].split(b"\n")[:-1]
    form = rb"#%d 0x[0-9a-f]{16}( (.+ )?\(.+\+0x[0-9a-f]+\))?"
    if frames[0] == NO_SYMBOLS and len(frames) > 1:
        del frames[0]
        form = rb"%-2d \S+ +0x[0-9a-f]{16}( .+ \+ \d+)?"
    if all(re.fullmatch(form % n, line) for n, line in enumerate(frames)):
        return m[1]
    return None


def expand(argv):
    """argv with the words of @response files (no quoting), for option tests."""
    out = []
    for a in argv[1:]:
        if a.startswith("@"):
            try:
                with open(a[1:], errors="replace") as f:
                    out += f.read().split()
                continue
            except OSError:
                pass
        out.append(a)
    return out


R12_SETUP = b"R12 setup stub offset is out of range"
# Splits a stream before each line that starts a diagnostic.
DIAGNOSTIC = re.compile(rb"^(?=[^\n:]+: (?:error|warning): )", re.M)


def unpid(data, pid):
    """data with the pid's ".<pid>." made ".<pid>."."""
    return data.replace(b".%d." % pid, b".<pid>.") if pid else data


def same_stream(a, b, crashed=False):
    if a == b or (a.startswith(TRACE) and b.startswith(TRACE)):
        return True
    if crashed and crash_head(a) is not None and crash_head(a) == crash_head(b):
        return True
    (ca, oa), (cb, ob) = canon(a, True), canon(b, True)
    return ca == cb or (oa != ob and canon(a, False)[0] == canon(b, False)[0])


def same_start(a, b, magic):
    with open(a, "rb") as fa, open(b, "rb") as fb:
        return fa.read(len(magic)) == magic == fb.read(len(magic))


def overlaps(diag):
    """File ranges that "file range overlaps with" diagnostics say are shared."""
    lines = diag.split(b"\n")
    out = []
    for i, line in enumerate(lines):
        if b" file range overlaps with " in line:
            try:
                (a, b), (c, d) = ([int(x, 16) for x in ln.split(b"range is [")[1][:-1].split(b", ")]
                                  for ln in lines[i + 1:i + 3])
                out.append((max(a, c), min(b, d)))
            except (IndexError, ValueError):
                pass
    return out


def past_branch_lt(path):
    """The 8 bytes after the .branch_lt of a PPC64 output with an R2 save stub."""
    with open(path, "rb") as f:
        h = f.read(64)
        if b"__toc_save_" not in f.read():
            return []
        if len(h) < 64 or h[:5] != b"\x7fELF\2" or h[5] not in (1, 2):
            return []
        e = "<" if h[5] == 1 else ">"
        if struct.unpack_from(e + "H", h, 18)[0] != 21:  # EM_PPC64
            return []
        shoff, = struct.unpack_from(e + "Q", h, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from(e + "3H", h, 0x3A)
        f.seek(shoff)
        sh = [struct.unpack_from(e + "IIQQQQ", f.read(shentsize)) for _ in range(shnum)]
        if shstrndx >= len(sh):
            return []
        f.seek(sh[shstrndx][4])
        names = f.read(sh[shstrndx][5])
    return [(off + size, off + size + 7) for name, _, _, _, off, size in sh
            if names[name:].startswith(b".branch_lt\0")]


def random_content(argv):
    """True if the oracle's files differ from run to run (see the header)."""
    emit = partitions = False
    for i, a in enumerate(argv):
        if a.startswith(("--shuffle-sections", "-shuffle-sections")):
            if (a.split("=", 1)[1] if "=" in a else "".join(argv[i + 1:i + 2])).endswith("=0"):
                return True
        emit |= a.endswith(("-lto-emit-llvm", "plugin-opt=emit-llvm"))
        partitions |= "lto-partitions=" in a and not a.endswith("lto-partitions=1")
    return emit and partitions


def unequal_at(a, b, ignore, uuid):
    """Offset of the first difference of two files that is not tolerated, or -1."""
    start = 0
    while True:
        off = first_diff(a, b, start)
        if off < 0:
            return -1
        hit = [hi for lo, hi in ignore if lo <= off <= hi]
        if hit:
            start = max(hit) + 1
        elif uuid:
            uuid = False
            start = off + 16
        else:
            return off


class Tee:
    """What has been read from the wrapper's stdin, to feed both linkers."""

    def __init__(self):
        self.data = bytearray()
        self.eof = False


def run(exe, argv, tee, merged):
    """Run exe; return (exit code or -signal, stdout bytes, stderr bytes, pid).
    stdin (if tee) is a pipe that gets tee.data, then fd 0 as it arrives."""
    r1, w1 = os.pipe()
    r2, w2 = (None, w1) if merged else os.pipe()
    actions = [(os.POSIX_SPAWN_DUP2, w1, 1), (os.POSIX_SPAWN_DUP2, w2, 2)]
    r0 = w0 = None
    if tee:
        r0, w0 = os.pipe()
        os.set_blocking(w0, False)
        actions.append((os.POSIX_SPAWN_DUP2, r0, 0))
    try:
        pid = os.posix_spawn(exe, argv, os.environ, file_actions=actions)
    finally:
        for fd in {w1, w2, r0} - {None}:
            os.close(fd)
    bufs = {r1: []}
    if r2 is not None:
        bufs[r2] = []
    live = list(bufs)
    sent = 0
    while live:
        if w0 is not None and tee.eof and sent == len(tee.data):
            os.close(w0)
            w0 = None
        feed = w0 is not None
        readable, writable, _ = select.select(
            live + [0] * (feed and not tee.eof), [w0] * (feed and sent < len(tee.data)), [])
        for fd in readable:
            data = os.read(fd, 1 << 16)
            if fd == 0 and fd not in bufs:
                tee.data += data
                tee.eof = not data
            elif data:
                bufs[fd].append(data)
            else:
                live.remove(fd)
                os.close(fd)
        if writable:
            try:
                sent += os.write(w0, tee.data[sent:sent + 4096])
            except BlockingIOError:
                pass
            except OSError:  # the linker closed its stdin or is gone
                os.close(w0)
                w0 = None
    if w0 is not None:
        os.close(w0)
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    return code, b"".join(bufs[r1]), b"".join(bufs[r2]) if r2 is not None else b"", pid


def quote(s):
    if s and all(c.isalnum() or c in "_@%+=:,./-" for c in s):
        return s
    return "'" + s.replace("'", "'\\''") + "'"


def rmtree(path):
    for e in os.scandir(path):
        if e.is_dir(follow_symlinks=False):
            rmtree(e.path)
        else:
            os.unlink(e.path)
    os.rmdir(path)


class Scope:
    """The snapshot/restore protocol over DIFFLINK_SCOPE."""

    def __init__(self, scope, work):
        self.work = work
        self.skip = set()
        for fd in (0, 1, 2):
            try:
                st = os.fstat(fd)
                self.skip.add((st.st_dev, st.st_ino))
            except OSError:
                pass
        self.scope = scope
        self.pre = snapshot(scope, self.skip)
        self.saved = {}  # path -> copy of its content before the oracle ran
        self.atime = {}
        for n, (path, sig) in enumerate(self.pre.items()):
            if sig[0] == "f":
                try:
                    self.atime[path] = copy(path, f"{work}/p{n}").st_atime_ns
                    self.saved[path] = f"{work}/p{n}"
                except OSError:  # unreadable: the linkers cannot read it either
                    pass
        self.oracle = {}  # path -> (sig or None, stashed file) the oracle left

    def after_oracle(self):
        """Stash what the oracle changed and restore the earlier state."""
        post = snapshot(self.scope, self.skip)
        changed = [p for p in post.keys() | self.pre.keys()
                   if post.get(p) != self.pre.get(p)]
        # Remove the oracle's state, children before parents.
        for n, path in enumerate(sorted(changed, reverse=True)):
            sig = post.get(path)
            stash = None
            if sig is None:
                pass
            elif sig[0] == "f":
                stash = f"{self.work}/o{n}"
                move(path, stash)
            elif sig[0] == "d":
                if self.pre.get(path, "x")[0] != "d":
                    os.rmdir(path)
            else:
                os.unlink(path)
            self.oracle[path] = (sig, stash)
        # Put the earlier state back, parents before children.
        for path in sorted(changed):
            sig = self.pre.get(path)
            if sig is None:
                continue
            if sig[0] == "d":
                if post.get(path, "x")[0] != "d":
                    os.mkdir(path)
                os.chmod(path, sig[1] & 0o7777)
            elif sig[0] == "f" and path in self.saved:
                os.rename(self.saved[path], path)
                os.chmod(path, sig[1] & 0o7777)
                os.utime(path, ns=(self.atime[path], sig[4]))
                self.saved[path] = None  # the live file is the copy now
                st = os.lstat(path)
                self.pre[path] = ("f", st.st_mode, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
            elif sig[0] == "l":
                os.symlink(sig[1], path)

    def compare(self, keep, argv, diag, pids=(None, None)):
        """Differences between the oracle's and the test linker's final state."""
        post = snapshot(self.scope, self.skip)
        diffs = []
        uuid = "--build-id=uuid" in argv or "-build-id=uuid" in argv
        ignore = overlaps(diag)
        shuffled = random_content(argv)
        pruned = any("thinlto-cache-policy" in a for a in expand(argv))
        paths = {p for p in post.keys() | self.pre.keys() if post.get(p) != self.pre.get(p)}
        # A path with the oracle's pid in its name pairs with the test linker's.
        opid, tpid = pids
        groups = {}
        for p in paths | self.oracle.keys():
            key = os.fsdecode(unpid(unpid(os.fsencode(p), opid), tpid))
            groups.setdefault(key, []).append(p)
        for n, key in enumerate(sorted(groups)):
            opath = next((p for p in groups[key] if p in self.oracle or p in self.pre),
                         groups[key][0])
            path = next((p for p in groups[key] if p in post), groups[key][0])
            rel = os.path.relpath(key, self.scope)
            if opath in self.oracle:
                osig, ofile = self.oracle[opath]
            else:  # the oracle left it alone: its final state is the earlier one
                osig, ofile = self.pre.get(opath), self.saved.get(opath)
            tsig = post.get(path)
            what = None
            if osig is None or tsig is None:
                if pruned and os.path.basename(key).startswith("llvmcache-"):
                    pass
                elif osig is not tsig:
                    what = "only the oracle has it" if tsig is None else "only the test linker has it"
            elif osig[0] != tsig[0]:
                what = f"type {osig[0]} vs {tsig[0]}"
            elif osig[0] == "l":
                if osig[1] != tsig[1]:
                    what = f"symlink {osig[1]} vs {tsig[1]}"
            else:
                what = []
                if osig[0] == "f" and ofile and opath != path:
                    with open(ofile, "rb") as fo, open(path, "rb") as ft:
                        if unpid(fo.read(), opid) != unpid(ft.read(), tpid):
                            what.append("differs with the pids made equal")
                elif osig[0] == "f" and ofile and not shuffled:
                    # (No ofile: the path is unchanged, or was unreadable.)
                    off = unequal_at(ofile, path, ignore, uuid and osig[3] == tsig[3])
                    if off >= 0 and (slot := past_branch_lt(ofile)):
                        off = unequal_at(ofile, path, ignore + slot, uuid and osig[3] == tsig[3])
                    if off >= 0 and not same_start(ofile, path, TRACE):
                        what.append(f"differs at offset {off:#x} (sizes {osig[3]} vs {tsig[3]})")
                if osig[1] != tsig[1]:
                    what.append(f"mode {osig[1] & 0o7777:o} vs {tsig[1] & 0o7777:o}")
                what = ", ".join(what)
            if what:
                diffs.append(f"file {rel}: {what}")
                if ofile and osig and osig[0] == "f" and os.stat(ofile).st_blocks <= 32768:
                    os.makedirs(keep, exist_ok=True)
                    os.rename(ofile, f"{keep}/oracle.{n}.{os.path.basename(path)}")
        return diffs


def main():
    argv = sys.argv
    if os.path.basename(argv[0]) != "ld.lld":
        print(__doc__, flush=True)
        return 0
    env = os.environ
    test = env.get("DIFFLINK_TEST")
    log = env.get("DIFFLINK_LOG")
    if test and env.get("DIFFLINK_SKIP"):
        os.execv(test, argv)
    if not test or not log:
        os.write(2, b"difflink: DIFFLINK_TEST and DIFFLINK_LOG must be set\n")
        return 127
    scope = env.get("DIFFLINK_SCOPE")
    ident = f"{os.getpid()}.{time.monotonic_ns()}"
    work = f"{log}/.{ident}"
    os.makedirs(work)

    # A pipe, socket or file on stdin is replayed to both linkers; a tty or
    # /dev/null is inherited.
    tee = Tee() if kind(os.fstat(0).st_mode) in (0o010000, REG, 0o140000) else None
    s1, s2 = os.fstat(1), os.fstat(2)
    merged = (s1.st_dev, s1.st_ino) == (s2.st_dev, s2.st_ino)

    diffs = []
    oracle = state = None
    try:
        if scope and os.path.isdir(scope):
            state = Scope(scope, work)
        oracle = run(env.get("DIFFLINK_ORACLE", ORACLE), argv, tee, merged)
        if state:
            state.after_oracle()
    except Exception as e:
        diffs.append(f"harness error around the oracle run: {e!r}")
        state = None
    tpid = None
    try:
        code, out, err, tpid = run(test, argv, tee, merged)
    except OSError as e:
        code, out, err = 127, b"", f"difflink: cannot run {test}: {e}\n".encode()
    keep = f"{log}/{ident}"
    try:
        opid = oracle[3] if oracle else None
        words = expand(argv)
        timings = any(a.endswith("time-passes") for a in words)
        remarks = any("pass-remarks" in a for a in words)
        if oracle:
            if oracle[0] != code:
                diffs.append(f"exit status {oracle[0]} vs {code}")
            for label, a, b in (("stdout", oracle[1], out), ("stderr", oracle[2], err)):
                a, b = unpid(a, opid), unpid(b, tpid)
                if remarks:
                    a, b = (b"\n".join(sorted(x.split(b"\n"))) for x in (a, b))
                if R12_SETUP in a and R12_SETUP in b:
                    a, b = (b"".join(sorted(DIAGNOSTIC.split(x.replace(b"\n\n", b"\n"))))
                            for x in (a, b))
                if not timings and not same_stream(a, b, oracle[0] == code < 0):
                    diffs.append(label)
        if state:
            diffs += state.compare(keep, argv, oracle[1] + oracle[2] if oracle else b"",
                                   (opid, tpid))
        if diffs:
            os.makedirs(keep, exist_ok=True)
            for name, data in (("oracle.stdout", oracle and oracle[1]), ("test.stdout", out),
                               ("oracle.stderr", oracle and oracle[2]), ("test.stderr", err)):
                if data:
                    with open(f"{keep}/{name}", "wb") as f:
                        f.write(data)
            cmd = [f"{k}={quote(v)}" for k, v in sorted(env.items()) if k.startswith("LLD_")]
            cmd += [quote(a) for a in argv]
            fields = (env.get("DIFFLINK_NAME", "?"), os.getcwd(), " ".join(cmd), "; ".join(diffs))
            with open(f"{keep}/record", "w", errors="surrogateescape") as f:
                f.write("\t".join(x.replace("\t", " ").replace("\n", " ") for x in fields) + "\n")
            os.makedirs(log + "/.mismatch", exist_ok=True)  # read by tools/lit/litformat.py
            open(f"{log}/.mismatch/{fields[0].replace('/', '+')}", "w").close()
        rmtree(work)
    except Exception as e:
        os.makedirs(keep, exist_ok=True)
        with open(f"{keep}/record", "a") as f:
            f.write(f"{env.get('DIFFLINK_NAME', '?')}\t{os.getcwd()}\t\tharness error: {e!r}\n")

    for fd, data in ((1, out), (2, err)):
        try:
            while data:
                data = data[os.write(fd, data):]
        except OSError:
            pass
    if code < 0:  # die of the same signal, without a core dump of python
        import resource
        import signal
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        signal.signal(-code, signal.SIG_DFL)
        os.kill(os.getpid(), -code)
        return 128 - code
    return code


if __name__ == "__main__":
    os._exit(main())
