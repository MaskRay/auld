#!/usr/bin/env python3
"""What a link does to the file that is in its output's place.

  tools/check/outfile.py --linker build/release/auld [--dir DIR ...] [-v]

The linker may take over the pages of the file it replaces. Nobody must be
able to tell: for every kind of old file below, the output's bytes and
permission bits and what other names, descriptors and mappings of the old
file show afterwards must be what the oracle leaves. The inode tells which
way the linker went, and each case says which one is right: `reuse` (the old
inode is the new output) or `new`. --no-reuse expects `new` everywhere (the
oracle, or a linker without the feature, as on hosts other than Linux).

The input is 3 MiB of random bytes linked with -b binary, so the output is
over the size below which the linker does not bother. Each case runs at
--threads=8, a `reuse` one at --threads=1 too, in every --dir (default: a tmpfs directory under /tmp/t and
an ext4 one next to the linker), which are removed afterwards.
Exit status: 0 all cases pass, 1 a case fails, 2 usage.
"""
import argparse, hashlib, mmap, os, shutil, stat, subprocess, sys, time

ORACLE = os.environ.get("AULD_ORACLE", "/tmp/out/custom1/bin/ld.lld")
BLOB = 3 << 20
LINUX = sys.platform == "linux"


def sha(data):
    return hashlib.sha256(data).hexdigest()[:16]


def file_state(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return "absent"
    if not stat.S_ISREG(st.st_mode):
        return f"type {stat.S_IFMT(st.st_mode):o}"
    with open(path, "rb") as f:
        return f"mode {st.st_mode & 0o7777:o} nlink {st.st_nlink} size {st.st_size} sha {sha(f.read())}"


class Case:
    """One kind of old file: prepare() makes it and returns the inode whose
    reuse is in question; after() adds what else must be compared."""
    args = ()
    umask = 0o022
    tmpfs = ext4 = True

    def __init__(self, name, expect, size=None, mode=0o755, **kw):
        self.name, self.expect, self.size, self.mode = name, expect, size, mode
        self.__dict__.update(kw)

    def old_bytes(self, new_size):
        n = new_size if self.size is None else int(new_size * self.size)
        return b"x" * n

    def prepare(self, d, new_size):
        with open(d + "/out", "wb") as f:
            f.write(self.old_bytes(new_size))
        os.chmod(d + "/out", self.mode)
        return os.stat(d + "/out").st_ino

    def after(self, d):
        return []

    def cleanup(self, d):
        for n in ("out", "out2", "target"):
            if os.path.lexists(d + "/" + n):
                os.unlink(d + "/" + n)


class NoFile(Case):
    def prepare(self, d, new_size):
        return None


class HardLink(Case):
    def prepare(self, d, new_size):
        ino = super().prepare(d, new_size)
        os.link(d + "/out", d + "/out2")
        return ino

    def after(self, d):
        return ["out2: " + file_state(d + "/out2")]


class Symlink(Case):
    def prepare(self, d, new_size):
        with open(d + "/target", "wb") as f:
            f.write(self.old_bytes(new_size))
        os.symlink("target", d + "/out")
        return os.stat(d + "/target").st_ino

    def after(self, d):
        return ["target: " + file_state(d + "/target")]


class Held(Case):
    """Another process has the old file open, or mapped with the descriptor
    closed, or runs it: it must keep seeing the old contents."""
    def prepare(self, d, new_size):
        if self.how == "exec":
            shutil.copy("/bin/sleep", d + "/out")
            with open(d + "/out", "ab") as f:
                f.write(b"\0" * new_size)
            self.proc = subprocess.Popen([d + "/out", "30"])
            time.sleep(0.05)
            return os.stat(d + "/out").st_ino
        ino = super().prepare(d, new_size)
        self.f = open(d + "/out", "r+b" if self.how == "open-rw" else "rb")
        if self.how == "mmap":
            self.map = mmap.mmap(self.f.fileno(), 0, prot=mmap.PROT_READ)
            self.f.close()
        return ino

    def after(self, d):
        if self.how == "exec":
            alive = self.proc.poll() is None
            self.proc.kill()
            self.proc.wait()
            return [f"old process alive: {alive}"]
        if self.how == "mmap":
            r = sha(self.map[:])
            self.map.close()
        else:
            self.f.seek(0)
            r = sha(self.f.read())
            self.f.close()
        return ["holder reads: " + r]


class Input(Case):
    """The old file is the link's own input."""
    args = ("self",)

    def old_bytes(self, new_size):
        return bytes(range(256)) * (BLOB // 256)


class Xattr(Case):
    def prepare(self, d, new_size):
        ino = super().prepare(d, new_size)
        os.setxattr(d + "/out", "user.auld", b"1")
        return ino


class Evicted(Case):
    tmpfs = False  # tmpfs keeps its pages

    def prepare(self, d, new_size):
        ino = super().prepare(d, new_size)
        fd = os.open(d + "/out", os.O_RDONLY)
        os.fsync(fd)
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        os.close(fd)
        return ino


CASES = [
    NoFile("no old file", "new"),
    Case("same size", "reuse"),
    Case("smaller", "reuse", size=0.5),
    Case("larger, within a quarter", "reuse", size=1.2),
    Case("larger", "new", size=1.5),
    Case("empty", "new", size=0),
    Case("mode 600", "reuse", mode=0o600),
    Case("setuid, umask 077", "reuse", mode=0o4755, umask=0o077),
    Case("read-only", "new", mode=0o444),
    Case("link fails before the output is opened", "new", args=("--defsym=a=nosuch",)),
    Case("small output", "new", args=("small",)),
    HardLink("hard link", "new"),
    Symlink("symlink", "new"),
    Held("open elsewhere", "new", how="open"),
    Held("open for writing elsewhere", "new", how="open-rw"),
    Held("mapped elsewhere", "new", how="mmap"),
    Held("running", "new", how="exec"),
    Input("the output is an input", "new"),
] + ([  # os.setxattr and os.posix_fadvise are Linux-only
    Xattr("extended attribute", "new"),
    Evicted("not in the page cache", "new"),
] if LINUX else [])


def run_case(case, ld, d, threads, new_size):
    """State lines after the link, and whether the old inode is the output."""
    old = os.umask(case.umask)
    try:
        ino = case.prepare(d, new_size)
        inp = "small" if "small" in case.args else "out" if "self" in case.args else "blob"
        args = [a for a in case.args if a not in ("small", "self")]
        r = subprocess.run(["ld.lld", "-m", "elf_x86_64", "-b", "binary", inp, "-o", "out",
                            f"--threads={threads}", "--build-id=none"] + args, executable=ld,
                           cwd=d, capture_output=True, text=True, timeout=60)
        state = [f"exit {r.returncode}", "stderr: " + r.stderr.strip(),
                 "out: " + file_state(d + "/out")] + case.after(d)
        reused = ino is not None and os.path.exists(d + "/out") and \
            not os.path.islink(d + "/out") and os.stat(d + "/out").st_ino == ino and r.returncode == 0
        left = sorted(n for n in os.listdir(d) if n.startswith("out.tmp"))
        if left:
            state.append(f"left behind: {left}")
        return state, reused
    finally:
        case.cleanup(d)
        os.umask(old)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--linker", required=True)
    ap.add_argument("--oracle", default=ORACLE)
    ap.add_argument("--dir", action="append", help="scratch parent directory (repeatable)")
    ap.add_argument("--no-reuse", action="store_true", help="the linker never takes over the old file")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    ld = os.path.abspath(a.linker)
    dirs = a.dir or ["/tmp/t", os.path.dirname(ld)]
    fails = total = 0
    for parent in dirs:
        d = os.path.join(os.path.abspath(parent), f"auld-outfile-{os.getpid()}")
        os.makedirs(d)
        try:
            fstype = subprocess.run(["stat", "-f", "-c", "%T", d], capture_output=True,
                                    text=True).stdout.strip() if LINUX else sys.platform
            with open(d + "/blob", "wb") as f:
                f.write(os.urandom(BLOB))
            with open(d + "/small", "wb") as f:
                f.write(b"small")
            ref, _ = run_case(CASES[0], a.oracle, d, 1, 0)
            new_size = int(ref[2].split(" size ")[1].split()[0])
            for case in CASES:
                if not (case.tmpfs if fstype == "tmpfs" else case.ext4):
                    continue
                for threads in (1, 8) if case.expect == "reuse" else (8,):
                    total += 1
                    try:
                        want, _ = run_case(case, a.oracle, d, threads, new_size)
                        got, reused = run_case(case, ld, d, threads, new_size)
                    except OSError as e:
                        print(f"skip {fstype}: {case.name}: {e}")
                        break
                    expect = "new" if a.no_reuse or not LINUX else case.expect
                    bad = [f"  oracle: {w}\n  linker: {g}" for w, g in zip(want, got) if w != g]
                    if len(want) != len(got):
                        bad.append(f"  oracle: {want}\n  linker: {got}")
                    if (expect == "reuse") != reused:
                        bad.append(f"  the old inode {'is' if reused else 'is not'} the output; expected: {expect}")
                    if bad:
                        fails += 1
                        print(f"FAIL {fstype}: {case.name}, --threads={threads}\n" + "\n".join(bad))
                    elif a.verbose:
                        print(f"ok   {fstype}: {case.name}, --threads={threads}: {'reused' if reused else 'new inode'}")
        finally:
            shutil.rmtree(d, ignore_errors=True)
    print(f"outfile: {total} cases, {fails} failures")
    sys.exit(1 if fails else 0)


main()
