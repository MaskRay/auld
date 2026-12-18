#!/usr/bin/env python3
"""Compare the script parser with ld.lld on the scripts of lld/test/ELF.

  script-compare.py lit --auld build/release/auld [--name N] [-j N] [--filter RE]
      Runs the lit tests with the oracle as ld.lld, so that every RUN line of a
      test runs, and before each link runs auld on the same command line (same
      argv[0], cwd and environment; stdin is /dev/null). Then classifies each
      link that reads a script (-T, --defsym, --version-script, --dynamic-list
      or a script as an input file):
        identical     same exit status, stdout and stderr
        unsupported   auld printed what the oracle printed first and then the
                      one "linker script ... is not supported yet" error
        no-backend    the same with "writing output is not supported yet"
        non-goal input  auld rejected an input of another target or bitcode
        differs       anything else; each one is listed
      Everything is under /tmp/t/auld-script-<name>; delete it afterwards.

  script-compare.py corpus OUT
      Extracts every script of lld/test/ELF into OUT/<kind>/: files named by
      -T and the like (%s, Inputs/, split-file parts), `echo ... > file`
      scripts, and --defsym arguments.

  script-compare.py fuzz --dump build/asan/auld-script-dump OUT [-j N]
      Parses every corpus file, and every prefix of it that ends at a token
      boundary; reports each parse that crashed or hung.

  script-compare.py truncate --auld build/release/auld --dump DUMP OUT
                             [--samples 200] [--whole]
      Runs both linkers on randomly chosen prefixes (--whole: and on every
      whole file) as `ld.lld -T t.lds` and compares stderr and the exit status.
"""
import argparse, glob, hashlib, json, os, random, re, shutil, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ORACLE = "/tmp/out/custom1/bin/ld.lld"
TESTS = "/data/llvm/lld/test/ELF"
SCRIPT_OPTS = {"script": ("-T", "--script", "-script", "--default-script", "-dT"),
               "version": ("--version-script", "-version-script"),
               "dynamic-list": ("--dynamic-list", "-dynamic-list")}
# A runaway parse must die in its own cgroup, not take the machine with it.
CAP = ["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=1G", "-p", "MemorySwapMax=0", "--"]
UNSUPPORTED = re.compile(rb"ld\.lld: error: linker script .* is not supported yet\n\Z")
NO_BACKEND = b"ld.lld: error: writing output is not supported yet\n"

WRAPPER = r'''#!/usr/bin/python3 -IS
import json, os, re, subprocess, sys, time
AULD, ORACLE, LOG = %r, %r, %r
argv = sys.argv
merged = os.fstat(1)[:3] == os.fstat(2)[:3]
err = subprocess.STDOUT if merged else subprocess.PIPE
def run(exe, stdin):
    try:
        p = subprocess.run(argv, executable=exe, stdin=stdin, stdout=subprocess.PIPE,
                           stderr=err, timeout=100)
        return p.returncode, p.stdout, p.stderr or b""
    except subprocess.TimeoutExpired as e:
        return "timeout", e.stdout or b"", e.stderr or b""
# An input file that is a linker script: text with a script command in it.
implicit = False
for i, a in enumerate(argv[1:], 1):
    if not a.startswith("-") and argv[i - 1] not in ("-o", "--output", "-Map"):
        try:
            with open(a, "rb") as f:
                head = f.read(1 << 16)
            implicit |= (not head.startswith((b"\x7fELF", b"!<arch>", b"!<thin>", b"BC\xc0\xde"))
                         and b"\0" not in head
                         and bool(re.search(rb"\b(INPUT|GROUP|OUTPUT|OUTPUT_FORMAT|OUTPUT_ARCH|SECTIONS|ENTRY"
                                            rb"|EXTERN|SEARCH_DIR|TARGET|INCLUDE|VERSION|MEMORY|PHDRS|PROVIDE"
                                            rb"|PROVIDE_HIDDEN|HIDDEN|ASSERT|REGION_ALIAS|NOCROSSREFS"
                                            rb"|NOCROSSREFS_TO|OVERWRITE_SECTIONS)\b|=", head)))
        except OSError:
            pass
w = run(AULD, subprocess.DEVNULL)
o = run(ORACLE, None)
m = re.search(r"/obj/test/(.*?)\.dir", os.getcwd())
rec = {"test": m[1] if m else "?", "cwd": os.getcwd(), "argv": argv[1:], "implicit": implicit,
       "auld": [w[0], w[1].decode("latin1"), w[2].decode("latin1")],
       "oracle": [o[0], o[1].decode("latin1"), o[2].decode("latin1")]}
with open("%%s/%%d.%%d.json" %% (LOG, os.getpid(), time.time_ns()), "w") as f:
    json.dump(rec, f)
sys.stdout.buffer.write(o[1])
sys.stdout.flush()
sys.stderr.buffer.write(o[2])
sys.exit(o[0] if isinstance(o[0], int) and o[0] >= 0 else 1)
'''


def uses_script(rec):
    if rec["implicit"]:
        return True
    for a in rec["argv"]:
        name = a.split("=")[0]
        if any(name in opts for opts in SCRIPT_OPTS.values()):
            return True
        if name in ("--defsym", "-defsym"):
            return True
        if a.startswith("-T") and not re.match(r"-T(text|data|bss|rodata)", a):
            return True
    return False


def classify(rec):
    (wrc, wout, werr), (orc, oout, oerr) = rec["auld"], rec["oracle"]
    wout, werr, oout, oerr = (s.encode("latin1") for s in (wout, werr, oout, oerr))
    if (wrc, wout, werr) == (orc, oout, oerr):
        return "identical"
    # 2>&1 puts the diagnostics on stdout.
    wall, oall = wout + werr, oout + oerr
    for kind, tail in (("unsupported", UNSUPPORTED), ("no-backend", re.compile(re.escape(NO_BACKEND) + rb"\Z"))):
        m = tail.search(wall)
        if m and wrc == 1 and oall.startswith(wall[:m.start()]):
            exact = oall == wall[:m.start()]
            return kind if exact else kind + ", oracle prints more later"
    if re.search(rb"targets other than x86-64, x32, i386 and little-endian AArch64|: LTO is not supported", wall):
        return "non-goal input"
    return "differs"


def cmd_lit(args):
    work = "/tmp/t/auld-script-" + args.name
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work + "/records")
    wrapper = work + "/wrapper"
    with open(wrapper, "w") as f:
        f.write(WRAPPER % (os.path.abspath(args.auld), ORACLE, work + "/records"))
    os.chmod(wrapper, 0o755)
    cmd = [sys.executable, HERE + "/../tools/lit/run.py", "--linker", wrapper,
           "--name", "script-" + args.name + "-lit", "-j", str(args.j)]
    if args.filter:
        cmd += ["--filter", args.filter]
    print(subprocess.run(cmd + args.tests, stdout=subprocess.PIPE, text=True).stdout.strip())
    report(work)


def report(work):
    counts, tests, differs = {}, set(), []
    total = 0
    for path in glob.glob(work + "/records/*.json"):
        rec = json.load(open(path))
        total += 1
        if not uses_script(rec):
            continue
        kind = classify(rec)
        tests.add(rec["test"])
        counts[kind] = counts.get(kind, 0) + 1
        # A parse-time diagnostic test: the oracle fails and names a script line.
        if rec["oracle"][0] not in (0,) and kind == "identical":
            counts["identical, oracle fails"] = counts.get("identical, oracle fails", 0) + 1
        if kind == "differs":
            differs.append(rec)
    print(f"{total} links, {sum(v for k, v in counts.items() if ', oracle fails' not in k)}"
          f" of them read a script, in {len(tests)} tests")
    for kind in sorted(counts):
        print(f"  {counts[kind]:5} {kind}")
    differs.sort(key=lambda r: (r["test"], r["argv"]))
    with open(work + "/differs.txt", "w") as f:
        for rec in differs:
            f.write(f"== {rec['test']}: cd {rec['cwd']} && ld.lld {' '.join(rec['argv'])}\n")
            for who in ("oracle", "auld"):
                rc, out, err = rec[who]
                f.write(f"-- {who} exit {rc}\n{out}{err}")
    print(f"  the {len(differs)} that differ are in {work}/differs.txt")


def run_lines(text):
    """The RUN lines of a test, continuation lines joined."""
    lines, cur = [], None
    for ln in text.split("\n"):
        m = re.match(r"^\s*(?:#|//|;)+\s*RUN:\s?(.*)$", ln)
        if not m:
            continue
        part = m[1].rstrip()
        cur = part if cur is None else cur + " " + part
        if cur.endswith("\\"):
            cur = cur[:-1]
        else:
            lines.append(cur)
            cur = None
    return lines


def unquote(tok):
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in "\"'":
        body = tok[1:-1]
        return re.sub(r'\\(["\\$`])', r"\1", body) if tok[0] == '"' else body
    return tok


TOKEN = re.compile(r'''"(?:[^"\\]|\\.)*"|'[^']*'|>>|[|&;<>]|[^\s|&;<>"']+(?:"(?:[^"\\]|\\.)*"|'[^']*'|[^\s|&;<>"'])*''')


def cmd_corpus(args):
    seen, n = set(), 0

    def emit(kind, test, name, content):
        nonlocal n
        key = (kind, content)
        if not content.strip() or key in seen:
            return
        seen.add(key)
        d = f"{args.out}/{kind}"
        os.makedirs(d, exist_ok=True)
        base = re.sub(r"[^A-Za-z0-9_.-]", "_", os.path.relpath(test, TESTS) + "__" + name)
        with open(f"{d}/{n:05d}_{base[-100:]}", "w", errors="surrogateescape") as f:
            f.write(content)
        n += 1

    for root, _, files in sorted(os.walk(TESTS)):
        for fn in sorted(files):
            test = os.path.join(root, fn)
            try:
                text = open(test, errors="surrogateescape").read()
            except OSError:
                continue
            if "/Inputs/" in test:
                continue
            # split-file parts, by name.
            parts, cur = {}, None
            for ln in text.split("\n"):
                m = re.match(r"^(?:#|//|;)--- (\S+)", ln)
                if m:
                    cur = m[1]
                    parts[cur] = []
                elif cur:
                    parts[cur].append(ln)
            echoed, uses = {}, {}
            for line in run_lines(text):
                toks = TOKEN.findall(line)
                # echo "text" > file, echo "text" >> file
                i = 0
                while i < len(toks):
                    if toks[i] == "echo":
                        j = i + 1
                        words = []
                        while j < len(toks) and toks[j] not in ("|", "&", ";", ">", ">>", "<"):
                            if not (toks[j] == "-e" and not words):
                                words.append(unquote(toks[j]))
                            j += 1
                        if j + 1 < len(toks) and toks[j] in (">", ">>"):
                            target = toks[j + 1]
                            body = " ".join(words) + "\n"
                            echoed[target] = (echoed.get(target, "") if toks[j] == ">>" else "") + body
                        i = j
                    i += 1
                # which file each script option names
                linker = False
                for i, tok in enumerate(toks):
                    if i == 0 or toks[i - 1] in ("|", "&", ";", "not"):
                        linker = "ld.lld" in tok or tok == "not"
                    if not linker:
                        continue
                    opt, _, val = tok.partition("=")
                    for kind, opts in SCRIPT_OPTS.items():
                        if opt in opts:
                            arg = val or (toks[i + 1] if i + 1 < len(toks) else "")
                            uses[unquote(arg)] = kind
                    if tok.startswith("-T") and len(tok) > 2 and not re.match(r"-T(text|data|bss|rodata)", tok):
                        uses[tok[2:]] = "script"
                    if opt in ("--defsym", "-defsym"):
                        arg = val and tok.partition("=")[2] or (toks[i + 1] if i + 1 < len(toks) else "")
                        emit("defsym", test, "defsym", unquote(arg))
            for target, kind in uses.items():
                if target in echoed:
                    emit(kind, test, os.path.basename(target), echoed[target])
                elif target in ("%s", "%p/" + fn, "%S/" + fn):
                    emit(kind, test, "self", text)
                elif re.match(r"%[pS]/", target):
                    path = os.path.join(root, target[3:])
                    if os.path.isfile(path):
                        emit(kind, test, os.path.basename(path), open(path, errors="surrogateescape").read())
                else:
                    part = target.split("/")[-1]
                    for name, body in parts.items():
                        if name.split("/")[-1] == part:
                            emit(kind, test, name, "\n".join(body) + "\n")
            # Scripts that are only included, or given as input files.
            for target, body in echoed.items():
                if target not in uses and re.search(r"\.(lds|ld|script|inc|t|x)$", target):
                    emit("script", test, os.path.basename(target), body)
            for name, body in parts.items():
                if name not in [u.split("/")[-1] for u in uses] and re.search(r"\.(lds|ld|script|inc|t|x)$", name):
                    emit("script", test, name, "\n".join(body) + "\n")
    for kind in sorted(os.listdir(args.out)):
        print(f"{kind}: {len(os.listdir(args.out + '/' + kind))} scripts")


def corpus_files(out):
    for kind in sorted(os.listdir(out)):
        for fn in sorted(os.listdir(f"{out}/{kind}")):
            yield kind, f"{out}/{kind}/{fn}"


def cmd_fuzz(args):
    env = dict(os.environ, UBSAN_OPTIONS="halt_on_error=1", ASAN_OPTIONS="detect_leaks=0")

    def one(item):
        kind, path = item
        whole = subprocess.run(CAP + [args.dump, "--kind=" + kind, path], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=env, cwd=os.path.dirname(path))
        cut = subprocess.run(CAP + [args.dump, "--kind=" + kind, "--truncate", path], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, env=env, cwd=os.path.dirname(path))
        m = re.search(r"(\d+) prefixes, (\d+) failed", cut.stdout)
        return path, whole.returncode, int(m[1]) if m else 0, int(m[2]) if m else -1, cut.stdout

    files = list(corpus_files(args.out))
    ok = errors = prefixes = 0
    bad = []
    with ThreadPoolExecutor(args.j) as pool:
        for path, rc, n, failed, log in pool.map(one, files):
            prefixes += n
            if rc == 0:
                ok += 1
            elif rc == 1:
                errors += 1
            if rc not in (0, 1) or failed:
                bad.append(f"{path}: whole file exit {rc}\n{log}")
    print(f"{len(files)} scripts: {ok} parse, {errors} have a diagnostic, "
          f"{len(files) - ok - errors} crashed; {prefixes} prefixes, "
          f"{len(bad)} scripts with a crash or a hang")
    for b in bad:
        print(b)
    sys.exit(1 if bad else 0)


def cmd_truncate(args):
    rnd = random.Random(args.seed)
    cases, whole = [], []
    for kind, path in corpus_files(args.out):
        offs = subprocess.run([args.dump, "--boundaries", path], stdout=subprocess.PIPE, text=True).stdout.split()
        cases += [(kind, path, int(o)) for o in offs[:-1]]
        whole.append((kind, path, int(offs[-1])))
    cases = rnd.sample(cases, min(args.samples, len(cases))) + (whole if args.whole else [])
    work = "/tmp/t/auld-script-truncate"
    shutil.rmtree(work, ignore_errors=True)
    bindir = work + "/bin"
    os.makedirs(bindir)
    os.symlink(os.path.abspath(args.auld), bindir + "/ld.lld")
    os.makedirs(work + "/oracle")
    os.symlink(ORACLE, work + "/oracle/ld.lld")

    def one(case):
        i, (kind, path, off) = case
        d = f"{work}/{i}"
        os.makedirs(d)
        data = open(path, "rb").read()[:off]
        with open(d + "/t.lds", "wb") as f:
            f.write(data)
        opt = {"script": ["-T", "t.lds"], "version": ["--version-script", "t.lds"],
               "dynamic-list": ["--dynamic-list", "t.lds"],
               "defsym": ["--defsym", data.decode("latin1").rstrip("\n")]}[kind]
        res = []
        for exe in (work + "/oracle/ld.lld", bindir + "/ld.lld"):
            try:
                p = subprocess.run(CAP + ["timeout", "5", exe] + opt, cwd=d, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=20)
                res.append((p.returncode, p.stdout, p.stderr))
            except subprocess.TimeoutExpired:
                res.append((124, b"", b""))
        return kind, path, off, res

    same, oracle_crash, diffs = 0, 0, []
    with ThreadPoolExecutor(args.j) as pool:
        for kind, path, off, (o, w) in pool.map(one, enumerate(cases)):
            if o == w:
                same += 1
            elif o[0] not in (0, 1):  # a signal, timeout's 124 or the cgroup's kill
                oracle_crash += 1
                print(f"oracle exit {o[0]}: {path} --prefix={off}: auld exit {w[0]}: {w[2].decode('latin1').strip()[:200]}")
            else:
                diffs.append((kind, path, off, o, w))
    print(f"{len(cases)} prefixes: {same} identical, {oracle_crash} where the oracle crashes or hangs, {len(diffs)} differ")
    for kind, path, off, o, w in diffs:
        print(f"== {kind} {path} --prefix={off}\n-- oracle exit {o[0]}\n{o[2].decode('latin1')}"
              f"-- auld exit {w[0]}\n{w[2].decode('latin1')}")
    shutil.rmtree(work, ignore_errors=True)
    sys.exit(1 if diffs else 0)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("lit")
    s.add_argument("--auld", required=True)
    s.add_argument("--name", default="cmp")
    s.add_argument("-j", type=int, default=8)
    s.add_argument("--filter")
    s.add_argument("tests", nargs="*")
    s = sub.add_parser("report")
    s.add_argument("work")
    s = sub.add_parser("corpus")
    s.add_argument("out")
    s = sub.add_parser("fuzz")
    s.add_argument("--dump", required=True)
    s.add_argument("-j", type=int, default=1)
    s.add_argument("out")
    s = sub.add_parser("truncate")
    s.add_argument("--auld", required=True)
    s.add_argument("--dump", required=True)
    s.add_argument("--samples", type=int, default=200)
    s.add_argument("--whole", action="store_true", help="also compare every whole file")
    s.add_argument("--seed", type=int, default=1)
    s.add_argument("-j", type=int, default=1)
    s.add_argument("out")
    args = p.parse_args()
    for attr in ("auld", "dump"):
        if getattr(args, attr, None):
            setattr(args, attr, os.path.abspath(getattr(args, attr)))
    if args.cmd == "report":
        report(args.work)
    else:
        globals()["cmd_" + args.cmd](args)


if __name__ == "__main__":
    main()
