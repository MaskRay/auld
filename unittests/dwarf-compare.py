#!/usr/bin/env python3
"""Compare auld-dwarf-dump with llvm-dwarfdump on object files.

For each object: the CU list, the unit DIE address ranges, every line table
(directories, files, rows) and the gnu_pubnames/gnu_pubtypes sets, each put in
one normalized form from both tools. Prints match counts per category.

  dwarf-compare.py --dump build/release/auld-dwarf-dump \
      --tools /data/code/auld/build-llvm-tools/bin [--jobs N] OBJ... | @LIST
  dwarf-compare.py --lld-diag /tmp/out/custom1/bin/ld.lld --dump ... OBJ... | @LIST
      (source locations and DWARF warnings of ld.lld's diagnostics against ours)
  dwarf-compare.py --assemble-lld-tests /data/llvm/lld/test/ELF OUTDIR --tools ...
  dwarf-compare.py --extract-archives SRCDIR OUTDIR [--per-archive N]
"""
import argparse, glob, os, re, subprocess, sys
from multiprocessing import Pool

KINDS = ['NONE', 'TYPE', 'VARIABLE', 'FUNCTION', 'OTHER', 'UNUSED5', 'UNUSED6', 'UNUSED7']


def run(cmd):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          errors='replace').stdout


def unescape(s):
    # raw_ostream::write_escaped: \\ \t \n \" and \ooo.
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == '\\' and i + 1 < len(s):
            n = s[i + 1]
            if n in '\\"':
                out.append(n); i += 2; continue
            if n == 't':
                out.append('\t'); i += 2; continue
            if n == 'n':
                out.append('\n'); i += 2; continue
            if n.isdigit() and i + 3 < len(s):
                out.append(chr(int(s[i + 1:i + 4], 8))); i += 4; continue
        out.append(c); i += 1
    return ''.join(out)


RANGE_RE = re.compile(r'^\s+\[0x([0-9a-f]+), 0x([0-9a-f]+)\)(?: "(.*?)")?(?: \[(\d+)\])?\)?$')
UNIT_RE = re.compile(r'^0x([0-9a-f]+): (Compile|Type) Unit: length = 0x([0-9a-f]+),.*')
ATTR_RE = re.compile(r'^\s+(DW_AT_\w+) \[(DW_FORM_\w+)\]\s+\((.*)$')
ADDR_RE = re.compile(r'^0x([0-9a-f]+)(?: "(.*?)")?(?: \[(\d+)\])?\)?$')


def oracle_info(text):
    """CU list and unit DIE ranges from llvm-dwarfdump --debug-info -r 0 -v."""
    cus, ranges = [], []
    lines = text.split('\n')
    i = 0
    wanted = False
    while i < len(lines):
        # .debug_info.dwo and .debug_types are dumped too.
        h = re.match(r'^(\.debug_\S+) contents:', lines[i])
        if h:
            wanted = h.group(1) == '.debug_info'
        m = UNIT_RE.match(lines[i])
        i += 1
        if not m or m.group(2) != 'Compile' or not wanted:
            continue
        off = int(m.group(1), 16)
        cus.append((off, int(m.group(3), 16) + 4))
        low = high = None
        high_is_addr = False
        rlist = None
        # The unit DIE follows a blank line and ends at the next one.
        while i < len(lines) and not lines[i].strip():
            i += 1
        while i < len(lines) and lines[i].strip() and not UNIT_RE.match(lines[i]):
            a = ATTR_RE.match(lines[i])
            i += 1
            if not a:
                continue
            name, form, rest = a.groups()
            if name == 'DW_AT_low_pc':
                am = ADDR_RE.match(rest)
                if am:
                    low = (int(am.group(1), 16), am.group(2), am.group(3))
                elif 'address = ' in rest:
                    am = ADDR_RE.match(rest.split('address = ')[1])
                    if am:
                        low = (int(am.group(1), 16), am.group(2), am.group(3))
            elif name == 'DW_AT_high_pc':
                am = ADDR_RE.match(rest)
                if am:
                    high = int(am.group(1), 16)
                    high_is_addr = form == 'DW_FORM_addr'
            elif name == 'DW_AT_ranges':
                rlist = []
                while i < len(lines):
                    r = RANGE_RE.match(lines[i])
                    if not r:
                        break
                    rlist.append((int(r.group(1), 16), int(r.group(2), 16), r.group(3), r.group(4)))
                    i += 1
        if low is not None and high is not None:
            if low[0] != 0xffffffffffffffff:
                ranges.append((off, low[0], high if high_is_addr else low[0] + high, low[1], low[2]))
        elif rlist:
            ranges += [(off,) + r for r in rlist]
    return cus, ranges


ROW_RE = re.compile(r'^0x([0-9a-f]{16})\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*(.*)$')


def oracle_line(text):
    tables = []
    cur = None
    pending_file = None
    wanted = False
    for l in text.split('\n'):
        h = re.match(r'^(\.debug_\S+) contents:', l)
        if h:
            wanted = h.group(1) == '.debug_line'
            cur = None
        m = re.match(r'^debug_line\[0x([0-9a-f]+)\]', l)
        if m and wanted:
            cur = {'off': int(m.group(1), 16), 'version': 0, 'dirs': [], 'files': [], 'rows': []}
            tables.append(cur)
            continue
        if cur is None:
            continue
        m = ROW_RE.match(l)
        if m:
            # The columns auld keeps: not ISA, discriminator and the flags but end_sequence.
            end = ' end_sequence' if 'end_sequence' in m.group(8).split() else ''
            cur['rows'].append('0x%s %s %s %s %s%s' % (m.group(1), m.group(2), m.group(3),
                               m.group(4), m.group(7), end))
            continue
        m = re.match(r'^\s+version: (\d+)$', l)
        if m:
            cur['version'] = int(m.group(1)); continue
        m = re.match(r'^include_directories\[\s*(\d+)\] = "(.*)"$', l)
        if m:
            cur['dirs'].append((int(m.group(1)), unescape(m.group(2)))); continue
        m = re.match(r'^file_names\[\s*(\d+)\]:', l)
        if m:
            pending_file = [int(m.group(1)), None, None]; continue
        m = re.match(r'^\s+name: "(.*)"$', l)
        if m and pending_file:
            pending_file[2] = unescape(m.group(1)); continue
        m = re.match(r'^\s+dir_index: (\d+)$', l)
        if m and pending_file:
            pending_file[1] = int(m.group(1))
            cur['files'].append(tuple(pending_file)); pending_file = None
    return tables


def oracle_pub(text):
    sets = []
    kind = None
    for l in text.split('\n'):
        m = re.match(r'^\.debug_gnu_pub(names|types) contents:', l)
        if m:
            kind = m.group(1); continue
        m = re.match(r'^length = 0x([0-9a-f]+), format = (\w+), version = 0x([0-9a-f]+), '
                     r'unit_offset = 0x([0-9a-f]+), unit_size = 0x([0-9a-f]+)', l)
        if m:
            sets.append((kind, int(m.group(1), 16), int(m.group(3), 16), int(m.group(4), 16),
                         int(m.group(5), 16), []))
            continue
        m = re.match(r'^0x([0-9a-f]+) (EXTERNAL|STATIC)\s+(\w+)\s+"(.*)"$', l)
        if m and sets:
            bits = KINDS.index(m.group(3)) << 4 | (0x80 if m.group(2) == 'STATIC' else 0)
            sets[-1][5].append((int(m.group(1), 16), bits, unescape(m.group(4))))
    return sets


def parse_quoted(s):
    assert s[0] == '"' and s[-1] == '"', s
    return re.sub(r'\\(.)', r'\1', s[1:-1])


def ours(text):
    cus, ranges, tables, pubs, diags = [], [], [], [], []
    for l in text.split('\n'):
        if l.startswith(('SKIP ', 'INFOSECTIONS ')):
            diags.append(l)
        elif l.startswith('CU '):
            _, a, b = l.split()
            cus.append((int(a, 16), int(b, 16)))
        elif l.startswith('RANGE '):
            m = re.match(r'^RANGE (\S+) (\S+) (\S+) (?:-|"(.*)" (\d+)|\? (\d+))$', l)
            ranges.append((int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16),
                           m.group(4), m.group(5)))
        elif l.startswith('LINE '):
            p = l.split()
            tables.append({'off': int(p[1], 16), 'version': int(p[3]), 'dirs': [], 'files': [],
                           'rows': []})
        elif l.startswith('DIR '):
            _, idx, rest = l.split(' ', 2)
            tables[-1]['dirs'].append((int(idx), parse_quoted(rest)))
        elif l.startswith('FILE '):
            _, idx, d, rest = l.split(' ', 3)
            tables[-1]['files'].append((int(idx), int(d), parse_quoted(rest)))
        elif l.startswith('ROW '):
            tables[-1]['rows'].append(l[4:])
        elif l.startswith('PUBNAMES ') or l.startswith('PUBTYPES '):
            p = l.split()
            pubs.append(('names' if p[0] == 'PUBNAMES' else 'types', int(p[1], 16), int(p[2]),
                         int(p[3], 16), int(p[4], 16), []))
        elif l.startswith('PUB '):
            _, off, bits, rest = l.split(' ', 3)
            pubs[-1][5].append((int(off, 16), int(bits, 16), parse_quoted(rest)))
        elif l.startswith(('DIAG ', 'RANGEERR ', 'LINEERR ')):
            diags.append(l)
    return cus, ranges, tables, pubs, diags


def same_ranges(a, b):
    """llvm-dwarfdump prints the section index only for a non-unique name."""
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        if x[:3] != y[:3] or (x[3] or '') != (y[3] or ''):
            return False
        if y[4] is not None and x[4] != y[4]:
            return False
    return True


def check(args):
    obj, dump, tools = args
    dd = os.path.join(tools, 'llvm-dwarfdump')
    mine = ours(run([dump, '--cus', '--ranges', '--line', '--pub', obj]))
    skip = [d for d in mine[4] if d.startswith(('SKIP ', 'INFOSECTIONS '))]
    if skip:
        return obj, None, skip
    ocus, oranges = oracle_info(run([dd, '--debug-info', '-r', '0', '-v', obj]))
    otables = oracle_line(run([dd, '--debug-line', obj]))
    opubs = oracle_pub(run([dd, '--debug-gnu-pubnames', '--debug-gnu-pubtypes', obj]))
    res = {}

    def put(cat, ok, empty, n, detail=''):
        res[cat] = ('empty' if empty else 'match' if ok else 'MISMATCH', n, detail)

    put('cus', mine[0] == ocus, not ocus and not mine[0], len(ocus),
        '%r vs %r' % (mine[0][:3], ocus[:3]))
    put('ranges', same_ranges(mine[1], oranges), not oranges and not mine[1], len(oranges),
        '%d vs %d ranges' % (len(mine[1]), len(oranges)))
    nrows = sum(len(t['rows']) for t in otables)
    detail = ''
    ok = len(mine[2]) == len(otables)
    if not ok:
        detail = '%d vs %d tables' % (len(mine[2]), len(otables))
    else:
        for a, b in zip(mine[2], otables):
            for k in ('off', 'version', 'dirs', 'files', 'rows'):
                if a[k] != b[k]:
                    ok = False
                    if k == 'rows':
                        i = next((i for i, (x, y) in enumerate(zip(a[k], b[k])) if x != y),
                                 min(len(a[k]), len(b[k])))
                        detail = 'table 0x%x row %d: %r vs %r (%d vs %d rows)' % (
                            b['off'], i, a[k][i:i + 1], b[k][i:i + 1], len(a[k]), len(b[k]))
                    else:
                        detail = 'table 0x%x %s: %r vs %r' % (b['off'], k, str(a[k])[:200],
                                                              str(b[k])[:200])
                    break
            if not ok:
                break
    put('line', ok, not otables and not mine[2], nrows, detail)
    put('pub', mine[3] == opubs, not opubs and not mine[3], sum(len(s[5]) for s in opubs),
        '%d vs %d sets' % (len(mine[3]), len(opubs)))
    return obj, res, mine[4]


def lld_messages(text):
    """[(kind, [lines])] with kind 'ld.lld: warning', 'ld.lld: error' or a raw 'warning'."""
    msgs = []
    for l in text.split('\n'):
        m = re.match(r'^(ld\.lld: (?:warning|error)|warning|error): (.*)$', l)
        if m:
            msgs.append((m.group(1), [m.group(2)]))
        elif msgs and l.strip():
            msgs[-1][1].append(l)
    return msgs


def dedup(seq):
    seen, out = set(), []
    for x in seq:
        if x not in seen:
            seen.add(x); out.append(x)
    return out


def lld_diag(args):
    obj, dump, tools, lld = args
    name = os.path.basename(obj)
    cwd = os.path.dirname(obj)
    if open(obj, 'rb').read(5)[4] != 2:
        return obj, None

    def link(*opts):
        r = subprocess.run(['timeout', '20', lld, '--no-demangle', '--error-limit=0', *opts,
                            '-o', '/dev/null'], cwd=cwd, stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, errors='replace')
        return lld_messages(r.stderr)

    secs = {}
    for l in run([os.path.join(tools, 'llvm-readelf'), '-S', '-W', obj]).split('\n'):
        m = re.match(r'^\s*\[\s*(\d+)\] (\S+)', l)
        if m:
            secs.setdefault(m.group(2), []).append(int(m.group(1)))

    # Duplicate definitions: link the object with itself.
    dups, queries, refs = {}, [], []
    dup_msgs = link(name, name)
    for kind, lines in dup_msgs:
        m = re.match(r'^duplicate symbol: (.*)$', lines[0])
        if kind == 'ld.lld: error' and m and len(lines) > 1 and lines[1].startswith('>>> defined at '):
            src = lines[1][len('>>> defined at '):]
            if not (len(lines) > 2 and lines[2].startswith('>>>            ')):
                src = ''
            dups.setdefault(m.group(1), src)
    # Undefined references: link it alone.
    und_msgs = link(name)
    for kind, lines in und_msgs:
        m = re.match(r'^undefined symbol: (.*)$', lines[0])
        if kind != 'ld.lld: error' or not m:
            continue
        i = 1
        while i < len(lines):
            if not lines[i].startswith('>>> referenced by '):
                i += 1
                continue
            src, objmsg = lines[i][len('>>> referenced by '):], None
            if i + 1 < len(lines) and lines[i + 1].startswith('>>>               '):
                objmsg = lines[i + 1]
                i += 1
            else:
                src, objmsg = '', src
            i += 1
            om = re.search(r':\((?:function .*: )?(\S+)\+0x([0-9a-f]+)\)$', objmsg)
            if om and len(secs.get(om.group(1), [])) == 1:
                refs.append((m.group(1), secs[om.group(1)][0], int(om.group(2), 16), src))
    for sym, sec, off, _ in refs:
        queries.append('--srcmsg=%d:%d:%s' % (sec, off, sym))
    # The first three references of each undefined symbol, in lld's order.
    undef_lists = {}
    for kind, lines in und_msgs:
        m = re.match(r'^undefined symbol: (.*)$', lines[0])
        if kind != 'ld.lld: error' or not m:
            continue
        lst = undef_lists.setdefault(m.group(1), [])
        for i, l in enumerate(lines):
            if l.startswith('>>> referenced by '):
                two = i + 1 < len(lines) and lines[i + 1].startswith('>>>               ')
                lst.append(l[len('>>> referenced by '):] if two else '')
    out = run([dump, '--symbols', '--undef-refs', *queries, obj])
    syms, answers, cache_diags, my_undefs = {}, [], [], {}
    for l in out.split('\n'):
        if l.startswith('SYM '):
            p = l.split(' ', 2)
            syms.setdefault(p[1], p[2] if len(p) > 2 else '')
        elif l.startswith('UNDEF '):
            p = l.split(' ', 2)
            my_undefs.setdefault(p[1], []).append(p[2] if len(p) > 2 else '')
        elif l.startswith('SRCMSG '):
            p = l.split(' ', 2)
            answers.append(p[2] if len(p) > 2 else '')
        elif l.startswith('DIAG '):
            _, kind, msg = l.split(' ', 2)
            msg = msg.replace('\\n', '\n')
            if kind == 'report':
                cache_diags += [[p] for p in msg.split('\n')]
            else:
                cache_diags.append(('%s: %s' % (name, msg)).split('\n'))
    res = {'dup': [0, 0], 'undef': [0, 0], 'undeflist': [0, 0], 'bad': []}
    for sym, lst in undef_lists.items():
        res['undeflist'][0] += len(lst)
        if my_undefs.get(sym) == lst:
            res['undeflist'][1] += len(lst)
        else:
            res['bad'].append('undef refs of %s: ours %r, lld %r' % (sym, my_undefs.get(sym), lst))
    for sym, src in dups.items():
        res['dup'][0] += 1
        if syms.get(sym) == src:
            res['dup'][1] += 1
        else:
            res['bad'].append('dup %s: ours %r, lld %r' % (sym, syms.get(sym), src))
    for (sym, sec, off, src), ans in zip(refs, answers):
        res['undef'][0] += 1
        if ans == src:
            res['undef'][1] += 1
        else:
            res['bad'].append('undef %s %d+0x%x: ours %r, lld %r' % (sym, sec, off, ans, src))

    # Warnings of the diagnostics path: lld initializes the DWARF of both copies.
    def dwarf_warnings(msgs):
        return dedup(tuple(lines) for kind, lines in msgs if kind == 'ld.lld: warning'
                     and not lines[0].startswith('cannot find entry symbol'))
    lld_w = (dwarf_warnings(dup_msgs) if dups else
             dwarf_warnings(und_msgs) if undef_lists else None)
    if lld_w is not None:
        res['cachewarn'] = lld_w == dedup(tuple(d) for d in cache_diags)
        if not res['cachewarn']:
            res['bad'].append('warnings: ours %r, lld %r' % (cache_diags, lld_w))

    # --gdb-index: the context warns through LLVM's default handlers.
    gdb = [(k, tuple(l)) for k, l in link('--gdb-index', name)
           if k in ('warning', 'error') or (k == 'ld.lld: warning' and '(.debug_' in l[0])]
    mine = []
    for l in run([dump, '--ranges', '--pub', obj]).split('\n'):
        if l.startswith('DIAG '):
            _, kind, msg = l.split(' ', 2)
            msg = msg.replace('\\n', '\n')
            if kind == 'report':
                mine.append(('ld.lld: warning', tuple((name + ':' + msg).split('\n'))))
            else:
                mine += [('warning' if kind == 'warning' else 'error', (p,)) for p in msg.split('\n')]
        elif l.startswith('RANGEERR '):
            msg = l.split(' ', 2)[2]
            mine.append(('ld.lld: warning', (name + ':(.debug_info): ' + msg,)))
    res['gdbwarn'] = (gdb == mine, len(gdb))
    if gdb != mine:
        res['bad'].append('--gdb-index: ours %r, lld %r' % (mine, gdb))
    return obj, res


def extract_archives(src, dst, per):
    """Up to `per` evenly spaced ELF members of each regular archive under src."""
    n = 0
    for root, _, files in os.walk(src):
        for f in sorted(files):
            if not f.endswith('.a'):
                continue
            p = os.path.join(root, f)
            with open(p, 'rb') as fh:
                if fh.read(8) != b'!<arch>\n':
                    continue
                members, size, pos, strtab = [], os.path.getsize(p), 8, b''
                while pos + 60 <= size:
                    fh.seek(pos)
                    h = fh.read(60)
                    name = h[:16].decode().rstrip()
                    msize = int(h[48:58])
                    if name == '//':
                        strtab = fh.read(msize)
                    elif name not in ('/', '/SYM64/'):
                        if name.startswith('/'):
                            o = int(name[1:])
                            name = strtab[o:strtab.index(b'\n', o)].decode().rstrip('/')
                        else:
                            name = name.rstrip('/')
                        members.append((name, pos + 60, msize))
                    pos += 60 + msize + (msize & 1)
                if not members:
                    continue
                out = os.path.join(dst, f)
                os.makedirs(out, exist_ok=True)
                step = max(1, len(members) // per)
                # The member index keeps duplicate names apart.
                for i in list(range(0, len(members), step))[:per]:
                    name, off, msize = members[i]
                    fh.seek(off)
                    d = fh.read(msize)
                    if d[:4] != b'\x7fELF':
                        continue
                    with open(os.path.join(out, '%04d_%s' % (i, os.path.basename(name))), 'wb') as o:
                        o.write(d)
                    n += 1
    print('extracted %d members' % n)


LLD_TESTS = ['gdb-index*.s', 'undef*.s', 'conflict-debug*.s', 'conflict-variable-linkage-name.s',
             'duplicated-*debug*.s', 'debug-names*.s', 'debug-line*.s', 'compressed-debug-conflict.s',
             'multiple-cu.s', 'no-line-parser-errors-if-empty-section.s', 'vs-diagnostics-*.s',
             'comdat-discarded-gdb-index.s', 'Inputs/*debug*.s', 'Inputs/gdb-index*.s',
             'Inputs/multiple-cu.s', 'Inputs/vs-diagnostics-*.s', 'Inputs/conflict-debug.s']


def assemble_lld_tests(testdir, out, tools):
    """Assembles the tests' .s files the way their RUN lines do (triple, split-file)."""
    os.makedirs(out, exist_ok=True)
    mc = os.path.join(tools, 'llvm-mc')
    n = 0
    srcs = sorted(set(sum((glob.glob(os.path.join(testdir, p)) for p in LLD_TESTS), [])))
    for src in srcs:
        text = open(src, errors='replace').read()
        m = re.search(r'-triple[= ]([\w.-]+)', text)
        triple = m.group(1) if m else 'x86_64'
        base = os.path.basename(src)[:-2]
        pieces = [src]
        if re.search(r'RUN:.*split-file', text):
            d = os.path.join(out, base + '.split')
            subprocess.run(['rm', '-rf', d])
            subprocess.run([os.path.join(tools, 'split-file'), src, d], stderr=subprocess.DEVNULL)
            pieces = sorted(glob.glob(os.path.join(d, '*.s')))
        for p in pieces:
            name = base if p == src else base + '.' + os.path.basename(p)[:-2]
            o = os.path.join(out, name + '.o')
            r = subprocess.run([mc, '-filetype=obj', '-triple=' + triple, p, '-o', o],
                               stderr=subprocess.DEVNULL)
            if r.returncode == 0:
                n += 1
            elif os.path.exists(o):
                os.remove(o)
    print('assembled %d objects from %d sources into %s' % (n, len(srcs), out))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--dump')
    ap.add_argument('--tools', default='/data/code/auld/build-llvm-tools/bin')
    ap.add_argument('--jobs', type=int, default=os.cpu_count())
    ap.add_argument('--assemble-lld-tests', nargs=2, metavar=('TESTDIR', 'OUT'))
    ap.add_argument('--extract-archives', nargs=2, metavar=('SRC', 'OUT'))
    ap.add_argument('--per-archive', type=int, default=12)
    ap.add_argument('--lld-diag', metavar='LD.LLD')
    ap.add_argument('--verbose', action='store_true')
    ap.add_argument('objs', nargs='*')
    a = ap.parse_args()
    if a.extract_archives:
        return extract_archives(a.extract_archives[0], a.extract_archives[1], a.per_archive)
    if a.assemble_lld_tests:
        return assemble_lld_tests(a.assemble_lld_tests[0], a.assemble_lld_tests[1], a.tools)
    objs = []
    for o in a.objs:
        objs += [l.strip() for l in open(o[1:]) if l.strip()] if o.startswith('@') else [o]
    if a.lld_diag:
        tot = {'dup': [0, 0], 'undef': [0, 0], 'undeflist': [0, 0]}
        cw = [0, 0]
        gw = [0, 0, 0]
        bad = skipped = 0
        with Pool(a.jobs) as pool:
            for obj, res in pool.imap_unordered(
                    lld_diag, [(o, a.dump, a.tools, a.lld_diag) for o in objs]):
                if res is None:
                    skipped += 1
                    continue
                for k in tot:
                    tot[k][0] += res[k][0]; tot[k][1] += res[k][1]
                if 'cachewarn' in res:
                    cw[0] += 1; cw[1] += res['cachewarn']
                gw[0] += 1; gw[1] += res['gdbwarn'][0]; gw[2] += res['gdbwarn'][1]
                for b in res['bad'][:5]:
                    bad += 1
                    print('MISMATCH %s: %s' % (obj, b))
        print('%d objects, %d not ELF64 and not compared' % (len(objs), skipped))
        print('duplicate symbol locations: %d of %d equal' % (tot['dup'][1], tot['dup'][0]))
        print('undefined symbol references by section offset: %d of %d equal' % (
            tot['undef'][1], tot['undef'][0]))
        print('undefined symbol references in scan order: %d of %d equal' % (
            tot['undeflist'][1], tot['undeflist'][0]))
        print('diagnostic-path DWARF warnings: %d of %d objects equal' % (cw[1], cw[0]))
        print('--gdb-index warnings: %d of %d objects equal (%d messages from lld)' % (gw[1], gw[0], gw[2]))
        return 1 if bad else 0
    cats = ['cus', 'ranges', 'line', 'pub']
    count = {c: {'match': 0, 'MISMATCH': 0, 'empty': 0, 'items': 0} for c in cats}
    with_diags = 0
    skipped = []
    with Pool(a.jobs) as pool:
        for obj, res, diags in pool.imap_unordered(check, [(o, a.dump, a.tools) for o in objs],
                                                   chunksize=4):
            if res is None:
                skipped.append((obj, diags[0]))
                continue
            with_diags += bool(diags)
            if a.verbose and diags:
                print(obj, *diags[:4], sep='\n  ')
            for c in cats:
                status, n, detail = res[c]
                count[c][status] += 1
                if status == 'match':
                    count[c]['items'] += n
                if status == 'MISMATCH':
                    print('MISMATCH %s %s: %s' % (c, obj, detail))
    for obj, why in sorted(skipped):
        print('not compared: %s (%s)' % (obj, why))
    print('%d objects, %d not compared, %d with diagnostics from auld' % (
        len(objs), len(skipped), with_diags))
    for c in cats:
        print('%-6s match %5d  mismatch %3d  empty on both sides %5d  (%d items compared)' % (
            c, count[c]['match'], count[c]['MISMATCH'], count[c]['empty'], count[c]['items']))
    return 1 if any(count[c]['MISMATCH'] for c in cats) else 0


if __name__ == '__main__':
    sys.exit(main())
