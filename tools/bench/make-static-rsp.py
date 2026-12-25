#!/usr/bin/env python3
# Derives a static non-PIE variant of a workload's response.txt (one argument
# per line). Usage: make-static-rsp.py WORKLOAD_DIR > tools/bench/NAME-static.rsp
import os, re, sys

os.chdir(sys.argv[1])
args = open('response.txt').read().split()
DROP = {'--build-id', '--as-needed', '-pie', '--export-dynamic', '-export-dynamic',
        '--hash-style=gnu', '--eh-frame-hdr', '-Bstatic', '-Bdynamic'}
DROP_WITH_ARG = {'-dynamic-linker', '-rpath', '-rpath-link', '-o'}
dirs = [a[2:] for a in args if a.startswith('-L')]


# What -lNAME contributes without shared libraries: itself if it is an archive,
# the archives a linker script names, nothing for a shared object.
def static_lib(name):
    for d in dirs:
        so = os.path.join(d, f'lib{name}.so')
        if os.path.isfile(so):
            data = open(so, 'rb').read()
            if data.startswith(b'\x7fELF'):
                return []
            return [os.path.normpath(os.path.join(d, m))
                    for m in re.findall(r'[^\s()]+\.a\b', data.decode())]
        if os.path.isfile(os.path.join(d, f'lib{name}.a')):
            return ['-l' + name]
    sys.exit(f'-l{name} not found')


out = []
it = iter(args)
for a in it:
    if a in DROP_WITH_ARG:
        next(it)
    elif a == '-z':
        z = next(it)
        if z not in ('now', 'relro'):
            out += [a, z]
    elif a.startswith('-l'):
        out += static_lib(a[2:])
    elif a not in DROP and not a.endswith('.so'):
        out.append(a)
print('\n'.join(out + ['--unresolved-symbols=ignore-all']))
