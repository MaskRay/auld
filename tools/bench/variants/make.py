#!/usr/bin/env python3
"""Writes the variant links of the clang-release benchmark that
tools/check/check.py compares with the oracle: NAME.rsp (one argument per
line) and list.txt next to this file. Rerun after editing VARIANTS and commit
the result:
  tools/bench/variants/make.py
A variant is one of two bases with options removed and added:
  D  /data/tmp/bench/clang-release/response.txt (PIE, shared libraries)
  S  tools/bench/clang-release-static.rsp (static non-PIE, no shared library)
S-based variants need no dynamic linking, so a feature gets identity coverage
on a real link before -pie and shared libraries work. Links run with cwd =
/data/tmp/bench/clang-release; the response files name no output (-o
/dev/null), check.py appends -o, --threads and the "link args" column of
list.txt ({out}: output path, {dir}: this directory)."""
import os

HERE = os.path.dirname(os.path.realpath(__file__))
WORKLOAD = os.environ.get('AULD_BENCH', '/data/tmp/bench') + '/clang-release'
LIB = 'src/llvm-project/build-release/lib/'


def tokens(path):
    return open(path).read().split()


def without(args, *seqs):
    """args minus the first occurrence of each token sequence."""
    args = list(args)
    for seq in seqs:
        seq = seq.split()
        i = next(i for i in range(len(args)) if args[i:i + len(seq)] == seq)
        del args[i:i + len(seq)]
    return args


D = without(tokens(WORKLOAD + '/response.txt'), '-o out/clang-release')
S = tokens(HERE + '/../clang-release-static.rsp')
# -r: the objects of the clang driver and three whole archives (6 MiB).
R = (['-r'] + [a for a in D if a.endswith('.o') and 'clang.dir' in a] + ['--whole-archive']
     + [LIB + f'libLLVM{n}.a' for n in ('Support', 'Demangle', 'Option')])
Z = lambda *opts: [t for o in opts for t in ('-z', o)]

# name, arguments, link args, --threads values, what it covers
VARIANTS = [
    ('gc', S + ['--gc-sections'], '', '8,1', '--gc-sections'),
    ('icf', S + ['--icf=all'], '', '8,1', '--icf=all'),
    ('map', S, '-Map={out}.map', '8,1', '-Map (the map file is compared)'),
    ('emit-relocs', S + ['--emit-relocs'], '', '8,1', '--emit-relocs'),
    ('relocatable', R, '', '8,1', '-r of the driver objects and three whole archives'),
    ('script-sections', S, '-T {dir}/sections.lds', '8,1',
     'SECTIONS script: PROVIDE, KEEP, SORT, DATA_SEGMENT_*, /DISCARD/, orphans'),
    ('script-symbols', S, '-T {dir}/symbols.lds', '8,1',
     'default layout plus symbol assignments, PROVIDE, HIDDEN, ASSERT'),
    ('buildid-fast', S + ['--build-id=fast'], '', '8,1', '--build-id=fast'),
    ('buildid-md5', S + ['--build-id=md5'], '', '8,1', '--build-id=md5'),
    ('buildid-sha1', S + ['--build-id=sha1'], '', '8,1', '--build-id=sha1'),
    ('buildid-hex', S + ['--build-id=0x0123456789abcdef'], '', '8,1', '--build-id=0x...'),
    ('compress', S + ['--emit-relocs', '--compress-sections=.rela.text=zstd',
                      '--compress-sections=.strtab=zlib', '--compress-sections=.comment=none'],
     '', '8,1', '--compress-sections zstd and zlib (no debug info to compress)'),
    ('z-separate-code', S + Z('separate-code', 'max-page-size=0x200000', 'stack-size=0x800000',
                              'execstack', 'nokeep-text-section-prefix'),
     '', '8,1', '-z separate-code, max-page-size, stack-size, execstack'),
    ('z-noseparate-code', S + Z('noseparate-code', 'norelro', 'max-page-size=0x10000',
                                'common-page-size=0x4000', 'keep-text-section-prefix',
                                'nosectionheader'),
     '', '8,1', '-z noseparate-code, norelro, page sizes, nosectionheader'),
    ('threads3', S, '', '3', '--threads=3'),
    ('static-pie', S + ['-pie', '--no-dynamic-linker'], '', '8,1',
     '-pie without shared libraries'),
    ('nopie', without(D, '-pie'), '', '8,1', 'the real link without -pie'),
    ('pie-gc-icf-map', D + ['--gc-sections', '--icf=all'], '-Map={out}.map', '8,1',
     'the real link with --gc-sections --icf=all -Map'),
    ('pie-emit-relocs', D + ['--emit-relocs'], '', '8', 'the real link with --emit-relocs'),
    ('pie-script-sections', D, '-T {dir}/sections.lds', '8,1',
     'the real link under the SECTIONS script'),
    ('strip-relr', D + ['-s'] + Z('pack-relative-relocs'), '', '8,1',
     '-s -z pack-relative-relocs'),
    ('android-relr', D + ['--strip-all', '--pack-dyn-relocs=android+relr'], '', '8,1',
     '--strip-all --pack-dyn-relocs=android+relr'),
    ('pie-z-lazy', without(D, '-z now', '-z relro')
     + Z('lazy', 'norelro', 'noseparate-code', 'max-page-size=0x10000', 'nocombreloc',
         'rodynamic', 'nodelete', 'origin', 'initfirst', 'interpose', 'global',
         'nodefaultlib', 'nodlopen', 'wxneeded', 'dynamic-undefined-weak'),
     '', '8,1', '-z lazy, norelro, nocombreloc, rodynamic and DT_FLAGS options'),
    ('pie-z-now', D + Z('separate-loadable-segments', 'retpolineplt', 'shstk', 'nocopyreloc',
                        'stack-size=0x100000', 'start-stop-gc', 'rel'),
     '', '8,1', '-z now relro with separate-loadable-segments, retpolineplt, shstk, rel'),
    ('pie-z-ibt', D + Z('separate-code', 'force-ibt', 'nosectionheader', 'text'),
     '', '8', '-z separate-code, force-ibt, nosectionheader'),
    ('pie-O2', D + ['-O2', '--no-branch-to-branch'], '', '8,1',
     'the real link with -O2 tail merging of strings, without --branch-to-branch'),
    ('pie-O2-b2b', D + ['-O2'], '', '8,1', 'the real link with plain -O2: --branch-to-branch'),
    ('pie-O2-emit-relocs', D + ['-O2', '--emit-relocs'], '', '8',
     'the real link with -O2 --emit-relocs: the relocations that the scan recorded'),
    ('pie-order', D, '--symbol-ordering-file={dir}/order.txt', '8,1',
     'the real link with --symbol-ordering-file: ties of local names, warnings'),
    ('shuffle-padding', S + ['--gc-sections', '--shuffle-sections=*=7',
                             '--shuffle-sections=.text*=-1', '--randomize-section-padding=3',
                             '--package-metadata={"x":1}'],
     '', '8,1', '--shuffle-sections with dead sections, --randomize-section-padding, --package-metadata'),
    ('nopie-shuffle-padding', without(D, '-pie') + ['--shuffle-sections=*=11',
                                                    '--randomize-section-padding=5'],
     '', '8,1', 'the real link without -pie, shuffled and padded: copy relocations'),
]


def main():
    keep = {'make.py', 'list.txt', 'sections.lds', 'symbols.lds', 'order.txt'}
    for f in os.listdir(HERE):
        if f.endswith('.rsp'):
            os.unlink(f'{HERE}/{f}')
    rows = ['# Written by make.py: name, --threads values, link args, what it covers.\n']
    for name, args, link_args, threads, covers in VARIANTS:
        with open(f'{HERE}/{name}.rsp', 'w') as f:
            f.write('\n'.join(args + ['-o', '/dev/null']) + '\n')
        rows.append(f'{name}\t{threads}\t{link_args}\t{covers}\n')
    with open(HERE + '/list.txt', 'w') as f:
        f.writelines(rows)
    print(f'{len(VARIANTS)} variants in {HERE}')


if __name__ == '__main__':
    main()
