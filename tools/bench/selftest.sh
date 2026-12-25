#!/bin/sh
# Checks tools/bench.py against fake-ld.sh. Usage: tools/bench/selftest.sh
d=$(cd "$(dirname "$0")" && pwd)
mkdir -p /tmp/t && w=$(mktemp -d /tmp/t/auld-bench-selftest.XXXXXX) || exit 1
trap 'rm -rf "$w"' EXIT
: > "$w/response.txt"
f=$d/fake-ld.sh
fails=0

# check NAME EXIT_STATUS REGEX BENCH_ARGS...
check() {
  name=$1 want=$2 re=$3; shift 3
  out=$("$d/../bench.py" -w "$w" --cpus '' "$@" 2>&1); got=$?
  if [ $got -eq "$want" ] && printf '%s\n' "$out" | grep -Eq -- "$re"; then
    echo "ok   $name"
  else
    echo "FAIL $name: exit status $got, want $want and a line matching /$re/"
    printf '%s\n' "$out" | sed 's/^/     | /'
    fails=$((fails + 1))
  fi
}

check identical 0 'verify: OK' -n 1 --verify "a=$f ok" "b=$f ok"
check warning 0 'a: exit 0 but printed 1 lines' -n 1 "a=$f warn"
check fail 3 '\| fake-ld: error: undefined symbol: foo' -n 1 "a=$f ok" "b=$f fail"
check no-output 3 'a: wrote no output file' -n 1 "a=$f noout"
check missing-rsp 2 'no response file' --rsp "$w/none.rsp" "a=$f ok"
check timeout 3 'a: timed out after 1 s' -n 1 --timeout 1 "a=$f hang"
check nondeterministic 1 'DIFFER: b: not deterministic' -n 0 --verify "a=$f ok" "b=$f nondet"
check thread-dependent 1 'DIFFER: b: --threads=1 and --threads=8 differ' -n 0 --verify "a=$f ok" "b=$f threaddep"
check differ 1 'DIFFER: a and b differ at --threads=1' -n 0 --verify "a=$f ok" "b=$f other"
check mode 1 'DIFFER: a and b differ at --threads=1' -n 0 --verify "a=$f ok" "b=$f noexec"
# The tail column (7th) must show the 0.3 s the leftover process lives.
check straggler 0 '^a( +[0-9.]+){5} +3[0-9][0-9]\.[0-9] ' -n 2 "a=$f linger"
check leftover-crash 3 'a: a process it left behind was killed by signal 11' -n 1 "a=$f crashtail"
check fresh 0 'verify: OK' -n 0 --verify "a=$f exists"
check fresh-stale 0 'verify: OK' -n 0 --verify "a=$f stale"
check replace 1 'DIFFER: a: not deterministic' -n 0 --verify --mode replace "a=$f exists"
check replace-stale 1 'DIFFER: a: not deterministic' -n 0 --verify --mode replace "a=$f stale"
check replace-table 0 '^replace: each link replaces' -n 1 --mode replace "a=$f exists"
check env 1 'DIFFER: a and b differ at --threads=1' -n 0 --verify "a=FAKE_VAR=x $f env" "b=FAKE_VAR=y $f env"
FAKE_LD_LOG=$w/log check order 0 'med/1st' -n 2 "a=$f ok" "b=$f warn" "c=$f other"
if [ "$(tr '\n' ' ' < "$w/log")" != 'ok warn other ok warn other ok warn other ' ]; then
  echo "FAIL order: $(tr '\n' ' ' < "$w/log")"; fails=$((fails + 1))
fi

[ $fails -eq 0 ] && echo 'selftest: all passed' || { echo "selftest: $fails failed"; exit 1; }
