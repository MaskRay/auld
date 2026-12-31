#!/bin/sh
# Fake linker for selftest.sh. Usage: fake-ld.sh MODE @RSP --threads=N -o OUT
mode=$1; shift
for arg; do
  case $arg in
    @*) [ -f "${arg#@}" ] || { echo "fake-ld: error: cannot open ${arg#@}" >&2; exit 1; };;
    --threads=*) threads=${arg#--threads=};;
  esac
  [ "$prev" = -o ] && out=$arg
  prev=$arg
done
[ -n "$FAKE_LD_LOG" ] && echo "$mode" >> "$FAKE_LD_LOG"
case $mode in
  ok) echo fake > "$out";;
  other) echo other > "$out";;
  noexec) echo fake > "$out"; chmod 600 "$out";;
  warn) echo fake > "$out"; echo 'fake-ld: warning: something' >&2;;
  fail) echo 'fake-ld: error: undefined symbol: foo' >&2; exit 1;;
  noout) ;;
  hang) sleep 1000 & wait;;
  nondet) echo "$$ $(date +%N)" > "$out";;
  threaddep) echo "$threads" > "$out";;
  linger) echo fake > "$out"; sleep 0.3 &;;
  crashtail) echo fake > "$out"; sh -c 'sleep 0.05; kill -SEGV $$' &;;
  exists) [ -e "$out" ] && echo replaced > "$out" || echo fresh > "$out";;
  stale) printf fakefakefakefake | dd of="$out" conv=notrunc 2>/dev/null;;
  env) echo "$FAKE_VAR" > "$out";;
esac
