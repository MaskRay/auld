#!/bin/sh
# Self-merge of a worktree branch into main, one agent at a time.
#
#   cd <your worktree> && tools/check/merge.sh <branch>
#
# <branch> must be the worktree's checked-out branch, with everything
# committed. Under the lock directory /data/code/auld/.git/auld-merge.lock:
#   1. git rebase main       history stays linear; a conflict stops here
#                            (rebase aborted): rebase yourself, rerun
#   2. tools/check/check.py --build-dir build/release --update-baseline
#                            --skip asan,poison,transcode,shuffle (AULD_MERGE_FULL=1: all)
#                            builds, runs the whole gate, and on a pass grows
#                            tools/lit/baseline/pass.txt and
#                            tools/check/must-match.txt
#   3. commits those two files on the branch if they changed, so that main
#      always carries the baseline that matches its code; refuses if either
#      lost a line that main has (they only grow)
#   4. git -C /data/code/auld merge --ff-only <branch>, after checking that
#      main's checkout is on main with no uncommitted change to a tracked file
# Nothing is pushed. If main moved while the gate ran, step 4 fails: rerun.
#
# The lock: mkdir is atomic; the owner file holds branch, pid, start time and
# worktree. While it exists other callers poll every 10 s and say who holds
# it. A lock is stale, and taken over, only if it is older than 20 minutes
# AND its owner pid is gone (or it has no owner file); a lock whose pid is
# alive is never taken over, whatever its age. The lock is released on every
# exit path, signals included, by the process that owns it and by no other.
#
# Exit status: 0 merged, 1 not merged (the message says why), 2 usage,
# 75 gave up waiting for the lock after an hour.
#
# For tests in scratch clones only: AULD_MAIN_DIR (main's checkout),
# AULD_MERGE_POLL, AULD_MERGE_STALE and AULD_MERGE_WAIT (seconds).
set -u
MAIN=${AULD_MAIN_DIR:-/data/code/auld}
LOCK=$MAIN/.git/auld-merge.lock
POLL=${AULD_MERGE_POLL:-10}
STALE=${AULD_MERGE_STALE:-1200}
WAIT=${AULD_MERGE_WAIT:-3600}
GROWING="tools/lit/baseline/pass.txt tools/check/must-match.txt"

case ${1:-} in
  -h|--help) sed -n '2,/^set -u/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0;;
  ''|-*) echo "usage: tools/check/merge.sh <branch>   (--help for the protocol)" >&2; exit 2;;
esac
branch=$1
say() { printf 'merge.sh: %s\n' "$*"; }
die() { say "$*" >&2; exit 1; }

held=0 reaping=0
release() {
  [ $reaping = 1 ] && rmdir "$LOCK.reap" 2>/dev/null
  if [ $held = 1 ] && [ "$(owner_pid)" = $$ ]; then
    command rm -rf "$LOCK" && say "lock released"
  fi
  held=0 reaping=0
}
trap release EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

owner_pid() { sed -n 's/^pid //p' "$LOCK/owner" 2>/dev/null; }
lock_age() { echo $(($(date +%s) - $(stat -c %Y "$LOCK" 2>/dev/null || date +%s))); }
is_stale() {
  pid=$(owner_pid)
  [ -d "$LOCK" ] && [ "$(lock_age)" -ge "$STALE" ] &&
    { [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; }
}

# Removes a stale lock under a second mkdir mutex and rechecks inside it, so
# that two waiters cannot both remove, one of them a lock taken meanwhile.
reap() {
  if ! mkdir "$LOCK.reap" 2>/dev/null; then
    say "$LOCK.reap exists: another caller is removing the stale lock (if this message" \
        "repeats for a minute, remove that directory by hand)"
    return
  fi
  reaping=1
  if is_stale; then
    say "taking over a stale lock, $(lock_age) s old, owner gone: $(tr '\n' ' ' < "$LOCK/owner" 2>/dev/null)"
    command rm -rf "$LOCK"
  fi
  rmdir "$LOCK.reap"
  reaping=0
}

acquire() {
  start=$(date +%s)
  until mkdir "$LOCK" 2>/dev/null; do
    [ -d "$LOCK" ] || die "cannot create $LOCK"
    if is_stale; then
      reap
    else
      say "waiting for $LOCK, held for $(lock_age) s by: $(tr '\n' ' ' < "$LOCK/owner" 2>/dev/null)"
    fi
    [ $(($(date +%s) - start)) -lt "$WAIT" ] || { say "gave up waiting for the lock" >&2; exit 75; }
    sleep "$POLL"
  done
  held=1
  printf 'branch %s\npid %s\nstart %s\nworktree %s\n' "$branch" $$ "$(date '+%F %T')" "$top" > "$LOCK/owner"
  say "lock taken"
}

top=$(git rev-parse --show-toplevel 2>/dev/null) || die "not inside a git checkout"
cd "$top" || exit 1
[ "$(cd "$MAIN" && pwd -P)" != "$(pwd -P)" ] || die "run this from your worktree, not from main's checkout"
[ "$(git rev-parse --abbrev-ref HEAD)" = "$branch" ] ||
  die "this worktree is on $(git rev-parse --abbrev-ref HEAD), not on $branch"
[ "$branch" != main ] || die "the branch to merge cannot be main"
[ -z "$(git status --porcelain --untracked-files=no)" ] || die "uncommitted changes here: commit them first"
[ "$(git rev-parse --git-common-dir | xargs realpath)" = "$(realpath "$MAIN/.git")" ] ||
  die "this checkout is not a worktree of $MAIN"

acquire
if ! git rebase -q main; then
  git rebase --abort
  die "rebasing $branch onto main stopped (conflict?): rebase it yourself, resolve, and rerun; nothing was merged into main"
fi
# The sanitizer and variant builds (asan, poison, transcode, shuffle) run in
# main's full gate, which the coordinator runs after merges: AULD_MERGE_FULL=1
# here.
[ "${AULD_MERGE_FULL:-0}" = 1 ] && skip= || skip="--skip asan,poison,transcode,shuffle"
python3 tools/check/check.py --build-dir build/release --update-baseline $skip ||
  die "the gate failed: nothing was merged into main"

grown=
for f in $GROWING; do
  [ -f "$f" ] || continue
  grown="$grown $f"
  if git cat-file -e "main:$f" 2>/dev/null; then
    lost=$(git show "main:$f" | grep -v '^#' | grep -vxFf "$f" | head -n 3)
    [ -z "$lost" ] || die "$f only grows, but lines of main's copy are gone: $(echo $lost)"
  fi
  git add -- "$f" || die "git add $f failed"
done
if ! git diff --cached --quiet; then
  git commit -q -m "Grow the lit baseline to $(grep -c . tools/lit/baseline/pass.txt) passing tests" \
    -- $grown || die "committing the baseline failed"
  say "committed the grown baseline on $branch"
fi

[ "$(git -C "$MAIN" rev-parse --abbrev-ref HEAD)" = main ] || die "$MAIN is not on branch main: nothing merged"
[ -z "$(git -C "$MAIN" status --porcelain --untracked-files=no)" ] ||
  die "$MAIN has uncommitted changes to tracked files: nothing merged"
git -C "$MAIN" merge --ff-only "$branch" ||
  die "main cannot be fast-forwarded to $branch (it moved while the gate ran?): rerun"
say "merged: main is now $(git -C "$MAIN" rev-parse --short HEAD)"
