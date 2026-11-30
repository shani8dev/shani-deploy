#!/bin/bash
# tests/test-btrfs-sync-bees.sh — btrfs_sync() must keep bees paused across the
# subvolume-sync wait, not just across each delete. bees' cached root FDs pin
# the deletions sync waits for; resuming it before the wait made every sync
# burn its whole timeout (4 x 900s = 60m of a 75m deploy).
set -uo pipefail
cd "$(dirname "$0")"

DEPLOY=../scripts/shani-deploy.sh
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  ok    $1"; }
fail() { FAIL=$((FAIL+1)); echo "  FAIL  $1 — $2"; }
summary() {
    echo ""
    if (( FAIL > 0 )); then echo "✗ $PASS passed, $FAIL failed"; exit 1; fi
    echo "✓ $PASS passed, 0 failed"
}

run_sync() {
    local script="$1" log="$2"
    : > "$log"
    (
        set -uo pipefail
        CALLS="$log"
        _bees_pause()  { echo pause  >> "$CALLS"; }
        _bees_resume() { echo resume >> "$CALLS"; }
        log_warn()     { echo warn   >> "$CALLS"; }
        timeout()      { echo "timeout $*" >> "$CALLS"; return 0; }
        eval "$(sed -n '/^btrfs_sync() {/,/^}/p' "$script")"
        btrfs_sync /mnt
    ) 2>/dev/null
}

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
log="$work/calls"
run_sync "$DEPLOY" "$log"

order=$(tr '\n' ' ' < "$log" | sed 's/ $//')
[[ "$order" == "pause timeout "*" resume" ]] && \
    ok "bees paused before sync and resumed after: $order" || \
    fail "pause/resume bracket the sync" "got: $order"
grep -q 'timeout 120 btrfs subvolume sync /mnt' "$log" && \
    ok "default sync bound is 120s" || \
    fail "default sync bound is 120s" "got: $order"

BTRFS_SYNC_TIMEOUT=7 run_sync "$DEPLOY" "$log"
grep -q 'timeout 7 btrfs subvolume sync /mnt' "$log" && \
    ok "BTRFS_SYNC_TIMEOUT override still works" || \
    fail "BTRFS_SYNC_TIMEOUT override still works" "got: $(cat "$log")"

# Negative control: the pre-fix body must fail these checks.
old="$work/pre-fix.sh"
sed -e '/^[[:space:]]*_bees_pause$/d' \
    -e '/^[[:space:]]*_bees_resume$/d' \
    -e 's/BTRFS_SYNC_TIMEOUT:-120/BTRFS_SYNC_TIMEOUT:-900/' \
    "$DEPLOY" > "$old"
run_sync "$old" "$log"
old_order=$(tr '\n' ' ' < "$log" | sed 's/ $//')
[[ "$old_order" != "pause timeout "*" resume" ]] && \
    ok "negative control: pre-fix body has no pause/resume" || \
    fail "negative control bites" "pre-fix body passed the ordering check"
grep -q 'timeout 900 btrfs subvolume sync /mnt' "$log" && \
    ok "negative control: pre-fix body used the 900s bound" || \
    fail "negative control bites" "pre-fix body passed the timeout check"

summary
