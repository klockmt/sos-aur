#!/usr/bin/env bash
# One scenario per container: scenarios.sh NAME. Each function asserts the
# behavior observed with paru 2.2.1, including the unwelcome parts.
set -uo pipefail

# shellcheck source=tests/container/lib.sh
source /tests/lib.sh

# podman hands NET_ADMIN to the builder, which bwrap refuses to start with. The
# LAN is set up through sudo, so nothing here needs to keep it.
if [[ ${SOSAUR_LAN:-} == 1 && -z ${SOSAUR_DROPPED:-} ]]; then
    SOSAUR_DROPPED=1 exec setpriv --ambient-caps=-all --inh-caps=-all bash "$0" "$@"
fi

readonly full_calls='--verifysource -Af -Cc;-ofA -C;--packagelist --ignorearch;-feA --noconfirm --noprepare --holdver -c'

# Positive control: without the gate the markers do appear.
control_no_gate() {
    run_paru -S --noconfirm good bad
    expect_status 0
    expect_version bad 1-1
    expect_marker bad-1.sourced
    expect_marker bad-1.scriptlet
    grep -q 'gated=no' "$events" || fail "control did not record an ungated load"
}

# Scenarios 1 and 7, with the rejected package first and last.
reject_early() {
    local order=("$@")
    GATE_REJECT=bad run_paru "${gated[@]}" -S --noconfirm "${order[@]}"
    expect_status 1
    expect_output 'packages failed to build: bad-1-1'
    expect_output "failed to download sources for 'bad-1-1'"
    expect_version good 1-1
    expect_absent bad
    expect_no_marker bad-1.sourced
    expect_no_marker bad-1.scriptlet
    expect_calls bad '--verifysource -Af -Cc'
    expect_all_gated
    # paru installs repository dependencies before it first calls the gate.
    expect_version repodep 1-1
}

early_bad_last() { reject_early good bad; }

early_bad_first() {
    reject_early bad good
    [[ $(grep -m1 '^gate ' "$events") == 'gate bad '* ]] || fail "bad was not first"
}

# Scenario 2.
upgrade() {
    run_paru -S --noconfirm good bad repopkg
    publish good 2
    publish bad 2 repodep
    sleep 1
    publish_repo_package repopkg 2
    reset_evidence
    GATE_REJECT=bad run_paru "${gated[@]}" -Syu --noconfirm
    expect_status 1
    expect_version good 2-1
    expect_version bad 1-1
    expect_version repopkg 2-1
    expect_no_marker bad-2.sourced
    expect_marker good-2.scriptlet
    expect_all_gated
}

# Scenario 3.
reject_after_build() {
    GATE_MODE=after-build GATE_REJECT=bad run_paru "${gated[@]}" -S --noconfirm bad good
    expect_status 1
    expect_output "failed to build 'bad-1-1'"
    expect_version good 1-1
    expect_absent bad
    expect_marker bad-1.sourced
    expect_no_marker bad-1.scriptlet
    expect_calls good "$full_calls"
    compgen -G "$HOME/.cache/paru/clone/bad/bad-1-1-any.pkg.tar.*" >/dev/null ||
        fail "rejected archive was not left in the cache"
}

# Leaves a rejected archive in paru's clone directory.
cache_rejected_archive() {
    GATE_MODE=after-build GATE_REJECT=bad run_paru "${gated[@]}" -S --noconfirm bad
    expect_absent bad
    reset_evidence
}

# Scenario 4: a gate that only hooks the build call is bypassed by the cache.
cached_build_hook_only() {
    cache_rejected_archive
    GATE_MODE=after-build GATE_REJECT=bad run_paru "${gated[@]}" -S --noconfirm bad
    expect_status 0
    expect_version bad 1-1
    expect_marker bad-1.scriptlet
    expect_output 'up to date -- skipping build'
    expect_calls bad '--verifysource -Af -Cc;-ofA -C;--packagelist --ignorearch'
}

# Scenario 4: checking existing archives at --packagelist closes it.
cached_packagelist_check() {
    cache_rejected_archive
    GATE_MODE=archive GATE_REJECT=bad run_paru "${gated[@]}" -S --noconfirm bad good
    expect_status 1
    expect_absent bad
    expect_no_marker bad-1.scriptlet
    expect_version good 1-1
    expect_calls bad '--verifysource -Af -Cc;-ofA -C;--packagelist --ignorearch'
    grep -qx 'reject bad' "$events" || fail "the gate did not reject"
}

# The same gate on a fresh build.
fresh_archive_check() {
    GATE_MODE=archive GATE_REJECT=bad run_paru "${gated[@]}" -S --noconfirm bad good
    expect_status 1
    expect_absent bad
    expect_no_marker bad-1.scriptlet
    expect_version good 1-1
}

# Scenario 5.
dependent_fresh() {
    publish needsbad 1 bad
    GATE_REJECT=bad run_paru "${gated[@]}" -S --noconfirm needsbad good
    expect_status 1
    expect_output "can't build needsbad-1-1, deps not satisfied: bad"
    expect_output 'packages failed to build: bad-1-1  needsbad-1-1'
    expect_absent needsbad
    expect_absent bad
    expect_version good 1-1
    expect_calls needsbad ''
    expect_no_marker needsbad-1.sourced
}

upgrade_dependent() {
    local requirement=$1
    publish needsbad 1 bad
    run_paru -S --noconfirm needsbad good
    publish bad 2 repodep
    publish needsbad 2 "$requirement"
    publish good 2
    reset_evidence
    GATE_REJECT=bad run_paru "${gated[@]}" -Syu --noconfirm
    expect_status 1
    expect_version bad 1-1
    expect_version good 2-1
}

# The old bad still satisfies an unversioned dependency.
dependent_upgrade_unversioned() {
    upgrade_dependent bad
    expect_version needsbad 2-1
}

dependent_upgrade_versioned() {
    upgrade_dependent 'bad>=2'
    expect_version needsbad 1-1
    expect_calls needsbad ''
}

# Scenario 6. Arguments: the answer for bad, then paru arguments.
interactive() {
    local answer=$1
    shift
    status=0
    GATE_MODE=ask python "$here/drive.py" "$markers/output" \
        "gate: allow good? [y/N]=y" "gate: allow bad? [y/N]=$answer" "[Y/n]=y" -- \
        paru "${paru_flags[@]}" "${gated[@]}" -S "$@" good bad || status=$?
    sed 's/^/  | /' "$markers/output"
    echo "  paru exit status: $status"
}

tty_prompt_interactive() {
    interactive n
    expect_status 1
    expect_version good 1-1
    expect_absent bad
    expect_output 'gate: allow bad? [y/N]'
}

tty_prompt_accept() {
    interactive y
    expect_status 0
    expect_version good 1-1
    expect_version bad 1-1
}

# --noconfirm does not take the terminal away, and the gate cannot see the flag.
tty_prompt_noconfirm() {
    interactive n --noconfirm
    expect_output 'gate: allow bad? [y/N]'
    expect_absent bad
    expect_version good 1-1
}

# paru captures stdout and stderr of --packagelist; /dev/tty still works.
tty_prompt_captured_call() {
    export GATE_ASK_ON=--packagelist
    interactive n --noconfirm
    expect_status 1
    expect_output 'gate: allow good? [y/N]'
    expect_no_output 'stderr notice for good'
    expect_version good 1-1
    expect_absent bad
}

no_terminal() {
    status=0
    GATE_MODE=ask setsid --wait paru "${paru_flags[@]}" "${gated[@]}" \
        -S --noconfirm good bad </dev/null >"$markers/output" 2>&1 || status=$?
    sed 's/^/  | /' "$markers/output"
    expect_status 1
    expect_absent good
    expect_absent bad
    grep -qx 'answer bad no' "$events" || fail "bad was not refused"
}

# FailFast in the user's configuration stops the rest of the transaction.
failfast_aborts() {
    GATE_REJECT=bad run_paru "${gated[@]}" -S --noconfirm --failfast bad good
    expect_status 1
    expect_absent good
    expect_calls good ''
}

failfast_overridden() {
    printf '[options]\nFailFast\n' >/tmp/paru.conf
    export PARU_CONF=/tmp/paru.conf
    GATE_REJECT=bad run_paru "${gated[@]}" -S --noconfirm bad good
    expect_absent good
    GATE_REJECT=bad \
        run_paru "${gated[@]}" -S --noconfirm --nofailfast bad good
    expect_status 1
    expect_version good 1-1
    expect_absent bad
}

# shellcheck source=tests/container/real.sh
source /tests/real.sh
# shellcheck source=tests/container/recipe.sh
source /tests/recipe.sh
# shellcheck source=tests/container/unread.sh
source /tests/unread.sh
# shellcheck source=tests/container/archive.sh
source /tests/archive.sh
# shellcheck source=tests/container/isolation.sh
source /tests/isolation.sh
# shellcheck source=tests/container/builds.sh
source /tests/builds.sh
# shellcheck source=tests/container/origin.sh
source /tests/origin.sh
# shellcheck source=tests/container/after.sh
source /tests/after.sh
# shellcheck source=tests/container/scan.sh
source /tests/scan.sh
# shellcheck source=tests/container/paru.sh
source /tests/paru.sh
# shellcheck source=tests/container/attacks.sh
source /tests/attacks.sh

setup >/dev/null || exit 2
"$@"
((failures == 0))
