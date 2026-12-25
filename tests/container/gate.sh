#!/usr/bin/env bash
# Proof-of-concept gate, passed to paru as --makepkg. Writes nothing of its own
# to stdout, which paru parses.
#   GATE_EVENTS  log file, one line per call
#   GATE_REJECT  space-separated package bases to reject
#   GATE_MODE    early | after-build | archive | ask
#   GATE_ASK_ON  in ask mode, the makepkg option whose call asks
set -euo pipefail

readonly makepkg=/usr/bin/makepkg
readonly base=${PWD##*/}
readonly events=${GATE_EVENTS:?}

record() { printf '%s\n' "$*" >>"$events"; }

# Lets a PKGBUILD tell whether it was loaded through the gate.
export SOSAUR_GATE=1

rejected() { [[ " ${GATE_REJECT:-} " == *" $base "* ]]; }

has_option() {
    local wanted=$1 arg
    shift
    for arg in "$@"; do
        [[ $arg == "$wanted" ]] && return 0
    done
    return 1
}

reject() {
    record "reject $base"
    echo "gate: rejected $base" >&2
    exit 1
}

# --packagelist also names a -debug archive that may never be created, so one
# existing archive is enough.
any_archive_exists() {
    local path
    while IFS= read -r path; do
        [[ -e $path ]] && return 0
    done <<<"$1"
    return 1
}

after_build() {
    if ! rejected || ! has_option -feA "$@"; then exec "$makepkg" "$@"; fi
    "$makepkg" "$@"
    reject
}

# after_build, plus the case where paru reuses an archive and never builds.
archive() {
    if ! rejected || ! has_option --packagelist "$@"; then after_build "$@"; fi
    local listed
    listed=$("$makepkg" "$@")
    any_archive_exists "$listed" && reject
    printf '%s\n' "$listed"
}

ask_user() {
    local answer=''
    # The group keeps a failed open of /dev/tty quiet.
    { exec 3<>/dev/tty; } 2>/dev/null || return 1
    printf 'gate: allow %s? [y/N] ' "$base" >&3
    read -r answer <&3 || true
    exec 3>&-
    [[ $answer == [yY] ]]
}

# The answer is remembered so later calls for the package do not ask again.
ask() {
    local memo=$events.answer-$base
    if [[ ! -e $memo ]] && has_option "${GATE_ASK_ON:---verifysource}" "$@"; then
        echo "gate: stderr notice for $base during $*" >&2
        if ask_user; then echo yes >"$memo"; else echo no >"$memo"; fi
        record "answer $base $(<"$memo")"
    fi
    [[ -e $memo && $(<"$memo") == no ]] && reject
    exec "$makepkg" "$@"
}

record "gate $base cwd=$PWD args=$*"
case ${GATE_MODE:-early} in
    early) rejected && reject; exec "$makepkg" "$@" ;;
    after-build) after_build "$@" ;;
    archive) archive "$@" ;;
    ask) ask "$@" ;;
    *) echo "gate: GATE_MODE=$GATE_MODE, expected early|after-build|archive|ask" >&2; exit 2 ;;
esac
