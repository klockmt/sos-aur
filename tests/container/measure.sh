#!/usr/bin/env bash
# How often sos-aur asks or blocks on real AUR packages, with the real traur.
# Run by hand, never by check.sh: it needs the internet, the AUR and GitHub.
#   measure.sh check NAME...   the recipe checks of `sos-aur check`
#   measure.sh build NAME...   `paru -S` through the shim, every question
#                              answered yes; also shows the archive checks
# DRY_RUN=1 prints the container commands only. Recipes are untrusted code:
# they run in the container only, which mounts nothing but this directory.
# Lot 9 (December 2026) took the five most popular package bases of each of
# these kinds: dkms, font, electron, split, python, rust, go, -bin, -git.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
readonly here
readonly image=sos-aur-test-measure

run() {
    if [[ ${DRY_RUN:-} == 1 ]]; then
        printf '%q ' "$@"
        echo
        return
    fi
    "$@"
}

# Today's Arch over the test image, with traur installed.
build_image() {
    run podman build -q -t sos-aur-test -f "$here/Containerfile" "$here/../.."
    run podman build -q -t "$image" - <<'EOF'
FROM localhost/sos-aur-test
USER root
RUN printf '%s\n' '[options]' 'Architecture = auto' 'DisableSandbox' \
      'SigLevel = Required DatabaseOptional' 'LocalFileSigLevel = Optional' \
      '[core]' 'Include = /etc/pacman.d/mirrorlist' \
      '[extra]' 'Include = /etc/pacman.d/mirrorlist' >/etc/pacman.conf \
    && pacman -Syu --noconfirm && pacman -U --noconfirm /opt/traur-pkg/*.pkg.tar.*
USER builder
EOF
}

# The escape codes of colors and progress bars.
plain() { sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g; s/\x1b\]3008;[^\x1b]*\x1b\\//g' "$1" | tr '\r' '\n'; }

# The ids of the findings shown, with how often each was.
findings() { plain "$1" | grep -ao '^  \[[^]]*\]' | sort | uniq -c | tr -s ' \n' ' '; }

inside_check() {
    local name status verdict
    for name; do
        status=0
        timeout 300 sos-aur check "$name" >/tmp/log 2>&1 </dev/null || status=$?
        verdict=$(grep -aoE 'is (suspicious|dangerous):|: clean:' /tmp/log | head -1) || true
        echo "$name: exit $status, ${verdict:-not checked}$(findings /tmp/log)"
        # One request at a time, to be polite to the AUR and GitHub.
        sleep 3
    done
}

inside_build() {
    local name status started asked
    sos-aur enable >/dev/null 2>&1
    export PATH="$HOME/.local/bin:$PATH" PAGER=cat DRIVE_TIMEOUT=1800
    for name; do
        status=0 started=$SECONDS
        python /tests/drive.py /tmp/log 'proceed with=y' 'Enter a number=1' '[Y/n]=y' -- \
            paru -S --skipreview "$name" || status=$?
        asked=$(grep -ac 'sos-aur: proceed with' /tmp/log) || true
        echo "$name: exit $status, $((SECONDS - started)) s, asked $asked$(findings /tmp/log)"
        sleep 3
    done
}

main() {
    local mode=${1:-}
    if [[ $mode != check && $mode != build ]] || (($# < 2)); then
        echo "usage: measure.sh check|build NAME..." >&2
        return 2
    fi
    shift
    build_image
    # bwrap needs what run.sh gives it for the same reasons.
    run podman run --rm --name "$image-run" --device /dev/net/tun \
        --security-opt 'unmask=/proc/*' --security-opt seccomp=unconfined \
        -v "$here:/tests:ro,z" "$image" bash /tests/measure.sh inside "$mode" "$@"
}

if [[ ${1:-} == inside ]]; then
    mode=$2
    shift 2
    "inside_$mode" "$@"
else
    main "$@"
fi
