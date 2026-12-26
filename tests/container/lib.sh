# shellcheck shell=bash
# Setup and assertions shared by the scenarios. Runs inside the test container.

readonly here=/tests
readonly markers=/tmp/markers
readonly events=$markers/events
readonly localrepo=/tmp/localrepo
export GATE_EVENTS=$events
export PAGER=cat

paru_flags=(--aururl http://127.0.0.1:8000/ --skipreview)
# shellcheck disable=SC2034 # used by scenarios.sh
gated=(--makepkg "$here/gate.sh")
failures=0
status=0

fail() {
    echo "  assert failed: $*"
    failures=$((failures + 1))
}

installed_version() { pacman -Q "$1" 2>/dev/null | cut -d' ' -f2; }

expect_version() {
    local got
    got=$(installed_version "$1")
    [[ $got == "$2" ]] || fail "$1 version '$got', expected '$2'"
}

expect_absent() { [[ -z $(installed_version "$1") ]] || fail "$1 is installed"; }
expect_marker() { [[ -e $markers/$1 ]] || fail "marker $1 missing"; }
expect_no_marker() { [[ ! -e $markers/$1 ]] || fail "marker $1 present"; }
expect_status() { [[ $status == "$1" ]] || fail "exit status $status, expected $1"; }
expect_output() { grep -qF -- "$1" "$markers/output" || fail "output lacks: $1"; }
expect_no_output() { ! grep -qF -- "$1" "$markers/output" || fail "output has: $1"; }

# Every time a PKGBUILD was loaded, it was through the gate.
expect_all_gated() {
    ! grep -q 'gated=no' "$events" || fail "PKGBUILD loaded outside the gate"
}

# The makepkg options paru passed for one package base, one call per line.
calls_of() { sed -n "s/^gate $1 cwd=[^ ]* args=//p" "$events"; }

expect_calls() {
    local got
    got=$(calls_of "$1" | paste -sd';')
    [[ $got == "$2" ]] || fail "$1 calls '$got', expected '$2'"
}

run_paru() {
    status=0
    # Recipe code must not be able to make paru wait for ever.
    timeout 300 paru "${paru_flags[@]}" "$@" >"$markers/output" 2>&1 || status=$?
    sed 's/^/  | /' "$markers/output"
    echo "  paru exit status: $status"
}

publish() { python "$here/aur.py" publish "$@"; }

# A repository package, built with plain makepkg and added to the local repo.
publish_repo_package() {
    local name=$1 version=$2 dir
    dir=$(mktemp -d)
    printf 'pkgname=%s\npkgver=%s\npkgrel=1\narch=(any)\n' "$name" "$version" \
        >"$dir/PKGBUILD"
    (cd "$dir" && PKGDEST=$localrepo makepkg >/dev/null 2>&1)
    repo-add -q "$localrepo/local-test.db.tar.gz" \
        "$localrepo/$name-$version-1-any.pkg.tar.zst" >/dev/null 2>&1
}

# Offline pacman: only the local repository is configured. Run at image build.
setup_pacman() {
    mkdir -p "$localrepo"
    publish_repo_package repodep 1
    publish_repo_package repopkg 1
    printf '%s\n' '[options]' 'Architecture = auto' 'DisableSandbox' 'LocalFileSigLevel = Optional' \
        '[local-test]' 'SigLevel = Never' "Server = file://$localrepo" |
        sudo tee /etc/pacman.conf >/dev/null
    sudo pacman -Sy --noconfirm >/dev/null
}

setup() {
    mkdir -p "$markers"
    chmod 777 "$markers"
    : >"$events"
    chmod 666 "$events"
    publish good 1
    publish bad 1 repodep
    python "$here/aur.py" serve >"$markers/server.log" 2>&1 &
    curl -s --retry 200 --retry-connrefused --retry-delay 0 --retry-max-time 60 \
        -o /dev/null 'http://127.0.0.1:8000/rpc?v=5&type=info'
}

# Forget what happened so far, so assertions only see the next transaction.
reset_evidence() {
    : >"$events"
    rm -f "$markers"/*.sourced "$markers"/*.scriptlet
}
