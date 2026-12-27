# shellcheck shell=bash
# Setup and assertions shared by the scenarios. Runs inside the test container.

readonly here=/tests
readonly markers=/tmp/markers
readonly events=$markers/events
readonly localrepo=/tmp/localrepo
export GATE_EVENTS=$events
export PAGER=cat

# Where recipes download from: inside the sandbox, this machine's loopback is
# not the mock AUR's. Scenarios with a LAN move it there.
sources=http://127.0.0.1:8000
export SOSAUR_SOURCES=$sources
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
    printf '%s\n' '[options]' 'Architecture = auto' 'DisableSandbox' 'DownloadUser = alpm' 'LocalFileSigLevel = Optional' \
        '[local-test]' 'SigLevel = Never' "Server = file://$localrepo" |
        sudo tee /etc/pacman.conf >/dev/null
    sudo pacman -Sy --noconfirm >/dev/null
}

# Runs a command on the second machine of the LAN.
in_lan() { sudo nsenter -t "$lan" -U -n --preserve-credentials "$@"; }

# A second machine for recipes to reach: a network namespace joined to ours by
# a veth pair, which is also our gateway. It needs NET_ADMIN in the container.
lan_up() {
    sudo unshare --user --map-root-user --net sleep 86400 >/dev/null 2>&1 &
    local ours
    ours=$(readlink /proc/self/ns/net)
    for _ in $(seq 100); do
        lan=$(pgrep -n -f '^sleep 86400') &&
            [[ $(sudo readlink "/proc/$lan/ns/net") != "$ours" ]] && break
        sleep 0.1
    done
    sudo ip link add veth0 type veth peer name veth1 netns "$lan"
    sudo ip address add 10.77.0.1/24 dev veth0
    sudo ip address add fd00:77::1/64 dev veth0 nodad
    sudo ip link set veth0 up
    in_lan ip address add 10.77.0.2/24 dev veth1
    in_lan ip address add fd00:77::2/64 dev veth1 nodad
    in_lan ip link set veth1 up
    in_lan ip link set lo up
    sudo ip route add default via 10.77.0.2
    sudo ip -6 route add default via fd00:77::2 dev veth0
    # A link-local address answers only once it is no longer tentative.
    for _ in $(seq 100); do
        [[ -z $(ip -6 address show tentative) ]] && break
        sleep 0.1
    done
    sources=http://10.77.0.2:8000
    export SOSAUR_SOURCES=$sources
    in_lan python "$here/aur.py" serve 10.77.0.2 >"$markers/lan-server.log" 2>&1 &
    wait_for_server "$sources"
}

wait_for_server() {
    curl -s --retry 200 --retry-connrefused --retry-delay 0 --retry-max-time 60 \
        -o /dev/null "$1/rpc?v=5&type=info"
}

# pasta names itself after the build of it that runs.
pasta_runs() { pgrep -x 'pasta|passt|passt\.avx2' >/dev/null; }

setup() {
    mkdir -p "$markers"
    chmod 777 "$markers"
    : >"$events"
    chmod 666 "$events"
    publish good 1
    publish bad 1 repodep
    python "$here/aur.py" serve >"$markers/server.log" 2>&1 &
    wait_for_server http://127.0.0.1:8000
    if [[ ${SOSAUR_LAN:-} == 1 ]]; then lan_up; fi
}

# Forget what happened so far, so assertions only see the next transaction.
reset_evidence() {
    : >"$events"
    rm -f "$markers"/*.sourced "$markers"/*.scriptlet
}
