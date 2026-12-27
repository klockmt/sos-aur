# shellcheck shell=bash
# shellcheck disable=SC2154 # those variables come from lib.sh
# paru's own ways of working, through the shim.
# shellcheck disable=SC2016 # recipe code is written, not expanded, here

readonly paru_conf=$HOME/.config/paru/paru.conf

# The mock AUR named in paru.conf, so that paru can be given nothing at all.
configured_urls() {
    mkdir -p "${paru_conf%/*}"
    printf '[options]\nAurUrl = %s\nSkipReview\n' http://127.0.0.1:8000/ >"$paru_conf"
    printf 'AurRpcUrl = %s\n' http://localhost:8000/rpc >>"$paru_conf"
    paru_flags=()
}

# good and second were installed; needsbad waits for bad, which is refused.
install_chain() {
    publish needsgood 1 good
    publish second 1 good
    publish needsbad 1 bad
    echo "--- a chain: one refused, one asked about after another was installed"
    SOSAUR_TEST_RECIPE='second:suspicious bad:dangerous' \
        on_terminal 'proceed with second? [y/N]=y' -- -S --batchinstall --sudoloop needsgood second needsbad
    expect_status 1
    expect_version good 1-1
    expect_version needsgood 1-1
    expect_version second 1-1
    expect_absent bad
    expect_absent needsbad
    expect_checks recipe needsgood 1
    expect_output 'sos-aur skipped:'
    expect_output 'after the install'
    # The answer just given is our own write, not a change to report.
    expect_no_output 'what sos-aur remembers'
    grep -q 'sos-aur localhost:8000' "$markers/server.log" ||
        fail "the gate did not ask the RPC named in paru.conf"
}

upgrade_bare() {
    echo "--- bare paru: an accepted recipe at a new version, one refused"
    publish good 2
    # Only the version differs, so the answer given before still holds.
    python "$here/aur.py" bump second 2
    publish needsgood 2 good
    SOSAUR_TEST_RECIPE='needsgood:dangerous second:suspicious' on_terminal --
    expect_status 1
    expect_version good 2-1
    expect_version second 2-2
    expect_version needsgood 1-1
    expect_asked second 0
}

upgrade_aur_only() {
    echo "--- -Sua"
    publish good 3
    publish second 3 good
    SOSAUR_TEST_RECIPE=second:dangerous run_paru -Sua --noconfirm --cleanafter --removemake
    expect_status 1
    expect_version good 3-1
    expect_version second 2-2
}

select_from_search() {
    echo "--- paru TERM, both results selected, one refused"
    publish findme-one 1
    publish findme-two 1
    SOSAUR_TEST_RECIPE=findme-two:dangerous on_terminal '1-3):=1 2' -- findme
    expect_status 1
    expect_version findme-one 1-1
    expect_absent findme-two
    expect_output '  findme-two: dangerous'
}

paru_targets() {
    use_shim "$tested"
    configured_urls
    install_chain
    upgrade_bare
    upgrade_aur_only
    select_from_search
    expect_no_session
}

# A -git package whose pkgver() reads the source repository.
publish_git_package() {
    python "$here/aur.py" upstream project
    publish thing-git 1
    adds thing-git "source=(\"project::git+$sources/project.git\"); sha256sums=(SKIP)"
    adds thing-git 'pkgver() { cd project; git describe --long --tags | sed "s/^v//;s/-/.r/;s/-/./"; }'
    python "$here/aur.py" srcinfo thing-git "source = project::git+$sources/project.git"
}

expect_commits() {
    local got
    got=$(installed_version thing-git)
    [[ $got == 1.0.r"$1".g*-1 ]] || fail "thing-git version '$got', expected $1 commits"
}

# The version changes in the build, and the answer still holds: an unchanged
# repository neither rebuilds nor asks, a new commit builds without asking.
paru_devel_git() {
    use_shim "$tested"
    use_mock_conf
    publish_git_package
    export SOSAUR_TEST_RECIPE=thing-git:suspicious
    on_terminal 'proceed with thing-git? [y/N]=y' -- -S --devel thing-git
    expect_status 0
    expect_commits 2
    expect_asked thing-git 1
    reset_evidence
    on_terminal -- -Syu --devel
    expect_checks recipe thing-git 0
    echo "--- a new commit upstream"
    python "$here/aur.py" advance project
    on_terminal -- -Syu --devel
    expect_status 0
    expect_commits 3
    expect_asked thing-git 0
    expect_output 'accepted before'
    on_terminal -- -S --rebuild thing-git
    expect_status 0
    expect_asked thing-git 0
}

# One name of a split package, then the other from the archives already built.
split_one_name() {
    publish_split tool tool-a "$(put usr/share/a/file)" tool-b "$(put usr/share/b/file)"
    export SOSAUR_TEST_RECIPE=tool:suspicious
    on_terminal 'proceed with tool? [y/N]=y' -- -S tool-a
    expect_status 0
    expect_version tool-a 1-1
    expect_absent tool-b
    run_paru -S --noconfirm tool-b
    expect_status 0
    expect_version tool-b 1-1
    expect_output 'up to date -- skipping build'
    unset SOSAUR_TEST_RECIPE
}

# The unit of refusal is the package base: asking for the other name of a split
# with a refused archive installs neither.
paru_split() {
    use_shim "$tested"
    split_one_name
    publish_split bad d-one "$(put usr/share/one/file)" d-two "$(put usr/share/two/file)"
    SOSAUR_TEST_ARCHIVE=d-one:dangerous run_paru -S --noconfirm d-two
    expect_status 1
    expect_absent d-one
    expect_absent d-two
    SOSAUR_TEST_ARCHIVE=d-one:dangerous run_paru -S --noconfirm d-one d-two
    expect_status 1
    expect_absent d-one
    expect_absent d-two
    expect_output '  bad: dangerous'
    expect_no_session
}

# A directory holding a PKGBUILD that is nobody's AUR package.
local_recipe() {
    mkdir -p "$HOME/src/$1" && cd "$HOME/src/$1" || return
    printf 'pkgname=%s\npkgver=1\npkgrel=1\narch=(any)\n' "$1" >PKGBUILD
    printf 'package() { install -Dm644 /dev/null "$pkgdir/usr/share/%s/x"; }\n' "$1" >>PKGBUILD
}

build_local_directories() {
    local_recipe mine
    SOSAUR_TEST_RECIPE=mine:dangerous run_paru -B --noconfirm .
    expect_status 1
    compgen -G '*.pkg.tar*' >/dev/null && fail "the refused recipe was built"
    local_recipe yours
    # The AUR does not know it, which is a question.
    on_terminal 'proceed with yours? [y/N]=y' -- -Bi .
    expect_status 0
    expect_asked yours 1
    expect_version yours 1-1
    expect_checks recipe yours 1
    expect_checks archive yours 1
    cd /tmp || return
    echo "--- -G, then -Bi in the clone"
    run_paru -G good
    cd good || return
    run_paru -Bi --noconfirm .
    expect_status 0
    expect_version good 1-1
    expect_checks recipe good 1
    cd /tmp || return
}

# paru reviews first and we ask after it; neither takes the other's place.
review_then_ask() {
    printf '#!/bin/sh\ntouch %s/reviewed\n' "$markers" >/tmp/fm
    chmod +x /tmp/fm
    paru_flags=("${paru_flags[@]:0:2}")
    SOSAUR_TEST_RECIPE=bad:suspicious on_terminal 'Proceed to review? [Y/n]=y' \
        'Accept changes? [Y/n]=y' 'proceed with bad? [y/N]=y' -- --fm /tmp/fm -S bad
    expect_status 0
    expect_marker reviewed
    expect_asked bad 1
    expect_version bad 1-1
}

# -U of an archive is paru's, with no gate and no report (a known limit).
upgrade_from_a_file() {
    local archive
    archive=$(compgen -G "$HOME/.cache/paru/clone/bad/bad-1-1-any.pkg.tar.*")
    sudo pacman -R --noconfirm bad >/dev/null
    reset_evidence
    run_paru -U --noconfirm "$archive"
    expect_status 0
    expect_version bad 1-1
    expect_no_output sos-aur
}

paru_local() {
    use_shim "$tested"
    use_mock_conf
    build_local_directories
    review_then_ask
    upgrade_from_a_file
    expect_no_session
}

# paru started by another program, which finds it through PATH.
called_by_a_program() {
    rm -rf "$HOME/.cache/paru"
    status=0
    FAKE_TRAUR=bad:malicious python -c 'import subprocess, sys
sys.exit(subprocess.run(["paru", *sys.argv[1:]]).returncode)' \
        "${paru_flags[@]}" -S --noconfirm good bad >"$markers/output" 2>&1 || status=$?
    sed 's/^/  | /' "$markers/output"
}

expect_only_good() {
    expect_status 1
    expect_version good 1-1
    expect_absent bad
    expect_output '  bad: dangerous'
    sudo pacman -R --noconfirm good >/dev/null
}

# enable, the plain name, an upgrade of paru itself, then disable.
paru_enabled() {
    use_shim "$installed"
    called_by_a_program
    expect_only_good
    sudo pacman -U --noconfirm /tmp/paru-pkg/paru-[0-9]*.pkg.tar.* >/dev/null
    hash -r
    called_by_a_program
    expect_only_good
    "$installed" disable >/dev/null 2>&1
    hash -r
    [[ $(command -v paru) == /usr/*bin/paru ]] || fail "paru is $(command -v paru)"
    FAKE_TRAUR=bad:malicious run_paru -S --noconfirm bad
    expect_status 0
    expect_version bad 1-1
    expect_no_output sos-aur
}

# Nothing of the run may be left: no process, no session, no remembered answer,
# and the package $1 is not installed.
expect_all_stopped() {
    local left
    for _ in $(seq 100); do
        left=$(pgrep -u builder -x 'paru|sos-aur|sos-aur-gate|bwrap|makepkg' | tr '\n' ' ')
        [[ -z $left ]] && break
        sleep 0.2
    done
    [[ -z $left ]] || fail "left running: $left"
    ! pasta_runs || fail "pasta is left"
    ! grep -qs '"answered":{' "$HOME/.local/state/sos-aur/packages/$1.json" ||
        fail "an answer was kept for $1"
    expect_absent "$1"
    expect_no_session
}

# good is installed for bad to be built, so both interruptions come between two
# packages.
paru_interrupted() {
    use_shim "$tested"
    publish bad 1 good
    export SOSAUR_TEST_RECIPE=bad:suspicious
    echo "--- Ctrl-C at the second package's question"
    on_terminal $'proceed with bad? [y/N]=\x03' -- -S bad
    expect_status 130
    expect_version good 1-1
    expect_all_stopped bad
    echo "--- the terminal is closed at the question"
    sudo pacman -R --noconfirm good >/dev/null
    on_terminal 'proceed with bad? [y/N]=<hang-up>' -- -S bad
    [[ $status != 0 ]] || fail "a closed terminal ended well"
    expect_all_stopped bad
    echo "--- the terminal is closed during the build"
    publish slow 1
    # Spelled so that only the running build prints what drive.py waits for.
    adds slow 'build() { echo sos-"hang"-here; sleep 600; }'
    on_terminal 'sos-hang-here=<hang-up>' -- -S slow
    [[ $status != 0 ]] || fail "a closed terminal ended well"
    ! pgrep -f 'sleep 600' >/dev/null || fail "the build survived"
    expect_all_stopped slow
}
