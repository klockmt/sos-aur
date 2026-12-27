# shellcheck shell=bash
# shellcheck disable=SC2154 # those variables come from lib.sh
# paru's own ways of working, through the shim.
# shellcheck disable=SC2016 # recipe code is written, not expanded, here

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
