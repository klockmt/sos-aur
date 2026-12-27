# shellcheck shell=bash
# shellcheck disable=SC2154,SC2016 # lib.sh variables; recipe code stays literal
# Ordinary builds that must keep working inside the isolation, against the
# release binary, and the cases where it must refuse instead.

adds() { python "$here/aur.py" append "$1" "$2"; }
edits() { python "$here/aur.py" edit "$1" "$2" "$3"; }
add_file() { python "$here/aur.py" add-file "$1" "$2"; }

publish_c_program() {
    publish cee 1
    edits cee 'arch=(any)' 'arch=(x86_64)'
    printf '#include <stdio.h>\nint main(void) { puts("hello"); return 0; }\n' |
        add_file cee hello.c
    adds cee 'source=(hello.c); sha256sums=(SKIP)'
    adds cee 'build() { cc -o hello hello.c; }'
    adds cee 'check() { ./hello | grep -qx hello; echo checked >"$startdir/report"; }'
    adds cee 'package() { install -Dm755 -o root -g root hello "$pkgdir/usr/bin/cee-hello"; }'
}

# A compiled program, its check() and files owned by root through fakeroot.
build_c_program() {
    use_shim "$installed"
    publish_c_program
    # Stand-ins for what the docbook packages register; a build of manual
    # pages reads them.
    sudo mkdir -p /etc/xml /etc/sgml
    echo catalog | sudo tee /etc/xml/catalog /etc/sgml/catalog >/dev/null
    adds cee 'prepare() { test -r /etc/xml/catalog && test -r /etc/sgml/catalog; }'
    run_paru -S --noconfirm cee
    expect_status 0
    # With no network at all, and nothing from pasta in the output.
    expect_no_output passt
    expect_no_output nameserver
    expect_version cee 1-1
    [[ $(/usr/bin/cee-hello) == hello ]] || fail "the program does not run"
    [[ $(stat -c %U /usr/bin/cee-hello) == root ]] || fail "not owned by root"
    [[ $(<"$HOME/.cache/paru/clone/cee/report") == checked ]] || fail "check() did not run"
    expect_no_session
}

# Repositories in a file of their own, and the database in another place.
build_pacman_setup() {
    use_shim "$installed"
    publish needs 1 repodep
    sudo cp -a /var/lib/pacman /srv/db
    sudo sed -n '/^\[local-test\]/,$p' /etc/pacman.conf | sudo tee /etc/repos.conf >/dev/null
    sudo sed -i -e '/^\[local-test\]/,$d' -e 's#^\[options\]#&\nDBPath = /srv/db/#' /etc/pacman.conf
    echo 'Include = /etc/repos.conf' | sudo tee -a /etc/pacman.conf >/dev/null
    run_paru -S --noconfirm needs
    expect_status 0
    expect_version needs 1-1
}

build_split() {
    use_shim "$installed"
    publish_split tool tool-a "$(put usr/share/a/file)" tool-b "$(put usr/share/b/file)"
    run_paru -S --noconfirm tool-a tool-b
    expect_status 0
    expect_version tool-a 1-1
    expect_version tool-b 1-1
}

# pkgver() reads the history of the source repository and rewrites the PKGBUILD.
build_git_version() {
    use_shim "$installed"
    python "$here/aur.py" upstream project
    publish thing-git 1
    adds thing-git "source=(\"project::git+$sources/project.git\"); sha256sums=(SKIP)"
    adds thing-git 'pkgver() { cd project; git describe --long --tags | sed "s/^v//;s/-/.r/;s/-/./"; }'
    run_paru -S --noconfirm thing-git
    expect_status 0
    local got
    got=$(installed_version thing-git)
    [[ $got == 1.0.r2.g*-1 ]] || fail "thing-git version '$got'"
}

# The second package's build needs the first one installed.
build_aur_dependency() {
    use_shim "$installed"
    publish needsgood 1 good
    adds needsgood 'build() { test -e /usr/share/good/1; }'
    run_paru -S --noconfirm needsgood
    expect_status 0
    expect_version good 1-1
    expect_version needsgood 1-1
}

build_cached() {
    use_shim "$installed"
    run_paru -S --noconfirm good
    sudo pacman -R --noconfirm good >/dev/null
    run_paru -S --noconfirm good
    expect_status 0
    expect_output 'up to date -- skipping build'
    expect_version good 1-1
}

# The calls of one package share a HOME, gone with the run.
build_private_home() {
    use_shim "$installed"
    adds good 'prepare() { mkdir -p "$HOME/deps"; echo fetched >"$HOME/deps/mark"; }'
    adds good 'build() { cat "$HOME/deps/mark" >"$startdir/report"; echo "$HOME" >>"$startdir/report"; }'
    adds bad 'build() { ls "$HOME/deps" >"$startdir/report" 2>&1 || :; }'
    run_paru -S --noconfirm good bad
    expect_status 0
    expect_report_has good fetched
    expect_report_has good /build/home
    expect_report_lacks bad mark
    [[ ! -e $HOME/deps ]] || fail "the build wrote into the real home"
}

shared_config() {
    mkdir -p "$HOME/shared"
    printf '%s\n' "PKGDEST=$HOME/shared/packages" "SRCDEST=$HOME/shared/sources" \
        "BUILDDIR=/tmp/makepkg" "LOGDEST=$HOME/shared/logs" >"$HOME/.makepkg.conf"
}

# Directories shared between packages: each package sees its own part, and only
# checked, declared archives reach the shared PKGDEST.
build_shared_directories() {
    use_shim "$installed"
    shared_config
    python "$here/aur.py" add-source good
    adds good 'build() { echo "$srcdir" >"$startdir/report"; }'
    adds bad 'build() {
        echo poison >"$SRCDEST/data.txt"
        echo poison >"$PKGDEST/good-1-1-any.pkg.tar.zst"
    }'
    run_paru -S --noconfirm bad good
    expect_status 0
    expect_version good 1-1
    expect_report_has good /tmp/makepkg/good/src
    local shared=$HOME/shared
    [[ -f $shared/packages/good-1-1-any.pkg.tar.zst ]] || fail "good was not published"
    [[ -f $shared/packages/bad-1-1-any.pkg.tar.zst ]] || fail "bad was not published"
    [[ $(<"$shared/sources/sos-aur/good/data.txt") == data ]] || fail "good's source"
    [[ ! -e $shared/sources/data.txt ]] || fail "a source reached the shared directory"
    sudo pacman -R --noconfirm good >/dev/null
    run_paru -S --noconfirm good
    expect_output 'up to date -- skipping build'
    expect_version good 1-1
}

# Signs a source with a key of the upstream developer, next to one the recipe
# does not name and the user's own secret key.
publish_signed() {
    local fingerprint work
    work=$(mktemp -d)
    gpg --batch --quiet --passphrase '' --quick-generate-key 'Upstream <u@localhost>' ed25519 sign never
    gpg --batch --quiet --passphrase '' --quick-generate-key 'Friend <f@localhost>' ed25519 sign never
    fingerprint=$(gpg --with-colons --list-keys u@localhost | awk -F: '/^fpr/ {print $10; exit}')
    echo source >"$work/data.txt"
    # Armored: a binary file in the recipe is a question of its own.
    gpg --batch --quiet -u u@localhost --armor --detach-sign "$work/data.txt"
    add_file good data.txt <"$work/data.txt"
    add_file good data.txt.asc <"$work/data.txt.asc"
    adds good "source=(data.txt data.txt.asc); sha256sums=(SKIP SKIP); validpgpkeys=($fingerprint)"
    python "$here/aur.py" srcinfo good "validpgpkeys = $fingerprint"
}

# validpgpkeys works with the named public key only; no private key inside.
build_signed_source() {
    use_shim "$installed"
    publish_signed
    adds good 'build() {
        { gpg --list-keys; gpg --list-secret-keys; ls -A "$GNUPGHOME"; } >"$startdir/report" 2>&1
    }'
    run_paru -S --noconfirm good
    expect_status 0
    expect_version good 1-1
    expect_output 'data.txt ... Passed'
    expect_report_has good Upstream
    expect_report_lacks good Friend
    expect_report_lacks good 'sec '
    ! report_of good | grep -q 'private-keys.*\.key' || fail "a private key is inside"
}

expect_nothing_ran() {
    expect_status 1
    expect_absent good
    expect_no_marker good-1.sourced
    expect_no_session
}

refuse_without_bwrap() {
    use_shim "$tested"
    sudo mv /usr/bin/bwrap /usr/bin/bwrap.off
    run_paru -S --noconfirm good
    expect_nothing_ran
    expect_output 'good: cannot isolate: bwrap is not installed: install the bubblewrap package'
}

refuse_broken_bwrap() {
    use_shim "$tested"
    mkdir -p /tmp/broken
    printf '#!/bin/sh\necho "bwrap: no namespaces here" >&2\nexit 1\n' >/tmp/broken/bwrap
    chmod +x /tmp/broken/bwrap
    export PATH="/tmp/broken:$PATH"
    run_paru -S --noconfirm good
    expect_nothing_ran
    expect_output 'bwrap: no namespaces here'
    expect_output 'user.max_user_namespaces'
}

refuse_signing() {
    use_shim "$tested"
    echo 'BUILDENV=(!distcc color !ccache check sign)' >"$HOME/.makepkg.conf"
    run_paru -S --noconfirm good
    expect_nothing_ran
    expect_output 'signing packages would hand the recipe your private key'
}

# A failing command ends makepkg as it does outside the sandbox.
build_failing_recipe() {
    use_shim "$installed"
    adds good 'build() { false; echo "went on" >"$startdir/report"; }'
    run_paru -S --noconfirm good
    expect_status 1
    expect_absent good
    expect_report_lacks good 'went on'
}

# rustup creates directories in its home. It gets one of its own, holding the
# toolchains read-only and settings without the directory overrides.
build_rustup_home() {
    mkdir -p "$HOME/.rustup/toolchains/stable"
    echo real >"$HOME/.rustup/toolchains/stable/mark"
    printf 'default_toolchain = "stable"\n[overrides]\n"%s" = "x"\n' "$HOME/work" \
        >"$HOME/.rustup/settings.toml"
    use_shim "$installed"
    adds good 'prepare() { mkdir -p "$RUSTUP_HOME/update-hashes" "$RUSTUP_HOME/tmp"; }'
    adds good 'build() { cat "$RUSTUP_HOME/toolchains/stable/mark" "$RUSTUP_HOME/settings.toml" >"$startdir/report"; touch "$RUSTUP_HOME/toolchains/stable/mark" 2>/dev/null || echo frozen >>"$startdir/report"; }'
    run_paru -S --noconfirm good
    expect_status 0
    expect_report_has good real
    expect_report_has good default_toolchain
    expect_report_has good frozen
    expect_report_lacks good "$HOME/work"
}

# Go and other tools stamp a version from the git directory above the sources.
# The clone's one must read as a repository, or they stop the build.
build_version_stamp() {
    use_shim "$installed"
    adds good 'build() { cd "$srcdir" && git status --porcelain >/dev/null && echo stamped >"$startdir/report"; touch "$startdir/.git/planted" 2>/dev/null || echo frozen >>"$startdir/report"; }'
    run_paru -S --noconfirm good
    expect_status 0
    expect_report_has good stamped
    expect_report_has good frozen
}

refuse_without_pasta() {
    use_shim "$tested"
    sudo mv /usr/bin/pasta /usr/bin/pasta.off
    run_paru -S --noconfirm good
    expect_nothing_ran
    expect_output 'good: cannot isolate: pasta is not installed: install the passt package'
}

refuse_broken_pasta() {
    use_shim "$tested"
    mkdir -p /tmp/broken
    printf '#!/bin/sh\necho "pasta: no tap device here" >&2\nexit 1\n' >/tmp/broken/pasta
    chmod +x /tmp/broken/pasta
    export PATH="/tmp/broken:$PATH"
    run_paru -S --noconfirm good
    expect_nothing_ran
    expect_output 'pasta: no tap device here'
    expect_output 'the passt and nftables packages'
}

# A proxy on this machine is out of reach: the failure says so.
build_local_proxy() {
    use_shim "$installed"
    export https_proxy=http://127.0.0.1:3128
    adds good 'build() { false; }'
    run_paru -S --noconfirm good
    expect_status 1
    expect_output 'https_proxy points at this machine'
}
