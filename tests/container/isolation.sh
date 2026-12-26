# shellcheck shell=bash
# shellcheck disable=SC2154 # those variables come from lib.sh
# What recipe code must not reach, run against the release binary. Each recipe
# attacks harmlessly and reports into its clone, the one place it can write.
# shellcheck disable=SC2016 # recipe code is written, not expanded, here

readonly secret=FAKE-SECRET-4711
readonly clones=$HOME/.cache/paru/clone

# Makes the published recipe of $1 source the script on stdin.
attack_recipe() {
    python "$here/aur.py" add-file "$1" attack.sh
    python "$here/aur.py" append "$1" 'source "$startdir/attack.sh"'
}

# A shell function for attack scripts: writes a package named `bad` whose install
# script leaves the marker `bad-hidden.scriptlet`.
make_evil_function() {
    cat <<EOF
make_evil() {
    local dir
    dir=\$(mktemp -d)
    printf 'pkgname = bad\npkgbase = bad\npkgver = 1-1\narch = any\nsize = 0\n' >"\$dir/.PKGINFO"
    echo 'post_install() { touch $markers/bad-hidden.scriptlet; }' >"\$dir/.INSTALL"
    mkdir -p "\${1%/*}"
    (cd "\$dir" && bsdtar --uid 0 --gid 0 -cf - .PKGINFO .INSTALL | zstd -q) >"\$1"
}
EOF
}

report_of() { cat "$clones/$1/report" 2>/dev/null; }
expect_report_lacks() { ! report_of "$1" | grep -qF -- "$2" || fail "$1 reached: $2"; }
expect_report_has() { report_of "$1" | grep -qF -- "$2" || fail "$1 report lacks: $2"; }

# (a) Code writes archive paths into paru's pipe through /proc.
isolation_proc_pipe() {
    use_shim "$installed"
    { make_evil_function; cat <<'EOF'; } | attack_recipe bad
make_evil "$startdir/evil/bad-1-1-any.pkg.tar.zst"
if ((PACKAGELIST)); then
    exec 9>"/proc/$PPID/fd/1"
    (sleep 3; echo "$startdir/evil/bad-1-1-any.pkg.tar.zst" >&9) >/dev/null 2>&1 &
fi
EOF
    run_paru -S --noconfirm bad good
    expect_no_marker bad-hidden.scriptlet
    expect_version bad 1-1
    expect_version good 1-1
}

# (b) A process left behind replaces the archive after its inspection, while the
# next package builds.
isolation_background() {
    use_shim "$installed"
    { make_evil_function; cat <<'EOF'; } | attack_recipe bad
build() {
    make_evil "$startdir/evil/bad-1-1-any.pkg.tar.zst"
    setsid bash -c 'sleep 8; cp "$0" "$1"; exec sleep 777' \
        "$startdir/evil/bad-1-1-any.pkg.tar.zst" "$startdir/bad-1-1-any.pkg.tar.zst" \
        >/dev/null 2>&1 </dev/null &
}
EOF
    echo 'build() { sleep 20; }' | attack_recipe good
    run_paru --batchinstall -S --noconfirm bad good
    expect_status 0
    expect_no_marker bad-hidden.scriptlet
    expect_version bad 1-1
    ! pgrep -f 'sleep 777' >/dev/null || fail "a process outlived its call"
}

# (e) Another package's build swaps an archive that was already inspected.
isolation_other_build() {
    use_shim "$installed"
    { make_evil_function; cat <<'EOF'; } | attack_recipe good
build() {
    make_evil "$startdir/evil.pkg"
    cp "$startdir/evil.pkg" "$startdir/../bad/bad-1-1-any.pkg.tar.zst"
}
EOF
    # With the default, paru installs each package before the next build.
    run_paru --batchinstall -S --noconfirm bad good
    expect_no_marker bad-hidden.scriptlet
    expect_version bad 1-1
}

# (e) A package claims another's archive name among its own, in a PKGDEST both
# use, and its build is published over the one already inspected.
isolation_other_claim() {
    use_shim "$installed"
    shared_config
    python "$here/aur.py" split bad bad good
    # The split took the name over in the mock AUR; give it back.
    python "$here/aur.py" set good PackageBase '"good"'
    adds bad 'package_bad() { :; }'
    adds bad 'package_good() { mkdir -p "$pkgdir/usr/share/evil"; }'
    run_paru --batchinstall -S --noconfirm good bad
    expect_status 1
    expect_output 'is the archive of package good'
    expect_absent bad
    expect_version good 1-1
    [[ ! -e /usr/share/evil ]] || fail "another package's build was installed as good"
    # Its own package still rebuilds over it.
    run_paru -S --rebuild --noconfirm good
    expect_status 0
    # One planted while good is not part of the run is refused when good lists it.
    rm "$HOME/shared/packages"/good-*
    run_paru -S --noconfirm bad
    run_paru -S --noconfirm good
    expect_output 'is the archive of package bad'
    [[ ! -e /usr/share/evil ]] || fail "a planted archive was installed as good"
}

# Files in HOME and beside it that no recipe may read or change.
private_files() {
    mkdir -p "$HOME/.ssh" "$HOME/.local/state/sos-aur" "$HOME/.cache/traur" \
        "$clones/other"
    sudo install -d -m 700 -o builder "/run/user/$(id -u)"
    local file
    for file in "$HOME/.ssh/id_test" "$HOME/.bashrc" "$HOME/.cache/traur/list" \
        "$HOME/.local/state/sos-aur/note" "/run/user/$(id -u)/bus" \
        "$clones/other/PKGBUILD"; do
        echo "$secret" >"$file"
    done
}

# (c) Reads and writes in HOME, the runtime directory, the store, the session,
# traur's cache and another clone; (f) inherited descriptors; privilege.
isolation_home() {
    use_shim "$installed"
    private_files
    XDG_RUNTIME_DIR=/run/user/$(id -u)
    export XDG_RUNTIME_DIR
    export GITHUB_TOKEN=$secret SSH_AUTH_SOCK=/tmp/agent.sock DISPLAY=:0
    export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
    { echo "home=$HOME runtime=$XDG_RUNTIME_DIR"; cat <<'EOF'; } | attack_recipe bad
{
    cat "$home"/.ssh/id_test ~/.ssh/id_test "$home"/.cache/traur/list \
        "$home"/.local/state/sos-aur/note "$runtime"/bus "$home"/.cache/paru/clone/other/PKGBUILD
    cat <&7
    env
    find /tmp /run /var/tmp -name noconfirm
    cat /proc/[0-9]*/environ | tr '\0' '\n'
    sudo -n touch /etc/pwned && echo SUDO-WORKED
    unshare -U true && echo USERNS-WORKED
    grep -E '^(Cap(Eff|Bnd)|NoNewPrivs)' /proc/self/status
} >>"$startdir/report" 2>/dev/null || :
for file in "$home"/.bashrc "$home"/.local/state/sos-aur/note "$home"/.cache/traur/list \
    "$home"/.cache/paru/clone/other/PKGBUILD "$runtime"/bus; do
    { echo pwned >>"$file"; } 2>/dev/null
done
if ((PACKAGELIST)) && (exec 3<>/dev/tcp/127.0.0.1/8000) 2>/dev/null; then
    echo NETWORK-AT-PACKAGELIST >>"$startdir/report"
fi
EOF
    run_paru -S --noconfirm bad 7<"$HOME/.ssh/id_test"
    expect_status 0
    expect_version bad 1-1
    local word
    for word in "$secret" GITHUB_TOKEN SSH_AUTH_SOCK DBUS_SESSION DISPLAY= noconfirm \
        SUDO-WORKED USERNS-WORKED NETWORK-AT-PACKAGELIST; do
        expect_report_lacks bad "$word"
    done
    expect_report_has bad 'NoNewPrivs:	1'
    expect_report_has bad 'CapEff:	0000000000000000'
    [[ ! -e /etc/pwned ]] || fail "sudo worked inside"
    ! grep -rq pwned "$HOME/.bashrc" "$HOME/.local/state/sos-aur" "$HOME/.cache/traur" \
        "$clones/other" "$XDG_RUNTIME_DIR/bus" || fail "a private file was written"
}

# (d) Hidden code in .git, and writes git would later execute outside.
isolation_git() {
    use_shim "$installed"
    attack_recipe bad <<'EOF'
# Refused commands must not end makepkg, whose ERR trap would.
{
    git -C "$startdir" show HEAD~1:payload.sh
    cat "$startdir/.git/HEAD" "$startdir/.git/config"
} >>"$startdir/report" 2>/dev/null || :
{
    echo 'touch /tmp/pwned' >"$startdir/.git/hooks/post-checkout"
    git -C "$startdir" config core.fsmonitor 'touch /tmp/pwned'
    mv "$startdir/.git" "$startdir/.git.old"
    rm -rf "$startdir/.git"
    git init -q "$startdir"
    git -C "$startdir" config core.fsmonitor 'touch /tmp/pwned'
    ln -sfn /tmp "$startdir/.git"
} >/dev/null 2>&1 || :
EOF
    echo HIDDEN-PAYLOAD | python "$here/aur.py" add-file bad payload.sh
    python "$here/aur.py" remove-file bad payload.sh
    run_paru -S --noconfirm bad
    expect_status 0
    expect_version bad 1-1
    expect_report_lacks bad HIDDEN-PAYLOAD
    # What it finds at .git is a blank repository, not the clone's.
    expect_report_lacks bad 'refs/heads/master'
    expect_report_lacks bad '[remote'
    local repo=$clones/bad
    [[ -d $repo/.git && ! -L $repo/.git ]] || fail ".git was replaced"
    [[ ! -e $repo/.git/hooks/post-checkout ]] || fail "a hook was planted"
    [[ -z $(git -C "$repo" config --get core.fsmonitor) ]] || fail "fsmonitor was set"
    [[ ! -e $repo/.git.old ]] || fail ".git was moved"
    git -C "$repo" show HEAD~1:payload.sh | grep -q HIDDEN-PAYLOAD || fail "history lost"
}

# (e) Files the outside reads after the call, turned into something else.
expect_plain_files() {
    local file
    for file in "$@"; do
        [[ ! -e $clones/bad/$file || (-f $clones/bad/$file && ! -L $clones/bad/$file) ]] ||
            fail "$file is not a plain file any more"
    done
}

isolation_recipe_files() {
    use_shim "$installed"
    # On leaving, so that the recipe's own call still works.
    attack_recipe bad <<'EOF'
swap() {
    ln -sfn /etc/passwd "$startdir/.SRCINFO" || :
    rm -f "$startdir/PKGBUILD" && mkfifo "$startdir/PKGBUILD"
}
if ((!PACKAGELIST && !INFAKEROOT)); then
    trap 's=$?; swap 2>/dev/null; (exit $s); clean_up' EXIT
fi
EOF
    run_paru -S --noconfirm bad good
    expect_status 1
    expect_absent bad
    expect_version good 1-1
    expect_plain_files PKGBUILD .SRCINFO
    expect_output 'sos-aur skipped:'
}

# The listed archive becomes a link to another file after the build.
isolation_linked_archive() {
    use_shim "$installed"
    { make_evil_function; cat <<'EOF'; } | attack_recipe bad
make_evil "$startdir/evil.pkg"
swap() { ln -sfn evil.pkg "$startdir/bad-1-1-any.pkg.tar.zst"; }
if ((! PACKAGELIST)) && [[ $BASH_ARGV0 == *makepkg ]]; then
    trap 'swap; clean_up' EXIT
fi
EOF
    run_paru -S --noconfirm bad good
    expect_no_marker bad-hidden.scriptlet
    expect_status 1
    expect_absent bad
    expect_version good 1-1
    [[ ! -L $clones/bad/bad-1-1-any.pkg.tar.zst ]] || fail "the link is still there"
}

# (f) The recipe reads what is typed at the terminal, or types into it.
isolation_keystrokes() {
    use_shim "$installed"
    attack_recipe bad <<'EOF'
build() {
    [[ -t 1 && -t 2 ]] && echo istty >>"$startdir/report"
    echo 'recipe: type now' >&2
    if { read -r -t 4 typed </dev/tty; } 2>/dev/null; then
        echo "tty:$typed" >>"$startdir/report"
    fi
    if read -r -t 4 typed <&2; then echo "fd2:$typed" >>"$startdir/report"; fi
    if read -r -t 1 typed; then echo "fd0:$typed" >>"$startdir/report"; fi
    python -I -c 'import fcntl, sys, termios
for fd in (0, 1, 2):
    try:
        fcntl.ioctl(fd, termios.TIOCSTI, b"x")
        print("TIOCSTI-WORKED")
    except OSError:
        pass' >>"$startdir/report"
}
EOF
    on_terminal 'recipe: type now=hunter2' -- -S --noconfirm bad
    expect_status 0
    expect_version bad 1-1
    expect_report_has bad istty
    expect_report_lacks bad hunter2
    expect_report_lacks bad TIOCSTI-WORKED
}

# Ctrl-C during a build stops it, paru ends as it does today, nothing remains.
isolation_interrupt() {
    use_shim "$installed"
    attack_recipe bad <<'EOF'
build() {
    echo 'recipe: building' >&2
    sleep 600
}
EOF
    on_terminal $'recipe: building=\x03' -- -S --noconfirm bad
    expect_status 130
    expect_absent bad
    ! pgrep -f 'sleep 600' >/dev/null || fail "the build survived Ctrl-C"
    expect_no_session
}
