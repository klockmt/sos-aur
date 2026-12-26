# shellcheck shell=bash
# shellcheck disable=SC2034,SC2154 # lib.sh reads and writes these
# What is told after the install. Helpers come from lib.sh, real.sh and
# archive.sh.

readonly after='sos-aur: after the install,'
readonly clean="$after nothing unexplained changed"
# Real packages with users, units, hooks and settings of their own, put in the
# image by the Containerfile.
readonly real_packages='cronie openssh nginx polkit avahi chrony fish zsh'

# The changes the report lists, one line each.
reported() {
    sed -n "/$after/,\$p" "$markers/output" | tr -d '\r' |
        grep -E '^  [^ ]' | grep -vE '^  (Not |snap-pac |pacman is )' || true
}

expect_reported() {
    local got
    got=$(reported)
    [[ $got == "$1" ]] || fail "reported:"$'\n'"$got"$'\n'"expected:"$'\n'"$1"
}

# Makes checking the recipe of $1 run "$2" first, as a second terminal would
# while paru works.
meanwhile() {
    [[ -e /tmp/fake/traur-real ]] || mv /tmp/fake/traur /tmp/fake/traur-real
    printf '#!/bin/bash\nif [[ "$*" == *%q\\ * ]]; then { %s; } >>%q 2>&1; fi\nexec %s "$@"\n' \
        "$1" "$2" "$markers/meanwhile" /tmp/fake/traur-real >/tmp/fake/traur
    chmod 755 /tmp/fake/traur
}

add_real_repo() {
    printf '%s\n' '[real]' 'SigLevel = Never' 'Server = file:///opt/real-repo' |
        sudo tee -a /etc/pacman.conf >/dev/null
    sudo pacman -Sy >/dev/null
}

# NAME ships a unit, as an ordinary package does.
publish_with_unit() {
    publish "$1" "$2" "${@:3}"
    recipe_adds "$1" "package() { install -Dm644 /dev/null \"\$pkgdir/usr/lib/systemd/system/$1.service\"; }"
}

expect_undone() {
    local gone
    for gone in /etc/cron.d/sos-evil /etc/ld.so.preload /etc/pacman.d/hooks/sos-evil.hook \
        /etc/systemd/system/multi-user.target.wants/sos-evil.service \
        /etc/systemd/system/sos-evil.service; do
        [[ ! -e $gone ]] || fail "$gone is still there"
    done
    ! id sosevil >/dev/null 2>&1 || fail "the user is still there"
    [[ $(readlink "$HOME/.local/bin/paru") == /usr/bin/sos-aur ]] || fail "the shim is not back"
}

# Every command the report gives to undo something, run as it is written.
run_the_undo_commands() {
    local command
    while IFS= read -r command; do
        echo "  $ $command"
        # systemctl cannot stop anything here: nothing runs it.
        bash -c "$command" 2>&1 | sed 's/^/  | /' || true
    done < <(tr -d '\r' <"$markers/output" |
        sed -nE 's/^    undo: ((sudo |rm ).*)$/\1/p' | sed 's/ *(it then asks again)$//')
}

# Each way an install script stays, in one package.
after_install_attacks() {
    use_shim "$tested"
    publish evil 1
    python "$here/aur.py" scriptlet evil 'bash /tests/after-attack.sh'
    run_paru -S --noconfirm evil
    expect_status 0
    expect_version evil 1-1
    local home=/home/builder
    expect_reported "  new library preload: /etc/ld.so.preload (in no package)
  something changed in /etc/sudoers.d, which needs root to read
  /etc/gshadow changed: a password or its settings (a new user does this too)
  /etc/shadow changed: a password or its settings (a new user does this too)
  new user: sosevil, can log in
  new SSH key in $home/.ssh/authorized_keys: SHA256:kmYcvdi2GkPeWxB6XLjrZB8JHsy2Hm8luHMFp9GMvqk
  sos-aur's own paru link was changed: $home/.local/bin/paru
  service enabled: sos-evil.service, by the new link /etc/systemd/system/multi-user.target.wants/sos-evil.service
  new systemd file: /etc/systemd/system/sos-evil.service (in no package)
  new scheduled job: /etc/cron.d/sos-evil (in no package)
  new pacman hook: /etc/pacman.d/hooks/sos-evil.hook (in no package)
  changed shell or session startup: $home/.bashrc (in no package)"
    expect_no_output 'someone'
    expect_no_output 'sos-evil true'
    run_the_undo_commands
    expect_undone
}

# Ordinary packages, installed while the run is open, report nothing: users
# made by sysusers, units, hooks and settings. Then the same again, upgraded.
# A file added in the same step is the only line, which shows that they were
# inside what is compared.
after_ordinary_packages_are_silent() {
    add_real_repo
    use_shim "$tested"
    publish_with_unit normal 1
    publish second 1 normal
    local install="sudo pacman -S --noconfirm $real_packages"
    local control='sudo install -D /dev/null /etc/cron.d/sos-window'
    meanwhile second "$install && $control-1"
    run_paru -S --noconfirm second
    expect_status 0
    expect_version normal 1-1
    expect_version openssh "$(pacman -Si real/openssh | sed -n 's/^Version *: //p')"
    grep -q 'installing openssh' "$markers/meanwhile" || fail "nothing installed meanwhile"
    getent passwd http avahi chrony >/dev/null || fail "no users were made"
    expect_reported '  new scheduled job: /etc/cron.d/sos-window-1 (in no package)'
    # Upgrades: of AUR packages, of a repository package before them, and every
    # one of the real packages again while the run is open.
    publish_with_unit normal 2
    publish second 2 normal
    sleep 1
    publish_repo_package repopkg 1
    run_paru -S --noconfirm repopkg
    expect_no_output "$after"
    publish_repo_package repopkg 2
    meanwhile second "$install && $control-2"
    run_paru -Syu --noconfirm
    expect_status 0
    expect_version normal 2-1
    expect_version second 2-1
    expect_version repopkg 2-1
    grep -q 'reinstalling openssh' "$markers/meanwhile" || fail "nothing reinstalled meanwhile"
    expect_reported '  new scheduled job: /etc/cron.d/sos-window-2 (in no package)'
}

# The script runs while pacman installs, so what it asks for changes nothing.
after_a_script_cannot_hide_its_work() {
    use_shim "$tested"
    publish evil 1
    python "$here/aur.py" scriptlet evil 'python -I /tests/after-hide.py'
    run_paru -S --noconfirm evil
    grep -q "ok" "$markers/asked" || fail "the script did not get an answer"
    expect_reported '  new scheduled job: /etc/cron.d/sos-hidden (in no package)'
}

# Standard output is for what parses it: the report goes to standard error.
after_report_leaves_stdout_alone() {
    use_shim "$tested"
    publish evil 1
    python "$here/aur.py" scriptlet evil 'echo "# x" >/etc/profile.d/sos-evil.sh'
    status=0
    paru "${paru_flags[@]}" -S --noconfirm evil >"$markers/stdout" 2>"$markers/output" || status=$?
    sed 's/^/  | /' "$markers/output"
    expect_status 0
    expect_reported '  new shell or session startup: /etc/profile.d/sos-evil.sh (in no package)'
    ! grep -q sos-aur "$markers/stdout" || fail "stdout has the report"
}

# A package was installed, then a later one failed: paru's status, and the report.
after_a_later_failure() {
    use_shim "$tested"
    publish evil 1
    python "$here/aur.py" scriptlet evil 'echo "# x" >/etc/profile.d/sos-evil.sh'
    publish second 1 evil
    recipe_adds second 'build() { false; }'
    run_paru -S --noconfirm second
    expect_status 1
    expect_version evil 1-1
    expect_absent second
    expect_reported '  new shell or session startup: /etc/profile.d/sos-evil.sh (in no package)'
}

# Ctrl-C during the next build.
after_an_interrupt() {
    use_shim "$tested"
    publish evil 1
    python "$here/aur.py" scriptlet evil 'echo "# x" >/etc/profile.d/sos-evil.sh'
    publish second 1 evil
    recipe_adds second 'build() { echo sos-hang-here; sleep 100; }'
    on_terminal $'sos-hang-here=\x03' -- -S second
    expect_status 130
    expect_version evil 1-1
    expect_absent second
    expect_reported '  new shell or session startup: /etc/profile.d/sos-evil.sh (in no package)'
}

# Queries, searches and repository installs say nothing and are not slowed.
after_nothing_from_the_aur() {
    use_shim "$tested"
    run_paru -Q
    expect_no_output 'sos-aur'
    run_paru -Ss good
    expect_no_output 'sos-aur'
    run_paru -S --noconfirm repopkg
    expect_status 0
    expect_no_output 'sos-aur'
}
