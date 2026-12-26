# shellcheck shell=bash
# shellcheck disable=SC2154,SC2016 # lib.sh variables; expected lines stay literal
# The checks of built archives. Helpers come from real.sh and recipe.sh.

# What pacman itself does with an archive: the files it puts on the system.
pacman_does() {
    local name=$1 status=0
    # shellcheck disable=SC2024 # the log is the user's own
    sudo pacman -U --noconfirm "/tmp/pkgdest/$name-1-1-any.pkg.tar.zst" \
        >"$markers/pacman" 2>&1 || status=$?
    if ((status)); then
        echo "  table| $name: pacman refuses: $(grep -m1 -i error "$markers/pacman")"
        return
    fi
    echo "  table| $name: pacman installs: $(pacman -Qlq "$name" | grep -v '/$' | tr '\n' ' ')"
    sudo pacman -R --noconfirm "$name" >/dev/null 2>&1 || true
}

# Archives makepkg cannot make, put where paru's makepkg would have left them.
real_archive_hostile() {
    use_shim "$tested"
    local cases=(duplicate dotdot absolute dotslash newline hardlink symlink device
        hidden truncated junk extension frames) case names=()
    mkdir /tmp/pkgdest
    echo 'PKGDEST=/tmp/pkgdest' | sudo tee -a /etc/makepkg.conf >/dev/null
    python "$here/hostile.py" /tmp/pkgdest "${cases[@]}"
    for case in "${cases[@]}"; do
        names+=("h-$case")
        publish "h-$case" 1
    done
    without_terminal -S --noconfirm "${names[@]}"
    expect_status 1
    for case in duplicate dotdot absolute dotslash hardlink symlink device hidden \
        truncated junk extension; do
        expect_absent "h-$case"
        expect_output "h-$case is dangerous:"
    done
    expect_output 'stored twice: usr/share/h-duplicate/file'
    expect_output 'a name with `.`, `..` or an empty part: usr/share/h-dotdot/..'
    expect_output 'an absolute name: /usr/share/h-absolute/absolute'
    expect_output 'a name with `.`, `..` or an empty part: ./usr'
    expect_output 'a hard link to a file that is not in the archive'
    expect_output 'stored under usr/share/h-symlink/dir, which is no directory'
    expect_output "has type '3', which makepkg does not write"
    expect_output 'there is data after the end of the archive'
    expect_output 'it is named .pkg.tar.zst but does not hold that format'
    # Legal to makepkg's eyes: odd names are shown escaped, frames are joined.
    expect_version h-newline 1-1
    expect_version h-frames 1-1
    ! grep -q $'\e' "$markers/output" || fail "raw escape printed"
    sudo pacman -R --noconfirm h-newline h-frames >/dev/null
    for case in "${cases[@]}"; do pacman_does "h-$case"; done
}
