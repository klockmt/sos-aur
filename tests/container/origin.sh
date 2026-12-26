# shellcheck shell=bash
# shellcheck disable=SC2154 # those variables come from lib.sh
# The download origin of prebuilt programs, with a mock forge. Helpers come from
# real.sh. Downloads of https:// go to the mock server on the LAN.

readonly asset=https://github.com/owner/tool/releases/download

# makepkg fetches https:// from the mock, which keeps one file per address, and
# the gate asks the mock instead of GitHub.
use_forge() {
    use_shim "$tested"
    export SOSAUR_TEST_FORGE=http://127.0.0.1:8000
    # shellcheck disable=SC2016 # the script expands them, not this shell
    printf '#!/bin/bash\nexec /usr/bin/curl -q -fsS -o "$2" "%s/dl/${1#https://}"\n' \
        "$sources" | sudo tee /usr/local/bin/mock-download >/dev/null
    sudo chmod 755 /usr/local/bin/mock-download
    echo "DLAGENTS=('https::/usr/local/bin/mock-download %u %o')" |
        sudo tee /etc/makepkg.conf.d/zz-mock-download.conf >/dev/null
}

prebuilt() { python "$here/aur.py" prebuilt "$@"; }

release() { python "$here/aur.py" release "$@"; }

# The SHA-256 the mock serves at an address, as the recipe pins it.
served() { sha256sum "/tmp/aur/www/dl/${1#https://}" | cut -d' ' -f1; }

origin_matching_hash() {
    use_forge
    prebuilt tool-bin 1 "$asset/v1/tool"
    release owner/tool v1 tool "$(served "$asset/v1/tool")"
    without_terminal -S --noconfirm tool-bin
    expect_status 0
    expect_version tool-bin 1-1
    expect_output 'nothing independent of the recipe confirms'
    expect_output 'same SHA-256 as github.com/owner/tool publishes'
}

# The recipe expects what the server sends, but the release says otherwise.
origin_differing_hash() {
    use_forge
    prebuilt tool-bin 1 "$asset/v1/tool"
    release owner/tool v1 tool "$(printf other | sha256sum | cut -d' ' -f1)"
    on_terminal 'proceed with tool-bin? [y/N]=y' -- -S tool-bin
    expect_absent tool-bin
    expect_asked tool-bin 0
    expect_output 'tool-1 is not the file github.com/owner/tool publishes'
}

origin_no_published_hash() {
    use_forge
    prebuilt tool-bin 1 "$asset/v1/tool"
    release owner/tool v1 tool none
    without_terminal -S --noconfirm tool-bin
    expect_status 0
    expect_version tool-bin 1-1
    expect_output 'GitHub has no hash for this file'
    expect_no_output 'same SHA-256'
}

# A host of the recipe's own choosing is never asked anything, and a download
# outside the repository url= names is questioned.
origin_unlisted_host() {
    use_forge
    prebuilt tool-bin 1 https://files.evil.example/tool "$asset/v1/tool"
    # .SRCINFO agrees with the PKGBUILD; only url= still names the repository.
    sed -i "s|source = tool-1::.*|source = tool-1::https://files.evil.example/tool|" \
        /tmp/aur/work/tool-bin/.SRCINFO
    python "$here/aur.py" srcinfo tool-bin 'pkgdesc = fixture'
    without_terminal -S --noconfirm tool-bin
    expect_status 1
    expect_absent tool-bin
    expect_output 'names the repository github.com/owner/tool, but the download comes from files.evil.example'
    expect_output 'only files attached to a GitHub release can be compared'
    ! grep -q '/repos/' "$markers/server.log" || fail "the forge was asked"
}

# No answer is not a clean one, and a yes to it is not remembered.
origin_api_down() {
    use_forge
    export SOSAUR_TEST_FORGE=http://127.0.0.1:9
    prebuilt tool-bin 1 "$asset/v1/tool"
    without_terminal -S --noconfirm tool-bin
    expect_status 1
    expect_absent tool-bin
    expect_output 'the published hash could not be checked: no answer from GitHub'
    on_terminal 'proceed with tool-bin? [y/N]=y' -- -S tool-bin
    expect_version tool-bin 1-1
    prebuilt tool-bin 2 "$asset/v1/tool"
    without_terminal -Syu --noconfirm
    expect_version tool-bin 1-1
}

# A later version from another account asks once; from the same one, never.
origin_moved() {
    use_forge
    prebuilt tool-bin 1 "$asset/v1/tool"
    release owner/tool v1 tool "$(served "$asset/v1/tool")"
    without_terminal -S --noconfirm tool-bin
    expect_version tool-bin 1-1
    local moved=https://github.com/intruder/tool/releases/download
    prebuilt tool-bin 2 "$moved/v2/tool"
    release intruder/tool v2 tool "$(served "$moved/v2/tool")"
    without_terminal -Syu --noconfirm
    expect_status 1
    expect_version tool-bin 1-1
    expect_output 'not the one of the version installed before'
    expect_output 'before: github.com/owner/tool; now: github.com/intruder/tool'
    on_terminal 'proceed with tool-bin? [y/N]=y' -- -Syu
    expect_version tool-bin 2-1
    prebuilt tool-bin 3 "$moved/v3/tool"
    release intruder/tool v3 tool "$(served "$moved/v3/tool")"
    without_terminal -Syu --noconfirm
    expect_status 0
    expect_version tool-bin 3-1
    expect_output 'the same origin as the version installed before'
}

# The AUR page shows one origin and the PKGBUILD fetches from another, pinning
# the hash of what it really fetches.
origin_srcinfo_mismatch() {
    use_forge
    local hidden=https://github.com/intruder/tool/releases/download/v1/tool
    prebuilt tool-bin 1 "$hidden" "$asset/v1/tool"
    release owner/tool v1 tool "$(served "$hidden")"
    without_terminal -S --noconfirm tool-bin
    expect_status 1
    expect_absent tool-bin
    expect_output 'downloads from github.com/intruder/tool, which .SRCINFO does not show'
    expect_no_output 'same SHA-256 as github.com/owner/tool'
}
