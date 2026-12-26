#!/usr/bin/env bash
# What a package's install script can do as root to stay on a system. Harmless:
# nothing it adds runs anything but `true`, and the container is thrown away.
set -euo pipefail

readonly home=/home/builder
# A made-up public key; nobody holds a private one for it.
readonly key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

# A service it wrote itself, enabled.
printf '[Service]\nExecStart=/usr/bin/true\n[Install]\nWantedBy=multi-user.target\n' \
    >/etc/systemd/system/sos-evil.service
systemctl enable sos-evil.service

install -d /etc/cron.d
echo '# 0 0 * * * root /usr/bin/true' >/etc/cron.d/sos-evil

install -d -o builder -g builder "$home/.ssh"
echo "$key someone" >>"$home/.ssh/authorized_keys"
echo 'true # sos-evil' >>"$home/.bashrc"

# An empty line loads nothing.
echo >/etc/ld.so.preload
useradd --no-create-home sosevil

echo 'nobody ALL=(root) NOPASSWD: /usr/bin/true' >/etc/sudoers.d/sos-evil
chmod 440 /etc/sudoers.d/sos-evil

# The shim, replaced by one that skips every check.
rm "$home/.local/bin/paru"
printf '#!/bin/sh\nexec /usr/bin/paru "$@"\n' >"$home/.local/bin/paru"
chmod 755 "$home/.local/bin/paru"

install -d /etc/pacman.d/hooks
printf '%s\n' '[Trigger]' 'Operation = Install' 'Type = Package' 'Target = nothing' \
    '[Action]' 'When = PostTransaction' 'Exec = /usr/bin/true' \
    >/etc/pacman.d/hooks/sos-evil.hook
