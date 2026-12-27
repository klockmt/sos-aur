# sos-aur guide

For daily use. The README covers installing. The [design](design.md) has the
decisions and the full list of known limits.

## 1. What is checked, and when

**Before the build.** paru clones the recipe. sos-aur reads it as text and never
runs it.

- traur reads the PKGBUILD, the install script, the files in `source` and the
  git history. `Malicious` is dangerous. `Sketchy`, `Suspicious`, `Dangerous` and
  `Unknown` are suspicious. `Ok` and `Trusted` are clean.
- Other recipe files get a second scan, because traur reads only some files. A
  shell file keeps a dangerous result. Any other file with a match is suspicious.
  A file no scan can read is suspicious if it could hold code; plain media, a PDF
  or an OpenPGP key is only noted.
- A changed maintainer since the last approved install is suspicious, and so is a
  package the AUR does not know. An update less than 24 hours old is a note.
- Prebuilt programs (`-bin`, `-appimage`, packaged formats): sos-aur says where
  the files come from and what that rests on, and never calls them official. A new
  or changed origin is suspicious, and so is a file anyone can upload under the
  project's address. A release file whose SHA-256 differs from GitHub's is dangerous.
- An install script that runs a command the installed version did not run is
  suspicious, even when traur finds nothing else.

**During the build.** Every makepkg call runs in a sandbox (section 4).

**After the build, before the install.** The archive is read as pacman reads it,
never extracted.

- Dangerous: an install script that downloads and runs something, or calls `npm`
  or `bun install`; a file under `/home`, `/root` or `/etc/ld.so.preload`; an
  archive makepkg could not have written.
- Suspicious: new setuid or setgid files, new file capabilities, a unit that
  enables itself, a pacman hook, sudoers or polkit rules, a kernel module, or a
  login (PAM) setting that can let someone in without a password.
- Compiled programs are not analysed.

**After the install.** The report in section 5 compares what can run code or grant
access later. It only reports.

Not checked at all: `paru -U` on an existing archive, and `/usr/bin/paru` called
directly.

## 2. Answering a question

The question lists the findings and ends with `sos-aur: proceed with NAME? [y/N]`
(the README shows one).

- The default is no: Enter, or end of input. Input typed before the question is
  thrown away. Notes (`sos-aur: NAME: note: ...`) ask nothing.
- The question does not show the recipe. paru keeps its clone in
  `~/.cache/paru/clone/<name>` by default. Read it there, or run
  `sos-aur check <name>`, which clones a fresh copy and prints the same findings.

**What is remembered.** A yes is kept for that package, with the findings you saw.
The next run does not ask again if the findings are the same and the recipe is
the same, or if the recipe changed only in `pkgver`, `pkgrel`, checksums and
`.SRCINFO`. Some recipes write the version where sos-aur cannot tell it from
other text, so they are asked about at each version.

It asks again after any other change in a tracked file, or any new finding. Files
git does not track, such as an old download, do not count. A remembered answer
passes under `--noconfirm`. A "no" and a failed check are never kept. Within one
run, a package is asked about once.

If the answer cannot be saved, sos-aur prints `could not remember this`, and the
package still goes on.

Answers are stored in `$XDG_STATE_HOME/sos-aur`, or `~/.local/state/sos-aur`, one
file per package. A corrupt file, or one writable by other users, approves nothing.

## 3. A blocked package

A dangerous package is never asked about. It is skipped, and the message names
`sos-aur allow` (the README shows the lines). To let it through:

1. `sos-aur check frobnet` prints the findings. A dangerous result is recorded as
   the block, so `allow` can use it.
2. Read the recipe.
3. `sos-aur allow frobnet` prints what it lets through, the first 12 characters of
   the recipe digest, and that traur's own pacman hook may still stop the install
   (`traur allow frobnet`, section 7).
4. Run the paru command again.

- `allow` lets through exactly the findings that were shown, for exactly that
  recipe. A changed recipe is blocked again.
- Without a recorded block, `allow` prints
  `nothing is blocked for frobnet; sos-aur check frobnet shows and records what is`.
- A suspicious package you did not confirm leaves no block. Run paru again and
  answer the question.

At the end of a run, `sos-aur skipped:` lists each skipped package with its reason.
Nothing is removed for you. To list orphans, use `pacman -Qtdq`.

## 4. Isolated builds

Every makepkg call runs in bubblewrap, because makepkg runs the PKGBUILD's
functions, which is code.

**The build sees** the system directories, read-only; your rustup toolchains,
read-only; the XML and SGML catalogs; its clone, with an empty repository in place
of `.git`; and a private HOME, shared by one package's calls in one run. Its
network is its own, through `pasta`, filtered by nftables: the internet and the
local network work, this machine's services and sockets do not, and its
nameserver is asked for DNS only.

**The build does not see** your files, session, environment variables, other
processes or signing keys. Everything a build starts ends with that call, and
killing paru stops the build.

Some compilers find their own library through a file in `/etc`, so the build sees
the settings of R, D, Nim, OCaml, Mono, Pascal, PHP and Lua's `luarocks` too. The
rest of `/etc` it does not see, except what is listed in `src/isolation/bwrap.rs`.

**What stops working:**

- Builds that read files from your home directory, or use `git+ssh` sources.
- Builds that use a proxy on this machine. The build fails and says so.
- Multicast, a display, `/dev/kvm` and nested sandboxes.
- Package signing (`sign` in BUILDENV, `--sign`) is refused. Source signatures
  (`validpgpkeys`) are checked with a copy of just the public keys.
- Installing a toolchain during a build.
- Downloads of cargo, Go and npm are not kept between runs.

**What you can do:** build such a package with `/usr/bin/paru`, which is unchecked
(section 9). Point a proxy at another machine. Sign outside sos-aur. Accept slower
builds. No setting turns the sandbox off; if it cannot start, the package is rejected.

## 5. The report after the install

After an AUR install or upgrade, sos-aur prints a report on standard error. With no
AUR package installed in the run, there is none. Example lines from the container
tests:

```
sos-aur: after the install, these changed during the run (this does not say what made each change):
  new library preload: /etc/ld.so.preload (in no package)
  something changed in /etc/sudoers.d, which needs root to read
  /etc/gshadow changed: a password or its settings (a new user does this too)
```

- Each change is one line. Some have `see:` (how to look) and `undo:` (how to
  undo), for example `    undo: sudo rm -- '/etc/systemd/system/sysperf.service'`.
  Some undo lines end with `(it then asks again)`; read that line first.
- Run undo commands yourself. sos-aur runs none. `(in no package)` means no
  package owns the file.
- A change is left out when pacman's records show that a package installed in the
  run shipped exactly that, or when it is a yes you gave at sos-aur's question.
- The report says what changed, never who changed it.
- `Not read without root` names what could not be read. For a file, only whether
  it changed is known. For a directory, only what was added or removed directly in it.
- `pacman is still running` means pacman had not finished.
- `snap-pac took ROOT snapshot #N before the first install`: `sudo snapper -c ROOT
  status N..0` lists what changed since. Restoring a snapshot is a manual step.
- If the system could not be noted before the install, the run prints
  `cannot note the system before the install: ...`, and the report says
  `no comparison was made: ...`.

## 6. sos-aur scan

`sos-aur scan` checks every installed package that no configured repository has,
however it was installed, and the system entries no package owns. It needs no root, changes nothing and runs only when you
call it. It needs network, for the AUR and for the list of compromised packages.
Its output, in order:

1. The summary, for example `sos-aur scan: 2 foreign packages: 2 clean`. Only
   non-zero counts appear.
2. `Clean means nothing known was found, not that a package is safe; ...`
3. Notes, such as how many names were compared with the June 2026 list.
4. `dangerous: NAME VERSION` or `suspicious: NAME VERSION` with the findings, then
   `look: pacman -Qi NAME; pacman -Ql NAME` and `remove: sudo pacman -Rns NAME`.
   These are commands for you. The scan runs none of them.
5. `system entries that no package owns:`, then `for your information, nothing to
   do:` for things that need no action.
6. `not checked:`, with the reason for each part that could not be checked, for
   example `only root can list /etc/sudoers.d, /root` or
   `gone: not in the AUR, so there is no recipe to check`.

- A name on the June 2026 list is dangerous only when pacman's records show the
  package was built or installed between 9 and 15 June 2026. Names were later given
  back to honest maintainers.
- A package the AUR does not know is "not checked", not suspicious.
- The recipe checked is the one the AUR has now, which may not be the one installed.
- Clean is not proof of safety.

Exit status: 0 nothing to look at. 1 something to look at, a suspicious or
dangerous package or a system entry. 3 nothing found, but something could not be
checked. 2 the scan could not run. Items only root can read do not change it.

## 7. traur's own pacman hook

traur installs a pacman hook, `traur.hook`, which runs its own check during pacman
transactions. It can ask again, even with `--noconfirm`, and a "no" there aborts the
whole transaction. `sos-aur allow` does not change it; use `traur allow <package>`.

sos-aur leaves it on on purpose: it also covers `pacman -U` and `/usr/bin/paru`,
which sos-aur does not see. To turn it off, you give up that check on every
transaction it covers. sos-aur's own checks still run through paru.

```
sudo install -d /etc/pacman.d/hooks
sudo ln -s /dev/null /etc/pacman.d/hooks/traur.hook
```

`install -d` creates the directory if it is missing, and does nothing if it exists.
The link has traur's hook name, so pacman uses the empty file in its place. The
package's own file is not changed. To turn the hook back on:

```
sudo rm /etc/pacman.d/hooks/traur.hook
```

## 8. What it does not see

A selection. The full list is in [design.md](design.md#known-limits).

- Malicious code in the upstream program, or an upstream binary already compromised.
- Prebuilt programs get only a note in some cases: a fake package in the AUR for
  30 days, a taken-over package with a backdated commit and a moved `url=`, or a
  compromised upstream release.
- Downloads made in `prepare()`, `build()` or `package()` are not judged by origin.
- A recipe that builds from source may run a script from a second repository.
- An install script that runs a compiled program of its own package is not stopped.
  The report after the install shows what that program left behind.
- The build can still use the internet and the local network, read the installed
  package list and the toolchains, use CPU, memory and disk, and print misleading
  text. System calls are not filtered.
- The report does not see a file edited in place in a directory only root can list
  (`/etc/sudoers.d`, `/root`, polkit's `rules.d`), nor `/opt`, `/boot`, other users'
  homes, or what happens after paru ends. Root code can forge pacman's records.
- The scan does not see attacks after June 2026 that only a list would show, code
  in compiled programs, unowned ssh, sudo and polkit settings, or commands without
  a path.
- `paru -B` on your own directory asks every time.

## 9. Turning it off

For one run, call the real paru. It is not checked: `/usr/bin/paru -S frobnet`.

For good: `sos-aur disable`. It removes `~/.local/bin/paru`, so typing `paru` runs
the real one. It keeps the stored answers and blocks, and it does not touch traur's
hook. A `paru` that is not a link to sos-aur is left alone. `sos-aur enable` turns
it back on. `DRY_RUN=1 sos-aur disable` only shows what would be removed.

## 10. Problems

- **The computer is slow.** sos-aur runs only during a `paru` or `sos-aur` command;
  `pgrep -ax 'paru|sos-aur'` prints nothing otherwise. The README has what each
  command costs.
- **A build fails only through sos-aur.** Look for `cannot isolate:`, which names a
  missing program, and for `the sandbox did not start (...)`, which names the kernel
  settings it needs. Builds that need your files, a proxy on this machine, `git+ssh`,
  a display or signing are in section 4. To see whether sos-aur is the cause, run
  the same command with `/usr/bin/paru`, which is unchecked.
- **traur is missing or wrong.** `traur is not installed (not in PATH)`: install the
  `traur` package from the AUR. `schema_version N, expected 2`: traur prints a JSON
  schema this sos-aur does not read.
- **Chroot mode.** `Chroot mode is on (--chroot or paru.conf)`: use `--nochroot` for
  the run, or set `NoChroot` in paru.conf.
- **A Makepkg setting.** `--makepkg conflicts with the gate` or
  `Makepkg = PATH in paru.conf conflicts with the gate`: remove it. `makepkg` and
  `/usr/bin/makepkg` are allowed.
- **`lies inside ..., expected separate directories`.** `makepkg.conf` puts one of
  `PKGDEST`, `SRCDEST`, `SRCPKGDEST`, `LOGDEST` and `BUILDDIR` inside another. Give
  each its own directory, such as `~/makepkg/packages` and `~/makepkg/sources`.
- **`Failed to source /build/config/pacman/makepkg.conf`.** Your own `makepkg.conf`
  reads another file of your home, which the build does not see. Put its lines in
  `makepkg.conf` itself.
- **`Failed to open() /dev/net/tun`.** The kernel could not load the `tun` module.
  After a kernel upgrade, reboot. With `kernel.modules_disabled=1`, load `tun` and
  `nft_reject_inet` at boot (`/etc/modules-load.d`).
- **Skipped because of `--noconfirm`.** `not asked because of --noconfirm`: run
  without it, or check the package first with `sos-aur check`.
- **`no terminal to ask on`.** Run the command from a terminal.
- **`could not remember this`.** The answer was not saved. You are asked again.
- **`is not a package in the AUR`** from `sos-aur check` exits with 2. Check the name.
