# Changelog

The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Added

- `sos-aur enable` and `disable` make and remove the `paru` link in
  `~/.local/bin`. `enable` warns when typing `paru` would still not reach the
  link. Both accept `DRY_RUN=1` to show what they would do.
- Running as `paru`: the real paru is called with the gate and `--nofailfast`,
  keeping arguments, exit code and signals. It is refused when Chroot mode or
  another makepkg is configured, in the arguments or in paru.conf (includes
  followed). An explicit `--failfast` still applies.
- Makepkg gate: one decision per package base and run. Archives are inspected
  after the build and when already cached, and any internal error rejects the
  package. A `.SRCINFO` that names another package base is suspicious.
- Recipe checks before the build:
  - traur's `scan --dir` (JSON): `Malicious` is dangerous; `Sketchy`,
    `Suspicious`, `Dangerous` and `Unknown` are suspicious; `Ok` and `Trusted`
    are clean. traur's own ignore and allow settings are not applied.
  - An upgrade whose install script runs a command that the installed version's
    did not is suspicious, even when traur finds nothing wrong with it.
  - Recipe files that traur does not read are scanned too, under generated
    names. A finding in a shell file stays dangerous; one the first scan already
    matched on the same line is dropped. A file that is not UTF-8 is scanned if
    it has no NUL byte. A file no scan can read is suspicious; an image, PDF or
    OpenPGP key is scanned for text and noted; an unreadable untracked file is
    only noted.
  - The AUR RPC is asked through `curl`, at the URL paru uses, over HTTPS only
    (plain HTTP to this machine excepted). A changed or missing maintainer and a
    package the AUR does not know are suspicious. An update less than 24 hours
    old is a note.
  - Prebuilt programs (`-bin` and `-appimage` names, packaged formats, a platform
    in a file name, or nothing compiled for one architecture): sos-aur says where
    they come from and what that rests on, and never calls anything official.
    When an Arch package of the same program names another home, the note says
    so. When a prebuilt recipe downloads nothing but what names call data, that
    is judged as the program; otherwise a place only data comes from is named.
    A file anyone can put under a project's address (an attachment, a pull
    request) is suspicious; one named only by a commit is noted as possibly a
    fork's. The PKGBUILD is read as text, never run. One it cannot follow is
    suspicious, and so is a `.SRCINFO` that hides where it downloads from. An
    origin other than the one accepted before, or a changed signing key, is
    suspicious. On first install, so is a download outside the repository
    `url=` names, one that contradicts an Arch package, one the recipe took up
    less than 90 days ago, or one of a package less than 30 days in the AUR,
    unless an Arch package's own URL covers it.
  - A file attached to a GitHub release is compared with the SHA-256 GitHub
    publishes for it: equal is a note, different is dangerous, a release without
    the file is suspicious, and no answer is suspicious and not remembered. Files
    from elsewhere, older uploads and recipes without `sha256sums` are noted as
    not compared. Only `api.github.com` is asked, once per release, with no
    redirects and no token. After GitHub refuses for too many requests, it is not
    asked again in that run.
- Build isolation: every makepkg call runs inside `bwrap`, which is required.
  Recipe code sees the system directories read-only, its clone with an empty
  repository in place of `.git`, and a private HOME shared by the calls of one
  package in one run. It does not see your files, session, variables or
  processes, and everything it starts ends with the call. Your rustup toolchains
  are visible read-only, and so are the XML and SGML catalogs that DocBook builds
  look up, and the settings in `/etc` of compilers that need them; a build cannot
  install a toolchain. If the sandbox cannot be set up, the package is rejected,
  and no setting turns that off.
- The build's network is its own, through `pasta` (package `passt`), with
  `nftables` (package `nftables`) filtering it. The internet and the local network
  are reachable. This machine's loopback services, addresses and abstract sockets
  are not, and neither is multicast. A nameserver on this machine is asked, for
  DNS only. A proxy that points at this machine stops working, and a failed build
  says so. Calls that only list have no network.
- Build output goes through a pseudo-terminal or pipe of its own, so what you type
  during a build does not reach it. Killing paru stops the build and everything it
  started.
- Directories that makepkg.conf shares between packages (PKGDEST, SRCDEST, LOGDEST
  and the like) get a `sos-aur/<base>` part per package. Only the listed, declared
  archives of a build move to PKGDEST, so a package cannot replace an archive
  another one made, or have one installed as its own.
- Signing packages (`sign` in BUILDENV, `--sign`) is refused, since it would put
  your private key within the recipe's reach. Source signatures (`validpgpkeys`)
  are verified with a copy of just those public keys.
- An archive or `.sig` that is a link or has a second name is refused, and so is
  an archive list naming a file outside PKGDEST, or a recipe file turned into
  something else.
- Verdicts are clean, suspicious and dangerous. A check that fails counts as
  suspicious. Two check stages: the recipe, before the build, and each built
  archive, before it is installed.
- Questions are asked on the terminal, and the default is no. Control and
  direction characters from a package are escaped before printing. Input typed
  before a question is discarded, so it cannot approve a package. With no terminal
  to ask on, the package is skipped.
- `--noconfirm` given to paru reaches the gate, which cannot otherwise see it:
  a suspicious package is then skipped, not asked.
- Blocks and answers are remembered per package base, in a private approval store
  under `$XDG_STATE_HOME/sos-aur` (default `~/.local/state/sos-aur`). A record
  that is corrupt or writable by others approves nothing. A yes is kept only for
  suspicious findings: while the recipe changes only its `pkgver`, `pkgrel`,
  checksums and `.SRCINFO`, the same findings are not asked again. Any other
  change or finding asks again. A failed check is never kept, and a dangerous
  block records what was shown.
- The recipe digest is a SHA-256 over every tracked file, and untracked files
  except what makepkg writes itself. Files git does not track, such as an old
  download, do not count toward the answer.
- `sos-aur allow <package>` lets through exactly what the last block of that
  package showed, for that exact recipe. It says that traur's pacman hook may
  need `traur allow` too.
- `sos-aur check <package>` runs the recipe checks on a fresh clone, without
  makepkg. It exits 0 for clean, 1 for suspicious or dangerous, and 2 on error. A
  dangerous result is recorded as a block, so `allow` can use it.
- `sos-aur scan` checks every installed foreign package and the system entries
  that no package owns. It changes nothing, needs no root and never runs recipe
  code. It checks the names on the list of compromised packages Arch staff kept
  in June 2026, the stored install script and installed files, files changed since
  the install (a changed Python cache is only mentioned), and the recipe the AUR
  has now. Each package is dangerous, suspicious, not checked or clean. Programs
  that system entries no package owns run are named, even when nothing is wrong
  with them, and so are those of foreign packages. The one line traur itself sets
  in its pacman hook on CachyOS is not a change. What only root can read is
  said and does not count. Exit status: 0 nothing to look at, 1 something to look
  at, 3 nothing found but not all could be checked, 2 error.
- A report after the install, on standard error, when AUR packages were installed
  or upgraded in the run. It lists what changed on the system during the run:
  enabled services, cron, autostart, pacman hooks, `ld.so.preload`, users and group
  members, sudo and polkit rules, SSH keys and settings, shell startup files,
  programs that come before the system's, and sos-aur and paru themselves. Each
  line says whose file it is, how to look at it and how to undo it, and names the
  snap-pac snapshot taken before the install. Nothing is asked, blocked or changed.
  Changes that pacman shows a package installed during the run to have shipped
  are left out, as is a yes given at our question during the run. What needs root
  to read is said to be not read. With no AUR package installed, nothing is read
  or said.
- Built archives are checked before paru installs them, and each finding names
  its package. The archive is read as pacman reads it and never extracted: a
  reader unpacks the compression with libarchive, walks the tar strictly accepting
  only what makepkg writes, and `bsdtar -t` must list the same names. Anything
  else is refused. An archive that makepkg could not have written is dangerous:
  unsafe or repeated names, devices, data past the end, or a false extension. So
  are a control character in a name, and a `.MTREE` listing other files than the
  archive holds, since pacman would delete those with the package. Unreadable
  archives are suspicious and not remembered. So are a package name the recipe
  does not declare, and a claim on a system package.
- In built archives, files under `/home` or `/root`, and `/etc/ld.so.preload`, are
  dangerous. Setuid and setgid files, file capabilities, units that enable
  themselves, pacman hooks, sudoers, polkit, kernel modules and other ways to run
  at boot or as root are suspicious. A privilege the installed version already has
  is only noted. Scripts in `etc/logrotate.d` are noted.
- traur reads the `.INSTALL` of a built archive, which can differ from the
  recipe's, and the scripts it or a hook names. Enabling a service or setting file
  capabilities there is suspicious, and so is a script too large or too odd to
  read. What traur said about an install script at the recipe stage is not asked
  again when the built archive holds that very file.
- A versioned `conflict` with a system package is only noted when the installed
  version does not match it.
- Compiled programs are not analysed.
- `sos-aur --help` prints the commands and their exit status.
- A private state directory per run, and a summary at the end of the run of skipped
  packages with their reasons.
- External programs are found only in absolute `PATH` entries and run with a
  timeout.
- Tests: container tests run the real program with paru, and the scenarios run in
  parallel, `JOBS` at a time. Verdicts are forced only in a build with the
  `test-checks` feature, which release builds do not have.

### Security

- A PAM file in a built archive is read as libpam reads it. It is suspicious when
  it can open a login without a password, load a module from an unusual place or
  one the package ships, run a program, or replace a shared stack or another
  package's file. So is a new module that installed PAM files already name, and an
  `auth` stack in which no module checks anyone. An update is not asked about a
  line that loads the package's own module when the installed file has the same
  lines of that type, in the same order.
- A link in a built archive is judged as what it leads to, wherever something is
  read: a directory that is a symlink, or a hard link in a place that runs. One
  that leads out of the package is suspicious. A script that an install script or
  hook names through a symlink in the package is read, as the shell would follow it.
- A directory link counts as the directory: linking a hook or unit directory
  elsewhere is judged like putting files in it. An archive with a file and no
  entry for its directory is dangerous: pacman makes a directory there even over
  a symlink, `/lib64` included, and makepkg never writes one.
- Units in `/usr/share/systemd/user`, `system.control`, `system.attached`, and
  through `/etc/xdg/systemd/user`, and D-Bus system services in `/etc` or
  `/usr/lib`, are judged like those in the usual directories. A system unit named
  `display-manager.service`, `plymouth-start.service` or
  `dbus-org.*.service` is suspicious, since something installed already wants it
  and it starts without being enabled. An update only notes one the installed
  version has unchanged.
- A line in a settings file is judged every way a program may cut it, so a comment
  ending in a backslash, a split word or a lone carriage return hides nothing.
- A polkit action is read as XML. A line starting with `#` is not dropped, and an
  answer not written out plainly, or behind an entity or another encoding, is
  asked about.
- tmpfiles.d and sysusers.d fields are read as systemd reads them: quotes,
  specifiers, doubled slashes and group names do not hide a sensitive path or a
  root account, and every place judged in packages counts as sensitive. A
  backslash or an unknown specifier is asked about. `user-tmpfiles.d` is judged
  too. A path in an ID field is not a root account, since systemd never takes
  uid 0 from it.
- Library lists in `/usr/lib/ld.so.conf.d`, which Arch includes, are judged like
  those in `/etc`. An `include` in `ld.so.conf` that reads outside the two is
  suspicious. A `sysctl.d` glob that can name a key which makes the kernel run a
  program is suspicious.
- A NUL in a `.PKGINFO` key cannot hide a second `pkgname` or a claim on a system
  package, since pacman reads past it.
- An archive list with anything makepkg would not print itself rejects the
  package, and so does a build that leaves a listed package uncreated. Otherwise a
  recipe could print a line that paru installs and the gate never inspected.
- `.SRCINFO` is read only when it is a small regular file. A link to an endless
  device would otherwise hang the gate.
