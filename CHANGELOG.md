# Changelog

The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Changed

- After GitHub refuses for too many requests, it is not asked again in that run.

### Added

- An upgrade whose install script runs a command that the installed version's
  did not is asked about, even when traur finds nothing wrong with it.

- `sos-aur scan` checks every installed foreign package (the list of names
  compromised in June 2026, the stored install script and installed files,
  files changed since the install (a changed Python cache is only mentioned),
  the recipe the AUR has now) and the system entries no package owns. Programs
  no package owns that such entries run are named, even when nothing is wrong
  with them, and so are those of foreign packages. Each package is dangerous, suspicious, not checked or clean. It
  changes nothing, needs no root and never runs recipe code. Exit status: 0
  nothing to look at, 1 something to look at, 3 nothing found but not all could
  be checked, 2 error. What only root can look at is said and does not count.
- A report after the install. When AUR packages were installed or upgraded,
  what changed on the system during the run is listed: enabled services, cron,
  autostart, pacman hooks, `ld.so.preload`, users and group members, sudo and
  polkit rules, SSH keys and settings, shell startup files, programs that come
  before the system's, and sos-aur and paru themselves. Each line says whose
  file it is, how to look at it and how to undo it, and names the snap-pac
  snapshot taken before the install. Nothing is asked, blocked or changed. What
  pacman shows a package installed during the run to have shipped is left out;
  what needs root to read is said to be not read. When nothing was installed
  from the AUR, nothing is read or said. It goes to standard error.
  A yes given at our question during the run is not listed as a change, even
  when another package was already installed.

- Download origin check for recipes that install programs built elsewhere
  (`-bin` and `-appimage` names, packaged formats, a platform in a file name,
  or nothing compiled for one architecture). Before the build it says where
  they come from and what that rests on, without calling anything official.
  When an Arch package of the same program names another home, the note says
  so.
  When a prebuilt recipe downloads nothing but what names call data, that is
  judged as the program; otherwise a place only data comes from is named.
  A file that anyone can put under a project's address (an attachment, a pull
  request) is suspicious; one named only by a commit is noted as possibly a
  fork's.
  The PKGBUILD is read as text, never run; one it cannot follow is suspicious,
  and so is a `.SRCINFO` that hides where it downloads from. An origin other
  than the one accepted before, or a changed signing key, is suspicious; on
  first install so is a download outside the repository `url=` names, one that
  contradicts an Arch package, one the recipe took up less than 90 days ago, or
  one of a package less than 30 days in the AUR, unless an Arch package's own
  URL covers it.
- A file attached to a GitHub release is compared with the SHA-256 GitHub
  publishes for it: equal is a note, different is dangerous, a release without
  the file is suspicious, and no answer is suspicious and not remembered. Files
  from elsewhere, older uploads and recipes without `sha256sums` are noted as
  not compared. Only `api.github.com` is asked, once per release, with no
  redirects and no token.

- Build isolation: every makepkg call runs inside `bwrap`, now required. Recipe
  code sees the system directories read-only, its clone with a blank repository
  in place of `.git`, and a private HOME that the calls of one package share for one run; not your files,
  session, variables or processes. Everything it starts dies with the call.
  Your rustup toolchains are there read-only, and so are the XML and SGML
  catalogs DocBook builds look up; a build cannot install a toolchain. If
  the sandbox cannot be set up, the package is rejected, and nothing turns it off.
  Build output goes through a pseudo-terminal or pipe of its own, so what you
  type during a build does not reach it.
- A build's network is its own, through `pasta`, now required (package
  `passt`), as is `nftables`: the internet and the local network are reachable; this machine's
  loopback services, addresses and abstract sockets are not, and neither is
  multicast. A nameserver on this machine is still asked, for DNS only. A proxy
  that points at this machine stops working, and a failed build says so. Calls
  that only list have no network.
- Killing paru stops the build and everything it started.
- Directories that makepkg.conf shares between packages (PKGDEST, SRCDEST,
  LOGDEST and the like) get a `sos-aur/<base>` part per package, and only the
  listed, declared archives of a build move to PKGDEST. A package cannot
  replace, or have installed as its own, an archive another one made.
- Signing packages (`sign` in BUILDENV, `--sign`) is refused: it would put your
  private key within the recipe's reach. Source signatures (`validpgpkeys`)
  are verified with a copy of just those public keys.
- An archive or `.sig` that is a link or has a second name is refused, and so is
  an archive list naming a file outside PKGDEST or a recipe file turned into
  something else.
- Verdict model (clean, suspicious, dangerous) and the two check stages, recipe
  and archive. A check that fails counts as suspicious.
- Questions on the terminal, default no. Control and direction characters from a
  package are escaped before printing.
- `sos-aur allow <package>` shows what the last block found and lets exactly
  that through for the exact same recipe. It says that traur's pacman hook may
  need `traur allow` too.
- The recipe files traur does not read are scanned too, under generated names.
  Only in a shell file does such a finding stay dangerous, and one the first
  scan already matched on the same line is dropped.
  A file that is not UTF-8 is scanned if it has no NUL byte.
  A file no scan can read is suspicious. An image, PDF or OpenPGP key is scanned for the text in it
  and noted; an unreadable untracked file is only noted.
- `sos-aur check <package>` runs the recipe checks on a fresh clone, without
  makepkg: exit 0 clean, 1 suspicious or dangerous, 2 error.
- `sos-aur --help`.
- Private per-run state and a summary of skipped packages with their reasons.
- Detection of `Chroot` and `Makepkg` settings in paru's arguments and in
  paru.conf, includes followed.
- The makepkg gate: one decision per package base and run, archives inspected
  after the build and when already cached, rejection on any internal error.
- A `.SRCINFO` naming another package base is suspicious.
- Running as `paru`: the real paru is called with the gate and `--nofailfast`,
  keeping arguments, exit code and signals. Refused when Chroot mode or another
  makepkg is configured. An explicit `--failfast` still applies.
- `sos-aur enable` and `disable` create and remove the `paru` link in
  `~/.local/bin`, warn when it would not be reached, and accept `DRY_RUN=1`.
- Before the build, `traur scan --dir` reads the recipe: `Malicious` is
  dangerous; `Sketchy`, `Suspicious`, `Dangerous` and `Unknown` are suspicious.
  traur's own ignore and allow settings are not applied.
- The AUR RPC is asked through `curl`, at the URL paru uses, over HTTPS only
  (plain HTTP to this machine). A changed or missing maintainer and a package
  it does not know are suspicious; an update under 24 hours old is a note.
- A yes is remembered for those findings while the recipe changes only its
  `pkgver`, `pkgrel`, checksums and `.SRCINFO`; any other change or finding asks
  again. Files git does not track, such as an old download, do not count. A failed check is never remembered. A dangerous
  block records what was shown.
- Container tests of the real program with paru; verdicts are forced only in a
  build with the `test-checks` feature.
- Container scenarios run in parallel, `JOBS` at a time.
- External programs are found only in absolute `PATH` entries and run with a
  timeout.
- A private approval store under `$XDG_STATE_HOME/sos-aur`; a record that is
  corrupt or writable by others approves nothing.
- A SHA-256 digest of the recipe: every tracked file, and untracked ones except
  what makepkg writes itself.
- A reader for built archives that writes nothing out: libarchive unpacks the
  compression, a strict tar walk accepts only what makepkg writes, and
  `bsdtar -t` must list the same names. Anything else is refused.
- Every built archive is checked before paru installs it, and a finding names
  the package it is in. One that makepkg could not have written (unsafe or
  repeated names, devices, data past the end, a false extension) is dangerous,
  and so are a control character in a name and a `.MTREE` that lists other
  files than the archive holds: pacman would delete those with the package;
  one that cannot be read is suspicious and not remembered. So are a package
  name the recipe does not declare and a claim on a system package.
- In built archives, files under `/home` or `/root` and `/etc/ld.so.preload`
  are dangerous. Setuid and setgid files, file capabilities, units that enable
  themselves, pacman hooks, sudoers, polkit, kernel modules and other ways to
  run at boot or as root are suspicious; a privilege the installed version
  already has is only noted. Scripts in `etc/logrotate.d` are noted.
- traur reads the `.INSTALL` of a built archive, which can differ from the
  recipe's, and the scripts that it or a hook names. Enabling a service or
  setting file capabilities there is suspicious, and so is a script too large
  or too odd to read.

### Changed

- What traur said about an install script at the recipe stage is not asked
  again when the built archive holds that very file.
- A versioned `conflict` with a system package is only noted when the installed
  version does not match it.

### Security

- A PAM file in a built archive is read as libpam reads it and asked about when
  it can open a login without a password, loads a module from an unusual place
  or one the package ships, runs a program, or replaces a shared or another
  package's stack. So is a new module that installed PAM files already name,
  and an `auth` stack in which no module checks anyone.
  An update is not asked about a line that loads the package's own module when
  the installed file has the same lines of that type, in the same order.
- A link in a built archive is judged as what it leads to wherever something
  is read: a directory that is a symlink, or a hard link in a place that runs,
  hides nothing any more. One that leads out of the package is suspicious.
- A script that an install script or hook names through a symlink in the
  package is read, as the shell would follow it.
- Units in `/usr/share/systemd/user`, `system.control`, `system.attached` and
  through `/etc/xdg/systemd/user`, and D-Bus system services in `/etc` or
  `/usr/lib`, are judged like those in the usual directories.
- An archive with a file and no entry for its directory is dangerous: pacman
  makes a directory there even over a symlink, `/lib64` included, and makepkg
  never writes one.
- A line in a settings file is judged every way a program may cut it, so a
  comment ending in a backslash, a split word or a lone carriage return hides
  nothing.
- A polkit action is read as XML: a line starting with `#` is no longer
  dropped, and an answer not written out plainly, or behind an entity or
  another encoding, is asked about.
- tmpfiles.d and sysusers.d fields are read as systemd reads them: quotes,
  specifiers, doubled slashes and group names no longer hide a sensitive path
  or a root account, and every place judged in packages counts as sensitive.
  A backslash or an unknown specifier is asked about. `user-tmpfiles.d` is
  judged too. A path in an ID field is not a root account: systemd never takes
  uid 0 from it.
- A system unit named `display-manager.service`, `plymouth-start.service` or
  `dbus-org.*.service` is suspicious: something installed already wants it, so
  it starts without being enabled. An update only notes one that the installed
  version has unchanged.
- A NUL in a `.PKGINFO` key no longer hides a second `pkgname` or a claim on a
  system package; pacman reads past it.
- Library lists in `/usr/lib/ld.so.conf.d`, which Arch includes, are judged
  like those in `/etc`, and an `include` in `ld.so.conf` that reads outside the
  two is suspicious.
- A `sysctl.d` glob that can name a key which makes the kernel run a program
  is suspicious.
- An archive list with anything makepkg would not print itself rejects the
  package, as does a build that leaves a listed package uncreated. A recipe
  could print a line that paru installed and the gate never inspected.
- `.SRCINFO` is only read when it is a small regular file; a link to an endless
  device would have hung the gate.
- Input typed before a question is discarded, so it cannot approve a package.
