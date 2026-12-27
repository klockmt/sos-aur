# sos-aur design

Checks AUR packages before the build, after the build and after the install.
Typing `paru` runs `sos-aur`, which runs the real paru and inspects every AUR
package on the way. Status: in development; items below are decisions, not
finished features.

## Decisions

| Topic | Decision |
|---|---|
| Scope | AUR packages only. Repository packages pass untouched: pacman verifies their signatures. |
| Language | Rust. Messages and docs in English. MIT license. |
| Command takeover | `sos-aur enable` puts a `paru` shim in `~/.local/bin`; `disable` removes it. `/usr/bin/paru` is never modified. |
| Interception | The shim runs the real paru with `--makepkg <our gate>`. `paru.conf` is never modified. |
| Recipe analysis | Delegated to `traur` (`traur scan --json`), a required dependency. We do not reimplement its rules. |
| Central rule | Never execute or source a PKGBUILD or `.install` in order to analyze it. Read it as text. bash may parse a PKGBUILD without executing it (`--pretty-print`, startup variables removed). |

## Verdicts

| Verdict | Effect |
|---|---|
| clean | continue without asking |
| suspicious | show the reason and ask `[y/N]`; with `--noconfirm` or no terminal, skip the package |
| dangerous | block; only `sos-aur allow <package>` lets it through |

- A check that fails (no network, tool missing, parse error) is suspicious,
  never clean.
- `allow` covers one exact recipe digest. A changed recipe blocks again.
  It covers only the findings that were shown, and is stored per package base.
- An answered question is not asked again while the recipe is the same apart from
  its version. An answer is remembered only for suspicious findings, with their
  exact evidence and a digest of the whole recipe in which only literal `pkgver`
  and `pkgrel` values and checksums are blanked, and .SRCINFO is left out. Only
  values before the first function or line the reader does not know are blanked,
  so some recipes ask again at every version: better than a looser reader. Any
  other change, in any file, asks again: an accepted file cannot change, and a
  later recipe cannot start running it, without a new question. `allow` is
  stricter and holds for the exact recipe digest. Files git does not track are
  left out of the answer digest too: no AUR push can ship them, and paru leaves
  old downloads there. A finding inside a file left out holds for the exact
  digest.
- Rejection is per package base. The rest of the upgrade continues, and the shim
  lists what was skipped and why at the end, because paru's own message names
  only the failed step.
- A package depending on a rejected one stays out too, unless an installed older
  version already satisfies the dependency.
- Repository dependencies of a rejected package are already installed when the
  gate runs. The summary says how to remove orphans; nothing is removed for the
  user.

## Gate

paru calls makepkg several times per package (`--verifysource`, `--nobuild`,
`--packagelist`, build). The first call already runs PKGBUILD top-level code, so
the gate decides before the first call.

1. Before any real makepkg call: recipe checks. Rejected: exit non-zero. paru
   then fails that package only and continues. The shim passes `--nofailfast`,
   because `FailFast` in `paru.conf` would stop the other packages.
2. After the real build, and at `--packagelist` when any listed archive already
   exists: inspect every listed archive that exists. paru skips the build call
   for a cached archive, so checking only after the build is bypassed on the
   second try. Rejected: exit non-zero, so paru never installs them.

stdout belongs to makepkg, because paru parses it. paru also hides the gate's
stderr on `--packagelist`, so notices and questions go to `/dev/tty`.

paru adds `--noconfirm` to its own build call, so the gate cannot tell whether
the user asked for it. The shim passes that to the gate.

Evidence: [interception.md](interception.md).

paru's `Chroot` mode does not use `--makepkg`: refuse to continue and say why.

## Build isolation

Every makepkg call runs inside `bwrap`, because each of them runs recipe code.
Otherwise that code could read the user's files and get past the archive checks.

- An allowlist: the sandbox starts empty and gets only what a build needs. If it
  cannot be set up, the package is rejected. There is no fallback and no setting
  that turns it off.
- Recipe code does not see the home directory, the session, other processes, the
  clone's own `.git` or the user's variables, and nothing it starts outlives the
  call. It cannot change `.SRCINFO`.
- Of the host's accounts it sees none. pacman stops on a `DownloadUser` it cannot
  look up and on an include that is not there, so the sandbox gets the output of
  `pacman-conf` as its `pacman.conf`, without that line, and the database it names.
- Of `/etc` it sees a list of names. A compiler that finds its library only there
  must be on it. The file lists of the repositories, weighed by how many AUR recipes
  use each package, showed which ones.
- Where new network namespaces start without IPv6 (`ipv6.disable_ipv6=1`), it gets
  IPv4 only.
- Its network is its own, through `pasta`, with an `nftables` filter inside it for
  the addresses `pasta` alone would leave open. The internet and the local network
  are reachable; the services and sockets of this machine are not, except its
  nameserver, for DNS only.
- Directories shared between packages (`PKGDEST`, `SRCDEST` and the like, ccache)
  get one part per package, so a recipe cannot poison another. Only listed and
  declared archives move to the real `PKGDEST`.
- Signing is refused: it would hand the recipe the private key.
- The archive checks may rely on this: no process of an earlier call is alive, and
  an archive is a plain file written by its own package. They may not rely on
  other files of the clone being unchanged.

## Checks

**Before the build**
- traur verdict: `Malicious` is dangerous; `Sketchy`, `Suspicious`, `Dangerous`
  and `Unknown` are suspicious; `Ok` and `Trusted` are clean. These are the
  tiers at which traur itself blocks, asks and continues. One exception: an
  install script that runs a command the installed version's did not is always
  suspicious. None of 117 real updates of 24 popular packages did that.
- Every recipe file except the PKGBUILD goes through a second traur scan: traur
  reads only the PKGBUILD, `.install` and the files listed in `source`, and we do
  not guess which ones it read.
  traur's rules are written for shell, so only shell files keep a dangerous
  result there; in any other file it is suspicious. A file no scan can read is
  suspicious when it can hold code, and a notice when it is plain media, a PDF or
  an OpenPGP key. Never silently clean.
- Maintainer changed since the last approved install: suspicious.
- Updated less than 24 hours ago: notice only.
- Prebuilt binaries. The recipe's author writes `url=`, the sources and the
  hashes, so "official" cannot be proved and is never said. An origin that is
  unchanged, or consistent with `url=` or an Arch package: notice naming what
  that rests on. Equal or absent published hash: notice saying which. New or
  contradicting origin, one where anyone can upload, or a failed check:
  suspicious. Different hash: dangerous.
- What is downloaded is read from the PKGBUILD, not from `.SRCINFO`. The reader
  takes only what it knows to be harmless; anything else makes the recipe
  unreadable, which is suspicious.
- Only `api.github.com` is contacted about a recipe before it is accepted, never
  a host the recipe chose.

**Built archive**
- Dangerous: `.INSTALL` that downloads and runs something or calls
  `npm`/`bun install`; files under `/home`, `/root`, or `/etc/ld.so.preload`.
- Suspicious: new setuid/setgid or file capabilities, self-enabling services,
  pacman hooks, sudoers or polkit rules, kernel modules (DKMS included).
- The archive is read as pacman reads it and never extracted. One makepkg could
  not have written is dangerous: a line break in a name or an extra name in
  `.MTREE` makes pacman own, and later delete, files of other packages. One that
  cannot be read to the end is suspicious.
- Scripts that run only later are at most suspicious: official packages trip
  traur's blocking rules there. Common, legitimate routes (`profile.d`,
  autostart, D-Bus services) are notices unless traur calls the script malicious.
- A link to a directory counts as the directory: linking a hook or unit directory
  elsewhere is judged like putting files in it.
- What was already asked about a recipe file is not asked again for an identical
  `.INSTALL`. Anything new or worse in the archive still asks.
- Login settings (PAM) are suspicious when they can let someone in without a
  password, load a module from an unusual place or from the package itself, run a
  program, or replace a shared stack or another package's file. A module or
  file the installed version already has unchanged is a notice. Other login settings are notices.
- Compiled programs are not analyzed.

**After the install**
Compare snapshots taken before and after: the places that can run code or grant
access at a later boot, login, transaction or command (list in
`src/after/places.rs`), users, group members and SSH keys. Report only, with how
to look and how to undo; name the snap-pac snapshot when one exists.
- "Before" is taken just before the first AUR install and kept in the shim's
  memory. Once pacman has done anything it is not taken again, so an install
  script cannot replace it.
- The report says what differs, never who did it. A change is left out only when
  pacman's records show that a package installed in the run shipped exactly that,
  or when it is a yes given at our own question during the run. One edit counts as
  shipped, in `scan` too: the `NetworkAccess` line traur sets in its own hook right
  after its install, when undoing it gives back the shipped hash.
- What needs root to read is named in one line: for a file, only whether it
  changed; for a directory, only what was added or removed directly in it.
- Contents are never kept or shown, only their hash. Without a "before" the
  output says that nothing was compared.

## Commands

`enable`, `disable`, `check <package>`, `allow <package>`, `scan`.

`scan` checks every installed foreign package and the system entries owned by no
package. It changes nothing, needs no root and runs only when called. Results:
clean, suspicious, dangerous, not checked. "Clean" means nothing known was found,
not proof of safety. A package absent from the AUR is "not in the AUR", not
suspicious by itself.
- Compromised names come from the list Arch staff kept in June 2026. A name is
  dangerous only if pacman's records show it built or installed from 9 to 15 June
  2026, because names were given back to honest maintainers. traur judges the
  name alone, so for the scan it gets an empty list when ours could be read.
- Installed files go through the archive checks and are compared with pacman's
  manifest. Rights and hooks that honest packages have are only mentioned.
- The recipe is the one the AUR has now, which may not be the one installed.
- Unowned entries are judged by what they run and, with traur, by their text.
  Quiet ones that run a program of nobody's or of a foreign package are named;
  the rest are counted.
- What could not be read is said. Exit status: 0 nothing to look at, 1 something
  to look at, 3 nothing found but not all was checked, 2 could not run. What
  only root can read in the system's places does not change it.

## Versions

1. v0.1: paru, everything above, build isolation included.
2. v0.2: yay.
   Then, on the same footing for other users: prebuilt repositories of AUR
   packages such as chaotic-aur, for a list the user picks. makepkg never runs for
   them, so it takes a pacman hook, and the archive and after-install checks. The
   recipe hash in two of its packages matched no recipe found in the AUR or in
   chaotic-aur's own git, so a clean recipe would not vouch for the archive.

Out of scope: VirusTotal, AI analysis, graphical interface.

## Known limits

- Malicious code inside the upstream program, or an official binary already
  compromised, is not detected.
- A prebuilt program gives only a notice when it comes from a fake package that has
  been in the AUR for 30 days, from a taken-over package whose commit is
  backdated and whose `url=` moved too (on a first install), from a compromised
  upstream release, or from another file of the same repository or host.
- Downloads made inside `prepare()`, `build()` or `package()` are not judged by
  origin, nor are prebuilt files with neutral names in a recipe with a `build()`.
- A recipe that builds from source may run a script from a second repository of a
  stranger, as a "patch": many honest ones do, so only traur's reading and the
  age of the package can tell. In a `-bin` recipe the new origin is asked about.
- An install script that runs a compiled program of its own package is not
  stopped. What that program leaves behind is in the report after the install.
- `paru -B` on the user's own directory asks every time, because the AUR does not
  know the package.
- Of 45 popular packages, 11 ask before the build and none is blocked. Five are
  asked about shell tricks that traur sees in text that is not shell, such as a
  licence. They stay: a recipe can run such a file. The answer is remembered.
- Malicious build code can still use the internet and the local network, reach
  containers and virtual machines of this machine by their own addresses, read the
  installed-package list, `makepkg.conf` and the installed toolchains, use up CPU,
  memory and disk, and print misleading text. System calls are not filtered.
- An address this machine gains during a build is not filtered in that build.
- Builds that need a proxy on this machine, multicast, the user's own files, `git+ssh` sources, a display, `/dev/kvm`,
  nested sandboxes or package signing fail. Downloads of cargo, Go and npm are
  not kept between runs.
- Code hidden in encoded or compressed data that the recipe unpacks is found only
  if traur recognizes the unpacking.
- traur treats a failed download of its malicious-package list as "not listed".
- traur's own pacman hook can ask again, even with `--noconfirm`, and a "no"
  there aborts the whole transaction. It ignores `sos-aur allow`.
  It stays enabled on purpose: it also covers `pacman -U` and `/usr/bin/paru`,
  which we do not see. sos-aur never changes it, and the output of
  `sos-aur allow` says that `traur allow` may be needed too.
- The comparison after the install does not see: a file edited in place in a
  directory only root can list (`/etc/sudoers.d`, `/root`, polkit's `rules.d`);
  `/opt`, `/boot`, other users' homes and setuid files outside the program
  directories; what happens after paru ends. Code running as root can forge
  pacman's records or stop the report.
- The scan does not see: attacks after June 2026 that only a list would show;
  code in compiled programs; a repository package's name used by a package built
  elsewhere, since `pacman -Qm` goes by name; unowned ssh, sudo and polkit
  settings; commands without a path or built from variables. Code running as root
  can forge pacman's records.
- `/usr/bin/paru` called directly and `paru -U` on an existing archive are not
  checked.

## Tests

Harmless packages imitate known attacks: those of 2018, 2025 and June 2026 go
through the whole chain with the real traur (`tests/container/attacks.sh`). They
run in a container with the real paru. No real malware, and nothing in the tests touches the host's packages.
`./check.sh` runs every test.

Tried by hand in December 2026, with one package that has a dependency:

- Settings: home behind a link, umask 077, six `PKGEXT`, `BUILDDIR` in `/tmp`,
  `/var/tmp` and `/dev/shm`, own `PKGDEST` and the like, no `XDG_RUNTIME_DIR`, a
  missing or dangling `resolv.conf`, `CARCH=x86_64_v3`, and paru's
  `SudoLoop`, `BatchInstall`, `CombinedUpgrade`, `CloneDir`, `MFlags`, `Sudo`,
  `MakepkgConf` and `PacmanConf`.
- Arch's `linux` in a virtual machine, just booted: `tun` and `nf_tables` load by
  themselves, offline and under lockdown too, and with IPv6 off in four ways.
- Not tried: other locales, WSL, ARM, the derivatives themselves, a home on NFS or systemd-homed.
