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
| Central rule | Never execute or source a PKGBUILD or `.install` in order to analyze it. Read it as text. |

## Verdicts

| Verdict | Effect |
|---|---|
| clean | continue without asking |
| suspicious | show the reason and ask `[y/N]`; with `--noconfirm` or no terminal, skip the package |
| dangerous | block; only `sos-aur allow <package>` lets it through |

- A check that fails (no network, tool missing, parse error) is suspicious,
  never clean.
- `allow` covers one exact recipe digest. A changed recipe blocks again.
- An answered question is not asked again while the finding is unchanged.
- A rejected package stays out together with whatever depends on it. The rest
  of the upgrade continues, and the skipped packages are listed at the end.

## Gate

paru calls makepkg several times per package (`--verifysource`, `--nobuild`,
`--packagelist`, build). The first call already runs PKGBUILD top-level code, so
the gate decides before the first call.

1. Before any real makepkg call: recipe checks. Rejected: exit non-zero. paru
   then fails that package only and continues (its `FailFast` is off by
   default).
2. After the real build, or when paru reuses an already built archive: inspect
   the archives. Rejected: exit non-zero, so paru never installs them.

stdout belongs to makepkg, because paru parses it. The gate writes only to
stderr and `/dev/tty`.

paru's `Chroot` mode does not use `--makepkg`: refuse to continue and say why.

## Checks

**Before the build**
- traur verdict.
- Maintainer changed since the last approved install: suspicious.
- Updated less than 24 hours ago: notice only.
- Prebuilt binaries: official origin and matching published hash: notice.
  Official origin, no published hash: notice. Origin not official or not
  confirmable: suspicious. Hash differs from the published one: dangerous.

**Built archive**
- Dangerous: `.INSTALL` that downloads and runs something or calls
  `npm`/`bun install`; files under `/home`, `/root`, or `/etc/ld.so.preload`.
- Suspicious: new setuid/setgid or file capabilities, self-enabling services,
  pacman hooks, sudoers or polkit rules, kernel modules (DKMS included).

**After the install**
Compare snapshots taken before and after: enabled services (system and user),
cron, autostart, pacman hooks, `ld.so.preload`, users, sudoers, authorized SSH
keys, shell startup files. Report only, with how to undo; name the snap-pac
snapshot when one exists. What needs root to read is reported as "not checked".

## Commands

`enable`, `disable`, `check <package>`, `allow <package>`, `scan`.

`scan` checks every installed foreign package: known compromised names and
versions, the `.install` pacman stored, installed files, files altered since the
install, the current AUR recipe, and system entries owned by no package. It
removes nothing and runs only when called. Results: clean, suspicious,
dangerous, not checked. A package absent from the AUR is "not in the AUR", not
suspicious by itself. "Clean" means nothing known was found, not proof of
safety.

## Versions

1. v0.1: paru, everything above.
2. v0.2: build isolated from the home directory.
3. v0.3: yay.

Out of scope: VirusTotal, AI analysis, graphical interface.

## Known limits

- Malicious code inside the upstream program, or an official binary already
  compromised, is not detected.
- Until v0.2, an attack the analysis does not recognize runs during the build
  with the user's file access.
- `/usr/bin/paru` called directly and `paru -U` on an existing archive are not
  checked.

## Tests

Harmless packages imitate known attacks. They run in a container with the real
paru. No real malware, and nothing in the tests touches the host's packages.
`./check.sh` runs every test.
