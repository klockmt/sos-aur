# sos-aur

sos-aur takes over the `paru` command. When paru builds or installs an AUR
package, sos-aur checks that package at three points: its recipe before the
build, the archive it built before paru installs it, and what the install
changed on the system afterwards. `sos-aur scan` checks the AUR packages that
are already installed.

It lowers the risk of installing a malicious AUR package. It does not make a
package safe. "Clean" means that nothing known was found, not that the package
is safe. The checks see only what they know how to read, and code that runs as
root can hide its traces. Repository packages are not checked: pacman verifies
their signatures.

Not released yet: it is young, and has been used on one machine and in test
containers. There is no download and no AUR package. Please report what breaks
in the [issues](https://github.com/klockmt/sos-aur/issues).

- [docs/guide.md](docs/guide.md): what each check does, how to answer and how
  to unblock, the problems you may meet.
- [docs/design.md](docs/design.md): the decisions and the full list of known
  limits.

## Example

A question, for an update whose maintainer is not the one you accepted:

```
sos-aur: frobnet is suspicious:
  [maintainer-changed] maintainer changed from alice to newcomer
sos-aur: proceed with frobnet? [y/N]
```

A block. The package is dangerous, so it is not asked about. It is skipped:

```
sos-aur: frobnet is dangerous:
  [IS-P-PKG-MANAGER-AT-INSTALL] traur: 'npm install' at install time: fetches unpinned third-party code as root (Atomic Arch shape)
sos-aur: frobnet: after reviewing it, `sos-aur allow frobnet` lets exactly these findings through for this recipe
sos-aur: skipping frobnet
```

The names are made up.

## Requirements

- `paru`. sos-aur runs the real paru, so paru must be in `PATH`.
- `traur`, the package named `traur` on the AUR. It analyses the recipes.
  sos-aur reads its JSON output (`traur scan --dir`, schema 2); another
  schema makes every recipe check fail.
  A malicious fork of traur has been circulating. Install the `traur` package
  from the AUR, and check its maintainer and source before you build it. Do
  this before `sos-aur enable`: nothing checks it for you.
- `bubblewrap` (gives `bwrap`). Every build runs inside it.
- `passt` (gives `pasta`). It gives each build its own network.
- `nftables` (gives `nft`). It filters that network.
- A kernel that lets users make namespaces. Arch's `linux` does. `linux-hardened`
  has it off (`kernel.unprivileged_userns_clone=0`): every build is refused there
  unless you turn it on, which the ArchWiki advises against.

The program also runs `curl`, `git`, `gpg`, `ip`, `setpriv`, `bsdtar`,
`bsdcat` and `pacman`.

What happens when one is missing:

- `bwrap`, `pasta` or `nft` missing: every build is refused. The package is
  skipped with the reason, for example
  `sos-aur: skipping frobnet: cannot isolate: bwrap is not installed: install the bubblewrap package`.
- traur missing, or not printing schema 2: the recipe check fails. A failed
  check counts as suspicious, never as clean. At a terminal you are asked. With
  `--noconfirm` or without a terminal, the package is skipped.

## Install from source

There is no release yet. Build it with a stable Rust toolchain (the repository
selects `stable`):

```
git clone https://github.com/klockmt/sos-aur
cd sos-aur
cargo build --release --locked
mkdir -p ~/.local/bin
cp target/release/sos-aur ~/.local/bin/
sos-aur enable
```

`sos-aur enable` makes `~/.local/bin/paru` a link to the program. Typing
`paru` then runs the checks. `~/.local/bin` must come before `/usr/bin` in
`PATH`. If it does not, `enable` prints a warning, and `paru` still runs the
real paru. The link points at the program's path. If you move the binary, run
`sos-aur enable` again.

## Commands

| Command | What it does | Exit status |
|---|---|---|
| `sos-aur enable` | Makes the `paru` link. `DRY_RUN=1` only shows what it would do. | 0 done, 1 error |
| `sos-aur disable` | Removes the `paru` link. | 0 done, 1 error |
| `sos-aur check <package>` | Checks the AUR recipe on a fresh clone. Builds nothing. | 0 clean, 1 suspicious or dangerous, 2 error |
| `sos-aur allow <package>` | Lets through what the last block of `<package>` showed, for that exact recipe. | 0 allowed, 1 error |
| `sos-aur scan` | Checks the installed AUR packages and the system entries no package owns. Changes nothing, needs no root. | 0 nothing to look at, 1 something to look at, 3 not everything could be checked, 2 error |
| `sos-aur --help` | Prints the usage. | 0 |

Any other arguments print the usage and exit with 2.

## Verdicts

- **clean**: paru continues without a question.
- **suspicious**: the findings are shown and you are asked `[y/N]`. The
  default is no. With `--noconfirm`, or with no terminal to ask on, the package
  is skipped.
- **dangerous**: the package is never asked about. It is skipped. Only
  `sos-aur allow <package>` lets it through, once you have read the recipe.

`--noconfirm` given to paru reaches the checks, so a suspicious package is
skipped instead of asked. An answer you gave earlier is remembered and is not
asked again while the recipe stays the same. The guide explains when it is
asked again.

Packages that are skipped are listed at the end of the run, with the reason.
Packages that depend on a skipped one may be left out too.

## Performance

sos-aur uses no CPU or memory while you are not using it. It has no service,
timer or background process: it starts with a `paru` or `sos-aur` command and
ends with it. It does not change how programs are compiled, so what you install
runs as fast as before.

| When | Cost |
|---|---|
| Normal use of the computer | None. One file of about 3 MB on disk. |
| Installing or upgrading an AUR package | About 0.5 s more for a small package and 5 s for a large one, measured on one machine. |
| Building Rust, Go or npm packages | Longer: their downloads are not kept between runs. |
| `sos-aur scan` | About 20 s for 8 packages. Only when you call it. |

traur is a separate package. Its pacman hook runs for a moment when pacman
installs or upgrades something. It also ships a daily scan, `traur-scan.timer`,
which the package does not enable.

## Tests

`./check.sh` runs every check. It needs `podman` and `shellcheck`, and is only
for working on sos-aur: using the program needs no container and no image.

The imitated attacks run in containers, so they never touch your packages. The
image they start from is an Arch system with paru, traur and sos-aur in it.

- An image is files on disk. It uses no CPU or memory while no test runs, and
  does not slow the computer down. Each container is deleted when its test ends.
- The image takes about 1.3 GB. The layers kept to rebuild it quickly take some
  GB more.
- While the tests run they do use CPU and memory: about 9 minutes, or 15 when the
  image is built from nothing.
- `podman rmi sos-aur-test` removes the image, and `podman image prune` the
  unnamed layers, **of every project**. The installed sos-aur keeps working. The
  next run of the tests builds the image again.
- If podman says `no such device` when it mounts an overlay, the running kernel's
  modules may be gone after a kernel upgrade. Reboot and run the tests again.

## License

MIT. See [LICENSE](LICENSE).
