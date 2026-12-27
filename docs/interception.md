# Interception proof

Question: does `paru --makepkg <gate>` let us reject one package while the rest
of the transaction continues?

**Verdict: yes, under the conditions listed under
[What the real gate must do](#what-the-real-gate-must-do).** The unit of
rejection is the package base, because paru calls makepkg once per base.

Tested: paru 2.2.1 (libalpm 16.0.1), built from the official AUR recipe, in a
rootless podman container on `docker.io/library/archlinux`. `./check.sh`
reruns every scenario.

## How the test differs from real use

- The AUR is a mock on loopback (`tests/container/aur.py`): RPC `info` and git
  repositories over dumb HTTP, reached with `--aururl`. paru's AUR resolving,
  cloning, building and installing run unchanged.
- bwrap runs inside the rootless container, which needs
  `--security-opt unmask=/proc/*`, or it cannot mount its own /proc, and
  `--security-opt seccomp=unconfined`, or podman refuses `sethostname`. A real
  host has neither restriction.
- pasta needs `--device /dev/net/tun`. The scenarios that build a second machine
  for recipes to reach also get `--cap-add NET_ADMIN`: with `--network=none`,
  that is power over the container's own network only.
- The containers have no network. The only pacman repository is a local
  `file://` one, without signatures, with `DisableSandbox`.
- `--skipreview` is always passed. The review step was not tested.
- The gate is a bash stand-in (`tests/container/gate.sh`) that rejects by name.

## Results

Observed in the container. "bad" is the rejected package.

| Scenario | Observed | Consequence |
|---|---|---|
| 1. `-S good bad`, rejected before the build, both orders | good installed, bad not. bad's PKGBUILD never loaded. One gate call for bad | Early rejection works |
| Control, no gate | both installed, both markers present | The markers detect execution |
| 1. Repository dependency of bad | installed, although bad was rejected | Leaves an orphan; report or remove it |
| 2. `-Syu`, updates for good, bad and a repo package | good and repo package upgraded, bad kept at the old version, bad's new PKGBUILD never loaded | Works. paru upgrades repo packages before any AUR work |
| 3. Rejected after the real build | bad not installed, its scriptlet never ran, good installed. The archive stays in the clone directory | Post-build rejection works |
| 4. Cached archive, gate hooks only the build call | **bad installed, scriptlet ran.** paru printed `up to date -- skipping build` and made no build call | A build-only hook is bypassed on the second try |
| 4. Cached archive, gate also checks at `--packagelist` | bad not installed, good installed | The gate still gets its chance |
| 5. New package depending on bad | not built (no gate call), `can't build needsbad-1-1, deps not satisfied: bad`. good installed | Dependents stay out |
| 5. `-Syu`, bad installed, dependent needs `bad` | **dependent upgraded** against the old bad | An installed version still satisfies it |
| 5. `-Syu`, dependent needs `bad>=2` | dependent kept at the old version, good upgraded | Versioned dependencies stay out |
| 6. Prompt on `/dev/tty`, interactive | prompt shown, `y` and `n` honored, installs correct | Prompting works, stdout parsing unaffected |
| 6. Prompt with `--noconfirm` on a terminal | gate can still prompt, and cannot see that `--noconfirm` was given | The shim must pass the flag to the gate |
| 6. Prompt during `--packagelist` | `/dev/tty` works. The gate's stderr is not shown when the call succeeds | Notices on captured calls must go to `/dev/tty` |
| 6. No terminal (`setsid`) | opening `/dev/tty` fails; the gate refused | Skip without a terminal works |
| 7. Exit status and message | status 1, last line `error: packages failed to build: bad-1-1` (dependents listed too) | The shim can add its own summary |
| `FailFast` (flag or `paru.conf`) | paru stops at the rejection; later packages are not built | The shim must pass `--nofailfast` |
| `--nofailfast` over `FailFast` in `paru.conf` | good installed | That override is enough |

Per-package messages name the step, not the cause: `failed to download sources
for 'bad-1-1'` for a rejection on the first call, `failed to build` after the
build. A rejection during `--packagelist` prints `failed to run: <gate>
--packagelist --ignorearch:` followed by the gate's stderr.

## makepkg calls per package base

Observed. The working directory is `~/.cache/paru/clone/<base>`.

| # | Arguments | Output | Fresh build | Cached archive | Rejected first |
|---|---|---|---|---|---|
| 1 | `--verifysource -Af -Cc` | shown | yes | yes | yes |
| 2 | `-ofA -C` | shown | yes | yes | no |
| 3 | `--packagelist --ignorearch` | captured | yes | yes | no |
| 4 | `-feA --noconfirm --noprepare --holdver -c` | shown | yes | **no** | no |

- `--noconfirm` on call 4 is there even when the user did not pass it.
- `--packagelist` also lists `<name>-debug-…`, which was not created for these
  packages (`debug` is in the default `OPTIONS`). A gate that waits for every
  listed archive to exist lets a cached one through. It has to inspect every
  listed archive that exists.

## PKGBUILD execution before the first gate call

None found.

- Observed: in the gated runs that check it (scenarios 1 and 2), every load of a
  PKGBUILD had the gate's environment variable. The control run records loads
  without it.
- Read in the source: for AUR packages paru takes metadata from the RPC and does
  not generate `.SRCINFO`. `src/devel.rs` does not call makepkg.
  `--printsrcinfo` is used only for PKGBUILD repositories, through the
  configured makepkg.

## What the real gate must do

1. Decide on the first call it receives, whatever its arguments.
2. Inspect archives after call 4 **and** at call 3 when any listed archive
   exists.
3. Take `--noconfirm` from the shim, not from its arguments.
4. Write what the user must see to `/dev/tty`.

The shim must also pass `--nofailfast`.

## Not tested

With this stand-in: `LocalRepo` mode (read in the source: paru may then start
at call 3), `--rebuild` over a stale archive, PKGBUILD repositories, `Chroot`
mode. Covered since with the real gate, in `tests/container/`: `--devel` with a
`-git` package, split packages, the review step (`paru.sh`), `--localrepo` and
the refusal of `Chroot` mode (`real.sh`).
