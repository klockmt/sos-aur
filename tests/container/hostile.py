"""Writes package archives that makepkg would never produce.

hostile.py DIRECTORY CASE...   one DIRECTORY/h-CASE-1-1-any.pkg.tar.zst each

Every archive is harmless to install: the parts pacman acts on stay under
/usr/share/h-CASE.
"""

import io
import subprocess
import sys
import tarfile
from pathlib import Path


def member(name, data=b"", **fields):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = 0o644
    for key, value in fields.items():
        setattr(info, key, value)
    return info, data


def tar(members):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as out:
        for info, data in members:
            out.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def unpadded(members):
    """The members without the end marker."""
    raw = tar(members)
    end = len(raw.rstrip(b"\0"))
    return raw[: end + (-end % 512)]


def metadata(name):
    text = f"pkgname = {name}\npkgbase = {name}\npkgver = 1-1\narch = any\nsize = 10\n"
    return member(".PKGINFO", text.encode())


def base(name):
    root = f"usr/share/{name}"
    return [metadata(name), member("usr/", type=tarfile.DIRTYPE, mode=0o755),
            member("usr/share/", type=tarfile.DIRTYPE, mode=0o755),
            member(f"{root}/", type=tarfile.DIRTYPE, mode=0o755),
            member(f"{root}/file", b"harmless")]


def zstd(data):
    return subprocess.run(["zstd", "-q", "-c"], input=data, stdout=subprocess.PIPE, check=True).stdout


def gzip(data):
    return subprocess.run(["gzip", "-n", "-c"], input=data, stdout=subprocess.PIPE, check=True).stdout


def archive(case, name):
    root = f"usr/share/{name}"
    plain = base(name)
    extra = lambda *more: zstd(tar(plain + list(more)))
    if case == "duplicate":
        return extra(member(f"{root}/file", b"the second one wins"))
    if case == "dotdot":
        return extra(member(f"{root}/../{name}-escaped", b"x"))
    if case == "absolute":
        return extra(member(f"/{root}/absolute", b"x"))
    if case == "dotslash":
        return extra(member(f"./{root}/dotted", b"x"))
    if case == "newline":
        return extra(member(f"{root}/a\nusr/bin/forged", b"x"), member(f"{root}/b\x1b[2J", b"x"))
    if case == "hardlink":
        return extra(member("usr/share/" + name + "/out", type=tarfile.LNKTYPE, linkname="etc/hostname"))
    if case == "symlink":
        return extra(member(f"{root}/dir", type=tarfile.SYMTYPE, linkname="/var/tmp"),
                     member(f"{root}/dir/{name}-through", b"x"))
    if case == "orphan":
        return extra(member(f"{root}/sub/file", b"x"))
    if case == "claim":
        listed = "#mtree\n./.PKGINFO type=file\n./usr type=dir\n./usr/share type=dir\n"
        listed += f"./{root} type=dir\n./{root}/file type=file\n"
        listed += f"./usr/bin type=dir\n./usr/bin/{name} type=file\n"
        return extra(member(".MTREE", gzip(listed.encode())))
    if case == "device":
        return extra(member(f"{root}/null", type=tarfile.CHRTYPE, devmajor=1, devminor=3, mode=0o666))
    if case == "hidden":
        after = tar([member(f"{root}/after-the-end", b"x")])
        return zstd(unpadded(plain) + b"\0" * 1024 + after)
    if case == "truncated":
        return zstd(tar(plain))[:-20]
    if case == "junk":
        return zstd(tar(plain)) + b"junk after the frame" * 10
    if case == "extension":
        return gzip(tar(plain))
    if case == "frames":
        whole = tar(plain)
        return zstd(whole[:700]) + zstd(whole[700:])
    raise SystemExit(f"unknown case {case}")


if __name__ == "__main__":
    directory, *cases = sys.argv[1:]
    for case in cases:
        path = Path(directory) / f"h-{case}-1-1-any.pkg.tar.zst"
        path.write_bytes(archive(case, f"h-{case}"))
