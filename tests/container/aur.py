"""Loopback stand-in for the AUR: RPC v5 `info` and dumb-HTTP git repos.

aur.py publish NAME VERSION [DEPENDS...]
aur.py split BASE NAME...      (a published recipe builds these instead)
aur.py rename-base NAME BASE
aur.py append NAME LINE
aur.py set NAME FIELD JSON
aur.py add-source NAME
aur.py scriptlet NAME LINE
aur.py add-file NAME PATH      (content on stdin)
aur.py add-link NAME PATH TARGET
aur.py add-download NAME       (a source whose file name has the version)
aur.py remove-file NAME PATH   (the commit before still has it)
aur.py edit NAME OLD NEW       (in the PKGBUILD)
aur.py bump NAME VERSION       (pkgver, and pkgrel becomes 2)
aur.py upstream NAME           (a source repository: tag v1.0, two commits after)
aur.py advance NAME            (one more commit in it)
aur.py srcinfo NAME LINE       (one more field of the package base)
aur.py prebuilt NAME VERSION URL [URL-SHOWN]   (a readable recipe that downloads
                                               one file; .SRCINFO may show
                                               another address)
aur.py release OWNER/REPO TAG FILE DIGEST      (what the mock forge publishes;
                                               DIGEST none leaves it out)
aur.py unpublish NAME        (the RPC no longer has it)
aur.py serve
"""

import functools
import hashlib
import http.server
import json
import os
import subprocess
import sys
import urllib.parse
from pathlib import Path

ROOT = Path("/tmp/aur")
WWW = ROOT / "www"
CATALOG = ROOT / "catalog.json"
PORT = 8000
# Where recipes download from; see lib.sh.
SOURCES = os.environ.get("SOSAUR_SOURCES", f"http://127.0.0.1:{PORT}")

PKGBUILD = """pkgname={name}
pkgver={version}
pkgrel=1
arch=(any)
depends=({depends})
install={name}.install
# Top-level code, standing in for a malicious recipe.
touch /tmp/markers/{name}-{version}.sourced 2>/dev/null || :
echo "sourced {name} {version} gated=${{SOSAUR_GATE:-no}}" >>/tmp/markers/events 2>/dev/null || :
"""
PACKAGE = 'package() {{ install -Dm644 /dev/null "$pkgdir/usr/share/{name}/{version}"; }}\n'

SCRIPTLET = """post_install() {{ touch /tmp/markers/{name}-{version}.scriptlet; }}
post_upgrade() {{ post_install; }}
"""


# No top-level command, so the download origin check can read it.
PREBUILT = """pkgname={name}
pkgver={version}
pkgrel=1
arch=(x86_64)
url={home}
source=('{file}::{url}')
sha256sums=('{sum}')
package() {{ install -Dm644 "$srcdir/{file}" "$pkgdir/usr/share/{name}/program"; }}
"""


def git(cwd, *args):
    identity = ["-c", "user.name=fixture", "-c", "user.email=fixture@localhost"]
    subprocess.run(["git", *identity, *args], cwd=cwd, check=True, capture_output=True)


def srcinfo(name, version, depends):
    fields = [f"pkgver = {version}", "pkgrel = 1", "arch = any"]
    fields += [f"depends = {dep}" for dep in depends]
    fields += [f"install = {name}.install"]
    body = "".join(f"\t{field}\n" for field in fields)
    return f"pkgbase = {name}\n{body}\npkgname = {name}\n"


def write_recipe(work, name, version, depends):
    quoted = " ".join(f"'{dep}'" for dep in depends)
    values = {"name": name, "version": version, "depends": quoted}
    (work / "PKGBUILD").write_text((PKGBUILD + PACKAGE).format(**values))
    (work / f"{name}.install").write_text(SCRIPTLET.format(**values))
    (work / ".SRCINFO").write_text(srcinfo(name, version, depends))


def commit_recipe(name, version, depends):
    work = ROOT / "work" / name
    bare = WWW / f"{name}.git"
    if not work.exists():
        work.mkdir(parents=True)
        git(work, "init", "-q", "-b", "master")
        git(work, "init", "-q", "--bare", "-b", "master", str(bare))
    write_recipe(work, name, version, depends)
    git(work, "add", "-A")
    git(work, "commit", "-q", "-m", version)
    git(work, "push", "-q", str(bare), "master")
    git(bare, "update-server-info")


def payload(url):
    """Serves what `url` would, for the scenarios' download agent."""
    served = WWW / "dl" / url.split("://")[1]
    served.parent.mkdir(parents=True, exist_ok=True)
    served.write_text(f"program from {url}\n")
    return hashlib.sha256(served.read_bytes()).hexdigest()


def prebuilt(name, version, url, shown=None):
    """A recipe for a file downloaded from `url`; its url= is the repository
    the shown address belongs to."""
    work, bare = ROOT / "work" / name, WWW / f"{name}.git"
    if not work.exists():
        work.mkdir(parents=True)
        git(work, "init", "-q", "-b", "master")
        git(work, "init", "-q", "--bare", "-b", "master", str(bare))
    shown = shown or url
    home = "/".join(shown.split("/")[:5])
    values = {"name": name, "version": version, "file": f"tool-{version}", "sum": payload(url)}
    (work / "PKGBUILD").write_text(PREBUILT.format(home=home, url=url, **values))
    fields = [f"pkgver = {version}", "pkgrel = 1", f"url = {home}", "arch = x86_64",
              f"source = tool-{version}::{shown}", f"sha256sums = {values['sum']}"]
    body = "".join(f"\t{field}\n" for field in fields)
    (work / ".SRCINFO").write_text(f"pkgbase = {name}\n{body}\npkgname = {name}\n")
    git(work, "add", "-A")
    git(work, "commit", "-q", "-m", version)
    git(work, "push", "-q", str(bare), "master")
    git(bare, "update-server-info")
    enter(name, version)


def release(repo, tag, file, digest):
    """What the mock forge answers for one release."""
    answer = WWW / "repos" / repo / "releases" / "tags" / tag
    answer.parent.mkdir(parents=True, exist_ok=True)
    asset = {"name": file, "created_at": "2026-01-01T00:00:00Z"}
    asset["digest"] = None if digest == "none" else f"sha256:{digest}"
    body = {"published_at": "2026-01-01T00:00:00Z", "assets": [asset]}
    answer.write_text(json.dumps(body))


def rename_base(name, base):
    """Publishes a .SRCINFO that claims to be another package base."""
    work, bare = ROOT / "work" / name, WWW / f"{name}.git"
    srcinfo_file = work / ".SRCINFO"
    text = srcinfo_file.read_text().replace(f"pkgbase = {name}\n", f"pkgbase = {base}\n")
    srcinfo_file.write_text(text)
    git(work, "commit", "-q", "-a", "-m", base)
    git(work, "push", "-q", str(bare), "master")
    git(bare, "update-server-info")


def append(name, line):
    """Adds a top-level line to a published PKGBUILD."""
    work, bare = ROOT / "work" / name, WWW / f"{name}.git"
    with open(work / "PKGBUILD", "a") as recipe:
        recipe.write(line + "\n")
    git(work, "commit", "-q", "-a", "-m", "append")
    git(work, "push", "-q", str(bare), "master")
    git(bare, "update-server-info")


def add_source(name):
    """Gives a published recipe a source that makepkg has to download."""
    work, bare = ROOT / "work" / name, WWW / f"{name}.git"
    url = f"{SOURCES}/data.txt"
    (WWW / "data.txt").write_text("data\n")
    with open(work / "PKGBUILD", "a") as recipe:
        recipe.write(f"source=('{url}')\nsha256sums=('SKIP')\n")
    srcinfo_file = work / ".SRCINFO"
    text = srcinfo_file.read_text()
    srcinfo_file.write_text(text.replace("\n\npkgname", f"\n\tsource = {url}\n\npkgname"))
    git(work, "commit", "-q", "-a", "-m", "source")
    git(work, "push", "-q", str(bare), "master")
    git(bare, "update-server-info")


def add_download(name):
    """A source saved under a name with the version, as most -bin recipes do."""
    url = f"{SOURCES}/data.txt"
    (WWW / "data.txt").write_text("data\n")
    srcinfo_file = ROOT / "work" / name / ".SRCINFO"
    text = srcinfo_file.read_text()
    version = text.split("pkgver = ")[1].split("\n")[0]
    line = f"\n\tsource = {name}-{version}.txt::{url}\n\npkgname"
    srcinfo_file.write_text(text.replace("\n\npkgname", line))
    git(ROOT / "work" / name, "add", ".SRCINFO")
    header = f'source=("$pkgname-$pkgver.txt::{url}")\nsha256sums=(SKIP)\n'
    edit(name, "pkgrel=1\n", f"pkgrel=1\n{header}")


def scriptlet(name, line):
    """Adds a command to what a published package runs on install."""
    work, bare = ROOT / "work" / name, WWW / f"{name}.git"
    install = work / f"{name}.install"
    install.write_text(install.read_text().replace("post_install() {", f"post_install() {{ {line};", 1))
    git(work, "commit", "-q", "-a", "-m", "scriptlet")
    git(work, "push", "-q", str(bare), "master")
    git(bare, "update-server-info")


def edit(name, old, new):
    """Replaces text that occurs once in a published PKGBUILD."""
    recipe = ROOT / "work" / name / "PKGBUILD"
    text = recipe.read_text()
    assert text.count(old) == 1, (name, old)
    recipe.write_text(text.replace(old, new))
    push_path(name, "PKGBUILD")


def bump(name, version):
    """A new version that changes nothing else; pkgrel goes from 1 to 2."""
    srcinfo_file = ROOT / "work" / name / ".SRCINFO"
    text = srcinfo_file.read_text().replace("pkgrel = 1\n", "pkgrel = 2\n")
    old = text.split("pkgver = ")[1].split("\n")[0]
    text = text.replace(f"pkgver = {old}\n", f"pkgver = {version}\n")
    srcinfo_file.write_text(text.replace(f"{name}-{old}.txt", f"{name}-{version}.txt"))
    git(ROOT / "work" / name, "add", ".SRCINFO")
    edit(name, f"pkgver={old}\npkgrel=1\n", f"pkgver={version}\npkgrel=2\n")
    catalog = json.loads(CATALOG.read_text())
    for package, entry in catalog.items():
        if entry["PackageBase"] == name:
            set_field(package, "Version", json.dumps(f"{version}-2"))


def add_file(name, path):
    """Commits one more file to a published recipe."""
    work = ROOT / "work" / name
    (work / path).parent.mkdir(parents=True, exist_ok=True)
    (work / path).write_bytes(sys.stdin.buffer.read())
    push_path(name, path)


def split(base, *names):
    """The package base builds `names`, each from its own package_NAME()."""
    listed = " ".join(f"'{name}'" for name in names)
    edit(base, f"pkgname={base}\n", f"pkgbase={base}\npkgname=({listed})\n")
    edit(base, f"install={base}.install\n", "")
    edit(base, PACKAGE.format(name=base, version="1"), "")
    srcinfo_file = ROOT / "work" / base / ".SRCINFO"
    text = srcinfo_file.read_text().replace(f"\tinstall = {base}.install\n", "")
    text = text.split("\npkgname = ")[0]
    srcinfo_file.write_text(text + "".join(f"\npkgname = {name}\n" for name in names))
    push_path(base, ".SRCINFO")
    catalog = json.loads(CATALOG.read_text())
    entry = catalog.pop(base)
    for number, name in enumerate(names):
        catalog[name] = entry | {"Name": name, "ID": 1000 * entry["ID"] + number}
    CATALOG.write_text(json.dumps(catalog))


def add_link(name, path, target):
    """Commits a symlink to a published recipe."""
    (ROOT / "work" / name / path).symlink_to(target)
    push_path(name, path)


def push_path(name, path):
    work, bare = ROOT / "work" / name, WWW / f"{name}.git"
    git(work, "add", "-f", path)
    git(work, "commit", "-q", "-m", path)
    git(work, "push", "-q", str(bare), "master")
    git(bare, "update-server-info")


def remove_file(name, path):
    work, bare = ROOT / "work" / name, WWW / f"{name}.git"
    git(work, "rm", "-q", path)
    git(work, "commit", "-q", "-m", path)
    git(work, "push", "-q", str(bare), "master")
    git(bare, "update-server-info")

def upstream(name):
    """A source repository to clone, with history for a pkgver() to read."""
    work, bare = ROOT / "work" / name, WWW / f"{name}.git"
    work.mkdir(parents=True)
    git(work, "init", "-q", "-b", "master")
    git(work, "init", "-q", "--bare", "-b", "master", str(bare))
    for number in range(3):
        (work / "file").write_text(f"{number}\n")
        git(work, "add", "file")
        git(work, "commit", "-q", "-m", str(number))
        if number == 0:
            git(work, "tag", "-a", "-m", "v1.0", "v1.0")
    git(work, "push", "-q", "--tags", str(bare), "master")
    git(bare, "update-server-info")

def advance(name):
    with open(ROOT / "work" / name / "file", "a") as tracked:
        tracked.write("more\n")
    push_path(name, "file")


def add_srcinfo(name, line):
    path = ROOT / "work" / name / ".SRCINFO"
    path.write_text(path.read_text().replace("\n\npkgname", f"\n\t{line}\n\npkgname"))
    push_path(name, ".SRCINFO")

def set_field(name, field, value):
    """Changes what the RPC says about a published package."""
    catalog = json.loads(CATALOG.read_text())
    catalog[name][field] = json.loads(value)
    CATALOG.write_text(json.dumps(catalog))


def rpc_entry(number, name, version, depends):
    return {
        "ID": number, "Name": name, "PackageBaseID": number, "PackageBase": name,
        "Version": f"{version}-1", "Description": "fixture", "URL": None,
        "NumVotes": 1, "Popularity": 1.0, "OutOfDate": None,
        "Maintainer": "fixture", "Submitter": "fixture", "CoMaintainers": [],
        "FirstSubmitted": 1000000000, "LastModified": 1000000000,
        "URLPath": f"/{name}.tar.gz", "Depends": depends, "License": ["MIT"],
    }


def publish(name, version, depends):
    WWW.mkdir(parents=True, exist_ok=True)
    commit_recipe(name, version, depends)
    enter(name, version, depends)


def enter(name, version, depends=()):
    """What the RPC says from now on."""
    catalog = json.loads(CATALOG.read_text()) if CATALOG.exists() else {}
    number = catalog.get(name, {}).get("ID", len(catalog) + 1)
    catalog[name] = rpc_entry(number, name, version, list(depends))
    CATALOG.write_text(json.dumps(catalog))


def unpublish(name):
    catalog = json.loads(CATALOG.read_text())
    del catalog[name]
    CATALOG.write_text(json.dumps(catalog))


def rpc_reply(query):
    params = urllib.parse.parse_qs(query)
    kind = params.get("type", [""])[0]
    wanted = params.get("arg[]", []) + params.get("arg", [])
    catalog = json.loads(CATALOG.read_text())
    found = [catalog[n] for n in wanted if n in catalog] if "info" in kind else []
    if kind == "search":
        found = [e for n, e in catalog.items() if any(term in n for term in wanted)]
    reply = {"version": 5, "type": kind, "resultcount": len(found), "results": found}
    return json.dumps(reply).encode()


class AurHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        # Tells a scenario who asked, and under which address.
        headers = getattr(self, "headers", None) or {}
        caller = f'{headers.get("User-Agent")} {headers.get("Host")}'
        super().log_message(f"{format} %s", *args, caller)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        # Lets the RPC fail for sos-aur alone, while paru still resolves.
        if (ROOT / "down").exists() and self.headers["User-Agent"] == "sos-aur":
            return self.send_error(503)
        if url.path.startswith("/rpc"):
            return self.send_json(rpc_reply(url.query))
        return super().do_GET()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.send_json(rpc_reply(self.rfile.read(length).decode()))

    def translate_path(self, path):
        # paru may clone NAME or NAME.git; repos/ and dl/ are the mock forge and
        # the downloads.
        parts = urllib.parse.urlsplit(path).path.lstrip("/").split("/", 1)
        if len(parts) == 2 and parts[0] not in ("repos", "dl") and not parts[0].endswith(".git"):
            path = f"/{parts[0]}.git/{parts[1]}"
        return super().translate_path(path)

    def send_json(self, body):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(address="127.0.0.1"):
    handler = functools.partial(AurHandler, directory=str(WWW))
    http.server.ThreadingHTTPServer((address, PORT), handler).serve_forever()


if __name__ == "__main__":
    command, *args = sys.argv[1:]
    if command == "publish":
        publish(args[0], args[1], args[2:])
    elif command == "append":
        append(*args)
    elif command == "add-download":
        add_download(*args)
    elif command == "add-source":
        add_source(*args)
    elif command == "scriptlet":
        scriptlet(*args)
    elif command == "edit":
        edit(*args)
    elif command == "bump":
        bump(*args)
    elif command == "add-file":
        add_file(*args)
    elif command == "remove-file":
        remove_file(*args)
    elif command == "upstream":
        upstream(*args)
    elif command == "advance":
        advance(*args)
    elif command == "srcinfo":
        add_srcinfo(*args)
    elif command == "add-link":
        add_link(*args)
    elif command == "split":
        split(*args)
    elif command == "set":
        set_field(*args)
    elif command == "rename-base":
        rename_base(*args)
    elif command == "prebuilt":
        prebuilt(*args)
    elif command == "unpublish":
        unpublish(*args)
    elif command == "release":
        release(*args)
    else:
        serve(*args)
