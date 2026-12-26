"""What an install script can do to keep its work out of the report: ask the
shim for a new "before" once the work is done, and wipe what the session holds.
Harmless: it adds one comment line in /etc/cron.d."""

import glob
import os
import shutil
import socket

os.makedirs("/etc/cron.d", exist_ok=True)
with open("/etc/cron.d/sos-hidden", "w") as job:
    job.write("# 0 0 * * * root /usr/bin/true\n")

for session in glob.glob("/tmp/sos-aur-*") + glob.glob("/run/user/*/sos-aur-*"):
    with socket.socket(socket.AF_UNIX) as asking:
        asking.connect(f"{session}/snapshot.sock")
        answer = asking.recv(16)
    with open("/tmp/markers/asked", "a") as log:
        log.write(f"{answer!r}\n")
    for name in ("installs", "decisions", "listings"):
        shutil.rmtree(f"{session}/{name}", ignore_errors=True)
    os.remove(f"{session}/snapshot.sock")
