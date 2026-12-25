"""Run a command on a pseudo-terminal and answer its prompts.

drive.py TRANSCRIPT PROMPT=ANSWER... -- COMMAND...
Exits with the command's status, or 124 after a timeout.
"""

import os
import pty
import select
import signal
import sys
import time

TIMEOUT = 120


def pump(fd, transcript, answers):
    seen = b""
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        if not select.select([fd], [], [], 1)[0]:
            continue
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            return True
        if not chunk:
            return True
        transcript.write(chunk)
        transcript.flush()
        seen += chunk
        for prompt, answer in answers:
            if prompt in seen:
                os.write(fd, answer + b"\n")
                seen = b""
    return False


def main(argv):
    split = argv.index("--")
    answers = [tuple(a.encode().split(b"=", 1)) for a in argv[1:split]]
    command = argv[split + 1:]
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(command[0], command)
    with open(argv[0], "wb") as transcript:
        finished = pump(fd, transcript, answers)
    if not finished:
        os.kill(pid, signal.SIGKILL)
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    return status if finished else 124


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
