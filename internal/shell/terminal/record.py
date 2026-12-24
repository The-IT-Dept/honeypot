#!/usr/bin/env python3
"""Records what a real bash shows on a terminal while the keys of sessions.txt are typed, as testdata for the shell.

It needs the image that test/conformance/record.sh builds; the test does not. Usage: internal/shell/terminal/record.py
Each line of sessions.txt is one piece of typing, a string as JSON has it but with plain quotes. A line that starts with
"@2 " is given two seconds.
"""
import concurrent.futures
import fcntl
import json
import os
import pty
import select
import struct
import subprocess
import sys
import time
import termios

here = os.path.dirname(os.path.abspath(__file__))


def read(fd, first, quiet):
    out, wait = b"", first
    while select.select([fd], [], [], wait)[0]:
        try:
            piece = os.read(fd, 65536)
        except OSError:
            break
        if not piece:
            break
        out, wait = out + piece, quiet
    return out.decode("latin-1")


def record(session):
    name, keys = session
    fd, inner = pty.openpty()
    box = "honeypot-terminal-%d-%s" % (os.getpid(), name)
    client = subprocess.Popen(["docker", "run", "--rm", "-it", "--init", "--name", box, "--network", "none", "--hostname", "ref",
                               "-e", "TERM=xterm-256color", "-e", "LANG=C.UTF-8", "-w", "/root", "honeypot-reference", "bash", "-c", "exec -a -bash bash"],
                              stdin=inner, stdout=inner, stderr=inner, start_new_session=True)
    os.close(inner)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    read(fd, 10, 1)
    steps = []
    for line in keys:
        wait = 1.0
        if line.startswith("@"):
            at, line = line[1:].split(" ", 1)
            wait = float(at)
        typed = json.loads('"' + line.replace('"', '\\"') + '"', strict=False)
        try:
            os.write(fd, typed.encode())
        except OSError:
            break
        shown, end = "", time.monotonic() + (wait if wait > 1 else 0)
        while shown == "" or time.monotonic() < end:
            shown += read(fd, wait, 0.5)
            if time.monotonic() >= end:
                break
        steps.append({"Keys": typed, "Wait": wait, "Shown": shown})
    subprocess.run(["docker", "kill", box], capture_output=True, check=False)
    client.wait()
    os.close(fd)
    return {"Name": name, "Steps": steps}


def main():
    source = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "sessions.txt")
    target = sys.argv[2] if len(sys.argv) > 2 else os.path.join(here, "golden.json")
    sessions = []
    for block in open(source, encoding="utf-8").read().split("=== ")[1:]:
        lines = block.rstrip("\n").split("\n")
        sessions.append((lines[0], [l for l in lines[1:] if l and not l.startswith("# ")]))
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        out = list(pool.map(record, sessions))
    with open(target, "w", encoding="ascii") as f:
        json.dump(out, f, indent=1)
        f.write("\n")


main()
