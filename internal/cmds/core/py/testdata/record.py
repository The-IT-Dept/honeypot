"""Records what a real Python prints for whole scripts, for TestScriptsAgree:

    python3 -I record.py <image> <directory of .py files> > scripts.txt

The image has Python 3.12 of Ubuntu 24.04. Each script runs twice, without a network; a line that differs then, such as
one with the number of a port, counts as "…", which matches anything.
"""
import pathlib
import subprocess
import sys

RUN = 'mkdir /w; cd /w; for f in /d/*.py; do cp $f .; n=${f##*/}; echo "=== $n"; timeout 60 python3 $n </dev/null 2>&1; echo "=> $?"; done'


def run():
    cmd = ["docker", "run", "--rm", "--network", "none", "-e", "LANG=C.UTF-8", "-v", f"{sys.argv[2]}:/d:ro", sys.argv[1], "bash", "-c", RUN]
    out = subprocess.run(cmd, stdout=subprocess.PIPE, check=True).stdout.decode()
    return dict(part.split("\n", 1) for part in out.split("=== ")[1:])


one, two = run(), run()
for name in one:
    a, b = one[name].split("\n"), two[name].split("\n")
    if len(a) != len(b):
        print(f"left out: {name} prints more or less each time", file=sys.stderr)
        continue
    src = (pathlib.Path(sys.argv[2]) / name).read_text()
    print(f"=== {name}\n{src.rstrip()}\n--- prints\n" + "\n".join(x if x == y else "…" for x, y in zip(a, b)), end="")
