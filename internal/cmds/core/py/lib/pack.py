"""Packs lib.zip out of a copy of /usr/lib/python3.12, one of /usr/lib/python3/dist-packages, and the files in own. See README.

    python3 -I lib/pack.py <python3.12> <packages>
"""
import os
import re
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
# Programs with a window, tests, tables that only pydoc reads, and what is for other machines.
WITHOUT = set("""__pycache__ lib-dynload idlelib tkinter ensurepip lib2to3 test tests turtledemo pydoc_data turtle.py distutils EXTERNALLY-MANAGED __phello__ __hello__.py
    _aix_support.py _osx_support.py _pyio.py sitecustomize.py""".split())
OTHERS = re.compile(r"encodings/(big5|cp932|cp949|cp950|euc_|gb|hz|iso2022|johab|shift_jis|mbcs|oem)|/_ps(osx|windows|aix|bsd|sunos)|^dist/chardet/|(^|/)_sysconfigdata")

# What the module that CPython has in C does otherwise than the one in Python, which is there in case it is missing.
CHANGED = {
    "pickle.py": ("    def readline(self):\n        if self", """    def readline(self):
        data = self._line()
        if data[-1:] != b'\\n':
            raise UnpicklingError('pickle data was truncated')
        return data

    def _line(self):
        if self"""),
    "_pydecimal.py": ("raise error(explanation)", "raise error([condition])"),
    "zoneinfo/_common.py": ("def load_tzdata(key):\n", """def load_tzdata(key):
    import _cell
    import io
    b = _cell.zone(key)
    if b:
        return io.BytesIO(b)
"""),
}

files = {}


def add(root, to):
    for d, dirs, names in os.walk(root):
        dirs[:] = [x for x in dirs if x not in WITHOUT]
        for n in names:
            p = os.path.join(d, n)
            rel = to + os.path.relpath(p, root).replace(os.sep, "/")
            if n not in WITHOUT and not OTHERS.search(rel) and (n.endswith((".py", ".txt", ".pem")) or n == "COPYRIGHT" or to == "dist/" and "-info" in p):
                files[rel] = p


add(sys.argv[1], "")
add(sys.argv[2], "dist/")
add(os.path.join(HERE, "own"), "own/")
for n in os.listdir(sys.argv[1]):
    if n.startswith("_sysconfigdata") and n.endswith("-linux-gnu.py"):
        files["_sysconfigdata__x86_64-linux-gnu.py"] = os.path.join(sys.argv[1], n)
with zipfile.ZipFile(os.path.join(HERE, "lib.zip"), "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for n in sorted(files):
        with open(files[n], "rb") as f:
            b = f.read()
        if n.startswith("_sysconfigdata"):  # the copy may come from an image for ARM
            b = b.replace(b"-mbranch-protection=standard", b"-fcf-protection").replace(b"aarch64", b"x86_64")
        if n in CHANGED:
            old, new = (s.encode() for s in CHANGED[n])
            assert old in b, n
            b = b.replace(old, new)
        z.writestr(zipfile.ZipInfo(n, (1980, 1, 1, 0, 0, 0)), b, zipfile.ZIP_DEFLATED)
