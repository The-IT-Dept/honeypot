import sys
import time

from _num import _unknown, _version

__version__ = _version("tqdm") or "4.68.4"


def _clock(s):
    m, s = divmod(int(s), 60)
    h, m = divmod(m, 60)
    return f"{h:d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


class tqdm:
    def __init__(self, iterable=None, desc=None, total=None, leave=True, file=None, ncols=None, unit="it", unit_scale=False, disable=False, initial=0, mininterval=0.1, **kw):
        if total is None and iterable is not None:
            try:
                total = len(iterable)
            except TypeError:
                pass
        self.iterable, self.desc, self.total, self.leave, self.fp, self.unit, self.disable = iterable, desc or "", total, leave, file or sys.stderr, unit, bool(disable)
        self.n, self.unit_scale, self.mininterval, self._more = initial, unit_scale, mininterval, ""
        self.start_t = self._last = time.time()
        self.refresh()

    def __iter__(self):
        try:
            for x in self.iterable:
                yield x
                self.update()
        finally:
            self.close()

    def __len__(self):
        return self.total or 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def update(self, n=1):
        self.n += n
        if time.time() - self._last >= self.mininterval:
            self.refresh()

    def _size(self, n):
        if not self.unit_scale:
            return str(n) if isinstance(n, int) else f"{n:.2f}"
        for u in ("", "k", "M", "G", "T"):
            if abs(n) < 999.5:
                return f"{n:.3g}{u}"
            n /= 1000
        return f"{n:.3g}P"

    def __str__(self):
        took = time.time() - self.start_t
        rate = self.n / took if took and self.n else None
        speed = "?" + self.unit + "/s" if not rate else f"{1 / rate:5.2f}s/{self.unit}" if rate < 1 else (self._size(rate) if self.unit_scale else f"{rate:5.2f}") + self.unit + "/s"
        head = self.desc + ": " if self.desc and not self.desc.endswith(": ") else self.desc
        if not self.total:
            return f"{head}{self._size(self.n)}{self.unit} [{_clock(took)}, {speed}{self._more}]"
        part = min(1, self.n / self.total)
        left = _clock((self.total - self.n) / rate) if rate else "?"
        tail = f"| {self._size(self.n)}/{self._size(self.total)} [{_clock(took)}<{left}, {speed}{self._more}]"
        head += f"{part * 100:3.0f}%|"
        try:
            wide = __import__("os").get_terminal_size(self.fp.fileno()).columns - len(head) - len(tail)
        except (OSError, AttributeError, ValueError):
            wide = 10
        full, rest = divmod(int(part * max(1, wide) * 8), 8)
        return head + "█" * full + (" ▏▎▍▌▋▊▉"[rest] if full < wide else "") + " " * (wide - full - 1) + tail

    def refresh(self, *args, **kw):
        if not self.disable:
            self._last = time.time()
            self.fp.write("\r" + str(self))
            self.fp.flush()

    display = refresh

    def set_description(self, desc=None, refresh=True):
        self.desc = desc or ""
        self.refresh()

    set_description_str = set_description

    def set_postfix(self, ordered_dict=None, refresh=True, **kw):
        self._more = ", " + ", ".join(f"{k}={v if isinstance(v, str) else format(v, '.3g') if isinstance(v, float) else v}" for k, v in {**(ordered_dict or {}), **kw}.items())
        self.refresh()

    def set_postfix_str(self, s="", refresh=True):
        self._more = ", " + s

    def reset(self, total=None):
        self.n, self.total, self.start_t = 0, total or self.total, time.time()

    def close(self):
        if not self.disable:
            self.refresh()
            self.fp.write("\n" if self.leave else "\r")
            self.disable = True

    @staticmethod
    def write(s, file=None, end="\n", nolock=False):
        print(s, file=file or sys.stdout, end=end)


def trange(*args, **kw):
    return tqdm(range(*args), **kw)


def __getattr__(name):
    if name in ("auto", "notebook", "std"):
        return sys.modules[__name__]
    if not name.startswith("__"):
        _unknown("tqdm." + name)
    raise AttributeError(f"module 'tqdm' has no attribute '{name}'")


for _n in ("auto", "notebook", "std", "asyncio"):
    sys.modules["tqdm." + _n] = sys.modules[__name__]
__path__ = []
