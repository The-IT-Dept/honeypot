# What this program has of the GPUs, for every library in it that uses them: the others and nvidia-smi are told.
import os as _os
import time as _time
from collections import namedtuple as _named

import _num

Card = _named('Card', '''name uuid serial bus total used major minor units temperature draw limit load clock
    kept number busy hot max_clock mem_clock pcie device sub vbios fp64 fp32 fp16 rate host links users''')
MiB = 1 << 20
CONTEXT = 516 * MiB  # what CUDA takes for a program before it asks for anything

_has = {}   # card: {library: bytes}
_until = {}  # card: when it has done what it was given
_told = {}
_seen = -1, ()  # when room last looked, and at what
_by = _os.getpid()


_facts = None
_order = {}


def every():
    return [Card(*c) for c in _num._cards()]


def facts():
    """The cards as they were when somebody first asked: for what does not change."""
    global _facts
    if _facts is None:
        _facts = every()
    return _facts


def order():
    """The cards that CUDA shows this program, by the numbers that it has for them."""
    seen = _os.environ.get('CUDA_VISIBLE_DEVICES')
    if seen not in _order:
        _order.clear()
        _order[seen] = _shown(facts(), seen)
    return _order[seen]


def _shown(l, seen):
    if seen is None:
        return list(range(len(l)))
    out = []
    for x in seen.split(','):
        x = x.strip()
        i = next((i for i, c in enumerate(l) if x == str(i) or len(x) > 4 and c[1].startswith(x)), None)
        if i is None or i in out:
            break
        out.append(i)
    return out


def cards(now=False):
    l = every() if now else facts()
    return [l[i] for i in order()]


def _mine():
    global _by
    if _by != _os.getpid():  # a child has nothing of what its parent has there
        _by = _os.getpid()
        for d in _has, _until, _told:
            d.clear()


def tell():
    global _seen
    _seen = -1, ()
    now = _time.monotonic()
    l = [(i, CONTEXT + sum(h.values()), 100 if _until.get(i, 0) > now else 0, max(0, _until.get(i, 0) - now)) for i, h in _has.items()]
    _told.update({i: (n, load, now) for i, n, load, _ in l})
    _num._hold(l)


def hold(i, who, n):
    """Says that library who has n bytes on card i; None for nothing, not even a context."""
    _mine()
    h = _has.setdefault(i, {})
    if n is None:
        h.pop(who, None)
        if not h:
            del _has[i]
            _until.pop(i, None)
    elif h.get(who) == n:
        return
    else:
        h[who] = n
    tell()


def held(i):
    _mine()
    return CONTEXT + sum(_has[i].values()) if i in _has else 0


def room(i):
    """What is free on card i, and all of it, in bytes, as CUDA counts."""
    global _seen
    now = _time.monotonic()
    if now - _seen[0] > 0.02:
        _seen = now, _num._cards()
    c = _seen[1][i]
    return max(0, c[4] - c[14] - c[5]), c[4] - c[14]


def work(i, seconds, most=2.0):
    """Gives card i work for a while. A program waits when it has given it too much."""
    _mine()
    now = _time.monotonic()
    end = _until[i] = max(now, _until.get(i, 0)) + seconds
    if i in _has:
        _, load, at = _told.get(i, (0, 0, 0))
        if end - now > 0.05 and (load == 0 or now - at > 0.2):
            tell()
    if end - now > most:
        _time.sleep(end - now - most)


def wait(i):
    _mine()
    left = _until.get(i, 0) - _time.monotonic()
    if left > 0:
        _time.sleep(left)
