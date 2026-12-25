"""Functions that are made of the others."""
import builtins as _b
import itertools as _it
import math as _math

import _num
import numpy as _np

_a = _np.asarray


def _two(op):
    def f(a, b, out=None, **kw):
        a, b = _np.broadcast_arrays(a, b)
        return _array([op(x, y) for x, y in zip(a.ravel().tolist(), b.ravel().tolist())], a.shape)
    return f


def _one(op):
    return lambda a, out=None, **kw: _array([op(x) for x in _a(a).ravel().tolist()], _a(a).shape)


def _array(l, shape):
    r = _np.array(l).reshape(shape)
    return r if shape else r[()]


gcd, lcm, fmod, copysign = _two(_math.gcd), _two(_math.lcm), _two(_math.fmod), _two(_math.copysign)
cbrt, exp2, arcsinh, arccosh, arctanh = map(_one, (_math.cbrt, _math.exp2, _math.asinh, _math.acosh, _math.atanh))
sinc = _one(lambda x: _math.sin(_math.pi * x) / (_math.pi * x) if x else 1.0)
signbit = _one(lambda x: _math.copysign(1, x) < 0)
asin, acos, atan, atan2, asinh, acosh, atanh, pow, concat = _np.arcsin, _np.arccos, _np.arctan, _np.arctan2, arcsinh, arccosh, arctanh, _np.power, _np.concatenate
bitwise_not = bitwise_invert = _np.invert
fmax, fmin = _np.maximum, _np.minimum
logaddexp = lambda a, b: _np.maximum(a, b) + _np.log1p(_np.exp(-_np.abs(_a(a) - _a(b))))
heaviside = lambda a, h: _np.where(_a(a) > 0, 1.0, _np.where(_a(a) == 0, h, 0.0))
positive = conj = conjugate = real = real_if_close = lambda a, *k, **kw: _a(a)
isreal = lambda a: _np.ones_like(_a(a), dtype=bool)
iscomplexobj = lambda a: False
isposinf, isneginf = lambda a: _a(a) == _np.inf, lambda a: _a(a) == -_np.inf


def divmod(a, b):
    return _np.floor_divide(a, b), _np.remainder(a, b)


def logical_xor(a, b):
    return _a(a).astype(bool) != _a(b).astype(bool)


def modf(a):
    w = _np.trunc(a)
    return a - w, w


def nan_to_num(a, copy=True, nan=0.0, posinf=None, neginf=None):
    a = _a(a)
    big = 1.7976931348623157e+308 if a.dtype != "float32" else 3.4028235e+38
    a = _np.where(_np.isnan(a), nan, a)
    return _np.where(a == _np.inf, big if posinf is None else posinf, _np.where(a == -_np.inf, -big if neginf is None else neginf, a))


def _known(a):
    a = _a(a).ravel()
    return a[~_np.isnan(a)]


def nanstd(a, axis=None, **kw):
    return _known(a).std() if axis is None else _np.array([_known(r).std() for r in _np.moveaxis(_a(a), axis, -1)])


def nanvar(a, **kw):
    return _known(a).var()


def nanmedian(a, **kw):
    return _np.median(_known(a))


def nanpercentile(a, q, **kw):
    return _np.percentile(_known(a), q)


def nanargmax(a, axis=None):
    return _np.argmax(_np.where(_np.isnan(a), -_np.inf, a), axis)


def nanargmin(a, axis=None):
    return _np.argmin(_np.where(_np.isnan(a), _np.inf, a), axis)


def moveaxis(a, source, destination):
    a = _a(a)
    order = [i for i in range(a.ndim) if i != source % a.ndim]
    order.insert(destination % a.ndim, source % a.ndim)
    return a.transpose(order)


def rollaxis(a, axis, start=0):
    return moveaxis(a, axis, start - (axis < start))


def matrix_transpose(a):
    return _np.swapaxes(a, -1, -2)


permute_dims = _np.transpose


def fliplr(a):
    return _a(a)[:, ::-1]


def flipud(a):
    return _a(a)[::-1]


def rot90(a, k=1, axes=(0, 1)):
    for _ in range(k % 4):
        a = flipud(_a(a).T)
    return a


def dstack(arrays):
    return _np.concatenate([_np.atleast_2d(a)[:, :, None] if _a(a).ndim < 3 else a for a in arrays], 2)


def unstack(a, axis=0):
    return tuple(moveaxis(a, axis, 0))


def hsplit(a, n):
    return _np.split(a, n, 1 if _a(a).ndim > 1 else 0)


def vsplit(a, n):
    return _np.split(a, n, 0)


def broadcast_shapes(*shapes):
    n = _b.max(map(len, shapes), default=0)
    out = []
    for dims in zip(*((1,) * (n - len(s)) + tuple(s) for s in shapes)):
        big = {d for d in dims if d != 1}
        if len(big) > 1:
            raise ValueError("shape mismatch: objects cannot be broadcast to a single shape.  Mismatch is between arg 0 with shape " + f"{shapes[0]} and arg 1 with shape {shapes[1]}.")
        out.append(big.pop() if big else 1)
    return tuple(out)


def broadcast_arrays(*arrays, **kw):
    arrays = [_a(a) for a in arrays]
    shape = broadcast_shapes(*(a.shape for a in arrays))
    return tuple(_np.broadcast_to(a, shape) for a in arrays)


def pad(a, width, mode="constant", constant_values=0, **kw):
    a = _a(a)
    if isinstance(width, int):
        width = [(width, width)] * a.ndim
    elif isinstance(width[0], int):
        width = [tuple(width) if len(width) == 2 else tuple(width) * 2] * a.ndim
    if mode == "constant":
        out = _np.full([l + n + r for n, (l, r) in zip(a.shape, width)], constant_values, a.dtype)
        out[tuple(slice(l, l + n) for n, (l, r) in zip(a.shape, width))] = a
        return out
    for axis, (l, r) in enumerate(width):
        n = a.shape[axis]
        at = range(-l, n + r)
        if mode == "edge":
            at = [_b.min(_b.max(i, 0), n - 1) for i in at]
        elif mode == "wrap":
            at = [i % n for i in at]
        elif mode in ("reflect", "symmetric"):
            turn = 2 * (n - 1) if mode == "reflect" else 2 * n
            at = [_b.min(i % turn, turn - i % turn - (mode == "symmetric")) for i in at]
        else:
            raise ValueError(f"mode '{mode}' is not supported")
        a = _np.take(a, _np.array(list(at)), axis)
    return a


def tensordot(a, b, axes=2):
    a, b = _a(a), _a(b)
    if isinstance(axes, int):
        axes = list(range(a.ndim - axes, a.ndim)), list(range(axes))
    x, y = ([i] if isinstance(i, int) else list(i) for i in axes)
    x, y = [i % a.ndim for i in x], [i % b.ndim for i in y]
    if [a.shape[i] for i in x] != [b.shape[i] for i in y]:
        raise ValueError("shape-mismatch for sum")
    p, q = [i for i in range(a.ndim) if i not in x], [i for i in range(b.ndim) if i not in y]
    n = _math.prod(a.shape[i] for i in x)
    r = a.transpose(p + x).reshape(-1, n) @ b.transpose(y + q).reshape(n, -1)
    r = r.reshape([a.shape[i] for i in p] + [b.shape[i] for i in q])
    return r


def inner(a, b):
    return tensordot(a, b, (-1, -1)) if _a(a).ndim and _a(b).ndim else _np.multiply(a, b)


vecdot = lambda a, b, axis=-1: _np.sum(_np.multiply(a, b), axis)


def kron(a, b):
    a, b = _a(a), _a(b)
    if a.ndim == b.ndim == 1:
        return _np.outer(a, b).ravel()
    return _np.concatenate([_np.concatenate([x * b for x in row], 1) for row in _np.atleast_2d(a)], 0)


def convolve(a, v, mode="full"):
    a, v = _a(a), _a(v)
    if len(v) > len(a):
        a, v = v, a
    r = _np.zeros(len(a) + len(v) - 1, dtype=_np.result_type(a, v))
    for i, x in enumerate(v.tolist()):
        r[i:i + len(a)] += _a(a * x, r.dtype)
    cut = {"full": 0, "same": (len(v) - 1) // 2, "valid": len(v) - 1}[mode]
    return r if not cut and mode == "full" else r[cut:cut + len(a)] if mode == "same" else r[cut:len(a)]


def correlate(a, v, mode="valid"):
    return convolve(a, _a(v)[::-1], mode)


def gradient(f, *steps, axis=None, **kw):
    f = _a(f).astype(float)
    if f.ndim > 1 and axis is None:
        return tuple(gradient(f, *steps, axis=i) for i in range(f.ndim))
    f = moveaxis(f, axis or 0, 0)
    h = steps[0] if steps else 1.0
    x = _a(h) if not isinstance(h, (int, float)) else _np.arange(len(f)) * float(h)
    g = _np.empty(f.shape)
    g[0], g[-1] = (f[1] - f[0]) / (x[1] - x[0]), (f[-1] - f[-2]) / (x[-1] - x[-2])
    l, r = _np.diff(x)[:-1], _np.diff(x)[1:]
    if f.ndim > 1:
        l, r = l.reshape((-1,) + (1,) * (f.ndim - 1)), r.reshape((-1,) + (1,) * (f.ndim - 1))
    g[1:-1] = (l * l * f[2:] + (r * r - l * l) * f[1:-1] - r * r * f[:-2]) / (l * r * (l + r))
    return moveaxis(g, 0, axis or 0)


def trapezoid(y, x=None, dx=1.0, axis=-1):
    y = _a(y)
    d = dx if x is None else _np.diff(x)
    return _np.sum((y[..., 1:] + y[..., :-1]) / 2.0 * d, axis)


def ediff1d(a, **kw):
    return _np.diff(_a(a).ravel())


def union1d(a, b):
    return _np.unique(_np.concatenate([_a(a).ravel(), _a(b).ravel()]))


def intersect1d(a, b, **kw):
    a = _np.unique(a)
    return a[_np.isin(a, b)]


def setdiff1d(a, b, assume_unique=False):
    a = _np.unique(a)
    return a[~_np.isin(a, b)]


def setxor1d(a, b, assume_unique=False):
    return _np.sort(_np.concatenate([setdiff1d(a, b), setdiff1d(b, a)]))


def delete(a, at, axis=None):
    a = _a(a)
    if axis is None:
        a, axis = a.ravel(), 0
    n = a.shape[axis]
    gone = set(range(n)[at] if isinstance(at, slice) else [i % n for i in _np.atleast_1d(at).tolist()])
    return _np.take(a, _np.array([i for i in range(n) if i not in gone], dtype=int), axis)


def insert(a, at, values, axis=None):
    a = _a(a)
    if axis is None:
        a, axis = a.ravel(), 0
    a = moveaxis(a, axis, 0)
    new = _np.atleast_1d(values) if a.ndim == 1 else _np.broadcast_to(values, (1,) + a.shape[1:])
    if isinstance(at, int):
        at %= len(a) + 1
        r = _np.concatenate([a[:at], new.astype(a.dtype), a[at:]])
    else:
        r = a
        for k, i in enumerate(sorted(range(len(at)), key=lambda i: at[i])):
            r = insert(r, at[i] + k, new[i if len(new) > 1 else 0])
    return moveaxis(r, 0, axis)


def resize(a, shape):
    shape = (shape,) if isinstance(shape, int) else tuple(shape)
    a, n = _a(a).ravel(), _math.prod(shape)
    return _np.tile(a, -(-n // _b.max(1, a.size)))[:n].reshape(shape)


def unravel_index(at, shape):
    if not isinstance(at, (int, _np.generic)):
        return tuple(_np.array([unravel_index(i, shape)[k] for i in _a(at).tolist()]) for k in range(len(shape)))
    out, at = [], int(at)
    if not 0 <= at < _math.prod(shape):
        raise ValueError(f"index {at} is out of bounds for array with size {_math.prod(shape)}")
    for n in reversed(shape):
        at, r = _b.divmod(at, n)
        out.append(_np.int64(r))
    return tuple(reversed(out))


def ravel_multi_index(at, shape):
    r = 0
    for i, n in zip(at, shape):
        r = r * n + i
    return r


def diagonal(a, offset=0, axis1=0, axis2=1):
    return _np.diag(a, offset)


def diagflat(a, k=0):
    return _np.diag(_a(a).ravel(), k)


def fill_diagonal(a, v, wrap=False):
    for i in range(_b.min(a.shape)):
        a[(i,) * a.ndim] = v


def tri(n, m=None, k=0, dtype=float):
    return _np.tril(_np.ones((n, m or n), dtype), k)


def tril_indices(n, k=0, m=None):
    return _np.nonzero(tri(n, m, k))


def triu_indices(n, k=0, m=None):
    return _np.nonzero(tri(n, m, k - 1) == 0)


def diag_indices(n, ndim=2):
    return (_np.arange(n),) * ndim


def take_along_axis(a, at, axis=-1):
    a, at = moveaxis(a, axis, -1), moveaxis(at, axis, -1)
    out = _np.empty(at.shape, a.dtype)
    for k in _it.product(*map(range, at.shape[:-1])):
        out[k] = a[k][at[k]]
    return moveaxis(out, -1, axis)


def compress(c, a, axis=None):
    return _np.take(_a(a) if axis is not None else _a(a).ravel(), _np.nonzero(c)[0], axis or 0)


def extract(c, a):
    return _a(a)[_a(c).astype(bool)]


def select(conditions, choices, default=0):
    r = _a(default)
    for c, v in zip(reversed(conditions), reversed(choices)):
        r = _np.where(c, v, r)
    return r


def piecewise(x, conditions, functions, *args):
    x = _a(x)
    r = _np.zeros(x.shape, x.dtype)
    if len(functions) > len(conditions):
        r[...] = functions[-1](x) if callable(functions[-1]) else functions[-1]
    for c, f in zip(conditions, functions):
        r[c] = f(x[c]) if callable(f) else f
    return r


def digitize(x, bins, right=False):
    bins = _a(bins)
    if len(bins) > 1 and bins[0] > bins[-1]:
        return len(bins) - _np.searchsorted(bins[::-1], x, "right" if right else "left")
    return _np.searchsorted(bins, x, "left" if right else "right")


def partition(a, k, axis=-1, **kw):
    return _np.sort(a, axis)


def argpartition(a, k, axis=-1, **kw):
    return _np.argsort(a, axis)


def lexsort(keys):
    return _np.array(sorted(range(len(keys[0])), key=lambda i: tuple(k[i] for k in reversed(keys))))


def geomspace(a, b, num=50, **kw):
    return _np.logspace(_math.log10(a), _math.log10(b), num)


def result_type(*xs):
    r = None
    for x in xs:
        x = _np.empty(1, x) if isinstance(x, (_np.dtype, type, str)) else x
        r = x if r is None else _np.empty(1, _np._join(r, x))
    return _a(r).dtype


promote_types = result_type


def can_cast(a, b, casting="safe"):
    return result_type(a, b) == _np.dtype(b)


def issubdtype(a, b):
    a = _np.dtype(a).type
    return issubclass(a, b if isinstance(b, type) and issubclass(b, _np.generic) else _np.dtype(b).type)


def array_equiv(a, b):
    try:
        return bool(_np.all(_a(a) == _a(b)))
    except ValueError:
        return False


def array_str(a, *k, **kw):
    return str(_a(a))


def atleast_3d(a):
    a = _a(a)
    return a.reshape((1, a.size, 1)) if a.ndim < 2 else a[:, :, None] if a.ndim == 2 else a


def shares_memory(a, b):
    return a is b or a.base is b or b.base is a or a.base is not None and a.base is b.base


may_share_memory = shares_memory
iterable = lambda x: hasattr(x, "__iter__")
isfortran = lambda a: False
asfortranarray = require = lambda a, *k, **kw: _a(a)
asarray_chkfinite = _a


def base_repr(n, base=2, padding=0):
    s, x = "", abs(n)
    while x:
        s, x = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"[x % base] + s, x // base
    return "-" * (n < 0) + "0" * padding + (s or "0")


def binary_repr(n, width=None):
    s = bin(n if n >= 0 or not width else n + (1 << width))
    return s.replace("0b", "").zfill(width or 0)


def packbits(a, axis=None, bitorder="big"):
    l = [bool(x) for x in _a(a).ravel().tolist()]
    l += [False] * (-len(l) % 8)
    return _np.array([sum(b << (7 - i if bitorder == "big" else i) for i, b in enumerate(l[k:k + 8])) for k in range(0, len(l), 8)], dtype="uint8")


def unpackbits(a, axis=None, count=None, bitorder="big"):
    return _np.array([x >> (7 - i if bitorder == "big" else i) & 1 for x in _a(a).ravel().tolist() for i in range(8)][:count], dtype="uint8")


def _window(*c):
    def f(n):
        return _np.array([sum((-1) ** i * x * _math.cos(2 * _math.pi * i * k / (n - 1)) for i, x in enumerate(c)) for k in range(n)]) if n > 1 else _np.ones(n)
    return f


hanning, hamming, blackman = _window(.5, .5), _window(.54, .46), _window(.42, .5, .08)


class ndenumerate:
    def __init__(self, a):
        a = _a(a)
        self._it = ((k, a[k]) for k in ndindex(a.shape))

    def __iter__(self):
        return self

    def __next__(self):
        return next(self._it)


def ndindex(*shape):
    return _it.product(*map(range, shape[0] if len(shape) == 1 and not isinstance(shape[0], int) else shape))


def nditer(a, flags=(), op_flags=(), **kw):
    if flags or op_flags:
        _num._unknown("the flags of numpy.nditer")
    a = _a(a)
    return (_np.array(a[k]) for k in ndindex(a.shape))


class _Grid:
    def __init__(self, open):
        self.open = open

    def __getitem__(self, key):
        key = key if isinstance(key, tuple) else (key,)
        l = [_np.linspace(k.start or 0, k.stop, int(abs(k.step))) if isinstance(k.step, complex) else _np.arange(k.start or 0, k.stop, k.step or 1) for k in key]
        if len(l) == 1:
            return l[0]
        return tuple(a.reshape([-1 if i == j else 1 for j in range(len(l))]) for i, a in enumerate(l)) if self.open else _np.stack(_np.meshgrid(*l, indexing="ij"))


mgrid, ogrid = _Grid(False), _Grid(True)


class _Join:
    def __init__(self, columns):
        self.columns = columns

    def __getitem__(self, key):
        l = [_np.arange(k.start or 0, k.stop, k.step or 1) if isinstance(k, slice) else _np.atleast_1d(k) for k in (key if isinstance(key, tuple) else (key,))]
        return _np.column_stack(l) if self.columns else _np.concatenate(l)


r_, c_ = _Join(False), _Join(True)


def fromstring(s, dtype=float, count=-1, sep=""):
    return _np.array([float(x) for x in (s.split(sep) if sep.strip() else s.split())][:count if count >= 0 else None]).astype(dtype)


def fromfile(file, dtype=float, count=-1, sep="", offset=0):
    data = file.read() if hasattr(file, "read") else open(file, "rb").read()
    return _np.frombuffer(data, dtype, count, offset).copy()


def genfromtxt(file, delimiter=None, skip_header=0, **kw):
    return _np.loadtxt(file, delimiter=delimiter, skiprows=skip_header)


def _npz(file, how, args, arrays):
    import io
    import zipfile
    if isinstance(file, str) and not file.endswith(".npz"):
        file += ".npz"
    with zipfile.ZipFile(file, "w", how) as z:
        for name, a in [(f"arr_{i}", a) for i, a in enumerate(args)] + list(arrays.items()):
            b = io.BytesIO()
            _np.save(b, a)
            z.writestr(name + ".npy", b.getvalue())


def savez(file, *args, **arrays):
    _npz(file, 0, args, arrays)


def savez_compressed(file, *args, **arrays):
    _npz(file, 8, args, arrays)


class NpzFile(dict):
    def __init__(self, file):
        import io
        import zipfile
        with zipfile.ZipFile(file) as z:
            super().__init__((n.removesuffix(".npy"), _np.load(io.BytesIO(z.read(n)))) for n in z.namelist())
        self.files, self._name = list(self), file

    def __repr__(self):
        return f"NpzFile {self._name!r} with keys: {', '.join(self.files[:5])}"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def close(self):
        pass
