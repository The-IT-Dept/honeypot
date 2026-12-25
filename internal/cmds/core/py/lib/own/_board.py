# Arrays that live on a GPU, for the libraries that are numpy with another name: the numbers are numpy's, and the card
# is told what it holds and what it has to do.
import weakref as _weakref

import _gpu
import _num
import numpy as _np

_FLOPS = {'float64': 'fp64', 'float16': 'fp16', 'bfloat16': 'fp16'}


class _Memory:
    pass


class Board:
    """What one library has on the cards."""

    def __init__(self, who, full=None):
        self.who, self.at, self.full, self.pool, self.live, self.sum = who, 0, full, {}, {}, {}

    def card(self, i=None):
        return _gpu.order()[self.at if i is None else i]

    def used(self, i):
        import gc
        gc.collect()
        l = self.live[i] = [x for x in self.live.get(i, ()) if x[0]() is not None]
        n = self.sum[i] = sum(x[1] for x in l)
        return n

    def took(self, a, n, i):
        n = -(-n // 512) * 512
        l = self.live.setdefault(i, [])
        if self.sum.get(i, 0) + n > self.pool.get(i, 0) or len(l) > 4000:
            now = self.used(i)
            l = self.live[i]
            if now + n > self.pool.get(i, 0):
                free, all_ = _gpu.room(self.card(i))
                more = now + n - self.pool.get(i, 0)
                if more > free:
                    if self.full is None:
                        raise MemoryError('Out of memory allocating %d bytes (allocated so far: %d bytes).' % (n, now))
                    raise self.full(n, now, all_)
                self.pool[i] = now + n
                _gpu.hold(self.card(i), self.who, self.pool[i])
        a._memory = m = _Memory()
        l.append((_weakref.ref(m), n))
        self.sum[i] = self.sum.get(i, 0) + n

    def let(self):
        for i in list(self.pool):
            self.pool[i] = self.used(i)
            _gpu.hold(self.card(i), self.who, self.pool[i])

    def __enter__(self):
        return self

    def __exit__(self, kind, e, tb):
        """What numpy has no memory for, the card has none for either."""
        if isinstance(e, MemoryError) and hasattr(e, '_bytes') and self.full is not None:
            i = max(0, self.at)
            raise self.full(e._bytes, self.used(i), _gpu.room(self.card(i))[1]) from None

    def work(self, i, n, kind=None):
        """Has card i read n bytes, or do n sums with numbers of a kind."""
        c = self.card(i)
        f = _gpu.facts()[c]
        _gpu.work(c, 2e-6 + n / (f.rate if kind is None else getattr(f, _FLOPS.get(kind, 'fp32')) * 0.9))


class Array:
    """A numpy array that is said to be on a card. A library makes its own class of it, with _board and _wide."""
    _board, _wide = None, True
    __array_priority__ = 1000

    def __new__(cls, a, device=None):
        t = object.__new__(cls)
        i = cls._board.at if device is None else device
        t._a, t._i = _np.asarray(a), i
        if i >= 0:
            cls._board.took(t, t._a.nbytes, i)
        return t

    @classmethod
    def _of(cls, r, i=None):
        if isinstance(r, tuple):
            return tuple(cls._of(x, i) for x in r)
        if isinstance(r, list):
            return [cls._of(x, i) for x in r]
        if isinstance(r, (_np.ndarray, _np.generic)):
            if i is None or i >= 0:
                cls._board.work(cls._board.at if i is None else i, getattr(r, 'nbytes', 8) * 2)
            return cls(r, i)
        return r

    @classmethod
    def _bare(cls, x):
        if isinstance(x, Array):
            return x._a
        if isinstance(x, (tuple, list)):
            return type(x)(cls._bare(v) for v in x)
        return cls._other(x)

    _other = staticmethod(lambda x: x)
    shape = property(lambda self: self._a.shape)
    dtype = property(lambda self: self._a.dtype)
    ndim = property(lambda self: self._a.ndim)
    size = property(lambda self: self._a.size)
    nbytes = property(lambda self: self._a.nbytes)
    itemsize = property(lambda self: self._a.itemsize)
    T = property(lambda self: type(self)._of(self._a.T, self._i))

    def __len__(self):
        return len(self._a)

    def __float__(self):
        _gpu.wait(self._board.card(max(0, self._i)))
        return float(self._a)

    def __int__(self):
        return int(float(self))

    __index__ = __int__

    def __bool__(self):
        _gpu.wait(self._board.card(max(0, self._i)))
        return bool(self._a)

    def __iter__(self):
        return (self[i] for i in range(len(self._a)))

    def __format__(self, spec):
        return format(self._a.item() if self._a.ndim == 0 else self._a, spec)

    def __getitem__(self, k):
        return type(self)._of(self._a[self._bare(k)], self._i)

    def __hash__(self):
        return id(self)

    def __matmul__(self, other):
        return type(self)._mul(_np.matmul, self, other)

    def dot(self, other):
        return type(self)._mul(_np.dot, self, other)

    def item(self, *a):
        _gpu.wait(self._board.card(max(0, self._i)))
        return self._a.item(*a)

    def tolist(self):
        return self._a.tolist()

    def __getattr__(self, name):
        if name.startswith('_') or not callable(getattr(_np.ndarray, name, None)):
            raise AttributeError("'%s' object has no attribute '%s'" % (type(self).__name__, name))
        f = getattr(self._a, name)
        return lambda *a, **kw: type(self)._of(f(*self._bare(a), **{k: self._bare(v) for k, v in kw.items()}), self._i)

    @classmethod
    def _mul(cls, f, a, b):
        x, y = cls._bare(a), cls._bare(b)
        r = f(x, y)
        i = a._i if isinstance(a, Array) else b._i
        if i >= 0 and x.ndim and y.ndim:
            cls._board.work(i, 2 * x.size * (y.shape[-1] if y.ndim > 1 else 1), r.dtype.name)
        return cls(r, i)


def _op(name, back):
    import operator
    f = getattr(operator, name)

    def do(self, other):
        o = self._bare(other)
        if o is NotImplemented:
            return o
        return type(self)._of(f(o, self._a) if back else f(self._a, o), self._i)
    return do


for _n in ('add', 'sub', 'mul', 'truediv', 'floordiv', 'mod', 'pow', 'lt', 'le', 'gt', 'ge', 'eq', 'ne', 'and_', 'or_', 'xor'):
    _m = _n.rstrip('_')
    setattr(Array, '__%s__' % _m, _op(_n, False))
    if _n not in ('lt', 'le', 'gt', 'ge', 'eq', 'ne'):
        setattr(Array, '__r%s__' % _m, _op(_n, True))
for _n in ('neg', 'abs', 'invert'):
    setattr(Array, '__%s__' % _n, (lambda n: lambda self: type(self)._of(getattr(self._a, '__%s__' % n)(), self._i))(_n))


def lent(cls, f, narrow=False):
    """A function of numpy that takes and gives arrays of cls."""
    if f in (_np.matmul, _np.dot):
        return lambda a, b, **kw: cls._mul(f, a if isinstance(a, Array) else cls(a), b)

    def do(*a, **kw):
        i = next((x._i for x in a if isinstance(x, Array)), None)
        with cls._board:
            r = f(*cls._bare(a), **{k: cls._bare(v) for k, v in kw.items()})
        if narrow and getattr(r, 'dtype', None) is not None and 'dtype' not in kw and r.dtype.name in ('float64', 'int64'):
            r = r.astype({'float64': 'float32', 'int64': 'int32'}[r.dtype.name])
        return cls._of(r if isinstance(r, (tuple, list)) or not isinstance(r, (float, int)) or isinstance(r, bool) else _np.asarray(r), i)
    do.__name__ = getattr(f, '__name__', '')
    return do


def rest(module, cls, narrow=False):
    """The __getattr__ of a module that has numpy's functions under its own name."""
    def get(name):
        if name.startswith('_') or not hasattr(_np, name):
            if not name.startswith('_'):
                _num._unknown(module + '.' + name)
            raise AttributeError("module '%s' has no attribute '%s'" % (module, name))
        f = getattr(_np, name)
        return f if isinstance(f, type) or not callable(f) else lent(cls, f, narrow)
    return get
