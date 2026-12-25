# The part of cupy that a test of GPUs uses. The arrays are those of numpy.
import numpy as _np

import _board
import _num

__version__ = _num._version('cupy_cuda13x') or _num._version('cupy_cuda12x') or _num._version('cupy') or '14.3.0'

from . import cuda  # noqa: E402


class ndarray(_board.Array):
    _board = cuda._board_

    @staticmethod
    def _other(x):
        if isinstance(x, _np.ndarray) and x.ndim:
            raise TypeError("Unsupported type <class 'numpy.ndarray'>")
        return x

    device = property(lambda self: cuda.Device(self._i))

    def get(self, *a, **kw):
        cuda._gpu.wait(self._board.card(self._i))
        self._board.work(self._i, 0)
        return self._a.copy()

    def __array__(self, *a, **kw):
        raise TypeError('Implicit conversion to a NumPy array is not allowed. Please use `.get()` to construct a NumPy array explicitly.')

    def __setitem__(self, k, v):
        self._a[self._bare(k)] = self._bare(v)

    def __repr__(self):
        return repr(self.get())

    def __str__(self):
        return str(self.get())


def array(x, dtype=None, **kw):
    return ndarray(_np.array(x._a if isinstance(x, ndarray) else [v._a if isinstance(v, ndarray) else v for v in x] if isinstance(x, list) else x, dtype))


asarray = ascontiguousarray = array
newaxis, pi, inf, nan, e = None, _np.pi, _np.inf, _np.nan, _np.e


def asnumpy(a, **kw):
    return a.get() if isinstance(a, ndarray) else _np.asarray(a)


def get_array_module(*a):
    import cupy
    return cupy if any(isinstance(x, ndarray) for x in a) else _np


class _Part:
    def __init__(self, name, of):
        self.__name__, self._of = name, of

    def __getattr__(self, name):
        if name.startswith('_') or not hasattr(self._of, name):
            raise AttributeError("module '%s' has no attribute '%s'" % (self.__name__, name))
        if name in ('rand', 'randn', 'random', 'random_sample', 'normal', 'uniform', 'standard_normal'):
            f = getattr(self._of, name)

            def draw(*a, dtype=None, **kw):
                with cuda._board_:
                    r = _np.asarray(f(*a, **kw))
                return ndarray._of(r.astype(dtype) if dtype else r)
            return draw
        return _board.lent(ndarray, getattr(self._of, name))


random, linalg = _Part('cupy.random', _np.random), _Part('cupy.linalg', _np.linalg)
_pool = cuda.MemoryPool()


def get_default_memory_pool():
    return _pool


def get_default_pinned_memory_pool():
    return cuda.MemoryPool()


def is_available():
    return cuda.is_available()


def show_config(**kw):
    p = cuda._gpu.cards()
    print('OS                           : Linux\nCuPy Version                 : %s\nNumPy Version                : %s\nCUDA Root                    : /usr/local/cuda\nCUDA Build Version           : %d\nCUDA Driver Version          : %d\nCUDA Runtime Version         : %d (linked to CuPy)' % (__version__, _np.__version__, cuda.runtime.runtimeGetVersion(), cuda.runtime.driverGetVersion(), cuda.runtime.runtimeGetVersion()))
    for i, c in enumerate(p):
        print('Device %d Name                : %s\nDevice %d Compute Capability  : %d%d\nDevice %d PCI Bus ID          : %s' % (i, c.name, i, c.major, c.minor, i, c.bus[4:]))


__getattr__ = _board.rest('cupy', ndarray)
