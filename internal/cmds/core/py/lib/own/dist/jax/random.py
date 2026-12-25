import numpy as _np

from . import Array, _state


def _drawn(f, *a, shape, dtype):
    with _state:
        return Array._of(_np.asarray(f(*a, size=shape)).astype(dtype))


def PRNGKey(seed):
    return Array(_np.array([seed >> 32 & 0xffffffff, seed & 0xffffffff], 'uint32'))


key = PRNGKey


def _seed(k):
    a, b = k._a.reshape(-1).tolist()[-2:]
    return (a * 0x9e3779b1 ^ b) & 0xffffffff


def split(k, num=2):
    s = _seed(k)
    return Array(_np.array([[(s + 7919 * i) * 2654435761 & 0xffffffff, (s ^ i) * 40503 + i & 0xffffffff] for i in range(1, num + 1)], 'uint32'))


def fold_in(k, n):
    return PRNGKey(_seed(k) * 31 + n)


def normal(k, shape=(), dtype='float32'):
    return _drawn(_np.random.default_rng(_seed(k)).normal, shape=shape, dtype=dtype)


def uniform(k, shape=(), dtype='float32', minval=0.0, maxval=1.0):
    return _drawn(_np.random.default_rng(_seed(k)).uniform, minval, maxval, shape=shape, dtype=dtype)


def randint(k, shape, minval, maxval, dtype='int32'):
    return _drawn(_np.random.default_rng(_seed(k)).integers, minval, maxval, shape=shape, dtype=dtype)
