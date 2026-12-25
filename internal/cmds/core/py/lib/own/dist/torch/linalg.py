from ._base import tensor


def _of(name):
    def f(t, *args, **kw):
        import numpy as _np  # only for those who ask: a program with torch is large enough
        r = getattr(_np.linalg, name)(_np._array(t._g), *(_np._array(a._g) if hasattr(a, "_g") else a for a in args), **kw)
        return tensor(r, dtype=t.dtype, device=t.device) if not isinstance(r, tuple) else tuple(tensor(x, dtype=t.dtype, device=t.device) for x in r)
    f.__name__ = name
    return f


for _n in ("inv", "det", "solve", "eigh", "svd", "norm", "pinv", "matrix_rank"):
    globals()[_n] = _of(_n)
