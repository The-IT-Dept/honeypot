import numpy as _np

import _board

from . import Array as ndarray


def array(x, dtype=None, **kw):
    return ndarray(_np.array(ndarray._bare(x), dtype))


asarray = array
pi, inf, nan, e, newaxis = _np.pi, _np.inf, _np.nan, _np.e, None
bfloat16 = 'bfloat16'
__getattr__ = _board.rest('jax.numpy', ndarray, True)
