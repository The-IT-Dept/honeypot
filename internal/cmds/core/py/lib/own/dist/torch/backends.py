import sys as _sys
import types as _types

import _num


def _part(name, **kw):
    m = _types.ModuleType("torch.backends." + name)
    m.__dict__.update(kw)
    _sys.modules[m.__name__] = m
    return m


def _cudnn():
    return int(_num._cuda()[0].split(".")[0]) >= 13 and 91500 or 90501


cudnn = _part("cudnn", enabled=True, benchmark=False, deterministic=False, allow_tf32=True, version=_cudnn, is_available=lambda: bool(_num._cards()))
cuda = _part("cuda", matmul=_types.SimpleNamespace(allow_tf32=False), is_built=lambda: True)
mps = _part("mps", is_available=lambda: False, is_built=lambda: False)
mkl = _part("mkl", is_available=lambda: True)
openmp = _part("openmp", is_available=lambda: True)
