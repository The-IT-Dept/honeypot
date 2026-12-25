r"""
The torch package contains data structures for multi-dimensional
tensors and defines mathematical operations over these tensors.
"""
import _num

from . import version
from ._base import *  # noqa: F403
from ._base import AcceleratorError, OutOfMemoryError, Size, Tensor, _gen, _state, _types, device, dtype
from ._base import _new as _new_tensor

__version__ = version.__version__
globals().update(_types)
float, double, half, long, int, short = _types["float32"], _types["float64"], _types["float16"], _types["int64"], _types["int32"], _types["int16"]
inf, nan, pi, e = map(__builtins__["float"], ("inf", "nan", "3.141592653589793", "2.718281828459045"))
strided, contiguous_format, preserve_format = "torch.strided", "torch.contiguous_format", "torch.preserve_format"


def _free(name):
    def f(t, *args, **kw):
        if not isinstance(t, Tensor):
            raise TypeError(f"{name}(): argument 'input' (position 1) must be Tensor, not {type(t).__name__}")
        return getattr(t, name)(*args, **kw)
    f.__name__ = name
    return f


for _n in """abs add all allclose amax amin any argmax argmin argsort bmm ceil chunk clamp clone cos cosh cumsum div dot eq exp flatten floor gather ge gt isfinite isinf isnan
        le log log10 log1p log2 log_softmax lt max mean min mm mul mv ne neg nonzero norm numel permute pow prod reciprocal relu reshape round rsqrt sigmoid sign sin sinh softmax sort split
        sqrt square squeeze std sub sum t tan tanh topk transpose tril triu trunc unique unsqueeze var index_select masked_fill logical_not""".split():
    globals()[_n] = _free(_n)
maximum, minimum = lambda a, b: a.max(b), lambda a, b: a.min(b)


def outer(a, b):
    return a.unsqueeze(1) * b.unsqueeze(0)


def allclose(a, b, rtol=1e-05, atol=1e-08, equal_nan=False):
    return bool(((a - b).abs() <= atol + rtol * b.abs()).all().item())


bool, _bool = _types["bool"], bool


def allclose(a, b, rtol=1e-05, atol=1e-08, equal_nan=False):
    return ((a - b).abs() <= atol + rtol * b.abs()).all().item()


def equal(a, b):
    return a.shape == b.shape and (a == b).all().item()


def is_tensor(x):
    return isinstance(x, Tensor)


def is_floating_point(t):
    return t.dtype.is_floating_point


def as_tensor(x, dtype=None, device=None):
    return x.to(device or x.device, dtype=dtype) if isinstance(x, Tensor) else tensor(x, dtype, device)


def from_numpy(a):
    return _new_tensor(a._g, _types[a._g.kind], device("cpu"))


asarray = as_tensor


class Generator:
    def __init__(self, device="cpu"):
        self.device = globals()["device"](device)
        self.manual_seed(67280421310721)

    def manual_seed(self, seed):
        self._gen, self._seed = _num.twister(seed), seed
        return self

    def initial_seed(self):
        return self._seed


default_generator = Generator()
default_generator._gen = _gen[0]


def manual_seed(seed):
    _gen[0] = default_generator._gen = _num.twister(seed & 0xFFFFFFFFFFFFFFFF)
    default_generator._seed = seed
    return default_generator


def seed():
    import random
    return manual_seed(random.getrandbits(63)).initial_seed()


def initial_seed():
    return default_generator._seed


def set_default_dtype(d):
    _state["float"] = d


def get_default_dtype():
    return _state["float"]


def set_default_device(d):
    _state["device"] = d if d is None else device(d)


def set_float32_matmul_precision(p):
    if p not in ("highest", "high", "medium"):
        raise ValueError(f"invalid precision: {p}")
    _state["tf32"], _state["precision"] = p != "highest", p


def get_float32_matmul_precision():
    return _state.get("precision", "highest")


class _Grad:
    on = False

    def __new__(cls, f=None):
        self = object.__new__(cls)
        return self(f) if callable(f) else self

    def __enter__(self):
        self._was, _state["grad"] = _state["grad"], self.on

    def __exit__(self, *args):
        _state["grad"] = self._was

    def __call__(self, f):
        import functools

        @functools.wraps(f)
        def g(*args, **kw):
            with type(self)():
                return f(*args, **kw)
        return g


class no_grad(_Grad):
    pass


class inference_mode(_Grad):
    pass


class enable_grad(_Grad):
    on = True


def is_grad_enabled():
    return _state["grad"]


def set_grad_enabled(on):
    _state["grad"] = on


class autocast(_Grad):
    on = True

    def __new__(cls, device_type="cuda", dtype=None, enabled=True, **kw):
        return object.__new__(cls)

    def __call__(self, f):
        return f


def compile(model=None, **kw):
    return model if model is not None else lambda f: f


def get_num_threads():
    import os
    return max(1, (os.cpu_count() or 2) // 2)


def set_num_threads(n):
    pass


def save(obj, f, **kw):
    import pickle
    if isinstance(f, (str, bytes)) or hasattr(f, "__fspath__"):
        with open(f, "wb") as g:
            pickle.dump(obj, g)
    else:
        pickle.dump(obj, f)


def load(f, map_location=None, weights_only=True, **kw):
    import pickle
    if isinstance(f, (str, bytes)) or hasattr(f, "__fspath__"):
        with open(f, "rb") as g:
            return pickle.load(g)
    return pickle.load(f)


from . import autograd, backends, cuda, linalg, nn, optim  # noqa: E402


def __getattr__(name):
    if name in ("distributed", "multiprocessing", "profiler", "utils", "amp", "__config__"):  # which few programs need, and which take room
        import importlib
        return importlib.import_module("torch." + name)
    if not name.startswith("__"):
        _num._unknown("torch." + name)
    raise AttributeError(f"module 'torch' has no attribute '{name}'")
