"""Reads what torch.save wrote: an archive with a pickle, and the numbers of each tensor in a file beside it."""
import _num
import math
import pickle
import time
import zipfile

from ._base import Size, Tensor, _new, _place, _types

_storages = {"FloatStorage": "float32", "DoubleStorage": "float64", "HalfStorage": "float16", "BFloat16Storage": "bfloat16", "LongStorage": "int64", "IntStorage": "int32",
             "ShortStorage": "int16", "CharStorage": "int8", "ByteStorage": "uint8", "BoolStorage": "bool"}
_most = 16 << 20
_disk = 4e9  # bytes in a second


class _Unread(Tensor):
    """A tensor that is read once somebody looks at its numbers."""

    @property
    def _g(self):
        n = math.prod(self._shape) * self.dtype.itemsize
        if n > _most:
            raise RuntimeError(f"[enforce fail at alloc_cpu.cpp:124] err == 0. DefaultCPUAllocator: can't allocate memory: you tried to allocate {n} bytes. Error code 12 (Cannot allocate memory)")
        g = _numbers(self._read(n), self.dtype._name, self._shape)
        self.__class__ = Tensor
        self.__dict__["_g"] = g
        return g

    @_g.setter
    def _g(self, g):
        self.__class__ = Tensor
        self.__dict__["_g"] = g

    shape = property(lambda self: Size(self._shape))
    ndim = property(lambda self: len(self._shape))

    def dim(self):
        return len(self._shape)

    def numel(self):
        return math.prod(self._shape)

    nelement = numel

    def __len__(self):
        if not self._shape:
            raise TypeError("len() of a 0-d tensor")
        return self._shape[0]


_Unread.__module__ = "torch"
_Unread.__name__ = _Unread.__qualname__ = "Tensor"


def _numbers(b, name, shape):
    if name == "bfloat16":  # the upper half of a float32
        wide = bytearray(2 * len(b))
        wide[2::4], wide[3::4] = b[::2], b[1::2]
        return _num.cast(_num.reshape(_num.parse(bytes(wide), "float32"), shape), "float16")
    return _num.reshape(_num.parse(b, name), shape)


def _lazy(read, name, shape, dev):
    """read gives the first n bytes of the tensor."""
    t = object.__new__(_Unread)
    d = t.__dict__
    d["_shape"], d["_read"] = tuple(shape), read
    t.dtype, t.device, t.grad_fn, t.grad = _types[name], dev, None, None
    t._leaf, t._wants = True, False
    if dev.type == "cuda":
        from . import cuda
        cuda._took(t)
    return t


class _Storage:
    def __init__(self, name):
        self.name = name


def _tensor(storage, offset, size, stride, requires_grad=False, hooks=None, metadata=None):
    (z, member), name, dev = storage
    step = _types[name].itemsize

    def read(n):
        want = 1
        for k, s in zip(reversed(size), reversed(stride)):
            if k != 1 and s != want:
                _num._unknown("torch.load of a tensor that is not contiguous")
                raise RuntimeError("PytorchStreamReader failed reading file " + member)
            want *= k
        with zipfile.ZipFile(z) as f, f.open(member) as g:
            g.seek(offset * step)
            b = b""
            while len(b) < n:
                more = g.read(n - len(b))
                if not more:
                    raise RuntimeError(f"PytorchStreamReader failed reading file {member}: file read failed")
                b += more
            return b
    t = _lazy(read, name, size, dev)
    t._wants = requires_grad
    return t


def _parameter(data, requires_grad, hooks):
    from .nn import Parameter
    return Parameter(data, requires_grad)


class _Reader(pickle._Unpickler):
    def __init__(self, f, path, root, place, only):
        super().__init__(f, encoding="utf-8")
        self._path, self._root, self._to, self._only = path, root, place, only

    def find_class(self, module, name):
        if module == "torch" and name in _storages:
            return _Storage(_storages[name])
        if module == "torch._utils" and name == "_rebuild_tensor_v2":
            return _tensor
        if module == "torch._utils" and name == "_rebuild_parameter":
            return _parameter
        if module == "torch" and (name in _types or name in ("Size", "device")):
            return _types.get(name) or {"Size": Size, "device": _place}[name]
        if (module, name) in (("collections", "OrderedDict"), ("collections", "Counter")):
            return super().find_class(module, name)
        if self._only:
            raise pickle.UnpicklingError(f"Unsupported global: GLOBAL {module}.{name} was not an allowed global by default. "
                                         f"Please use `torch.serialization.add_safe_globals([{module}.{name}])` or the `torch.serialization.safe_globals([{module}.{name}])` context manager to allowlist this global if you trust this class/function.")
        return super().find_class(module, name)

    def persistent_load(self, x):
        _, kind, key, where, _ = x
        return (self._path, f"{self._root}/data/{key}"), kind.name, self._to(where)


def _placer(to):
    def f(where):
        if callable(to):
            return _place(where)
        if isinstance(to, dict):
            return _place(to.get(where, where))
        return _place(where if to is None else to)
    return f


def load(f, map_location=None, pickle_module=None, *, weights_only=None, mmap=None, **kw):
    if isinstance(f, (str, bytes)) or hasattr(f, "__fspath__"):
        with open(f, "rb") as g:
            return _load(g, f, map_location, weights_only is not False, not mmap)
    return _load(f, f, map_location, weights_only is not False)


def _load(g, path, to, only, whole=False):
    head = g.read(4)
    g.seek(0)
    if head != b"PK\x03\x04":
        if not head:
            raise EOFError("Ran out of input")
        return pickle.load(g)
    try:
        z = zipfile.ZipFile(g)
    except zipfile.BadZipFile:
        raise RuntimeError("PytorchStreamReader failed reading zip archive: failed finding central directory") from None
    root = next((n[:-9] for n in z.namelist() if n.endswith("/data.pkl")), None)
    if root is None:
        raise RuntimeError("PytorchStreamReader failed locating file data.pkl: file not found")
    n = sum(i.file_size for i in z.infolist())
    if whole and n > 64 << 20:  # nobody has waited for the numbers yet
        time.sleep(min(n / _disk, 300))
    with z.open(root + "/data.pkl") as p:
        try:
            return _Reader(p, path, root, _placer(to), only).load()
        except pickle.UnpicklingError as e:
            if not only:
                raise
            raise pickle.UnpicklingError(
                "Weights only load failed. This file can still be loaded, to do so you have two options, \033[1mdo those steps only if you trust the source of the checkpoint\033[0m. \n"
                "\t(1) In PyTorch 2.6, we changed the default value of the `weights_only` argument in `torch.load` from `False` to `True`. Re-running `torch.load` with `weights_only` set to `False` will likely succeed, but it can result in arbitrary code execution. Do it only if you got the file from a trusted source.\n"
                "\t(2) Alternatively, to load with `weights_only=True` please check the recommended steps in the following error message.\n"
                f"\tWeightsUnpickler error: {e}\n\nCheck the documentation of torch.load to learn more about types accepted by default with weights_only https://pytorch.org/docs/stable/generated/torch.load.html.") from None
