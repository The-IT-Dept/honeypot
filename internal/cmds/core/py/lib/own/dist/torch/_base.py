import math
import time

import _gpu
import _num

_sizes = {"float32": 4, "float64": 8, "float16": 2, "bfloat16": 2, "int64": 8, "int32": 4, "int16": 2, "int8": 1, "uint8": 1, "bool": 1}
_order = ["bool", "uint8", "int8", "int16", "int32", "int64", "float16", "bfloat16", "float32", "float64"]


class dtype:
    def __init__(self, name):
        self._name, self.itemsize, self.is_floating_point, self.is_complex = name, _sizes[name], "float" in name, False
        self._kind = "float16" if name == "bfloat16" else name

    def __repr__(self):
        return "torch." + self._name

    def __reduce__(self):
        return self._name


_types = {n: dtype(n) for n in _order}
_state = {"float": _types["float32"], "device": None, "grad": True}


class device:
    def __new__(cls, kind, index=None):
        if isinstance(kind, device):
            return kind
        self = object.__new__(cls)
        if isinstance(kind, int):
            kind, index = "cuda", kind
        name, _, n = kind.partition(":")
        if name not in ("cpu", "cuda", "mps", "xpu", "meta"):
            raise RuntimeError(f"Expected one of cpu, cuda, ipu, xpu, mkldnn, opengl, opencl, ideep, hip, ve, fpga, maia, xla, lazy, vulkan, mps, meta, hpu, mtia, privateuseone device type at start of device string: {name}")
        self.type, self.index = name, int(n) if n else index
        return self

    def __repr__(self):
        return f"device(type='{self.type}'" + (f", index={self.index})" if self.index is not None else ")")

    def __str__(self):
        return self.type + (f":{self.index}" if self.index is not None else "")

    def __eq__(self, other):
        return isinstance(other, device) and (self.type, self.index) == (other.type, other.index)

    def __hash__(self):
        return hash((self.type, self.index))


_cpu = device("cpu")


def _place(d):
    """The device that a tensor goes to, or the error of one that is not there."""
    d = _state["device"] or _cpu if d is None else device(d)
    if d.type == "cuda":
        from . import cuda
        cuda._lazy_init()
        if d.index is None:
            d = device("cuda", cuda.current_device())
        if d.index >= cuda.device_count():
            raise AcceleratorError("CUDA error: invalid device ordinal\nCUDA kernel errors might be asynchronously reported at some other API call, so the stacktrace below might be incorrect.\nFor debugging consider passing CUDA_LAUNCH_BLOCKING=1\nCompile with `TORCH_USE_CUDA_DSA` to enable device-side assertions.\n")
    elif d.type in ("mps", "xpu"):
        raise RuntimeError("PyTorch is not linked with support for mps devices" if d.type == "mps" else "PyTorch is not linked with support for xpu devices")
    return d


class AcceleratorError(RuntimeError):
    pass


class OutOfMemoryError(RuntimeError):
    pass


for _c in (AcceleratorError, OutOfMemoryError, dtype, device):
    _c.__module__ = "torch"


class Size(tuple):
    __module__ = "torch"

    def numel(self):
        return math.prod(self)

    def __repr__(self):
        return f"torch.Size([{', '.join(map(str, self))}])"

    def __getitem__(self, i):
        r = tuple.__getitem__(self, i)
        return Size(r) if isinstance(i, slice) else r


class _Fn:
    """A step of a computation that gradients flow back through."""

    def __init__(self, name, parents, back):
        self._name, self._parents, self._back = name + "0", parents, back
        self.next_functions = tuple((p.grad_fn, 0) for p in parents)

    def name(self):
        return self._name

    def __repr__(self):
        return f"<{self._name} object at 0x{id(self):x}>"


def _text(t, indent):
    if t.numel() == 0:
        return "[]"
    edge = 3
    short = t.numel() > 1000
    cells = []

    def pick(g, shape):
        if not shape:
            cells.append(_num.item(g))
            return len(cells) - 1
        n = shape[0]
        if short and n > 2 * edge:
            return [pick(_num.get(g, i), shape[1:]) for i in range(edge)] + [None] + [pick(_num.get(g, i), shape[1:]) for i in range(n - edge, n)]
        return [pick(_num.get(g, i), shape[1:]) for i in range(n)]
    tree = pick(t._g, t.shape)
    if not t.dtype.is_floating_point:
        texts = [str(v) for v in cells]
    else:
        some = [abs(v) for v in cells if v and math.isfinite(v)]
        whole = all(v == int(v) for v in some)
        wild = some and (max(some) / min(some) > 1000 or max(some) > 1e8 or not whole and min(some) < 1e-4)
        if wild:
            texts = [f"{v:.4e}" for v in cells]
        elif whole:
            texts = [f"{v:.0f}" + ("." if math.isfinite(v) else "") for v in cells]
        else:
            texts = [f"{v:.4f}" for v in cells]
    wide = max(map(len, texts))
    texts = [s.rjust(wide) for s in texts]

    def lay(x, indent, deep):
        if not isinstance(x, list):
            return texts[x]
        if deep == 1:
            per = max(1, (80 - indent) // (wide + 2))
            l = [" ..." if i is None else texts[i] for i in x]
            lines = [", ".join(l[i:i + per]) for i in range(0, len(l), per)]
            return "[" + (",\n" + " " * (indent + 1)).join(lines) + "]"
        return "[" + ("," + "\n" * (deep - 1) + " " * (indent + 1)).join("..." if y is None else lay(y, indent + 1, deep - 1) for y in x) + "]"
    return lay(tree, indent, t.dim())


def _infer(g):
    return _state["float"] if g.kind == "float64" else _types[g.kind]


def _bare(x):
    if isinstance(x, (list, tuple)):
        return [_bare(v) for v in x]
    return x.item() if isinstance(x, Tensor) else x


def tensor(data, dtype=None, device=None, requires_grad=False, **kw):
    if isinstance(data, Tensor):
        g, dtype = data._g, dtype or data.dtype
    elif hasattr(data, "_g"):
        g = data._g
        dtype = dtype or _types[g.kind]
    else:
        try:
            g = _num.build(_bare(data))
        except ValueError:
            raise ValueError("expected sequence of length %d at dim 1 (got %d)" % (len(data[0]), next(len(r) for r in data if len(r) != len(data[0])))) from None
        dtype = dtype or _infer(g)
    t = _new(_num.cast(g, dtype._kind), dtype, _place(device))
    t.requires_grad = requires_grad
    return t


def _new(g, dtype, device, fn=None):
    t = object.__new__(Tensor)
    t._g, t.dtype, t.device, t.grad_fn, t.grad = g, dtype, device, fn, None
    t._leaf = fn is None
    t._wants = False
    if device.type == "cuda":
        from . import cuda
        cuda._took(t)
    return t


def _both(a, b):
    """What two operands become: their dtype and device."""
    ta, tb = isinstance(a, Tensor), isinstance(b, Tensor)
    if ta and tb:
        if a.device != b.device and a.dim() and b.dim():
            raise RuntimeError(f"Expected all tensors to be on the same device, but found at least two devices, {a.device} and {b.device}!")
        d = a.device if a.device.type != "cpu" or a.dim() else b.device
        x, y = a.dtype, b.dtype
        if x is not y and x.is_floating_point == y.is_floating_point and bool(a.dim()) != bool(b.dim()):
            return (x if a.dim() else y), d
        if x is not y and x.is_floating_point != y.is_floating_point:
            return (x if x.is_floating_point else y), d
        return max(x, y, key=lambda t: _order.index(t._name)), d
    t, n = (a, b) if ta else (b, a)
    if isinstance(n, float) and not t.dtype.is_floating_point:
        return _state["float"], t.device
    if isinstance(n, int) and not isinstance(n, bool) and t.dtype._name == "bool":
        return _types["int64"], t.device
    return t.dtype, t.device


_compares = ("<", "<=", ">", ">=", "==", "!=")
_fnames = {"+": "AddBackward", "-": "SubBackward", "*": "MulBackward", "/": "DivBackward", "**": "PowBackward", "max": "MaximumBackward", "min": "MinimumBackward"}


def _track(parents, name, back):
    parents = [p for p in parents if isinstance(p, Tensor)]
    return _Fn(name, parents, back) if _state["grad"] and any(p.requires_grad for p in parents) else None


def _fit(g, like):
    """A gradient, summed over what was spread to fit."""
    if g.shape == like.shape:
        return g
    extra = len(g.shape) - len(like.shape)
    over = tuple(range(extra)) + tuple(i + extra for i, n in enumerate(like.shape) if n == 1 and g.shape[i + extra] != 1)
    return g.sum(over).reshape(like.shape) if over else g


def _binary(op, a, b):
    kind, dev = _both(a, b)
    if op == "/" and not kind.is_floating_point:
        kind = _state["float"]
    x, y = (v._g if isinstance(v, Tensor) else _num.build(v, "float64" if isinstance(v, float) else None) for v in (a, b))
    try:
        g = _num.binary(op, x, y, "bool" if op in _compares else kind._kind, True)
    except ValueError:
        s, r = x.shape, y.shape
        for i in range(1, min(len(s), len(r)) + 1):
            if s[-i] != r[-i] and 1 not in (s[-i], r[-i]):
                raise RuntimeError(f"The size of tensor a ({s[-i]}) must match the size of tensor b ({r[-i]}) at non-singleton dimension {max(len(s), len(r)) - i}") from None
        raise
    if op in _compares:
        return _new(g, _types["bool"], dev)

    def back(d, out):
        if op == "+":
            l = d, d
        elif op == "-":
            l = d, -d
        elif op == "*":
            l = d * b, d * a
        elif op == "/":
            l = d / b, -d * a / (b * b) if isinstance(b, Tensor) else None
        elif op == "**":
            l = d * b * a ** (b - 1), d * out * a.log() if isinstance(b, Tensor) and b.requires_grad else None
        else:
            m = (a >= b) if op == "max" else (a <= b)
            l = d * m, d * ~m
        return [_fit(v, p) for v, p in zip(l, (a, b)) if isinstance(p, Tensor)]
    return _new(g, kind, dev, _track((a, b), _fnames.get(op, "Backward"), back))


def _unary(op, a, name=None, slope=None, real=True, kind=None):
    k = kind or (_state["float"] if real and not a.dtype.is_floating_point else a.dtype)
    fn = _track((a,), name or op.capitalize() + "Backward", lambda d, out: [d * slope(a, out)]) if slope else None
    return _new(_num.unary(op, a._g, k._kind), k, a.device, fn)


def _axes(t, dim):
    if dim is None:
        return None
    for d in (dim,) if isinstance(dim, int) else dim:
        n = max(1, t.dim())
        if not -n <= d < n:
            raise IndexError(f"Dimension out of range (expected to be in range of [{-n}, {n - 1}], but got {d})")
    return dim if isinstance(dim, int) else tuple(dim)


_pair_types = {}


def _pair(name, values, indices):
    from collections import namedtuple
    c = _pair_types.get(name)
    if c is None:
        c = _pair_types[name] = namedtuple(name, ("values", "indices"))
        c.__module__ = "torch.return_types"
        c.__repr__ = lambda self: f"torch.return_types.{name}(\nvalues={self[0]!r},\nindices={self[1]!r})"
    return c(values, indices)


class _Handle:
    def __init__(self, t):
        self._t = t

    def remove(self):
        self._t._hook = None


_speeds = {"cpu": 1.6e12}


class Tensor:
    __module__ = "torch"
    __hash__ = object.__hash__
    __array_priority__ = 1000

    def __init__(self, *shape):
        if len(shape) == 1 and isinstance(shape[0], (list, tuple)):
            self.__dict__.update(tensor(shape[0], _types["float32"]).__dict__)
        else:
            self.__dict__.update(_new(_num.full(shape, 0, "float32"), _types["float32"], _cpu).__dict__)

    shape = property(lambda self: Size(self._g.shape))
    ndim = property(lambda self: len(self._g.shape))
    is_cuda = property(lambda self: self.device.type == "cuda")
    is_leaf = property(lambda self: self._leaf)
    itemsize = property(lambda self: self.dtype.itemsize)
    nbytes = property(lambda self: self.numel() * self.dtype.itemsize)
    T = property(lambda self: self.permute(*range(self.dim() - 1, -1, -1)))
    mT = property(lambda self: self.transpose(-1, -2))

    @property
    def data(self):
        return self.detach()

    @data.setter
    def data(self, other):
        self._g = other._g

    @property
    def requires_grad(self):
        return self._wants or self.grad_fn is not None

    @requires_grad.setter
    def requires_grad(self, on):
        if on and not self.dtype.is_floating_point:
            raise RuntimeError("Only Tensors of floating point and complex dtype can require gradients")
        self._wants = on

    def requires_grad_(self, on=True):
        self.requires_grad = on
        return self

    def __repr__(self):
        name = "tensor("
        s = _text(self, len(name))
        more = []
        if self.device.type != "cpu":
            more.append(f"device='{self.device}'")
        if self.numel() == 0 and self.dim() != 1:
            more.append(f"size={tuple(self.shape)}")
        if self.dtype not in (_state["float"], _types["int64"], _types["bool"]) or self.numel() == 0 and self.dtype is not _state["float"]:
            more.append(f"dtype={self.dtype}")
        if self.grad_fn is not None:
            more.append(f"grad_fn=<{self.grad_fn.name()}>")
        elif self._wants:
            more.append("requires_grad=True")
        s = name + s
        at = len(s) - s.rfind("\n") + 1
        for x in more:
            if at + len(x) + 2 > 80:
                s += ",\n" + " " * len(name) + x
                at = len(name) + len(x)
            else:
                s += ", " + x
                at += len(x) + 2
        return s + ")"

    def __format__(self, spec):
        return format(self.item(), spec) if self.dim() == 0 else str(self)

    def __len__(self):
        if not self.dim():
            raise TypeError("len() of a 0-d tensor")
        return self.shape[0]

    def __iter__(self):
        if not self.dim():
            raise TypeError("iteration over a 0-d tensor")
        return (self[i] for i in range(self.shape[0]))

    def __bool__(self):
        if self.numel() != 1:
            raise RuntimeError("Boolean value of Tensor with more than one value is ambiguous" if self.numel() else "Boolean value of Tensor with no values is ambiguous")
        return bool(self.item())

    def __float__(self):
        return float(self.item())

    def __int__(self):
        return int(self.item())

    def __index__(self):
        if self.dtype.is_floating_point or self.numel() != 1:
            raise TypeError("only integer tensors of a single element can be converted to an index")
        return self.item()

    def __contains__(self, x):
        return bool((self == x).any())

    def __getitem__(self, key):
        try:
            g = _num.get(self._g, _key(key))
        except IndexError as e:
            if isinstance(key, int):
                raise IndexError(f"index {key} is out of bounds for dimension 0 with size {self.shape[0]}" if self.dim() else "invalid index of a 0-dim tensor. Use `tensor.item()` in Python or `tensor.item<T>()` in C++ to convert a 0-dim tensor to a number") from None
            raise e

        def back(d, out):
            z = zeros_like(self)
            z[key] = d
            return [z]
        return _new(g, self.dtype, self.device, _track((self,), "SelectBackward" if isinstance(key, int) else "SliceBackward", back))

    def __setitem__(self, key, value):
        _num.set(self._g, _key(key), value._g if isinstance(value, Tensor) else _num.build(value))

    def __deepcopy__(self, memo):
        t = self.detach().clone()
        t._wants = self._wants
        t.__class__ = type(self)
        return t

    def __reduce__(self):
        return _restore, (_num.bytes(self._g), self._g.kind, self.dtype._name, tuple(self.shape), str(self.device), self._wants)

    def __array__(self, dtype=None, copy=None):
        return self.numpy() if dtype is None else self.numpy().astype(dtype)

    def size(self, dim=None):
        return self.shape if dim is None else self.shape[dim]

    def dim(self):
        return len(self._g.shape)

    ndimension = dim

    def numel(self):
        return self._g.size

    nelement = numel

    def element_size(self):
        return self.dtype.itemsize

    def item(self):
        if self.numel() != 1:
            raise RuntimeError(f"a Tensor with {self.numel()} elements cannot be converted to Scalar")
        _wait(self.device)
        return _num.item(_num.reshape(self._g, ()))

    def tolist(self):
        return _num.list(self._g)

    def numpy(self, *, force=False):
        import numpy
        if self.requires_grad and not force:
            raise RuntimeError("Can't call numpy() on Tensor that requires grad. Use tensor.detach().numpy() instead.")
        if self.device.type != "cpu" and not force:
            raise TypeError(f"can't convert {self.device} device type tensor to numpy. Use Tensor.cpu() to copy the tensor to host memory first.")
        if self.dtype._name == "bfloat16":
            raise TypeError("Got unsupported ScalarType BFloat16")
        return numpy._array(self._g)

    def detach(self):
        return _new(self._g, self.dtype, self.device)

    def detach_(self):
        self.grad_fn = None
        return self

    def clone(self, **kw):
        return _new(_num.cast(self._g), self.dtype, self.device, _track((self,), "CloneBackward", lambda d, out: [d]))

    def contiguous(self, **kw):
        return self

    def is_contiguous(self):
        return self._g.flat

    def to(self, *args, dtype=None, device=None, non_blocking=False, copy=False, **kw):
        for a in args:
            if isinstance(a, globals()["dtype"]):
                dtype = a
            elif isinstance(a, Tensor):
                dtype, device = a.dtype, a.device
            elif not isinstance(a, bool):
                device = a
        dtype = dtype or self.dtype
        device = _place(device) if device is not None else self.device
        if dtype is self.dtype and device == self.device and not copy:
            return self
        if device.type == "cuda" and self.nbytes > 1 << 24:
            from . import cuda
            cuda._room(device.index, math.prod(self.shape) * dtype.itemsize)
        if device.type != self.device.type and self.nbytes > 1 << 24:
            time.sleep(self.nbytes / 24e9)
        return _new(_num.cast(self._g, dtype._kind), dtype, device, _track((self,), "ToCopyBackward", lambda d, out: [d.to(self.dtype).to(self.device)]))

    def cuda(self, device=None, **kw):
        return self.to("cuda" if device is None else device)

    def cpu(self, **kw):
        return self.to("cpu")

    def type(self, dtype=None):
        if dtype is None:
            return "torch." + ("cuda." if self.is_cuda else "") + {"float32": "Float", "float64": "Double", "float16": "Half", "bfloat16": "BFloat16", "int64": "Long", "int32": "Int", "int16": "Short", "int8": "Char", "uint8": "Byte", "bool": "Bool"}[self.dtype._name] + "Tensor"
        return self.to(dtype)

    def type_as(self, other):
        return self.to(other.dtype)

    def pin_memory(self):
        return self

    def share_memory_(self):
        return self

    def reshape(self, *shape):
        shape = shape[0] if len(shape) == 1 and not isinstance(shape[0], int) else shape
        want = list(shape)
        given = math.prod(n for n in want if n != -1)
        if -1 in want and given and self.numel() % given == 0:
            want[want.index(-1)] = self.numel() // given
        if -1 in want or math.prod(want) != self.numel():
            raise RuntimeError(f"shape '{list(shape)}' is invalid for input of size {self.numel()}")
        return _new(_num.reshape(self._g, want), self.dtype, self.device, _track((self,), "ViewBackward", lambda d, out: [d.reshape(self.shape)]))

    def view(self, *shape):
        return self.to(shape[0]) if len(shape) == 1 and isinstance(shape[0], dtype) else self.reshape(*shape)

    def view_as(self, other):
        return self.reshape(other.shape)

    def flatten(self, start_dim=0, end_dim=-1):
        n = max(1, self.dim())
        a, b = start_dim % n, end_dim % n
        return self.reshape(*self.shape[:a], math.prod(self.shape[a:b + 1]), *self.shape[b + 1:])

    def squeeze(self, dim=None):
        return self.reshape([n for i, n in enumerate(self.shape) if n != 1 or dim is not None and i != dim % self.dim()])

    def unsqueeze(self, dim):
        s = list(self.shape)
        s.insert(dim if dim >= 0 else dim + len(s) + 1, 1)
        return self.reshape(s)

    def permute(self, *order):
        order = order[0] if len(order) == 1 and not isinstance(order[0], int) else order
        order = [i % self.dim() for i in order]
        return _new(_num.permute(self._g, order), self.dtype, self.device, _track((self,), "PermuteBackward", lambda d, out: [d.permute([order.index(i) for i in range(len(order))])]))

    def transpose(self, a, b):
        l = list(range(self.dim()))
        l[a], l[b] = l[b], l[a]
        return self.permute(l)

    def t(self):
        if self.dim() > 2:
            raise RuntimeError(f"t() expects a tensor with <= 2 dimensions, but self is {self.dim()}D")
        return self.T

    def expand(self, *shape):
        shape = shape[0] if len(shape) == 1 and not isinstance(shape[0], int) else shape
        k = len(shape) - self.dim()
        shape = [self.shape[i - k] if n == -1 else n for i, n in enumerate(shape)]
        return _new(_num.widen(self._g, shape), self.dtype, self.device, _track((self,), "ExpandBackward", lambda d, out: [_fit(d, self)]))

    def expand_as(self, other):
        return self.expand(other.shape)

    def repeat(self, *n):
        t = self.reshape((1,) * (len(n) - self.dim()) + tuple(self.shape))
        for i, k in enumerate(n):
            t = cat([t] * k, i)
        return t

    def chunk(self, n, dim=0):
        k = -(-self.shape[dim] // n)
        return self.split(k, dim)

    def split(self, k, dim=0):
        n, out, at = self.shape[dim], [], 0
        for w in ([k] * -(-n // k) if isinstance(k, int) else k):
            out.append(self[(slice(None),) * (dim % self.dim()) + (slice(at, min(n, at + w)),)])
            at += w
        return tuple(out)

    def _fold(self, op, dim, keepdim, kind=None, name=None, back=None):
        k = kind or self.dtype
        _wait(self.device)
        return _new(_num.fold(op, self._g, _axes(self, dim), keepdim, k._kind), k, self.device, _track((self,), name, back) if back else None)

    def _spread(self, d, dim, keepdim):
        if dim is not None and not keepdim:
            for i in sorted(i % self.dim() for i in ((dim,) if isinstance(dim, int) else dim)):
                d = d.unsqueeze(i)
        return d.expand(self.shape) if self.dim() else d

    def sum(self, dim=None, keepdim=False, dtype=None):
        k = dtype or (self.dtype if self.dtype.is_floating_point else _types["int64"])
        return self._fold("sum", dim, keepdim, k, "SumBackward", lambda d, out: [self._spread(d, dim, keepdim)])

    def mean(self, dim=None, keepdim=False, dtype=None):
        k = dtype or self.dtype
        if not k.is_floating_point:
            raise RuntimeError(f"mean(): could not infer output dtype. Input dtype must be either a floating point or complex dtype. Got: {self.type().split('.')[-1][:-6]}")
        return self._fold("mean", dim, keepdim, k, "MeanBackward", lambda d, out: [self._spread(d, dim, keepdim) / (self.numel() / max(1, out.numel()))])

    def prod(self, dim=None, keepdim=False):
        return self._fold("prod", dim, keepdim, self.dtype if self.dtype.is_floating_point else _types["int64"])

    def var(self, dim=None, unbiased=True, keepdim=False, correction=1):
        n = self.numel() if dim is None else math.prod(self.shape[d] for d in ((dim,) if isinstance(dim, int) else dim))
        r = self._fold("var", dim, keepdim)
        return r * (n / (n - correction)) if unbiased and n > 1 else r * (float("nan") if unbiased else 1.0)

    def std(self, dim=None, unbiased=True, keepdim=False, correction=1):
        return self.var(dim, unbiased, keepdim, correction).sqrt()

    def _most(self, op, dim, keepdim):
        if dim is None:
            return self._fold(op, None, False, None, op.capitalize() + "Backward", lambda d, out: [d * (self == out)])
        if isinstance(dim, Tensor):
            return _binary(op, self, dim)
        return _pair(op, self._fold(op, dim, keepdim), self._fold("arg" + op, dim, keepdim, _types["int64"]))

    def max(self, dim=None, keepdim=False):
        return self._most("max", dim, keepdim)

    def min(self, dim=None, keepdim=False):
        return self._most("min", dim, keepdim)

    def amax(self, dim=None, keepdim=False):
        return self._fold("max", dim, keepdim)

    def amin(self, dim=None, keepdim=False):
        return self._fold("min", dim, keepdim)

    def argmax(self, dim=None, keepdim=False):
        return self._fold("argmax", dim, keepdim, _types["int64"])

    def argmin(self, dim=None, keepdim=False):
        return self._fold("argmin", dim, keepdim, _types["int64"])

    def all(self, dim=None, keepdim=False):
        return self._fold("all", dim, keepdim, _types["bool"])

    def any(self, dim=None, keepdim=False):
        return self._fold("any", dim, keepdim, _types["bool"])

    def cumsum(self, dim, dtype=None):
        return _new(_num.cumulate("sum", self._g, dim, self._g.kind), self.dtype, self.device)

    def norm(self, p=2, dim=None, keepdim=False, **kw):
        return (self * self).sum(dim, keepdim).sqrt() if p in (2, "fro") else (self.abs() ** p).sum(dim, keepdim) ** (1 / p)

    def sort(self, dim=-1, descending=False, stable=False):
        v, i = _num.sort((-self if descending else self)._g, dim)
        v = _new(v, self.dtype, self.device)
        return _pair("sort", -v if descending else v, _new(i, _types["int64"], self.device))

    def argsort(self, dim=-1, descending=False):
        return self.sort(dim, descending)[1]

    def topk(self, k, dim=-1, largest=True, sorted=True):
        v, i = self.sort(dim, largest)
        cut = (slice(None),) * (dim % self.dim()) + (slice(0, k),)
        return _pair("topk", v[cut], i[cut])

    def unique(self, **kw):
        return tensor(sorted(set(self.flatten().tolist())), dtype=self.dtype, device=self.device)

    def nonzero(self, as_tuple=False):
        import numpy
        r = tensor(numpy.argwhere(numpy._array(self._g)), device=self.device)
        return tuple(r[:, i] for i in range(self.dim())) if as_tuple else r

    def matmul(self, other):
        return matmul(self, other)

    mm = bmm = dot = mv = matmul

    def __matmul__(self, other):
        return matmul(self, other)

    def clamp(self, min=None, max=None):
        t = self
        if min is not None:
            t = _binary("max", t, min)
        return t if max is None else _binary("min", t, max)

    clip = clamp

    def masked_fill(self, mask, value):
        return where(mask, value, self)

    def triu(self, diagonal=0):
        import numpy
        return tensor(numpy.triu(numpy._array(self._g), diagonal), dtype=self.dtype, device=self.device)

    def tril(self, diagonal=0):
        import numpy
        return tensor(numpy.tril(numpy._array(self._g), diagonal), dtype=self.dtype, device=self.device)

    def softmax(self, dim=None, dtype=None):
        t = (self - self.detach().amax(dim, True)).exp()
        r = t / t.sum(dim, True)
        return r

    def log_softmax(self, dim=None, dtype=None):
        t = self - self.detach().amax(dim, True)
        return t - t.exp().sum(dim, True).log()

    def new_zeros(self, *shape, **kw):
        return zeros(*shape, dtype=self.dtype, device=self.device)

    def new_tensor(self, data, **kw):
        return tensor(data, dtype=self.dtype, device=self.device)

    def index_select(self, dim, at):
        return self[(slice(None),) * dim + (at,)]

    def gather(self, dim, at):
        import numpy
        l = list(numpy.indices(tuple(at.shape)))
        key = [tensor(x) for x in l]
        key[dim] = at
        return self[tuple(key)]

    def fill_(self, v):
        _num.fill(self._g, _num.build(v))
        return self

    def zero_(self):
        return self.fill_(0)

    def copy_(self, other, non_blocking=False):
        _num.fill(self._g, other._g)
        return self

    def normal_(self, mean=0.0, std=1.0, generator=None):
        _num.fill(self._g, _drawn("tnormal", self.shape, self._g.kind, mean, std, generator))
        return self

    def uniform_(self, a=0.0, b=1.0, generator=None):
        _num.fill(self._g, _drawn("tuniform", self.shape, self._g.kind, a, b, generator))
        return self

    def random_(self, a=0, b=None):
        _num.fill(self._g, _drawn("tint", self.shape, self._g.kind, a, b or 1 << 24))
        return self

    def retain_grad(self):
        self._keep = True

    def register_hook(self, f):
        self._hook = f
        return _Handle(self)

    def backward(self, gradient=None, retain_graph=False, create_graph=False):
        if not self.requires_grad:
            raise RuntimeError("element 0 of tensors does not require grad and does not have a grad_fn")
        if gradient is None:
            if self.numel() != 1:
                raise RuntimeError("grad can be implicitly created only for scalar outputs")
            gradient = ones_like(self)
        order, seen = [], set()
        todo = [(self, False)]
        while todo:
            t, done = todo.pop()
            if done:
                order.append(t)
            elif id(t) not in seen:
                seen.add(id(t))
                todo.append((t, True))
                if t.grad_fn is not None:
                    if t.grad_fn._back is None:
                        raise RuntimeError("Trying to backward through the graph a second time (or directly access saved tensors after they have already been freed). Saved intermediate values of the graph are freed when you call .backward() or autograd.grad(). Specify retain_graph=True if you need to backward through the graph a second time or if you need to access saved tensors after calling backward.")
                    todo.extend((p, False) for p in t.grad_fn._parents if p.requires_grad)
        grads = {id(self): gradient}
        was, _state["grad"] = _state["grad"], False
        try:
            for t in reversed(order):
                d = grads.pop(id(t), None)
                if d is None:
                    continue
                hook = getattr(t, "_hook", None)
                if hook is not None:
                    changed = hook(d)
                    d = d if changed is None else changed
                if t.grad_fn is None or getattr(t, "_keep", False):
                    t.grad = d.clone() if t.grad is None else t.grad + d
                if t.grad_fn is None:
                    continue
                for p, g in zip(t.grad_fn._parents, t.grad_fn._back(d, t)):
                    if p.requires_grad and g is not None:
                        grads[id(p)] = grads[id(p)] + g if id(p) in grads else g
                if not retain_graph:
                    t.grad_fn._back = None
        finally:
            _state["grad"] = was

    def __getattr__(self, name):
        if not name.startswith("_") and name not in ("grad", "grad_fn", "dtype", "device"):
            _num._unknown("torch.Tensor." + name)
        raise AttributeError(f"'{type(self).__name__}' object has no attribute '{name}'")


def _restore(data, kind, name, shape, dev, wants):
    t = _new(_num.reshape(_num.parse(data, kind), shape), _types[name], _place(dev))
    t._wants = wants
    return t


def _key(k):
    if isinstance(k, tuple):
        return tuple(_key(x) for x in k)
    return k._g if isinstance(k, Tensor) or hasattr(k, "_g") else k


for _n, _o in (("add", "+"), ("sub", "-"), ("mul", "*"), ("truediv", "/"), ("floordiv", "//"), ("mod", "%"), ("pow", "**"), ("and", "&"), ("or", "|"), ("xor", "^")):
    def _there(self, other, op=_o):
        if not isinstance(other, (Tensor, int, float)):
            if not hasattr(other, "_g"):
                return NotImplemented
            other = tensor(other)
        return _binary(op, self, other)

    def _back(self, other, op=_o):
        return _binary(op, other, self) if isinstance(other, (int, float)) else NotImplemented

    def _into(self, other, op=_o):
        if self._wants and _state["grad"]:
            raise RuntimeError("a leaf Variable that requires grad is being used in an in-place operation.")
        r = _binary(op, self, other)
        if self.grad_fn is not None or r.grad_fn is not None:
            self.__dict__.update({k: r.__dict__[k] for k in ("_g", "dtype", "grad_fn", "_leaf")})
        else:
            _num.fill(self._g, r._g)
        return self
    setattr(Tensor, f"__{_n}__", _there)
    setattr(Tensor, f"__r{_n}__", _back)
    setattr(Tensor, f"__i{_n}__", _into)
    if _n in ("add", "sub", "mul"):
        setattr(Tensor, _n, lambda self, other, alpha=1, op=_o: _binary(op, self, other if alpha == 1 else other * alpha))
        setattr(Tensor, _n + "_", lambda self, other, alpha=1, f=_into: f(self, other if alpha == 1 else other * alpha))
Tensor.div, Tensor.div_, Tensor.pow, Tensor.fmod = Tensor.__truediv__, Tensor.__itruediv__, Tensor.__pow__, Tensor.__mod__
for _n, _o in (("lt", "<"), ("le", "<="), ("gt", ">"), ("ge", ">="), ("eq", "=="), ("ne", "!=")):
    def _compare(self, other, op=_o):
        return _binary(op, self, other) if isinstance(other, (Tensor, int, float)) else NotImplemented
    setattr(Tensor, f"__{_n}__", _compare)
    setattr(Tensor, _n, _compare)

_singles = {
    "exp": ("Exp", lambda a, o: o), "log": ("Log", lambda a, o: 1 / a), "sqrt": ("Sqrt", lambda a, o: 0.5 / o), "sin": ("Sin", lambda a, o: a.cos()), "cos": ("Cos", lambda a, o: -a.sin()),
    "tanh": ("Tanh", lambda a, o: 1 - o * o), "sigmoid": ("Sigmoid", lambda a, o: o * (1 - o)), "log2": ("Log2", lambda a, o: 1 / (a * math.log(2))), "log10": ("Log10", lambda a, o: 1 / (a * math.log(10))),
    "tan": None, "sinh": None, "cosh": None, "log1p": ("Log1P", lambda a, o: 1 / (1 + a)), "expm1": None, "rsqrt": None,
}
for _n, _v in _singles.items():
    setattr(Tensor, _n, lambda self, op=_n, v=_v: _unary(op, self, v and v[0] + "Backward", v and v[1]))
for _n, _v in {"abs": ("Abs", lambda a, o: a.sign()), "neg": ("Neg", lambda a, o: -1), "square": ("Pow", lambda a, o: a * 2), "relu": ("Relu", lambda a, o: a > 0), "floor": None, "ceil": None, "round": None, "trunc": None, "sign": None, "reciprocal": None}.items():
    setattr(Tensor, _n, lambda self, op=_n, v=_v: _unary(op, self, v and v[0] + "Backward", v and v[1], False))
for _n in ("isnan", "isinf", "isfinite"):
    setattr(Tensor, _n, lambda self, op=_n: _unary(op, self, kind=_types["bool"]))
for _n in ("relu", "exp", "sqrt", "clamp", "sigmoid", "tanh"):
    setattr(Tensor, _n + "_", lambda self, *a, f=getattr(Tensor, _n), **kw: self.copy_(f(self, *a, **kw)))
Tensor.__neg__, Tensor.__abs__ = Tensor.neg, Tensor.abs
Tensor.__invert__ = lambda self: _unary("not" if self.dtype._name == "bool" else "invert", self, real=False)
Tensor.logical_not = lambda self: _unary("not", self, kind=_types["bool"])
for _n, _d in (("float", "float32"), ("double", "float64"), ("half", "float16"), ("bfloat16", "bfloat16"), ("long", "int64"), ("int", "int32"), ("short", "int16"), ("char", "int8"), ("byte", "uint8"), ("bool", "bool")):
    setattr(Tensor, _n, lambda self, d=_d: self.to(_types[d]))


def _speed(kind, card):
    """How many operations a second a card does with numbers of that kind."""
    if kind.itemsize == 8:
        return card.fp64
    if kind.itemsize == 2:
        return card.fp16
    from . import backends
    return card.fp16 * 0.52 if _state.get("tf32") or backends.cuda.matmul.allow_tf32 else card.fp32


def _work(dev, flops, kind):
    if dev.type == "cuda":
        from . import cuda
        i = cuda._card(dev.index)
        _gpu.work(i, flops / _speed(kind, _gpu.facts()[i]))
    elif (t := flops / _speeds["cpu"] * (2 if kind.itemsize == 8 else 1)) > 1e-3:
        time.sleep(t)


def _wait(dev):
    if dev.type == "cuda":
        from . import cuda
        _gpu.wait(cuda._card(dev.index))


def matmul(a, b, out=None):
    kind, dev = _both(a, b)
    if a.dtype is not b.dtype:
        raise RuntimeError(f"expected m1 and m2 to have the same dtype, but got: {_ctype(a)} != {_ctype(b)}")
    if a.shape[-1] != b.shape[-2 if b.dim() > 1 else 0]:
        if a.dim() == 1 and b.dim() == 1:
            raise RuntimeError(f"inconsistent tensor size, expected tensor [{a.shape[0]}] and src [{b.shape[0]}] to have the same number of elements, but got {a.shape[0]} and {b.shape[0]} elements respectively")
        raise RuntimeError(f"mat1 and mat2 shapes cannot be multiplied ({math.prod(a.shape[:-1])}x{a.shape[-1]} and {b.shape[-2] if b.dim() > 1 else b.shape[0]}x{b.shape[-1] if b.dim() > 1 else 1})")
    _work(dev, 2 * a.numel() * (b.shape[-1] if b.dim() > 1 else 1), a.dtype)

    def back(d, out):
        if b.dim() == 1:
            return [_fit(d.unsqueeze(-1) @ b.unsqueeze(0), a) if a.dim() > 1 else d * b, _fit(a.mT @ d if a.dim() > 1 else d * a, b)]
        x = a if a.dim() > 1 else a.unsqueeze(0)
        y = d if a.dim() > 1 else d.unsqueeze(-2)
        return [_fit(y @ b.mT, x).reshape(a.shape), _fit(x.mT @ y, b)]
    return _new(_num.matmul(a._g, b._g, kind._kind), kind, dev, _track((a, b), "MmBackward" if a.dim() == b.dim() == 2 else "MatmulBackward", back))


def _ctype(t):
    return {"float32": "float", "float64": "double", "float16": "half", "bfloat16": "c10::BFloat16", "int64": "long long", "int32": "int", "bool": "bool", "uint8": "unsigned char", "int8": "signed char", "int16": "short"}[t.dtype._name]


_gen = [_num.twister(None), 0]


def _drawn(how, shape, kind, a, b, generator=None):
    return _num.random(generator._gen if generator is not None else _gen[0], how, shape, a, b, kind)


def _shape(s):
    s = s[0] if len(s) == 1 and not isinstance(s[0], int) else s
    for n in s:
        if n < 0:
            raise RuntimeError(f"Trying to create tensor with negative dimension {n}: {list(s)}")
    return tuple(s)


def _made(how, shape, dtype, device, wants=False, a=0.0, b=1.0, generator=None):
    dtype, dev = dtype or _state["float"], _place(device)
    n = math.prod(shape) * dtype.itemsize
    if dev.type == "cuda":
        from . import cuda
        cuda._room(dev.index, n)
    elif n > 1 << 42:
        raise RuntimeError(f'[enforce fail at alloc_cpu.cpp:127] err == 0. DefaultCPUAllocator: can\'t allocate memory: you tried to allocate {n} bytes. Error code 12 (Cannot allocate memory)')
    g = _num.full(shape, a, dtype._kind) if how == "full" else _drawn(how, shape, dtype._kind, a, b, generator)
    t = _new(g, dtype, dev)
    t.requires_grad = wants
    return t


def zeros(*shape, dtype=None, device=None, requires_grad=False, size=None, **kw):
    return _made("full", _shape(shape or (size,)), dtype, device, requires_grad, 0)


def ones(*shape, dtype=None, device=None, requires_grad=False, **kw):
    return _made("full", _shape(shape), dtype, device, requires_grad, 1)


empty = zeros


def full(shape, v, dtype=None, device=None, requires_grad=False, **kw):
    return _made("full", _shape((shape,)), dtype or _types["bool" if v is True or v is False else "int64" if isinstance(v, int) else _state["float"]._name], device, requires_grad, v)


def rand(*shape, dtype=None, device=None, requires_grad=False, generator=None, **kw):
    return _made("tuniform", _shape(shape), dtype, device, requires_grad, generator=generator)


def randn(*shape, dtype=None, device=None, requires_grad=False, generator=None, **kw):
    return _made("tnormal", _shape(shape), dtype, device, requires_grad, generator=generator)


def randint(low, high=None, size=None, dtype=None, device=None, generator=None, **kw):
    if size is None:
        low, high, size = 0, low, high
    if low >= high:
        raise RuntimeError(f"random_ expects 'from' to be less than 'to', but got from={low} >= to={high}")
    return _made("tint", tuple(size), dtype or _types["int64"], device, False, low, high, generator)


def randperm(n, device=None, **kw):
    l = list(range(n))
    r = _num.list(_drawn("tint", (n,), "int64", 0, 1 << 31)) if n else []
    for i in range(n - 1):
        z = r[i] % (n - i)
        l[i], l[i + z] = l[i + z], l[i]
    return tensor(l, dtype=_types["int64"], device=device)


def _like(f):
    return lambda t, dtype=None, device=None, **kw: f(*t.shape, dtype=dtype or t.dtype, device=device or t.device, **kw)


zeros_like, ones_like, rand_like, randn_like, empty_like = map(_like, (zeros, ones, rand, randn, zeros))


def full_like(t, v, **kw):
    return full(t.shape, v, dtype=t.dtype, device=t.device)


def arange(start, end=None, step=1, dtype=None, device=None, **kw):
    if end is None:
        start, end = 0, start
    dtype = dtype or (_state["float"] if any(isinstance(x, float) for x in (start, end, step)) else _types["int64"])
    return _new(_num.arange(start, step, max(0, math.ceil((end - start) / step)), dtype._kind), dtype, _place(device))


def linspace(start, end, steps, dtype=None, device=None, **kw):
    dtype = dtype or _state["float"]
    return _new(_num.arange(start, (end - start) / max(1, steps - 1), steps, dtype._kind), dtype, _place(device))


def eye(n, m=None, dtype=None, device=None, **kw):
    t = zeros(n, m or n, dtype=dtype, device=device)
    for i in range(min(n, m or n)):
        t[i, i] = 1
    return t


def cat(tensors, dim=0, out=None):
    tensors = list(tensors)
    if not tensors:
        raise RuntimeError("torch.cat(): expected a non-empty list of Tensors")
    first = tensors[0]
    for i, t in enumerate(tensors):
        if [n for j, n in enumerate(t.shape) if j != dim % t.dim()] != [n for j, n in enumerate(first.shape) if j != dim % first.dim()]:
            raise RuntimeError(f"Sizes of tensors must match except in dimension {dim}. Expected size {next(n for j, n in enumerate(first.shape) if n != t.shape[j] and j != dim)} but got size {next(n for j, n in enumerate(t.shape) if n != first.shape[j] and j != dim)} for tensor number {i} in the list.")
    kind = max((t.dtype for t in tensors), key=lambda t: _order.index(t._name))
    g = _num.join([t._g for t in tensors], dim, kind._kind)

    def back(d, out):
        return d.split([t.shape[dim] for t in tensors], dim)
    return _new(g, kind, first.device, _track(tensors, "CatBackward", back))


concat = concatenate = cat


def stack(tensors, dim=0, out=None):
    tensors = list(tensors)
    if len({t.shape for t in tensors}) > 1:
        a, b = tensors[0].shape, next(t.shape for t in tensors if t.shape != tensors[0].shape)
        raise RuntimeError(f"stack expects each tensor to be equal size, but got {list(a)} at entry 0 and {list(b)} at entry 1")
    return cat([t.unsqueeze(dim) for t in tensors], dim)


def where(c, a=None, b=None):
    if a is None:
        return c.nonzero(as_tuple=True)
    like = a if isinstance(a, Tensor) else b
    a, b = (x if isinstance(x, Tensor) else tensor(x, dtype=like.dtype if isinstance(like, Tensor) else None, device=c.device) for x in (a, b))
    kind, dev = _both(a, b)
    return _new(_num.where(c._g, a._g, b._g, kind._kind), kind, dev, _track((a, b), "WhereBackward", lambda d, out: [_fit(d * c, a), _fit(d * ~c, b)]))


def einsum(spec, *arrays):
    import numpy
    return tensor(numpy.einsum(spec, *(numpy._array(a._g) for a in arrays)), dtype=arrays[0].dtype, device=arrays[0].device)
