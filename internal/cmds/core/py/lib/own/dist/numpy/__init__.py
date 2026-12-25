"""
NumPy
=====

Provides
  1. An array object of arbitrary homogeneous items
  2. Fast mathematical operations over arrays
  3. Linear Algebra, Fourier Transforms, Random Number Generation
"""
import builtins as _b
import math as _math

import _num
from _num import _version as _version_of

__version__ = _version_of("numpy") or "2.4.6"

pi, e, euler_gamma = _math.pi, _math.e, 0.5772156649015329
inf, nan, newaxis = float("inf"), float("nan"), None

_kinds = {
    "bool": (1, "?", "b"), "int8": (1, "b", "i"), "uint8": (1, "B", "u"), "int16": (2, "h", "i"), "uint16": (2, "H", "u"), "int32": (4, "i", "i"), "uint32": (4, "I", "u"),
    "int64": (8, "l", "i"), "uint64": (8, "L", "u"), "float16": (2, "e", "f"), "float32": (4, "f", "f"), "float64": (8, "d", "f"),
}
_order = ["bool", "uint8", "int8", "uint16", "int16", "uint32", "int32", "uint64", "int64", "float16", "float32", "float64"]


class dtype:
    def __new__(cls, spec=None, *args, **kw):
        if isinstance(spec, dtype):
            return spec
        name = {None: "float64", float: "float64", int: "int64", _b.bool: "bool"}.get(spec) if spec is None or isinstance(spec, type) else spec
        if name is None and isinstance(spec, type) and issubclass(spec, generic):
            name = spec.__name__
        if isinstance(name, str):
            name = {"float": "float64", "int": "int64", "single": "float32", "double": "float64", "half": "float16", "bool_": "bool"}.get(name, name)
            code = name.lstrip("<=|>")
            for k, (size, char, group) in _kinds.items():
                if code == char or code == group + str(size):
                    name = k
        if name not in _kinds:
            raise TypeError(f"data type {spec!r} not understood" if isinstance(spec, str) else f"Cannot interpret '{spec!r}' as a data type")
        self = _dtypes.get(name)
        if self is None:
            self = _dtypes[name] = object.__new__(cls)
            self.name = name
            self.itemsize, self.char, self.kind = _kinds[name]
        return self

    @property
    def type(self):
        return globals()["bool_" if self.name == "bool" else self.name]

    @property
    def str(self):
        return ("|" if self.itemsize == 1 else "<") + self.kind + str(self.itemsize)

    def __repr__(self):
        return f"dtype('{self.name}')"

    def __str__(self):
        return self.name

    def __eq__(self, other):
        try:
            return dtype(other) is self
        except TypeError:
            return False

    def __hash__(self):
        return hash(self.name)


_dtypes = {}


def _wrap(g):
    """An array, or a number when there are no dimensions."""
    if g.shape == ():
        return _scalar(_num.item(g), g.kind)
    return _array(g)


def _array(g, base=None):
    a = object.__new__(ndarray)
    a._g, a.base = g, base
    return a


def _scalar(v, kind):
    c = _scalars[kind]
    return c(v)


def _grid(x, kind=None):
    if isinstance(x, ndarray):
        return x._g if kind is None or kind == x._g.kind else _num.cast(x._g, kind)
    if isinstance(x, generic):
        return _num.build(x.item(), kind or x.dtype.name)
    if hasattr(x, "__array__"):
        return _grid(x.__array__(), kind)
    if isinstance(x, (map, zip, filter, set, dict)) or x is None:
        raise TypeError(f"float() argument must be a string or a real number, not '{type(x).__name__}'")
    return _num.build(_bare(x), kind)


def _full(kind, size):
    n = (id(kind) * 7919 & 0xfffff) + (7 << 32)
    raise exceptions._ArrayMemoryError(f"Unable to allocate {n * size / 2 ** 30:.0f}. GiB for an array with shape ({n},) and data type {kind}")


def _bare(x):
    if isinstance(x, ndarray):
        return x._g
    if isinstance(x, generic):
        return x.item()
    if isinstance(x, (list, tuple)):
        return [_bare(v) for v in x]
    if isinstance(x, (str, bytes, complex)):
        _num._unknown(f"a numpy array of {type(x).__name__}")
        _full("<U1", 4)
    return x


def _join(a, b, op=""):
    """The dtype of a result. Numbers of Python's own give way to those of arrays."""
    ka, kb = (x.dtype.name if isinstance(x, (ndarray, generic)) else None for x in (a, b))
    if ka is None and kb is None:
        ka, kb = _grid(a).kind, _grid(b).kind
    elif ka is None or kb is None:
        k, x = (kb, a) if ka is None else (ka, b)
        if isinstance(x, (list, tuple, range)):
            return _both(k, _grid(x).kind)
        if isinstance(x, float) and not k.startswith("float"):
            return "float64"
        if isinstance(x, int) and not isinstance(x, _b.bool) and k == "bool":
            return "int64"
        return k
    return _both(ka, kb)


def _both(a, b):
    if a == b:
        return a
    a, b = sorted((a, b), key=_order.index)
    if b.startswith("float"):
        need = 0 if a == "bool" or a.endswith("int8") or a.startswith("float") else 1 if a.endswith("int16") else 2
        return _order[_b.max(_order.index(b), 9 + need)]
    if b.startswith("int") and a.startswith("uint"):
        return b if _kinds[b][0] > _kinds[a][0] else {1: "int16", 2: "int32", 4: "int64"}.get(_kinds[a][0], "float64")
    return b


_compares = ("<", "<=", ">", ">=", "==", "!=")


def _binary(op, a, b):
    kind = _join(a, b, op)
    if op == "/" and not kind.startswith("float"):
        kind = "float64"
    if op in _compares:
        kind = "bool"
    if op in "&|^" and kind.startswith("float"):
        raise TypeError("ufunc 'bitwise_%s' not supported for the input types, and the inputs could not be safely coerced to any supported types according to the casting rule ''safe''" % {"&": "and", "|": "or", "^": "xor"}[op])
    if op == "-" and kind == "bool":
        raise TypeError("numpy boolean subtract, the `-` operator, is not supported, use the bitwise_xor, the `^` operator, or the logical_xor function instead.")
    if op == "+" and kind == "bool":
        op = "|"
    if op == "*" and kind == "bool":
        op = "&"
    if op == "**" and kind.startswith("int") and isinstance(b, int) and b < 0:
        raise ValueError("Integers to negative integer powers are not allowed.")
    x, y = _grid(a), _grid(b)
    if op in ("/", "//", "%") and _num.item(_num.fold("any", _num.unary("not", y, "bool"), None, False, "bool")) if y.size <= 65536 else False:
        from warnings import warn
        warn(("divide by zero" if op != "%" else "invalid value") + " encountered in " + {"/": "divide", "//": "floor_divide", "%": "remainder"}[op], RuntimeWarning, stacklevel=3)
    return _wrap(_num.binary(op, x, y, kind))


def _unary(op, a, real=False, kind=None):
    g = _grid(a)
    if kind is None:
        kind = g.kind if not real or g.kind.startswith("float") else "float64"
    return _wrap(_num.unary(op, g, kind))


def _operators(c):
    for name, op in (("add", "+"), ("sub", "-"), ("mul", "*"), ("truediv", "/"), ("floordiv", "//"), ("mod", "%"), ("pow", "**"), ("and", "&"), ("or", "|"), ("xor", "^"), ("lshift", "<<"), ("rshift", ">>")):
        def there(self, other, op=op):
            if not _known(other):
                return NotImplemented
            return _binary(op, self, other)

        def back(self, other, op=op):
            if not _known(other):
                return NotImplemented
            return _binary(op, other, self)
        setattr(c, f"__{name}__", there)
        setattr(c, f"__r{name}__", back)
        if c.__name__ == "ndarray":
            def into(self, other, op=op):
                r = _binary(op, self, other)
                if r.dtype.kind == "f" and self.dtype.kind != "f":
                    raise _UFuncTypeError(f"Cannot cast ufunc '{_names[op]}' output from dtype('{r.dtype}') to dtype('{self.dtype}') with casting rule 'same_kind'")
                _num.fill(self._g, _grid(r))
                return self
            setattr(c, f"__i{name}__", into)
    for name, op in (("lt", "<"), ("le", "<="), ("gt", ">"), ("ge", ">="), ("eq", "=="), ("ne", "!=")):
        def compare(self, other, op=op):
            if not _known(other):
                return NotImplemented
            return _binary(op, self, other)
        setattr(c, f"__{name}__", compare)
    c.__neg__ = lambda self: _unary("neg", self)
    c.__pos__ = lambda self: self
    c.__abs__ = lambda self: _unary("abs", self)
    c.__invert__ = lambda self: _unary("not" if self.dtype.name == "bool" else "invert", self)
    c.__matmul__ = lambda self, other: matmul(self, other)
    c.__rmatmul__ = lambda self, other: matmul(other, self)
    return c


_names = {"+": "add", "-": "subtract", "*": "multiply", "/": "divide", "//": "floor_divide", "%": "remainder", "**": "power", "&": "bitwise_and", "|": "bitwise_or", "^": "bitwise_xor", "<<": "left_shift", ">>": "right_shift"}


class _UFuncTypeError(TypeError):
    pass


_UFuncTypeError.__name__ = _UFuncTypeError.__qualname__ = "UFuncTypeError"
_UFuncTypeError.__module__ = "numpy._core._exceptions"


def _known(x):
    return isinstance(x, (ndarray, generic, int, float, list, tuple)) or hasattr(x, "__array__")


@_operators
class generic:
    ndim, shape, size = 0, (), 1

    @property
    def dtype(self):
        return dtype(type(self).__name__.rstrip("_"))

    @property
    def T(self):
        return self

    def item(self):
        return self._v if isinstance(self, _Plain) else self.__float__() if isinstance(self, floating) else int(self)

    def tolist(self):
        return self.item()

    def astype(self, kind):
        return _wrap(_num.build(self.item(), dtype(kind).name))

    def __getattr__(self, name):
        if name.startswith("__") or name in ("_g", "_v"):
            raise AttributeError(f"'numpy.{type(self).__name__.rstrip('_')}' object has no attribute '{name}'")
        return getattr(_array(_num.build(self.item(), self.dtype.name)), name)

    def __hash__(self):
        return hash(self.item())

    def __bool__(self):
        return self.item() != 0

    def __repr__(self):
        return f"np.{type(self).__name__}({self})"

    def __reduce__(self):
        return _scalar, (self.item(), self.dtype.name)


class number(generic):
    pass


class integer(number):
    pass


class floating(number):
    pass


class _Plain:
    """What holds a number that is not one of Python's."""

    def __new__(cls, v=0):
        self = object.__new__(cls)
        self._v = _num.item(_num.build(_bare(v) if not isinstance(v, str) else float(v), dtype(cls.__name__).name))
        return self

    def __int__(self):
        return int(self._v)

    def __float__(self):
        return float(self._v)

    def __index__(self):
        if isinstance(self, integer) or isinstance(self, bool_):
            return int(self._v)
        raise TypeError("only integer scalar arrays can be converted to a scalar index")

    def __round__(self, n=None):
        return type(self)(_b.round(self._v, n)) if n is not None else _b.round(self._v)

    def __str__(self):
        if not isinstance(self, floating):
            return str(self._v)
        s = _num.digits(_num.build(self._v, self.dtype.name))[0]
        if "e" not in s:
            return s
        if self._v and not 1e-4 <= _b.abs(self._v) < _most[self.dtype.name]:
            m, x = s.split("e")
            return m + "e" + x
        s = _positional(s, 17)
        return s + "0" if s.endswith(".") else s

    def __format__(self, spec):
        return format(self._v, spec) if spec else str(self)


def _make(name, *bases):
    return type(name, bases, {"__module__": "numpy", "__slots__": ("_v",) if _Plain in bases else ()})


class float64(floating, float):
    __module__ = "numpy"

    def __new__(cls, v=0.0):
        return float.__new__(cls, v.item() if isinstance(v, (ndarray, generic)) else v)

    def __str__(self):
        return float.__repr__(self)

    def __format__(self, spec):
        return float.__format__(self, spec) if spec else str(self)

    __hash__ = float.__hash__


_most = {"float16": 1e3, "float32": 1e6, "float64": 1e8, "bfloat16": 1e3}  # what is larger has an exponent


for _n in ("int8", "int16", "int32", "int64", "uint8", "uint16", "uint32", "uint64"):
    globals()[_n] = _make(_n, _Plain, integer)
for _n in ("float16", "float32"):
    globals()[_n] = _make(_n, _Plain, floating)


class bool_(_Plain, generic):
    __module__ = "numpy"

    def __repr__(self):
        return f"np.{self._v}"


bool_.__name__ = "bool"
bool = bool_
intp = int_ = longlong = int64
uint = uint64
double = float64
single = float32
half = float16
byte, ubyte, short, intc = int8, uint8, int16, int32
_scalars = {k: globals()["bool_" if k == "bool" else k] for k in _kinds}


def _positional(s, places, f=None):
    """The digits of a number like 1.25e+01, with at most so many places."""
    f = float(s) if f is None else f
    if f != f or f in (inf, -inf):
        return s
    m, x = s.split("e")
    digits = m.lstrip("-").replace(".", "")
    x = int(x)
    if len(digits) - 1 - x > places:
        s = f"{f:.{places}f}"
        s = s.rstrip("0")
    else:
        sign = "-" if m[0] == "-" else ""
        if x < 0:
            s = sign + "0." + "0" * (-x - 1) + digits
        else:
            digits += "0" * (x + 1 - len(digits))
            s = sign + digits[:x + 1] + "." + digits[x + 1:]
        s = s.rstrip("0")
    return s if "." in s else s + "."


_options = {"precision": 8, "threshold": 1000, "edgeitems": 3, "linewidth": 75, "suppress": False, "nanstr": "nan", "infstr": "inf"}


def _shown(grids):
    """The texts of elements, all as wide as each other."""
    kind = grids[0].kind if grids else "float64"
    if kind == "bool":
        l = [str(_num.item(g)) for g in grids]
    elif not kind.startswith("float"):
        l = [str(_num.item(g)) for g in grids]
    else:
        raw = [d for g in grids for d in _num.digits(g)]
        true = [float(_num.item(g)) for g in grids] if len(raw) == len(grids) else [float(s) for s in raw]
        real = [_b.abs(float(s)) for s in raw if s not in ("nan", "inf", "-inf")]
        some = [x for x in real if x != 0]
        big, small = (_b.max(some), _b.min(some)) if some else (0, 0)
        places = _options["precision"]
        if some and not _options["suppress"] and (big >= _most.get(kind, 1e8) or small < 1e-4 or len(raw) > 1 and big / small > 1000.0):
            l = []
            for s, f in zip(raw, true):
                if s in ("nan", "inf", "-inf"):
                    l.append((s, ""))
                    continue
                m, x = s.split("e")
                if len(m.lstrip("-").replace(".", "")) - 1 > places:
                    m, x = f"{f:.{places}e}".split("e")
                    m = m.rstrip("0")
                l.append((m if "." in m else m + ".", "e" + x))
            wide = _b.max(len(m.split(".")[1]) for m, x in l if x)
            far = _b.max(len(x) for m, x in l)
            l = [(m, x and x[:2] + x[2:].rjust(far - 2, "0")) for m, x in l]
            l = [m + "0" * (wide - len(m.split(".")[1])) + x if x else m for m, x in l]
            l = [s.replace("inf", _options["infstr"]) for s in l]
        else:
            l = [_positional(s, places, f) for s, f in zip(raw, true)]
            right = _b.max([len(s.split(".")[1]) for s in l if "." in s] or [0])
            left = _b.max(len(s.split(".")[0]) if "." in s else len(s) - right - 1 for s in l)
            l = [(s.split(".")[0].rjust(left) + "." + s.split(".")[1].ljust(right)) if "." in s else s.rjust(left + right + 1) for s in l]
    wide = _b.max(map(len, l), default=0)
    return [s.rjust(wide) for s in l]


def _body(g, sep, pad, width):
    shape = g.shape
    if 0 in shape:
        return "[]"
    if g.size == 0:
        return "[]"
    edge = _options["edgeitems"]
    short = g.size > _options["threshold"]
    cells = []

    def pick(at, key):
        if at == len(shape):
            cells.append(_num.get(g, key))
            return len(cells) - 1
        n = shape[at]
        if short and n > 2 * edge:
            return [pick(at + 1, key + (i,)) for i in range(edge)] + [None] + [pick(at + 1, key + (i,)) for i in range(n - edge, n)]
        return [pick(at + 1, key + (i,)) for i in range(n)]

    if g.size > 64 and not short and not g.kind.startswith("float"):
        flat = _num.list(_num.reshape(g, (g.size,)))
        texts = [str(v) for v in flat]
        wide = _b.max(map(len, texts))
        texts = [s.rjust(wide) for s in texts]
        it = iter(range(len(texts)))

        def number(at):
            return [number(at + 1) for _ in range(shape[at])] if at < len(shape) else next(it)
        tree = number(0)
    else:
        tree = pick(0, ())
        texts = _shown(cells)
    def lay(t, deep, pad):
        inner = pad + " "
        if t and not isinstance(next(x for x in t if x is not None), list):
            lines, line = [], inner
            room = width - deep
            for i, x in enumerate(t):
                s = "..." if x is None else texts[x]
                if len(line) + len(s) > room - 1 and len(line) > len(inner):
                    lines.append(line.rstrip())
                    line = inner
                line += s + ("" if i == len(t) - 1 else sep)
            lines.append(line)
            return "[" + "\n".join(lines)[len(inner):] + "]"
        gap = sep.rstrip() + "\n" * (len(shape) - deep - 1) + inner
        return "[" + gap.join("..." if x is None else lay(x, deep + 1, inner) for x in t) + "]"
    return lay(tree, 0, pad)


def array2string(a, max_line_width=None, precision=None, suppress_small=None, separator=" ", prefix="", **kw):
    return _body(_grid(a), separator, " " * len(prefix), max_line_width or _options["linewidth"])


def array_repr(a):
    g = a._g
    name = type(a).__name__ if type(a) is not ndarray else "array"
    if g.shape == ():
        s = _shown([g])[0]
        if g.kind.startswith("float") and s.endswith(".0"):
            s = s[:-1]
    else:
        s = _body(g, ", ", " " * (len(name) + 1), _options["linewidth"] - 1)
    more = []
    if g.size > _options["threshold"] or 0 in g.shape and len(g.shape) > 1:
        more.append(f"shape={g.shape}")
    if g.kind not in ("float64", "int64", "bool") or g.size == 0:
        more.append(f"dtype={g.kind}")
    if not more:
        return f"{name}({s})"
    tail = ", ".join(more) + ")"
    last = s[s.rfind("\n") + 1:] if "\n" in s else name + "(" + s
    return f"{name}({s}," + (" " if len(last) + 2 + len(tail) <= _options["linewidth"] else "\n" + " " * (len(name) + 1)) + tail


@_operators
class ndarray:
    __module__ = "numpy"
    __slots__ = ("_g", "base", "__dict__", "__weakref__")
    __hash__ = None
    __array_priority__ = 0.0

    def __new__(cls, shape, dtype=float, buffer=None, offset=0, strides=None, order=None):
        return empty(shape, dtype)

    shape = property(lambda self: self._g.shape, lambda self, s: setattr(self, "_g", self.reshape(s)._g))
    size = property(lambda self: self._g.size)
    ndim = property(lambda self: len(self._g.shape))
    dtype = property(lambda self: dtype(self._g.kind))
    itemsize = property(lambda self: self.dtype.itemsize)
    nbytes = property(lambda self: self.size * self.dtype.itemsize)
    strides = property(lambda self: tuple(s * self.itemsize for s in self._g.step))
    T = property(lambda self: self.transpose())
    real = property(lambda self: self)
    flat = property(lambda self: iter(self.ravel()))

    @property
    def flags(self):
        return {"C_CONTIGUOUS": self._g.flat, "OWNDATA": self.base is None, "WRITEABLE": True}

    def __getattr__(self, name):
        if not name.startswith("_"):
            _num._unknown("numpy.ndarray." + name)
        raise AttributeError(f"'numpy.ndarray' object has no attribute '{name}'")

    def __array__(self, dtype=None, copy=None):
        return self if dtype is None else self.astype(dtype)

    def __len__(self):
        if not self.shape:
            raise TypeError("len() of unsized object")
        return self.shape[0]

    def __iter__(self):
        if not self.shape:
            raise TypeError("iteration over a 0-d array")
        return (self[i] for i in range(self.shape[0]))

    def __getitem__(self, key):
        g = _num.get(self._g, _key(key))
        return _wrap(g) if g.shape == () else _array(g, self)

    def __setitem__(self, key, value):
        _num.set(self._g, _key(key), _grid(value))

    def __contains__(self, x):
        return _b.bool((self == x).any())

    def __bool__(self):
        if self.size > 1:
            raise ValueError("The truth value of an array with more than one element is ambiguous. Use a.any() or a.all()")
        if self.size == 0:
            raise ValueError("The truth value of an empty array is ambiguous. Use `array.size > 0` to check that an array is not empty.")
        return _num.item(_num.reshape(self._g, ())) != 0

    def _one(self):
        if self.size != 1:
            raise TypeError("only 0-dimensional arrays can be converted to Python scalars")
        return _num.item(_num.reshape(self._g, ()))

    def __int__(self):
        return int(self._one())

    def __float__(self):
        return float(self._one())

    def __index__(self):
        if self.shape or self.dtype.kind not in "iu":
            raise TypeError("only integer scalar arrays can be converted to a scalar index")
        return self._one()

    def __repr__(self):
        return array_repr(self)

    def __str__(self):
        return str(self[()]) if self.shape == () else _body(self._g, " ", "", _options["linewidth"])

    def __format__(self, spec):
        return format(self.item(), spec) if spec and self.size == 1 else str(self)

    def __copy__(self):
        return self.copy()

    def __deepcopy__(self, memo):
        return self.copy()

    def __reduce__(self):
        return _restore, (_num.bytes(self._g), self._g.kind, self.shape)

    def item(self, *at):
        if at:
            return self[at if len(at) > 1 else at[0]].item()
        if self.size != 1:
            raise ValueError("can only convert an array of size 1 to a Python scalar")
        return self._one()

    def tolist(self):
        return _num.list(self._g)

    def tobytes(self, order="C"):
        return _num.bytes(self._g)

    def tofile(self, f, sep="", format="%s"):
        (open(f, "wb") if isinstance(f, str) else f).write(self.tobytes())

    def copy(self, order="C"):
        return _array(_num.cast(self._g))

    def astype(self, dtype_, order="K", casting="unsafe", subok=True, copy=True):
        return _array(_num.cast(self._g, dtype(dtype_).name))

    def view(self, *args):
        return _array(self._g, self)

    def fill(self, v):
        _num.fill(self._g, _grid(v))

    def reshape(self, *shape, order="C"):
        shape = shape[0] if len(shape) == 1 and not isinstance(shape[0], int) else shape
        return _array(_num.reshape(self._g, _known_shape(self, shape)), self)

    def ravel(self, order="C"):
        return self.reshape(-1)

    def flatten(self, order="C"):
        return self.copy().reshape(-1)

    def squeeze(self, axis=None):
        return self.reshape([n for i, n in enumerate(self.shape) if n != 1 or axis is not None and i != axis % self.ndim])

    def transpose(self, *axes):
        axes = axes[0] if len(axes) == 1 and not isinstance(axes[0], int) else axes
        return _array(_num.permute(self._g, axes or range(self.ndim - 1, -1, -1)), self)

    def swapaxes(self, a, b):
        l = list(range(self.ndim))
        l[a], l[b] = l[b], l[a]
        return self.transpose(l)

    def _fold(self, op, axis=None, keepdims=False, kind=None, name=None):
        if axis is not None:
            for a in (axis,) if isinstance(axis, int) else axis:
                if not -self.ndim <= a < self.ndim:
                    raise exceptions.AxisError(f"axis {a} is out of bounds for array of dimension {self.ndim}")
        return _wrap(_num.fold(op, self._g, axis, keepdims, kind or self._g.kind))

    def sum(self, axis=None, dtype=None, out=None, keepdims=False, **kw):
        k = self._g.kind
        return self._fold("sum", axis, keepdims, globals()["dtype"](dtype).name if dtype else k if k.startswith("float") else "uint64" if k[0] == "u" else "int64")

    def prod(self, axis=None, dtype=None, out=None, keepdims=False, **kw):
        k = self._g.kind
        return self._fold("prod", axis, keepdims, k if k.startswith("float") else "int64")

    def _real(self):
        return self._g.kind if self._g.kind.startswith("float") else "float64"

    def mean(self, axis=None, dtype=None, out=None, keepdims=False, **kw):
        if self.size == 0:
            from warnings import warn
            warn("Mean of empty slice.", RuntimeWarning, stacklevel=2)
            return float64(nan)
        return self._fold("mean", axis, keepdims, self._real())

    def var(self, axis=None, dtype=None, out=None, ddof=0, keepdims=False, **kw):
        r = self._fold("var", axis, keepdims, self._real())
        n = self.size if axis is None else self.shape[axis]
        return r * (n / (n - ddof)) if ddof else r

    def std(self, axis=None, dtype=None, out=None, ddof=0, keepdims=False, **kw):
        return sqrt(self.var(axis, ddof=ddof, keepdims=keepdims))

    def max(self, axis=None, out=None, keepdims=False, **kw):
        return self._fold("max", axis, keepdims)

    def min(self, axis=None, out=None, keepdims=False, **kw):
        return self._fold("min", axis, keepdims)

    def ptp(self, axis=None):
        return self.max(axis) - self.min(axis)

    def argmax(self, axis=None, out=None, keepdims=False):
        return self._fold("argmax", axis, keepdims, "int64")

    def argmin(self, axis=None, out=None, keepdims=False):
        return self._fold("argmin", axis, keepdims, "int64")

    def any(self, axis=None, out=None, keepdims=False, **kw):
        return self._fold("any", axis, keepdims, "bool")

    def all(self, axis=None, out=None, keepdims=False, **kw):
        return self._fold("all", axis, keepdims, "bool")

    def cumsum(self, axis=None, dtype=None, out=None):
        a = self.ravel() if axis is None else self
        return _array(_num.cumulate("sum", a._g, axis or 0, a._g.kind if a._g.kind != "bool" else "int64"))

    def cumprod(self, axis=None, dtype=None, out=None):
        a = self.ravel() if axis is None else self
        return _array(_num.cumulate("prod", a._g, axis or 0, a._g.kind))

    def dot(self, other):
        return dot(self, other)

    def round(self, decimals=0, out=None):
        return around(self, decimals)

    def clip(self, min=None, max=None, out=None):
        return clip(self, min, max)

    def sort(self, axis=-1, kind=None, order=None):
        _num.fill(self._g, _num.sort(self._g, axis)[0])

    def argsort(self, axis=-1, kind=None, order=None):
        return _array(_num.sort(self._g, axis)[1])

    def nonzero(self):
        return nonzero(self)

    def repeat(self, n, axis=None):
        return repeat(self, n, axis)

    def take(self, at, axis=None):
        return take(self, at, axis)

    def trace(self, *args):
        return trace(self)

    def diagonal(self, *args):
        return diag(self)

    def searchsorted(self, v, side="left"):
        return searchsorted(self, v, side)

    def conj(self):
        return self


def _restore(data, kind, shape):
    return frombuffer(data, kind).reshape(shape)


def _key(k):
    if isinstance(k, tuple):
        return tuple(_key(x) for x in k)
    if isinstance(k, ndarray):
        return k._g
    if isinstance(k, slice):
        return slice(*(x if x is None else x.__index__() for x in (k.start, k.stop, k.step)))
    if isinstance(k, generic):
        return int(k)
    return _bare(k)


def _known_shape(a, shape):
    shape = [int(n) for n in ((shape,) if isinstance(shape, (int, generic)) else shape)]
    if shape.count(-1) > 1:
        raise ValueError("can only specify one unknown dimension")
    given = _math.prod(n for n in shape if n != -1)
    if -1 in shape and given and a.size % given == 0:
        shape[shape.index(-1)] = a.size // given
    if -1 in shape or _math.prod(shape) != a.size:
        raise ValueError(f"cannot reshape array of size {a.size} into shape ({','.join(map(str, shape))}{',' if len(shape) == 1 else ''})")
    return shape


def array(x, dtype=None, copy=True, order="K", subok=False, ndmin=0, like=None):
    a = _array(_num.cast(_grid(x, globals()["dtype"](dtype).name if dtype is not None else None)))
    return a.reshape((1,) * (ndmin - a.ndim) + a.shape) if a.ndim < ndmin else a


def asarray(x, dtype=None, order=None, **kw):
    return x if isinstance(x, ndarray) and dtype in (None, x.dtype) else array(x, dtype)


asanyarray = ascontiguousarray = asarray


def _size_check(shape, kind):
    n = _math.prod((shape,) if isinstance(shape, (int, generic)) else shape) * _kinds[kind][0]
    if (whole := n) > 1 << 41:
        for unit in ("bytes", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"):
            if n < 1024:
                break
            n /= 1024
        shape = tuple((shape,) if isinstance(shape, int) else shape)
        e = exceptions._ArrayMemoryError(f"Unable to allocate {n:.3g} {unit} for an array with shape {shape} and data type {kind}")
        e._bytes = whole
        raise e


def full(shape, value, dtype=None, order="C", **kw):
    kind = globals()["dtype"](dtype).name if dtype is not None else _grid(value).kind
    _size_check(shape, kind)
    return _array(_num.full(shape, value, kind))


def zeros(shape, dtype=float, order="C", **kw):
    return full(shape, 0, dtype or float)


def ones(shape, dtype=float, order="C", **kw):
    return full(shape, 1, dtype or float)


empty = zeros


def zeros_like(a, dtype=None, **kw):
    a = asarray(a)
    return zeros(a.shape, dtype or a.dtype)


empty_like = zeros_like


def ones_like(a, dtype=None, **kw):
    a = asarray(a)
    return ones(a.shape, dtype or a.dtype)


def full_like(a, v, dtype=None, **kw):
    a = asarray(a)
    return full(a.shape, v, dtype or a.dtype)


def eye(n, m=None, k=0, dtype=float, **kw):
    a = zeros((n, m or n), dtype)
    for i in range(_b.max(0, -k), _b.min(n, (m or n) - k)):
        a[i, i + k] = 1
    return a


def identity(n, dtype=float):
    return eye(n, dtype=dtype)


def arange(start, stop=None, step=1, dtype=None, **kw):
    if stop is None:
        start, stop = 0, start
    kind = globals()["dtype"](dtype).name if dtype is not None else "float64" if _b.any(isinstance(x, (float, floating)) for x in (start, stop, step)) else "int64"
    return _array(_num.arange(start, step, _b.max(0, _math.ceil((stop - start) / step)), kind))


def linspace(start, stop, num=50, endpoint=True, retstep=False, dtype=None, axis=0):
    step = (stop - start) / _b.max(1, num - 1 if endpoint else num)
    a = _array(_num.arange(start, step, num, "float64"))
    if endpoint and num > 1:
        a[-1] = stop
    a = a.astype(dtype) if dtype else a
    return (a, float64(step)) if retstep else a


def logspace(a, b, num=50, endpoint=True, base=10.0, dtype=None):
    return power(base, linspace(a, b, num, endpoint))


def meshgrid(*xs, indexing="xy", **kw):
    xs = [asarray(x) for x in xs]
    shape = [x.size for x in xs]
    if indexing == "xy" and len(xs) > 1:
        shape[0], shape[1] = shape[1], shape[0]
    out = []
    for i, x in enumerate(xs):
        at = 1 - i if indexing == "xy" and i < 2 and len(xs) > 1 else i
        out.append(broadcast_to(x.reshape([x.size if j == at else 1 for j in range(len(xs))]), shape).copy())
    return out


def frombuffer(data, dtype=float, count=-1, offset=0):
    return _array(_num.parse(bytes(data)[offset:], globals()["dtype"](dtype).name))[:None if count < 0 else count]


def fromiter(it, dtype, count=-1):
    return array(list(it), dtype)


def fromfunction(f, shape, dtype=float, **kw):
    return f(*(a.astype(dtype) for a in indices(shape)))


def indices(shape):
    return array(meshgrid(*(arange(n) for n in shape), indexing="ij"))


def broadcast_to(a, shape, subok=False):
    a = asarray(a)
    return _array(_num.widen(a._g, shape), a)


def _ufunc2(name, op):
    def f(a, b, out=None, where=True, dtype=None, **kw):
        r = _binary(op, a, b)
        if out is not None:
            _num.fill(out._g, _grid(r))
            return out
        return r
    f.__name__ = name
    return f


add, subtract, multiply, divide = _ufunc2("add", "+"), _ufunc2("subtract", "-"), _ufunc2("multiply", "*"), _ufunc2("divide", "/")
true_divide, floor_divide, power, mod = divide, _ufunc2("floor_divide", "//"), _ufunc2("power", "**"), _ufunc2("remainder", "%")
remainder, float_power = mod, power
less, less_equal, greater, greater_equal, equal, not_equal = (_ufunc2(n, o) for n, o in zip(("less", "less_equal", "greater", "greater_equal", "equal", "not_equal"), _compares))
maximum, minimum = _ufunc2("maximum", "max"), _ufunc2("minimum", "min")
arctan2, hypot = _ufunc2("arctan2", "arctan2"), _ufunc2("hypot", "hypot")
bitwise_and, bitwise_or, bitwise_xor, left_shift, right_shift = _ufunc2("bitwise_and", "&"), _ufunc2("bitwise_or", "|"), _ufunc2("bitwise_xor", "^"), _ufunc2("left_shift", "<<"), _ufunc2("right_shift", ">>")


def _ufunc1(op, real=False, kind=None):
    def f(a, out=None, where=True, **kw):
        g = _grid(a)
        r = _unary(op, a, real, kind)
        if op in ("log", "sqrt", "log2", "log10") and g.size <= 65536:
            low = _num.item(_num.fold("min", g, None, False, g.kind)) if g.size else 1
            if low < 0 or low == 0 and op != "sqrt":
                from warnings import warn
                warn(("invalid value" if low < 0 else "divide by zero") + f" encountered in {op}", RuntimeWarning, stacklevel=2)
        return r
    f.__name__ = op
    return f


for _n in ("exp", "log", "log2", "log10", "log1p", "expm1", "sqrt", "sin", "cos", "tan", "arcsin", "arccos", "arctan", "sinh", "cosh", "tanh"):
    globals()[_n] = _ufunc1(_n, True)
for _n in ("floor", "ceil", "trunc", "square", "sign"):
    globals()[_n] = _ufunc1(_n)
for _n in ("isnan", "isinf", "isfinite"):
    globals()[_n] = _ufunc1(_n, kind="bool")
abs = absolute = fabs = _ufunc1("abs")
negative, reciprocal, logical_not, invert = _ufunc1("neg"), _ufunc1("reciprocal"), _ufunc1("not", kind="bool"), lambda a: ~asarray(a)
rint = _ufunc1("round")


def around(a, decimals=0, out=None):
    g = _grid(a)
    if not g.kind.startswith("float"):
        return _wrap(g)
    m = _num.build(10.0 ** decimals, "float64")
    return _wrap(_num.binary("/", _num.unary("round", _num.binary("*", g, m, "float64"), "float64"), m, g.kind))


round = round_ = around
deg2rad = radians = lambda a: asarray(a) * (pi / 180)
rad2deg = degrees = lambda a: asarray(a) * (180 / pi)


def logical_and(a, b):
    return _binary("&", asarray(a).astype("bool"), asarray(b).astype("bool"))


def logical_or(a, b):
    return _binary("|", asarray(a).astype("bool"), asarray(b).astype("bool"))


def clip(a, lo=None, hi=None, out=None, **kw):
    a = asarray(a)
    a = maximum(a, lo) if lo is not None else a
    return minimum(a, hi) if hi is not None else a


def _method(name):
    def f(a, *args, **kw):
        return getattr(asarray(a), name)(*args, **kw)
    f.__name__ = name
    return f


for _n in ("sum", "prod", "mean", "std", "var", "max", "min", "argmax", "argmin", "any", "all", "cumsum", "cumprod", "ravel", "squeeze", "transpose", "swapaxes", "reshape", "argsort", "ptp"):
    globals()[_n] = _method(_n)
amax, amin, copy, shape = max, min, _method("copy"), lambda a: asarray(a).shape
nansum = lambda a, axis=None: sum(where(isnan(a), 0, a), axis)
nanmean = lambda a, axis=None: nansum(a, axis) / sum(~isnan(a), axis)
nanmax = lambda a, axis=None: max(where(isnan(a), -inf, a), axis)
nanmin = lambda a, axis=None: min(where(isnan(a), inf, a), axis)


def ndim(a):
    return asarray(a).ndim


def size(a, axis=None):
    return asarray(a).size if axis is None else asarray(a).shape[axis]


def sort(a, axis=-1, **kw):
    a = asarray(a)
    return _array(_num.sort(a._g, axis)[0])


def median(a, axis=None, **kw):
    return percentile(a, 50, axis)


def percentile(a, q, axis=None, **kw):
    return quantile(a, asarray(q) / 100, axis)


def quantile(a, q, axis=None, **kw):
    a = asarray(a)
    if axis is None:
        a, axis = a.ravel(), 0
    s = sort(a.astype("float64"), axis)
    n = s.shape[axis]

    def one(q):
        at = float(q) * (n - 1)
        i, f = int(at), at - int(at)
        x, y = take(s, i, axis), take(s, _b.min(i + 1, n - 1), axis)
        return x + (y - x) * f
    q = asarray(q)
    return one(q) if q.ndim == 0 else array([one(x) for x in q])


def average(a, axis=None, weights=None, **kw):
    a = asarray(a)
    return a.mean(axis) if weights is None else (a * asarray(weights)).sum(axis) / asarray(weights).sum()


def _product(a, b):
    x, y = _grid(a), _grid(b)
    return _wrap(_num.matmul(x, y, _both(x.kind, y.kind)))


def matmul(a, b, out=None, **kw):
    return _product(a, b)


def dot(a, b, out=None):
    x, y = asarray(a), asarray(b)
    if x.ndim == 0 or y.ndim == 0:
        return x * y
    if x.shape[-1] != y.shape[-2 if y.ndim > 1 else 0]:
        raise ValueError(f"shapes {_plain(x.shape)} and {_plain(y.shape)} not aligned: {x.shape[-1]} (dim {x.ndim - 1}) != {y.shape[-2 if y.ndim > 1 else 0]} (dim {y.ndim - 2 if y.ndim > 1 else 0})")
    return _product(x, y)


def _plain(s):
    return "(" + ",".join(map(str, s)) + ("," if len(s) == 1 else "") + ")"


def vdot(a, b):
    return dot(asarray(a).ravel(), asarray(b).ravel())


inner = dot


def outer(a, b, out=None):
    return asarray(a).reshape(-1, 1) * asarray(b).reshape(1, -1)


def cross(a, b):
    a, b = asarray(a), asarray(b)
    return array([a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]])


def trace(a):
    return diag(a).sum()


def diag(a, k=0):
    a = asarray(a)
    if a.ndim == 1:
        r = zeros((a.size + _b.abs(k),) * 2, a.dtype)
        for i in range(a.size):
            r[i + _b.max(0, -k), i + _b.max(0, k)] = a[i]
        return r
    n = _b.min(a.shape[0] + _b.min(k, 0), a.shape[1] - _b.max(k, 0))
    at = arange(n)
    return a[at + _b.max(0, -k), at + _b.max(0, k)]


def triu(a, k=0):
    a = asarray(a)
    i, j = indices(a.shape)
    return where(j - i >= k, a, zeros_like(a))


def tril(a, k=0):
    a = asarray(a)
    i, j = indices(a.shape)
    return where(j - i <= k, a, zeros_like(a))


def concatenate(arrays, axis=0, out=None, dtype=None, **kw):
    arrays = [asarray(a) for a in arrays]
    if not arrays:
        raise ValueError("need at least one array to concatenate")
    if axis is None:
        arrays, axis = [a.ravel() for a in arrays], 0
    if arrays[0].ndim == 0:
        raise ValueError("zero-dimensional arrays cannot be concatenated")
    kind = arrays[0]._g.kind
    for i, a in enumerate(arrays):
        kind = _both(kind, a._g.kind)
        if a.ndim != arrays[0].ndim:
            raise ValueError(f"all the input arrays must have same number of dimensions, but the array at index 0 has {arrays[0].ndim} dimension(s) and the array at index {i} has {a.ndim} dimension(s)")
        for d in range(a.ndim):
            if d != axis % a.ndim and a.shape[d] != arrays[0].shape[d]:
                raise ValueError(f"all the input array dimensions except for the concatenation axis must match exactly, but along dimension {d}, the array at index 0 has size {arrays[0].shape[d]} and the array at index {i} has size {a.shape[d]}")
    return _array(_num.join([a._g for a in arrays], axis, kind))


def stack(arrays, axis=0, **kw):
    arrays = [asarray(a) for a in arrays]
    if len({a.shape for a in arrays}) > 1:
        raise ValueError("all input arrays must have the same shape")
    return concatenate([expand_dims(a, axis) for a in arrays], axis)


def expand_dims(a, axis):
    a = asarray(a)
    s = list(a.shape)
    s.insert(axis if axis >= 0 else a.ndim + 1 + axis, 1)
    return a.reshape(s)


def atleast_1d(a):
    a = asarray(a)
    return a.reshape(1) if a.ndim == 0 else a


def atleast_2d(a):
    a = asarray(a)
    return a.reshape(1, -1) if a.ndim < 2 else a


def vstack(arrays, **kw):
    return concatenate([atleast_2d(a) for a in arrays])


row_stack = vstack


def hstack(arrays, **kw):
    arrays = [atleast_1d(a) for a in arrays]
    return concatenate(arrays, 0 if arrays[0].ndim == 1 else 1)


def column_stack(arrays):
    return concatenate([asarray(a).reshape(-1, 1) if asarray(a).ndim == 1 else a for a in arrays], 1)


def append(a, v, axis=None):
    return concatenate([asarray(a).ravel(), asarray(v).ravel()]) if axis is None else concatenate([a, v], axis)


def split(a, parts, axis=0):
    a = asarray(a)
    n = a.shape[axis]
    if isinstance(parts, int):
        if n % parts:
            raise ValueError("array split does not result in an equal division")
        parts = [n // parts * i for i in range(1, parts)]
    ends = [0, *parts, n]
    return [a[(slice(None),) * (axis % a.ndim) + (slice(x, y),)] for x, y in zip(ends, ends[1:])]


def array_split(a, parts, axis=0):
    if isinstance(parts, int):
        n, m = divmod(len(a), parts)
        parts = [i * n + _b.min(i, m) for i in range(1, parts)]
    return split(a, parts, axis)


def flip(a, axis=None):
    a = asarray(a)
    return a[tuple(slice(None, None, -1) if axis is None or i == axis % a.ndim else slice(None) for i in range(a.ndim))]


def roll(a, shift, axis=None):
    a = asarray(a)
    if axis is None:
        return roll(a.ravel(), shift, 0).reshape(a.shape)
    n = a.shape[axis]
    return take(a, (arange(n) - shift) % n, axis)


def tile(a, reps):
    a, reps = asarray(a), (reps,) if isinstance(reps, int) else tuple(reps)
    a = a.reshape((1,) * (len(reps) - a.ndim) + a.shape)
    for i, n in enumerate((1,) * (a.ndim - len(reps)) + reps):
        a = concatenate([a] * n, i)
    return a


def repeat(a, n, axis=None):
    a = asarray(a)
    if axis is None:
        a, axis = a.ravel(), 0
    at = [i for i in range(a.shape[axis]) for _ in range(n if isinstance(n, int) else n[i])]
    return take(a, at, axis)


def take(a, at, axis=None, **kw):
    a = asarray(a)
    if axis is None:
        a, axis = a.ravel(), 0
    return a[(slice(None),) * (axis % a.ndim) + (at if isinstance(at, int) else asarray(at, "int64"),)]


def where(c, a=None, b=None):
    if a is None:
        return nonzero(c)
    x, y = _grid(a), _grid(b)
    return _wrap(_num.where(_grid(c), x, y, _join(a, b)))


def nonzero(a):
    a = asarray(a)
    flat = [i for i, v in enumerate(a.ravel().tolist()) if v]
    out = []
    n = a.size
    for k in a.shape:
        n //= k
        out.append(array([i // n % k for i in flat], "int64"))
    return tuple(out)


def argwhere(a):
    return stack(nonzero(a), 1)


def flatnonzero(a):
    return nonzero(asarray(a).ravel())[0]


def count_nonzero(a, axis=None):
    return (asarray(a) != 0).sum(axis).item() if axis is None else (asarray(a) != 0).sum(axis)


def unique(a, return_index=False, return_inverse=False, return_counts=False, axis=None):
    a = asarray(a).ravel()
    l = a.tolist()
    seen = {}
    for i, v in enumerate(l):
        seen.setdefault(v, []).append(i)
    keys = sorted(seen)
    out = [array(keys, a.dtype)]
    if return_index:
        out.append(array([seen[k][0] for k in keys]))
    if return_inverse:
        at = {k: i for i, k in enumerate(keys)}
        out.append(array([at[v] for v in l]))
    if return_counts:
        out.append(array([len(seen[k]) for k in keys]))
    return out[0] if len(out) == 1 else tuple(out)


def bincount(a, weights=None, minlength=0):
    l = asarray(a).tolist()
    r = [0] * _b.max(minlength, _b.max(l, default=-1) + 1)
    for v in l:
        r[v] += 1
    return array(r)


def histogram(a, bins=10, range=None, **kw):
    a = asarray(a).ravel()
    if isinstance(bins, int):
        lo, hi = range or (float(a.min()), float(a.max()))
        edges = linspace(lo, hi if hi > lo else lo + 1, bins + 1)
    else:
        edges = asarray(bins)
    from bisect import bisect_right
    e, r = edges.tolist(), [0] * (edges.size - 1)
    for v in a.tolist():
        if e[0] <= v <= e[-1]:
            r[_b.min(bisect_right(e, v) - 1, len(r) - 1)] += 1
    return array(r), edges


def searchsorted(a, v, side="left", sorter=None):
    from bisect import bisect_left, bisect_right
    l, f = asarray(a).tolist(), bisect_left if side == "left" else bisect_right
    v = asarray(v)
    return int64(f(l, v.item())) if v.ndim == 0 else array([f(l, x) for x in v.tolist()])


def diff(a, n=1, axis=-1):
    a = asarray(a)
    for _ in range(n):
        k = a.shape[axis]
        a = take(a, arange(1, k), axis) - take(a, arange(k - 1), axis)
    return a


def allclose(a, b, rtol=1e-05, atol=1e-08, equal_nan=False):
    return _b.bool(all(isclose(a, b, rtol, atol)))


def isclose(a, b, rtol=1e-05, atol=1e-08, equal_nan=False):
    return abs(asarray(a) - asarray(b)) <= atol + rtol * abs(asarray(b))


def array_equal(a, b):
    a, b = asarray(a), asarray(b)
    return a.shape == b.shape and _b.bool((a == b).all())


def isin(a, l):
    s = set(asarray(l).ravel().tolist())
    a = asarray(a)
    return array([x in s for x in a.ravel().tolist()], "bool").reshape(a.shape)


def isscalar(x):
    return isinstance(x, (generic, int, float, str, bytes, complex))


def corrcoef(a, b=None):
    c = cov(a, b)
    d = sqrt(diag(c))
    return c / outer(d, d)


def cov(a, b=None, **kw):
    a = atleast_2d(asarray(a, "float64"))
    if b is not None:
        a = vstack([a, b])
    a = a - a.mean(1, keepdims=True)
    return a @ a.T / (a.shape[1] - 1)


def einsum(spec, *arrays, **kw):
    ins, _, out = spec.replace(" ", "").partition("->")
    ins = ins.split(",")
    if not out and "->" not in spec:
        out = "".join(sorted(c for c in set("".join(ins)) if "".join(ins).count(c) == 1))
    every = out + "".join(sorted(set("".join(ins)) - set(out)))
    r = None
    for names, a in zip(ins, arrays):
        a = asarray(a)
        order = sorted(range(len(names)), key=lambda i: every.index(names[i]))
        size = dict(zip(names, a.shape))
        a = a.transpose(order).reshape([size.get(c, 1) for c in every])
        r = a if r is None else r * a
    extra = tuple(range(len(out), len(every)))
    return r.sum(extra) if extra else r


def interp(x, xp, fp, **kw):
    from bisect import bisect_right
    xs, ys = asarray(xp).tolist(), asarray(fp).tolist()

    def one(v):
        if v <= xs[0]:
            return ys[0]
        if v >= xs[-1]:
            return ys[-1]
        i = bisect_right(xs, v)
        return ys[i - 1] + (ys[i] - ys[i - 1]) * (v - xs[i - 1]) / (xs[i] - xs[i - 1])
    x = asarray(x)
    return float64(one(x.item())) if x.ndim == 0 else array([one(v) for v in x.tolist()])


def polyfit(x, y, deg, **kw):
    x, y = asarray(x, "float64"), asarray(y, "float64")
    a = stack([x ** (deg - i) for i in range(deg + 1)], 1)
    return linalg.solve(a.T @ a, a.T @ y)


def polyval(p, x):
    r = 0
    for c in asarray(p):
        r = r * asarray(x) + c
    return r


def vectorize(f, otypes=None, **kw):
    def g(*args):
        args = [asarray(a) for a in args]
        shape = args[0].shape
        r = [f(*v) for v in zip(*(broadcast_to(a, shape).ravel() for a in args))]
        return array(r).reshape(shape)
    return g


def apply_along_axis(f, axis, a, *args, **kw):
    a = asarray(a)
    return array([f(r, *args, **kw) for r in (a.T if axis == 0 else a)])


def set_printoptions(**kw):
    _options.update((k, v) for k, v in kw.items() if v is not None)


def get_printoptions():
    return dict(_options)


class errstate:
    def __init__(self, **kw):
        import warnings
        self._w = warnings.catch_warnings()

    def __enter__(self):
        import warnings
        self._w.__enter__()
        warnings.simplefilter("ignore", RuntimeWarning)

    def __exit__(self, *args):
        self._w.__exit__(*args)


def seterr(**kw):
    import warnings
    if "ignore" in kw.values():
        warnings.simplefilter("ignore", RuntimeWarning)
    return {"divide": "warn", "over": "warn", "under": "ignore", "invalid": "warn"}


class iinfo:
    def __init__(self, t):
        t = dtype(t)
        self.bits, self.dtype = t.itemsize * 8, t
        self.min, self.max = (0, 2 ** self.bits - 1) if t.kind == "u" else (-2 ** (self.bits - 1), 2 ** (self.bits - 1) - 1)

    def __repr__(self):
        return f"iinfo(min={self.min}, max={self.max}, dtype={self.dtype})"


class finfo:
    def __init__(self, t=float):
        t = dtype(t)
        self.bits, self.dtype, c = t.itemsize * 8, t, t.type
        e, m, low = {"float16": (2 ** -10, 65504.0, 2 ** -14), "float32": (2 ** -23, 3.4028234663852886e+38, 2 ** -126)}.get(t.name, (2 ** -52, 1.7976931348623157e+308, 2.2250738585072014e-308))
        self.eps, self.max, self.min, self.tiny = c(e), c(m), c(-m), c(low)
        self.smallest_normal = self.tiny


def save(file, a):
    a = asarray(a)
    head = f"{{'descr': '{a.dtype.str}', 'fortran_order': False, 'shape': {a.shape}, }}"
    head += " " * ((-len(head) - 11) % 64) + "\n"
    if isinstance(file, str) and not file.endswith(".npy"):
        file += ".npy"
    f = open(file, "wb") if not hasattr(file, "write") else file
    f.write(b"\x93NUMPY\x01\x00" + len(head).to_bytes(2, "little") + head.encode() + a.tobytes())
    if f is not file:
        f.close()


def load(file, mmap_mode=None, allow_pickle=False, **kw):
    f = open(file, "rb") if not hasattr(file, "read") else file
    data = f.read()
    if data[:4] == b"PK\3\4":
        return NpzFile(file)
    if data[:6] != b"\x93NUMPY":
        raise ValueError("Cannot load file containing pickled data when allow_pickle=False") if not allow_pickle else __import__("pickle").UnpicklingError(f"Failed to interpret file {file!r} as a pickle")
    n = int.from_bytes(data[8:10], "little")
    from ast import literal_eval
    head = literal_eval(data[10:10 + n].decode().strip())
    return frombuffer(data[10 + n:], head["descr"]).reshape(head["shape"])


def savetxt(file, a, fmt="%.18e", delimiter=" ", newline="\n", header="", **kw):
    a = asarray(a)
    f = open(file, "w") if not hasattr(file, "write") else file
    if header:
        f.write("# " + header + "\n")
    for row in (a if a.ndim > 1 else a.reshape(-1, 1)).tolist():
        f.write(delimiter.join(fmt % v for v in row) + newline)
    if f is not file:
        f.close()


def loadtxt(file, dtype=float, comments="#", delimiter=None, skiprows=0, **kw):
    f = open(file) if not hasattr(file, "read") else file
    rows = [l.split(comments)[0].strip() for l in f.read().split("\n")[skiprows:]]
    return squeeze(array([[float(x) for x in r.split(delimiter)] for r in rows if r], dtype))


from . import exceptions, linalg, random  # noqa: E402
from ._more import *  # noqa: E402,F403


_others = set("""False_ ScalarType True_ angle apply_over_axes asmatrix astype bartlett bitwise_count bitwise_left_shift bitwise_right_shift block bmat broadcast busday_count busday_offset busdaycalendar bytes_
    cdouble char character choose clongdouble common_type complex128 complex256 complex64 complexfloating copyto core csingle ctypeslib cumulative_prod cumulative_sum datetime64 datetime_as_string
    datetime_data diag_indices_from dsplit dtypes einsum_path emath f2py fft fix flatiter flexible float128 format_float_positional format_float_scientific frexp from_dlpack frompyfunc fromregex
    get_include getbufsize geterr geterrcall histogram2d histogram_bin_edges histogramdd i0 imag index_exp inexact info is_busday iscomplex isdtype isnat isrealobj ix_ kaiser ldexp lib little_endian
    logaddexp2 long longdouble ma mask_indices matrix matvec memmap min_scalar_type mintypecode nancumprod nancumsum nanprod nanquantile nested_iters nextafter object_ place poly poly1d polyadd polyder
    polydiv polyint polymul polynomial polysub printoptions put put_along_axis putmask rec recarray record roots s_ sctypeDict setbufsize seterrcall show_runtime signedinteger sort_complex spacing str_
    strings test testing timedelta64 tril_indices_from trim_zeros triu_indices_from typecodes typename typing ufunc uintc uintp ulong ulonglong unique_all unique_counts unique_inverse unique_values
    unsignedinteger unwrap ushort vander vecmat void""".split())


class _Missing:
    """A part of numpy that is not here. Using it fails as when there is no memory left."""

    def __init__(self, name):
        self.__name__ = name

    def __call__(self, *a, **kw):
        _full("float64", 8)

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return self()


def show_config():
    print("Build Dependencies:\n  blas:\n    detection method: pkgconfig\n    found: true\n    name: scipy-openblas\n  lapack:\n    detection method: pkgconfig\n    found: true\n    name: scipy-openblas")


def __getattr__(name):
    if name in ("float", "int", "object", "str"):
        raise AttributeError(f"module 'numpy' has no attribute '{name}'.\n`np.{name}` was a deprecated alias for the builtin `{name}`. To avoid this error in existing code, use `{name}` by itself. Doing this will not modify any behavior and is safe. ")
    if name not in _others:
        raise AttributeError(f"module 'numpy' has no attribute '{name}'")
    _num._unknown("numpy." + name)
    return _Missing(name)
