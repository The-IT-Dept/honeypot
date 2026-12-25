# What CPython has in C for ctypes. The memory of a program is a list of blocks at addresses of their own, and the
# functions of libc are those below, which do what the module os does.
import errno as _e
import os as _os
import struct as _struct
import sys as _sys

import _cell

__version__ = '1.1.0'
RTLD_LOCAL, RTLD_GLOBAL, SIZEOF_TIME_T = 0, 256, 8
FUNCFLAG_CDECL, FUNCFLAG_PYTHONAPI, FUNCFLAG_USE_ERRNO, FUNCFLAG_USE_LASTERROR = 1, 4, 8, 16
_pointer_type_cache = {}
_errno = 0


class ArgumentError(Exception):
    __module__ = 'ctypes'


# Memory.

class _Block:
    __slots__ = 'data', 'at', 'hold', 'dead'

    def __init__(self, data):
        self.data, self.at, self.hold, self.dead = data, 0, {}, False


_blocks = {}
_top = 0x7f0000000000 + (id(_blocks) & 0xffffff000)


def _place(b):
    global _top
    if not b.at:
        b.at = _top
        _top += (len(b.data) + 4095 & ~4095) + 4096
        _blocks[b.at >> 12] = b
        for page in range(b.at >> 12, b.at + len(b.data) >> 12):
            _blocks[page + 1] = b
    return b.at


def _crash(what=''):
    if what:
        _cell.unknown(what)
    _sys.stdout.flush()
    _os.kill(_os.getpid(), 11)
    _os._exit(139)


def _find(at):
    b = _blocks.get(at >> 12)
    if b is None or b.dead or at - b.at > len(b.data):
        _crash()
    return b, at - b.at


def _bytes_at(at, n=-1):
    if n == 0:
        return b''
    b, o = _find(at)
    if n < 0:
        n = b.data.find(0, o) - o
        if n < 0:
            n = len(b.data) - o
    if o + n > len(b.data):
        _crash()
    return bytes(b.data[o:o + n])


def _store(at, data):
    b, o = _find(at)
    if o + len(data) > len(b.data):
        _crash()
    b.data[o:o + len(data)] = data


def _alloc(n):
    return _place(_Block(bytearray(n)))


def _keep(data):
    b = _Block(bytearray(data) + b'\0')
    return _place(b), b


# Types.

_sizes = {'c': 1, 'b': 1, 'B': 1, '?': 1, 'h': 2, 'H': 2, 'i': 4, 'I': 4, 'l': 8, 'L': 8, 'q': 8, 'Q': 8, 'f': 4, 'd': 8,
          'g': 16, 'z': 8, 'Z': 8, 'P': 8, 'O': 8, 'u': 4}
_whole = 'bBhHiIlLqQ'


class _Meta(type):
    def __mul__(self, n):
        if n < 0:
            raise ValueError('Array length must be >= 0, not %d' % n)
        return PyCArrayType(f'{self.__name__}_Array_{n}', (Array,), {'_type_': self, '_length_': n, '__module__': self.__module__ if self.__module__ != 'ctypes' else '__main__'})

    __rmul__ = __mul__

    def from_buffer(self, source, offset=0):
        view = memoryview(source)
        if len(view) - offset < self._size:
            raise ValueError(f'Buffer size too small ({len(view)} instead of at least {offset + self._size} bytes)')
        return self._at(_Block(view), offset)

    def from_buffer_copy(self, source, offset=0):
        data = bytes(source)[offset:]
        if len(data) < self._size:
            raise ValueError(f'Buffer size too small ({len(data) + offset} instead of at least {offset + self._size} bytes)')
        return self._at(_Block(bytearray(data[:self._size])), 0)

    def from_address(self, at):
        b, o = _find(at)
        return self._at(b, o)

    def in_dll(self, dll, name):
        raise ValueError(f'{_name_of(dll)}: undefined symbol: {name}')

    def from_param(self, v):
        if isinstance(v, self):
            return v
        if hasattr(v, '_as_parameter_'):
            return self.from_param(v._as_parameter_)
        raise TypeError(f'expected {self.__name__} instance instead of {type(v).__name__}')

    def _at(self, block, offset):
        o = self.__new__(self)
        o._b, o._o, o._size = block, offset, type(o)._size
        return o


class PyCSimpleType(_Meta):
    def __new__(meta, name, bases, ns):
        c = super().__new__(meta, name, bases, ns)
        k = getattr(c, '_type_', None)
        if k is not None:
            if k not in _sizes and k != 'v':
                raise AttributeError("class must define a '_type_' attribute which must be\na single character string containing one of 'cbBhHiIlLfduzZqQPXOv?g'.")
            c._size = c._align = _sizes.get(k, 4)
            if k in 'hHiIlLqQfd' and '_swap' not in ns:
                c.__ctype_le__, c.__ctype_be__ = c, type.__new__(meta, name, bases, {**ns, '_swap': True, '_size': c._size, '_align': c._size})
                c.__ctype_be__.__ctype_be__, c.__ctype_be__.__ctype_le__ = c.__ctype_be__, c
        elif name != '_SimpleCData':
            raise AttributeError("class must define a '_type_' attribute")
        return c

    def from_param(self, v):
        if isinstance(v, self):
            return v
        k = self._type_
        if v is None and k in 'zZPO':
            return None
        if k == 'z' and isinstance(v, bytes) or k == 'Z' and isinstance(v, str) or k == 'P' and isinstance(v, (int, bytes, str)):
            return self(v) if k != 'P' or isinstance(v, int) else v
        if k in 'zP' and isinstance(v, (Array, _Pointer, _Ref)) or k == 'P' and isinstance(v, CFuncPtr):
            return v
        if hasattr(v, '_as_parameter_'):
            return self.from_param(v._as_parameter_)
        if k in 'zZP':
            raise TypeError('wrong type')
        try:
            return self(v)
        except TypeError:
            raise TypeError('wrong type') from None


class PyCArrayType(_Meta):
    def __new__(meta, name, bases, ns):
        c = super().__new__(meta, name, bases, ns)
        if name != 'Array':
            if not hasattr(c, '_length_'):
                raise AttributeError("class must define a '_length_' attribute")
            if not hasattr(c, '_type_'):
                raise AttributeError("class must define a '_type_' attribute")
            c._size, c._align = c._type_._size * c._length_, c._type_._align
        return c

    def from_param(self, v):
        if getattr(self._type_, '_type_', None) == 'c' and isinstance(v, bytes):
            if len(v) > self._length_:
                raise ValueError('Invalid length')
            return self(*v)
        if isinstance(v, tuple):
            return self(*v)
        return super().from_param(v)


class PyCPointerType(_Meta):
    _size = _align = 8

    def __new__(meta, name, bases, ns):
        c = super().__new__(meta, name, bases, ns)
        c._size = c._align = 8
        return c

    def set_type(self, t):
        self._type_ = t

    def from_param(self, v):
        if v is None or isinstance(v, self):
            return v
        if isinstance(v, self._type_):
            return byref(v)
        if isinstance(v, _Ref) and isinstance(v._obj, self._type_) or isinstance(v, (Array, _Pointer)) and v._type_ is self._type_:
            return v
        return super().from_param(v)


class PyCFuncPtrType(_Meta):
    def __new__(meta, name, bases, ns):
        c = super().__new__(meta, name, bases, ns)
        c._size = c._align = 8
        return c


def _is_simple(c):
    return isinstance(c, PyCSimpleType) and _SimpleCData in c.__bases__


def _lay(c, fields, union):
    pack = getattr(c, '_pack_', 0)
    size = 0 if union else getattr(c, '_size', 0)
    align = max(1, getattr(c, '_align', 1))
    bits = None
    names = list(getattr(c, '_names', ()))
    for f in fields:
        if not isinstance(f, tuple) or len(f) not in (2, 3) or not isinstance(f[0], str) or not isinstance(f[1], _Meta):
            raise TypeError('_fields_ must be a sequence of (name, C type) pairs')
        name, t = f[0], f[1]
        a = min(t._align, pack) if pack else t._align
        align = max(align, a)
        if len(f) == 3 and not union:
            w = f[2]
            if bits and bits[0]._size == t._size and bits[2] + w <= t._size * 8:
                o, b = bits[1], bits[2]
            else:
                o, b = (size + a - 1) // a * a, 0
                size = o + t._size
            bits = [t, o, b + w]
            type.__setattr__(c, name, CField(name, t, o, (b, w)))
        else:
            bits = None
            o = 0 if union else (size + a - 1) // a * a
            size = max(size, t._size) if union else o + t._size
            type.__setattr__(c, name, CField(name, t, o, None))
        names.append((name, t))
        if name in getattr(c, '_anonymous_', ()):
            for n, _ in t._names:
                g = getattr(t, n)
                type.__setattr__(c, n, CField(n, g._t, o + g.offset, g._bits))
    c._names, c._align, c._size = names, align, (size + align - 1) // align * align


class PyCStructType(_Meta):
    _union = False

    def __new__(meta, name, bases, ns):
        c = super().__new__(meta, name, bases, ns)
        if '_fields_' in ns:
            c._fields_ = ns['_fields_']
        elif not hasattr(c, '_size'):
            c._size, c._align, c._names = 0, 1, []
        return c

    def __setattr__(self, name, v):
        super().__setattr__(name, v)
        if name == '_fields_':
            _lay(self, v, self._union)


class UnionType(PyCStructType):
    _union = True


class CField:
    def __init__(self, name, t, offset, bits):
        self.name, self._t, self.offset, self._bits = name, t, offset, bits
        self.size = t._size if not bits else bits[1] << 16 | bits[0]

    def __repr__(self):
        if self._bits:
            return f'<Field type={self._t.__name__}, ofs={self.offset}:{self._bits[0]}, bits={self._bits[1]}>'
        return f'<Field type={self._t.__name__}, ofs={self.offset}, size={self.size}>'

    def __get__(self, o, c=None):
        if o is None:
            return self
        v = self._t._at(o._b, o._o + self.offset)
        if self._bits:
            n = v.value >> self._bits[0] & (1 << self._bits[1]) - 1
            if self._t._type_ in 'bhilq' and n >> self._bits[1] - 1:
                n -= 1 << self._bits[1]
            return n
        return v.value if _is_simple(self._t) or issubclass(self._t, Array) and getattr(self._t._type_, '_type_', '') == 'c' else v

    def __set__(self, o, v):
        x = self._t._at(o._b, o._o + self.offset)
        if self._bits:
            m = (1 << self._bits[1]) - 1
            x.value = x.value & ~(m << self._bits[0]) | (int(v) & m) << self._bits[0]
        else:
            x._set(v)


class _CData:
    _b_base_ = None
    _b_needsfree_ = True
    _objects = None

    def __new__(cls, *args, **kw):
        o = object.__new__(cls)
        if not hasattr(cls, '_size'):
            raise TypeError('abstract class')
        o._b, o._o, o._size = _Block(bytearray(cls._size)), 0, cls._size
        return o

    def _raw(self):
        return bytes(self._b.data[self._o:self._o + self._size])

    def _put(self, data):
        self._b.data[self._o:self._o + len(data)] = data

    def _address(self):
        return _place(self._b) + self._o

    def _set(self, v):
        if isinstance(v, type(self)):
            self._put(v._raw())
            self._b.hold.update(v._b.hold)
        elif isinstance(v, tuple):
            self._put(type(self)(*v)._raw())
        elif isinstance(v, (bytes, str)) and hasattr(self, 'value'):
            self.value = v
        else:
            raise TypeError(f'expected {type(self).__name__} instance, got {type(v).__name__}')

    def __buffer__(self, flags):
        return memoryview(self._b.data)[self._o:self._o + self._size]

    def __bytes__(self):
        return self._raw()

    def __reduce__(self):
        raise ValueError('ctypes objects containing pointers cannot be pickled')


class _SimpleCData(_CData, metaclass=PyCSimpleType):
    _swap = False

    def __init__(self, value=None):
        if value is not None:
            self.value = value

    def _get(self):
        k, raw = self._type_, self._raw()
        if self._swap:
            raw = raw[::-1]
        if k == 'c':
            return raw
        if k in 'zZPO':
            at = int.from_bytes(raw, 'little')
            if k == 'O':
                if not at:
                    raise ValueError('PyObject is NULL')
                return self._b.hold[self._o]
            if not at:
                return None
            return at if k == 'P' else _bytes_at(at) if k == 'z' else _wide(at)
        if k == 'u':
            return chr(int.from_bytes(raw, 'little'))
        if k == '?':
            return raw != b'\0'
        if k == 'g':
            k, raw = 'd', raw[:8]
        return _struct.unpack('<' + {'l': 'q', 'L': 'Q'}.get(k, k), raw)[0]  # a long has eight bytes here

    def _set(self, v):
        k = self._type_
        if isinstance(v, _SimpleCData) and type(v) is type(self):
            v = v.value
        if k in _whole:
            if not hasattr(v, '__index__'):
                raise TypeError(f"'{type(v).__name__}' object cannot be interpreted as an integer" if not isinstance(v, float) else 'int expected instead of float instance')
            self._put((v.__index__() & (1 << 8 * self._size) - 1).to_bytes(self._size, 'big' if self._swap else 'little'))
        elif k in 'fdg':
            if not hasattr(v, '__float__') and not hasattr(v, '__index__'):
                raise TypeError(f'must be real number, not {type(v).__name__}')
            self._put(_struct.pack('<>'[self._swap] + (k if k != 'g' else 'd'), float(v)))
        elif k == 'c':
            if isinstance(v, int) and 0 <= v < 256:
                v = bytes([v])
            if not isinstance(v, (bytes, bytearray)) or len(v) != 1:
                raise TypeError('one character bytes, bytearray or integer expected')
            self._put(v)
        elif k == '?':
            self._put(b'\1' if v else b'\0')
        elif k == 'u':
            if not isinstance(v, str) or len(v) != 1:
                raise TypeError(f'unicode string expected instead of {type(v).__name__} instance')
            self._put(ord(v).to_bytes(4, 'little'))
        elif k == 'O':
            self._b.hold[self._o] = v
            self._put(id(v).to_bytes(8, 'little'))
        else:
            if v is None:
                at = 0
            elif isinstance(v, int):
                at = v & (1 << 64) - 1
            elif k == 'z' and isinstance(v, bytes):
                at, self._b.hold[self._o] = _keep(v)
            elif k == 'Z' and isinstance(v, str):
                at, self._b.hold[self._o] = _keep(v.encode('utf-32-le') + b'\0\0\0')
            else:
                what = {'z': 'bytes', 'Z': 'unicode string'}.get(k)
                raise TypeError(f'{what} or integer address expected instead of {type(v).__name__} instance' if what else 'cannot be converted to pointer')
            self._put(at.to_bytes(8, 'little'))

    value = property(_get, lambda self, v: self._set(v))

    def __bool__(self):
        return any(self._raw())

    def __repr__(self):
        c = type(self)
        if not _is_simple(c):
            return object.__repr__(self)
        k = c._type_
        if k in 'zZ':
            at = int.from_bytes(self._raw(), 'little')
            return f'{c.__name__}({at or None})'
        return f'{c.__name__}({self.value!r})'


def _wide(at, n=-1):
    if n < 0:
        s = ''
        while (c := int.from_bytes(_bytes_at(at, 4), 'little')):
            s, at = s + chr(c), at + 4
        return s
    return _bytes_at(at, n * 4).decode('utf-32-le')


class Array(_CData, metaclass=PyCArrayType):
    def __init__(self, *args):
        for i, v in enumerate(args):
            self[i] = v

    def _one(self, i):
        n = self._length_
        if i < 0:
            i += n
        if not 0 <= i < n:
            raise IndexError('invalid index')
        t = self._type_
        return t._at(self._b, self._o + i * t._size)

    def __getitem__(self, i):
        if isinstance(i, slice):
            l = [self[j] for j in range(*i.indices(self._length_))]
            k = getattr(self._type_, '_type_', '')
            return b''.join(l) if k == 'c' else ''.join(l) if k == 'u' else l
        x = self._one(i.__index__())
        return x.value if _is_simple(self._type_) else x

    def __setitem__(self, i, v):
        if isinstance(i, slice):
            r = range(*i.indices(self._length_))
            if len(v) != len(r):
                raise ValueError('Can only assign sequence of same size')
            for j, y in zip(r, v):
                self[j] = y
            return
        self._one(i.__index__())._set(v)

    def __len__(self):
        return self._length_

    def __iter__(self):
        return (self[i] for i in range(self._length_))

    def _chars(self):
        if getattr(self._type_, '_type_', '') == 'c':
            return self._raw().split(b'\0')[0]
        if getattr(self._type_, '_type_', '') == 'u':
            return self._raw().decode('utf-32-le').split('\0')[0]
        raise AttributeError(f"'{type(self).__name__}' object has no attribute 'value'")

    def _setchars(self, v):
        if getattr(self._type_, '_type_', '') == 'u':
            v = v.encode('utf-32-le')
        elif not isinstance(v, bytes):
            raise TypeError(f'bytes expected instead of {type(v).__name__} instance')
        if len(v) > self._size:
            raise ValueError('byte string too long')
        self._put(v + b'\0' * (len(v) < self._size))

    value = property(_chars, _setchars)

    @property
    def raw(self):
        if getattr(self._type_, '_type_', '') != 'c':
            raise AttributeError(f"'{type(self).__name__}' object has no attribute 'raw'")
        return self._raw()

    @raw.setter
    def raw(self, v):
        if len(v) > self._size:
            raise ValueError('byte string too long')
        self._put(bytes(v))


class Structure(_CData, metaclass=PyCStructType):
    def __init__(self, *args, **kw):
        names = self._names
        for (n, _), v in zip(names, args):
            if n in kw:
                raise TypeError(f'duplicate values for field {n!r}')
            setattr(self, n, v)
        if len(args) > len(names):
            raise TypeError('too many initializers')
        for n, v in kw.items():
            setattr(self, n, v)


class Union(_CData, metaclass=UnionType):
    __init__ = Structure.__init__


class _Pointer(_CData, metaclass=PyCPointerType):
    def __init__(self, target=None):
        if target is not None:
            if not isinstance(target, self._type_):
                raise TypeError(f'expected {self._type_.__name__} instead of {type(target).__name__}')
            self.contents = target

    def _to(self):
        return int.from_bytes(self._raw(), 'little')

    def __bool__(self):
        return self._to() != 0

    @property
    def contents(self):
        if not self._to():
            raise ValueError('NULL pointer access')
        return self._type_.from_address(self._to())

    @contents.setter
    def contents(self, v):
        if not isinstance(v, self._type_):
            raise TypeError(f'expected {self._type_.__name__} instead of {type(v).__name__}')
        self._b.hold[self._o] = v._b
        self._put(v._address().to_bytes(8, 'little'))

    def _set(self, v):
        if v is None:
            self._put(bytes(8))
        elif isinstance(v, Array) and v._type_ is self._type_:
            self._b.hold[self._o] = v._b
            self._put(v._address().to_bytes(8, 'little'))
        else:
            super()._set(v)

    def __getitem__(self, i):
        if isinstance(i, slice):
            if i.stop is None:
                raise ValueError('slice stop is required')
            l = [self[j] for j in range(i.start or 0, i.stop, i.step or 1)]
            return b''.join(l) if getattr(self._type_, '_type_', '') == 'c' else l
        if not self._to():
            raise ValueError('NULL pointer access')
        x = self._type_.from_address(self._to() + i * self._type_._size)
        return x.value if _is_simple(self._type_) else x

    def __setitem__(self, i, v):
        if not self._to():
            raise ValueError('NULL pointer access')
        self._type_.from_address(self._to() + i * self._type_._size)._set(v)


class _Ref:
    def __init__(self, o, offset=0):
        self._obj, self._off = o, offset

    def _address(self):
        return self._obj._address() + self._off

    def __repr__(self):
        return f"<cparam 'P' ({self._address():#x})>"


_Ref.__name__ = _Ref.__qualname__ = 'CArgObject'


def _data(o):
    if not isinstance(o, _CData):
        raise TypeError('invalid type')
    return o


def sizeof(o):
    if isinstance(o, _CData):
        return o._size
    if isinstance(o, _Meta) and hasattr(o, '_size'):
        return o._size
    raise TypeError('this type has no size')


def alignment(o):
    return (o if isinstance(o, type) else type(o))._align


def addressof(o):
    return _data(o)._address()


def byref(o, offset=0):
    if not isinstance(o, _CData):
        raise TypeError(f'byref() argument must be a ctypes instance, not {type(o).__name__!r}')
    return _Ref(o, offset)


def POINTER(t):
    if t in _pointer_type_cache:
        return _pointer_type_cache[t]
    if isinstance(t, str):
        c = PyCPointerType('LP_' + t, (_Pointer,), {'__module__': '__main__'})
        _pointer_type_cache[id(c)] = c
        return c
    if t is None:
        from ctypes import c_void_p
        return c_void_p
    if not isinstance(t, _Meta):
        raise TypeError('_type_ must have storage info')
    c = _pointer_type_cache[t] = PyCPointerType('LP_' + t.__name__, (_Pointer,), {'_type_': t, '__module__': '__main__'})
    return c


def pointer(o):
    return POINTER(type(_data(o)))(o)


def resize(o, n):
    if n < type(o)._size:
        raise ValueError(f'minimum size is {type(o)._size}')
    o._b.data.extend(bytes(max(0, n - len(o._b.data))))
    o._size = n


def get_errno():
    return _errno


def set_errno(n):
    global _errno
    old, _errno = _errno, n
    return old


def buffer_info(o):
    return '<' + getattr(o, '_type_', 'B'), 0, ()


# Functions.

_libs = {}
_tables = {}  # of the libraries that are not libc: their functions, by handle
_OURS = {'libcuda': ('_cuda', 'driver'), 'libcudart': ('_cuda', 'runtime'), 'libnvidia-ml': ('_nvml', 'table')}


def _table(handle):
    return _tables.get(handle, _c)


def _addressed(at):
    """The function at an address that dlsym gave."""
    return next((f for t in (_c, *_tables.values()) for f in t.values() if id(f) == at), None)


def _name_of(dll):
    return dll._name or 'python3'


def dlopen(name, mode=0):
    if name is None:
        return 1
    s = _os.fsdecode(name)
    dirs = [''] if '/' in s else ['/lib/x86_64-linux-gnu/', '/usr/lib/x86_64-linux-gnu/', '/usr/local/lib/', '/lib64/']
    if not any(_os.path.exists(d + s) for d in dirs) and s.split('.so')[0] not in ('libc', 'libm', 'libpthread', 'libdl', 'librt', 'libutil'):
        raise OSError(f'{s}: cannot open shared object file: No such file or directory')
    base = s.rsplit('/', 1)[-1].split('.so')[0]
    at = _place(_libs.setdefault(s, _Block(bytearray(8))))
    if base in _OURS:
        _tables[at] = getattr(__import__(_OURS[base][0]), _OURS[base][1])
    elif base not in ('libc', 'libm', 'libpthread', 'libdl', 'librt'):
        _cell.unknown('ctypes: ' + s)
    return at


def dlsym(handle, name):
    t = _table(handle)
    if name not in t:
        raise OSError(f'undefined symbol: {name}')
    return id(t[name])


def dlclose(handle):
    return 0


def _word(v):
    if isinstance(v, (_Pointer, CFuncPtr)):
        return int.from_bytes(v._raw(), 'little')
    if isinstance(v, _SimpleCData):
        if v._type_ in 'zZP':
            return int.from_bytes(v._raw(), 'little')
        return v.value[0] if v._type_ == 'c' else v.value
    if isinstance(v, (Array, _Ref)):
        return v._address()
    if isinstance(v, bytes):
        return _keep(v)[0]
    if isinstance(v, str):
        return _keep(v.encode('utf-32-le') + b'\0\0\0')[0]
    return 0 if v is None else v


class CFuncPtr(_CData, metaclass=PyCFuncPtrType):
    _restype_ = None
    _argtypes_ = None
    _flags_ = 1

    def __init__(self, arg=None, *more):
        self._f = self._callable = self._direct = None
        self._restype, self._argtypes, self.errcheck = type(self)._restype_, type(self)._argtypes_, None
        if isinstance(arg, tuple):
            name, dll = arg
            t = _table(dll._handle)
            f = t.get(name)
            if f is None:
                if t is not _c and name[:2] in ('cu', 'nv'):
                    _cell.unknown(f'ctypes: {name}()')
                if t is _c and name in _known:
                    _cell.unknown(f'ctypes: {name}()')
                    f = _known[name]
                else:
                    raise AttributeError(f'{_name_of(dll)}: undefined symbol: {name}')
            self._f = f
            self.__name__ = name
        elif isinstance(arg, int) and arg in _builtin_calls:
            self._f = self._direct = _builtin_calls[arg]
            return
        elif isinstance(arg, int):
            self._f = lambda *a: _crash('ctypes: a call of machine code')
            self._put((arg & (1 << 64) - 1).to_bytes(8, 'little'))
            self._f = _addressed(arg) or self._f
            return
        elif callable(arg):
            self._callable = arg
        elif arg is not None:
            raise TypeError('argument must be callable or integer function address')
        else:
            return
        self._put(id(self).to_bytes(8, 'little'))
        _calls[id(self)] = self

    @property
    def restype(self):
        return self._restype

    @restype.setter
    def restype(self, t):
        if t is not None and not callable(t):
            raise TypeError('restype must be a type, a callable, or None')
        self._restype = t

    @property
    def argtypes(self):
        return self._argtypes

    @argtypes.setter
    def argtypes(self, l):
        if l is not None:
            l = tuple(l)
            for i, t in enumerate(l):
                if not hasattr(t, 'from_param'):
                    raise TypeError(f'item {i + 1} in _argtypes_ has no from_param method')
        self._argtypes = l

    def __bool__(self):
        return self._f is not None or self._callable is not None

    def __call__(self, *args):
        global _errno
        if self._direct is not None:
            return self._direct(*args)
        types = self._argtypes or ()
        if len(args) < len(types):
            raise TypeError(f'this function takes at least {len(types)} argument{"s" * (len(types) != 1)} ({len(args)} given)')
        out = []
        for i, v in enumerate(args):
            try:
                if i < len(types):
                    v = types[i].from_param(v)
                elif hasattr(v, '_as_parameter_'):
                    v = v._as_parameter_
                if v is not None and not isinstance(v, (int, bytes, str, _CData, _Ref)):
                    raise TypeError(f"Don't know how to convert parameter {i + 1}")
            except Exception as e:
                raise ArgumentError(f'argument {i + 1}: {type(e).__name__}: {e}') from None
            out.append(v)
        if self._callable is not None:
            r = self._callable(*[v.value if isinstance(v, _SimpleCData) else v for v in out])
        elif self._f is None:
            _crash()
        else:
            _sys.stdout.flush()
            try:
                r = self._f(*[_word(v) for v in out])
            except OSError as e:
                _errno, r = e.errno or 0, -1
            except TypeError as e:  # C does not count what it is given, and takes what lies about for the rest
                if e.__traceback__ is None:  # or it is from a function of the visitor's
                    _crash(f'ctypes: {getattr(self, "__name__", "?")}() with {len(out)} arguments')
                raise
        t = self._restype
        if t is None:
            r = None
        elif isinstance(t, type) and issubclass(t, _SimpleCData):
            x = t()
            if t._type_ in 'zZPO' and not isinstance(r, int):
                x.value = r
            elif isinstance(r, float) or t._type_ in 'fdg':
                x.value = r
            elif t._type_ == 'c':
                x.value = bytes([r & 255])
            else:
                x._put((int(r or 0) & (1 << 8 * x._size) - 1).to_bytes(x._size, 'little'))
            r = x.value if _is_simple(t) else x
        elif isinstance(t, PyCPointerType):
            x = t()
            x._put((int(r or 0) & (1 << 64) - 1).to_bytes(8, 'little'))
            r = x
        elif not isinstance(t, _Meta):
            r = t(r)
        if self.errcheck is not None:
            r = self.errcheck(r, self, args)
        return r

    def __repr__(self):
        return f'<{type(self).__name__} object at {id(self):#x}>'


_calls = {}


def _signed(n, bits=32):
    n &= (1 << bits) - 1
    return n - (1 << bits) if n >> bits - 1 else n


def _s(at):
    return _os.fsdecode(_bytes_at(at)) if at else None


def _fail(n):
    global _errno
    _errno = n
    return -1


def _vector(at):
    l = []
    while at and (p := int.from_bytes(_bytes_at(at, 8), 'little')):
        l.append(_s(p))
        at += 8
    return l


def _format(at, args):
    s, out, args = _bytes_at(at).decode('latin1'), [], list(args)
    i = 0
    while i < len(s):
        if s[i] != '%':
            out.append(s[i])
            i += 1
            continue
        j = i + 1
        while j < len(s) and s[j] in '-+ #0123456789.*hlqjzt':
            j += 1
        if j == len(s):
            break
        spec, k = s[i:j].translate({ord(c): None for c in 'hlqjzt'}), s[j]
        i = j + 1
        if k == '%':
            out.append('%')
            continue
        while '*' in spec:
            spec = spec.replace('*', str(_signed(args.pop(0))), 1)
        v = args.pop(0) if args else 0
        wide = 'l' in s[i - 2 - (j - i):j]
        if k in 'di':
            v = _signed(v, 64 if wide else 32)
        elif k in 'uxXo':
            v &= (1 << (64 if wide else 32)) - 1
            k = 'd' if k == 'u' else k
        elif k == 's':
            v = _bytes_at(v).decode('latin1') if v else '(null)'
        elif k == 'c':
            v = chr(v & 255)
        elif k == 'p':
            v, k = hex(v) if v else '(nil)', 's'
        elif isinstance(v, int) and k in 'feEgGaA':
            v = 0.0
        try:
            out.append((spec + k) % v)
        except ValueError:
            out.append(spec + k)
    return ''.join(out).encode('latin1')


_held = b''


def _out(b):
    # C holds what it prints until the end, unless that is a terminal.
    global _held
    if not _held:
        import atexit
        atexit.unregister(_flush)
        atexit.register(_flush)
    _held += b
    if _os.isatty(1) or len(_held) > 4096:
        _flush()
    return len(b)


def _flush(*_):
    global _held
    if _held:
        b, _held = _held, b''
        _os.write(1, b)
    return 0


def _malloc(n):
    return _alloc(max(n, 1)) if n < 1 << 26 else 0


def _free(at):
    if at:
        b, o = _find(at)
        if o:
            _os.write(2, b'free(): invalid pointer\n')
            _os.abort()
    return 0


def _realloc(at, n):
    new = _malloc(n)
    if at and new:
        b, o = _find(at)
        _store(new, bytes(b.data[o:o + n]))
    return new


def _mmap(at, n, prot, flags, fd, off):
    import mmap
    if not 0 < n < 1 << 26:
        _fail(_e.ENOMEM if n else _e.EINVAL)
        return -1
    if prot & 4:
        _cell.unknown('ctypes: mmap() of memory for machine code')
    new = _alloc(n)
    if fd != -1 and not flags & 32 and _signed(fd) >= 0:
        _store(new, _os.pread(fd, n, off))
    return new


def _syscall(n, *a):
    f = _calls_by_number.get(n)
    if f is None:
        _cell.unknown(f'ctypes: syscall({n})')
        return _fail(_e.ENOSYS)
    return f(*a)


def _none(r=0):
    return lambda *a: r


def _os_call(f, *kinds):
    def call(*a):
        r = f(*[_s(v) if k == 's' else _signed(v) if k == 'i' else v for k, v in zip(kinds, a)])
        return r if isinstance(r, int) else 0
    return call


def _read(fd, at, n):
    b = _os.read(fd, n)
    _store(at, b)
    return len(b)


def _prctl(op, *a):
    if op == 15 and a:
        name = _bytes_at(a[0])[:15]
        _cell.rename(_os.fsdecode(name))
        return 0
    if op == 16 and a:
        with open('/proc/self/comm', 'rb') as f:
            _store(a[0], f.read().strip() + b'\0')
        return 0
    return 0


def _getcwd(at, n):
    b = _os.getcwdb() + b'\0'
    if len(b) > n:
        _fail(_e.ERANGE)
        return 0
    _store(at, b)
    return at


def _gethostname(at, n):
    _store(at, (_os.uname().nodename.encode() + b'\0')[:n])
    return 0


def _uname(at):
    _store(at, b''.join(s.encode()[:64].ljust(65, b'\0') for s in (*_os.uname(), '(none)')))
    return 0


def _time(at=0):
    import time
    n = int(time.time())
    if at:
        _store(at, n.to_bytes(8, 'little'))
    return n


def _sleep(n, unit=1):
    import time
    time.sleep(n * unit)
    return 0


def _strerror(n):
    return _keep(_os.strerror(_signed(n)).encode())[0]


def _perror(at):
    p = _bytes_at(at) + b': ' if at else b''
    _os.write(2, p + _os.strerror(_errno).encode() + b'\n')
    return 0


def _strtol(at, end=0, base=10):
    import re
    s = _bytes_at(at).decode('latin1')
    m = re.match(r'\s*[-+]?(0[xX])?[0-9a-zA-Z]*', s)
    for j in range(m.end(), 0, -1):
        try:
            n = int(s[:j], base)
            break
        except ValueError:
            n = j = 0
    if end:
        _store(end, (at + j).to_bytes(8, 'little'))
    return n


def _compare(a, b):
    return (a > b) - (a < b)


def _copy(a, b, n=-1):
    d = _bytes_at(b, n) if n >= 0 else _bytes_at(b) + b'\0'
    _store(a, d)
    return a


def _strncpy(a, b, n):
    _store(a, _bytes_at(b)[:n].ljust(n, b'\0'))
    return a


def _strcat(a, b):
    _store(a + len(_bytes_at(a)), _bytes_at(b) + b'\0')
    return a


def _set_bytes(at, c, n):
    _store(at, bytes([c & 255]) * n)
    return at


def _getenv(at):
    v = _os.environb.get(_bytes_at(at))
    return _keep(v)[0] if v is not None else 0


def _qsort(at, n, size, f):
    import functools
    f = _calls.get(f)
    if f is None:
        _crash()
    t = (f._argtypes or [None])[0]
    x, y = _alloc(size), _alloc(size)

    def compare(a, b):
        _store(x, a)
        _store(y, b)
        p, q = t(), t()
        p._put(x.to_bytes(8, 'little'))
        q._put(y.to_bytes(8, 'little'))
        return f(p, q)
    d = _bytes_at(at, n * size)
    _store(at, b''.join(sorted([d[i:i + size] for i in range(0, len(d), size)], key=functools.cmp_to_key(compare))))
    return 0


def _real(name):
    def f(*a):
        import math
        try:
            return float(getattr(math, name)(*a))
        except ValueError:
            return float('nan')
    return f


def _exit(n):
    _flush()
    _os._exit(n & 255)


def _snprintf(at, n, form, *a):
    b = _format(form, a)
    if n:
        _store(at, b[:n - 1] + b'\0')
    return len(b)


def _sprintf(at, form, *a):
    b = _format(form, a)
    _store(at, b + b'\0')
    return len(b)


def _system(at):
    _flush()
    return _os.system(_bytes_at(at)) if at else 1


def _refused(*a):
    return _fail(_e.EPERM)


_c = {
    'getpid': lambda *a: _os.getpid(), 'getppid': lambda *a: _os.getppid(), 'getuid': lambda *a: _os.getuid(), 'geteuid': lambda *a: _os.geteuid(),
    'getgid': lambda *a: _os.getgid(), 'getegid': lambda *a: _os.getegid(), 'fork': lambda *a: _os.fork(), 'vfork': lambda *a: _os.fork(), 'setsid': lambda *a: _os.setsid() or _os.getpid(),
    'setuid': _os_call(_os.setuid, 'i'), 'setgid': _os_call(_os.setgid, 'i'), 'seteuid': _os_call(_os.seteuid, 'i'), 'setegid': _os_call(_os.setegid, 'i'),
    'setreuid': _os_call(_os.setreuid, 'i', 'i'), 'setregid': _os_call(_os.setregid, 'i', 'i'), 'setresuid': _os_call(_os.setresuid, 'i', 'i', 'i'), 'setresgid': _os_call(_os.setresgid, 'i', 'i', 'i'),
    'kill': _os_call(_os.kill, 'i', 'i'), 'system': _system, 'chdir': _os_call(_os.chdir, 's'), 'chroot': _os_call(_os.chroot, 's'), 'mkdir': _os_call(_os.mkdir, 's', 'i'), 'rmdir': _os_call(_os.rmdir, 's'),
    'unlink': _os_call(_os.unlink, 's'), 'remove': _os_call(_os.remove, 's'), 'rename': _os_call(_os.rename, 's', 's'), 'chmod': _os_call(_os.chmod, 's', 'i'), 'chown': _os_call(_os.chown, 's', 'i', 'i'),
    'symlink': _os_call(_os.symlink, 's', 's'), 'link': _os_call(_os.link, 's', 's'), 'umask': _os_call(_os.umask, 'i'), 'access': lambda p, m: 0 if _os.access(_s(p), m) else _fail(_e.ENOENT if not _os.path.exists(_s(p)) else _e.EACCES),
    'open': lambda p, f, m=0o600, *a: _os.open(_s(p), f, m), 'close': _os_call(_os.close, 'i'), 'read': _read, 'write': lambda fd, at, n: _os.write(fd, _bytes_at(at, n)),
    'dup': _os_call(_os.dup, 'i'), 'dup2': _os_call(_os.dup2, 'i', 'i'), 'lseek': lambda fd, o, w: _os.lseek(fd, _signed(o, 64), w), 'isatty': lambda fd: int(_os.isatty(fd)), 'nice': _os_call(_os.nice, 'i'),
    'execv': lambda p, v: _os.execv(_s(p), _vector(v)), 'execvp': lambda p, v: _os.execvp(_s(p), _vector(v)), 'execve': lambda p, v, e: _os.execve(_s(p), _vector(v), dict(x.split('=', 1) for x in _vector(e))),
    'execl': lambda p, *a: _os.execv(_s(p), [_s(x) for x in a if x]), 'execlp': lambda p, *a: _os.execvp(_s(p), [_s(x) for x in a if x]), 'memfd_create': lambda n, f=0: _os.memfd_create(_s(n), f), 'fexecve': lambda fd, v, e: _os.execve(f'/proc/self/fd/{fd}', _vector(v), {}),
    'printf': lambda f, *a: _out(_format(f, a)), 'puts': lambda s: _out(_bytes_at(s) + b'\n'), 'putchar': lambda c: _out(bytes([c & 255])) and c, 'fflush': _flush, 'sprintf': _sprintf, 'snprintf': _snprintf, 'perror': _perror,
    'strlen': lambda s: len(_bytes_at(s)), 'strcpy': _copy, 'strncpy': _strncpy, 'strcat': _strcat, 'strcmp': lambda a, b: _compare(_bytes_at(a), _bytes_at(b)), 'strncmp': lambda a, b, n: _compare(_bytes_at(a)[:n], _bytes_at(b)[:n]),
    'strdup': lambda s: _keep(_bytes_at(s))[0], 'strchr': lambda s, c: s + i if (i := _bytes_at(s).find(c & 255)) >= 0 else 0, 'strstr': lambda s, x: s + i if (i := _bytes_at(s).find(_bytes_at(x))) >= 0 else 0, 'strerror': _strerror,
    'atoi': lambda s: _strtol(s), 'atol': lambda s: _strtol(s), 'strtol': _strtol, 'strtoul': _strtol, 'abs': lambda n: abs(_signed(n)), 'labs': lambda n: abs(_signed(n, 64)), 'toupper': lambda c: ord(chr(c).upper()), 'tolower': lambda c: ord(chr(c).lower()),
    'malloc': _malloc, 'calloc': lambda n, m: _malloc(n * m), 'realloc': _realloc, 'free': _free, 'memcpy': _copy, 'memmove': _copy, 'memset': _set_bytes, 'memcmp': lambda a, b, n: _compare(_bytes_at(a, n), _bytes_at(b, n)), 'qsort': _qsort,
    'mmap': _mmap, 'munmap': _none(), 'mprotect': _none(), 'mlock': _none(), 'mlockall': _none(), 'getpagesize': _none(4096), 'syscall': _syscall, 'prctl': _prctl, 'ptrace': _none(), 'personality': _none(),
    'getenv': _getenv, 'setenv': lambda k, v, o=1: _os.environ.__setitem__(_s(k), _s(v)) or 0, 'unsetenv': lambda k: _os.environ.pop(_s(k), None) and 0 or 0, 'getcwd': _getcwd, 'gethostname': _gethostname, 'uname': _uname, 'gettid': lambda *a: _os.getpid(),
    'time': _time, 'sleep': _sleep, 'usleep': lambda n: _sleep(n, 1e-6), 'exit': _exit, '_exit': lambda n: _os._exit(n & 255), 'abort': lambda: _os.abort(), 'sync': _none(), 'srand': lambda n: __import__('random').seed(n) or 0, 'rand': lambda: __import__('random').randrange(1 << 31),
    'unshare': _refused, 'setns': _refused, 'mount': _refused, 'umount': _refused, 'umount2': _refused, 'reboot': _refused, 'daemon': lambda a, b: _daemon(a, b), 'dlopen': lambda n, m: dlopen(_s(n)), 'dlsym': dlsym, 'dlclose': dlclose, 'dlerror': _none(),
    'sched_getcpu': _none(3), 'sysconf': lambda n: _os.sysconf(n), 'get_nprocs': lambda: _os.cpu_count(), 'signal': _none(), 'alarm': lambda n: __import__('signal').alarm(n), 'Py_GetVersion': lambda: _keep(_sys.version.encode())[0], 'PyGILState_Check': _none(1),
    'PyThreadState_SetAsyncExc': _none(1), 'Py_IsInitialized': _none(1),
}
for _n in 'sqrt sin cos tan asin acos atan sinh cosh tanh exp log log2 log10 pow atan2 fabs floor ceil fmod cbrt hypot'.split():
    _c[_n] = _real(_n)


def _daemon(nochdir, noclose):
    if _os.fork():
        _os._exit(0)
    _os.setsid()
    if not nochdir:
        _os.chdir('/')
    if not noclose:
        fd = _os.open('/dev/null', 2)
        for i in 0, 1, 2:
            _os.dup2(fd, i)
    return 0


_calls_by_number = {0: _read, 1: _c['write'], 2: _c['open'], 3: _c['close'], 9: _mmap, 10: _c['mprotect'], 39: _c['getpid'], 57: _c['fork'], 59: _c['execve'], 60: _c['_exit'], 62: _c['kill'], 63: _uname, 101: _c['ptrace'], 102: _c['getuid'], 105: _c['setuid'],
                    110: _c['getppid'], 157: _prctl, 165: _refused, 186: _c['getpid'], 272: _refused, 308: _refused, 319: _c['memfd_create'], 322: lambda fd, p, v, e, f=0: _os.execve(_s(p) or f'/proc/self/fd/{fd}', _vector(v), {})}

# What libc has and this has not: a call fails, and is logged.
_known = {n: (lambda *a: _fail(_e.ENOSYS)) for n in '''socket connect bind listen accept send recv sendto recvfrom setsockopt getsockopt select poll epoll_create epoll_wait inotify_init inotify_add_watch
fopen fclose fread fwrite fgets fputs fprintf fscanf scanf sscanf popen pclose opendir readdir closedir stat lstat fstat getpwnam getpwuid getspnam getaddrinfo gethostbyname inet_addr inet_ntoa htons ioctl fcntl flock
pthread_create pthread_join sigaction sigprocmask clone process_vm_readv process_vm_writev pipe pipe2 waitpid wait getrlimit setrlimit getrusage clock_gettime nanosleep gettimeofday localtime strftime sysinfo
sched_setaffinity setpriority capset capget init_module finit_module bpf keyctl add_key pivot_root swapon swapoff acct sethostname splice tee vmsplice sendfile strtok strsep getopt'''.split()}


def call_function(at, args):
    return CFuncPtr(at)(*args)


call_cdeclfunction = call_function


_string_at_addr, _wstring_at_addr, _cast_addr, _memmove_addr, _memset_addr = 1, 2, 3, 4, 5


def _cast(o, _, t):
    x = t()
    if isinstance(o, _CData):
        x._b.hold[-1] = o._b
    x._put((_word(o) & (1 << 64) - 1).to_bytes(8, 'little'))
    return x


def _string_at(p, n=-1):
    if isinstance(p, bytes):
        return p if n < 0 else p[:n]
    return _bytes_at(_word(p), n)


_builtin_calls = {1: _string_at, 2: lambda p, n=-1: _wide(_word(p), n), 3: _cast, 4: lambda a, b, n: _copy(_word(a), _word(b), n), 5: lambda a, c, n: _set_bytes(_word(a), c, n)}
