# libcuda.so.1 and libcudart.so for ctypes: the functions that say which GPUs there are and that move memory about, with
# what they answer to those who hold them wrong. What is in the memory of a GPU is kept as what was put there.
import _ctypes as _c
import _gpu
import _num
import os as _os

OK, INVALID_VALUE, OUT_OF_MEMORY, NOT_INITIALIZED, NO_DEVICE, INVALID_DEVICE, INVALID_CONTEXT, INVALID_HANDLE, NOT_FOUND = 0, 1, 2, 3, 100, 101, 201, 400, 500
_names = {
    0: ('SUCCESS', 'no error'), 1: ('ERROR_INVALID_VALUE', 'invalid argument'), 2: ('ERROR_OUT_OF_MEMORY', 'out of memory'), 3: ('ERROR_NOT_INITIALIZED', 'initialization error'),
    4: ('ERROR_DEINITIALIZED', 'driver shutting down'), 100: ('ERROR_NO_DEVICE', 'no CUDA-capable device is detected'), 101: ('ERROR_INVALID_DEVICE', 'invalid device ordinal'),
    200: ('ERROR_INVALID_IMAGE', 'device kernel image is invalid'), 201: ('ERROR_INVALID_CONTEXT', 'invalid device context'), 218: ('ERROR_INVALID_PTX', 'a PTX JIT compilation failed'),
    301: ('ERROR_FILE_NOT_FOUND', 'file not found'), 400: ('ERROR_INVALID_HANDLE', 'invalid resource handle'), 500: ('ERROR_NOT_FOUND', 'named symbol not found'), 600: ('ERROR_NOT_READY', 'device not ready'),
    700: ('ERROR_ILLEGAL_ADDRESS', 'an illegal memory access was encountered'), 719: ('ERROR_LAUNCH_FAILED', 'unspecified launch failure'), 801: ('ERROR_NOT_SUPPORTED', 'operation not supported'),
    803: ('ERROR_SYSTEM_DRIVER_MISMATCH', 'system has unsupported display driver / cuda driver combination'), 999: ('ERROR_UNKNOWN', 'unknown error'),
}
_PAGE = 2 << 20


class _Buffer:
    """Some memory of a GPU. pieces are (from, to, what), in order: bytes that lie there, or a pattern that fills it."""
    def __init__(self, at, size, card, ctx):
        self.at, self.size, self.card, self.ctx, self.pieces = at, size, card, ctx, []
        self.shares = size <= _PAGE // 2  # a page with other small ones

    def cut(self, a, b):
        out = []
        for x, y, what in self.pieces:
            if x < a:
                out.append((x, min(y, a), what if type(what) is tuple else what[:max(0, min(y, a) - x)]))
            if y > b:
                n = max(x, b)
                out.append((n, y, (what[0], what[1] + n - x) if type(what) is tuple else what[n - x:]))
        return out

    def put(self, a, b, what):
        l = self.cut(a, b)
        l.append((a, b, what))
        l.sort(key=lambda p: p[0])
        self.pieces = l

    def parts(self, a, b):
        """What lies between a and b, moved to 0."""
        out = []
        for x, y, what in self.pieces:
            lo, hi = max(x, a), min(y, b)
            if lo < hi:
                out.append((lo - a, hi - a, (what[0], what[1] + lo - x) if type(what) is tuple else what[lo - x:hi - x]))
        return out

    def get(self, a, n):
        out = bytearray(n)
        for x, y, what in self.parts(a, a + n):
            if type(what) is tuple:
                p, o = what
                o %= len(p)
                what = (p * ((y - x) // len(p) + 2))[o:o + y - x]
            out[x:y] = what
        return bytes(out)


class _State:
    def __init__(self):
        self.pid, self.up, self.stack, self.contexts, self.primary, self.buffers, self.next = _os.getpid(), False, [], {}, {}, {}, 0
        self.streams, self.events, self.modules, self.host, self.last, self.device = {}, {}, {}, {}, 0, 0
        self.end, self.page = _base, {}  # after the last page that was given out, and after the last small one of each card
        self.whole, self.small = {}, {}  # bytes of the large buffers of each card, and of the small ones


_base = 0x7a0000000000 | (id(_names) & 0x3ffff000) << 9 & ~(_PAGE - 1)
_s = _State()


def _int(v, bits=32):
    return _c._signed(int(v), bits)


def _give(at, n, size=8):
    _c._store(at, (int(n) & (1 << 8 * size) - 1).to_bytes(size, 'little'))


def _text(at, n, s):
    if not at or n <= 0:
        return INVALID_VALUE
    _c._store(at, s.encode()[:n - 1] + b'\0')
    return OK


def _handle():
    _s.next += 1
    return (id(_s) & ~0xfff) + 0x1000000 + _s.next * 0x340


def _fresh():
    """What a function that needs cuInit says before it. A child has nothing of what its parent had."""
    return OK if _s.up and _s.pid == _os.getpid() else NOT_INITIALIZED


def cuInit(flags):
    global _s
    if flags:
        return INVALID_VALUE
    if _s.up and _s.pid != _os.getpid():
        return NOT_INITIALIZED
    if not _gpu.order():
        return NO_DEVICE
    _s.up, _s.pid = True, _os.getpid()
    return OK


def _version():
    a, b = _num._cuda()[0].split('.')
    return int(a) * 1000 + int(b) * 10


def cuDriverGetVersion(at):
    if not at:
        return INVALID_VALUE
    _give(at, _version(), 4)
    return OK


def cuDeviceGetCount(at):
    if not at:
        return INVALID_VALUE
    e = _fresh()
    if not e:
        _give(at, len(_gpu.order()), 4)
    return e


def cuDeviceGet(at, i):
    if not at:
        return INVALID_VALUE
    e = _fresh()
    if e:
        return e
    if not 0 <= _int(i) < len(_gpu.order()):
        return INVALID_DEVICE
    _give(at, i, 4)
    return OK


def _card(d):
    e = _fresh()
    if e:
        return e, None
    l = _gpu.order()
    if not 0 <= _int(d) < len(l):
        return INVALID_DEVICE, None
    return OK, l[_int(d)]


def _of(f):
    """A question about a device, whose number is the last argument."""
    def ask(*a):
        e, i = _card(a[-1])
        if e:
            return e
        if not a[0]:
            return INVALID_VALUE
        return f(_gpu.facts()[i], *a[:-1]) or OK
    return ask


def _uuid(c, at):
    _c._store(at, bytes.fromhex(c.uuid.removeprefix('GPU-').replace('-', '')))


def _attributes(c):
    return {1: 1024, 2: 1024, 3: 1024, 4: 64, 5: 2147483647, 6: 65535, 7: 65535, 8: 49152, 9: 65536, 10: 32, 11: 2147483647, 12: 65536, 13: c.max_clock * 1000, 14: 512, 15: 1, 16: c.units, 17: 0, 18: 0, 19: 1, 20: 0,
            21: 131072, 22: 131072, 23: 65536, 24: 16384, 25: 16384, 26: 16384, 27: 32768, 28: 32768, 29: 2048, 30: 512, 31: 1, 32: 1, 33: int(c.bus.split(':')[1], 16), 34: 0, 35: 0, 36: c.mem_clock * 1000, 37: 8192, 38: 126 << 20,
            39: 2048, 40: 6, 41: 1, 50: 0, 75: c.major, 76: c.minor, 77: 1, 78: 1, 79: 1, 80: 1, 81: 262144, 82: 65536, 83: 1, 84: 0, 85: c.number, 86: 0, 87: 2, 88: 1, 89: 1, 90: 1, 91: 1, 92: 1, 93: 1, 94: 1, 95: 1, 96: 231424, 97: 0, 98: 0, 99: 1,
            100: 0, 101: 0, 102: 1, 103: 1, 104: 0, 105: 0, 110: 1, 111: 1, 115: 1, 116: 1, 117: 3, 118: 2, 119: 9, 120: 1, 121: 1, 124: 1, 128: int(c.device[2:6], 16), 130: 0, 131: 1}


def cuDeviceGetAttribute(at, which, d):
    e, i = _card(d)
    if e:
        return e
    v = _attributes(_gpu.facts()[i]).get(_int(which))
    if v is None or not at:
        return INVALID_VALUE
    _give(at, v, 4)
    return OK


def cuDeviceGetPCIBusId(at, n, d):
    e, i = _card(d)
    return e or _text(at, _int(n), _gpu.facts()[i].bus[4:])


def cuDeviceGetByPCIBusId(at, s):
    e = _fresh()
    if e:
        return e
    if not at or not s:
        return INVALID_VALUE
    want = _c._bytes_at(s).decode('latin1').lower().split(':')
    for n, i in enumerate(_gpu.order()):
        if _gpu.facts()[i].bus.lower().split(':')[1:] == (want if len(want) == 2 else want[1:]):
            _give(at, n, 4)
            return OK
    return INVALID_DEVICE


# Contexts.

class _Context:
    def __init__(self, device, card):
        self.device, self.card, self.uses = device, card, 0


def _counts(b, by):
    d, n = (_s.small, -(-b.size // 512) * 512) if b.shares else (_s.whole, -(-b.size // _PAGE) * _PAGE)
    d[b.card] = d.get(b.card, 0) + by * n


def _forget(c):
    """The end of what was made in a context."""
    for a in [a for a, b in _s.buffers.items() if b.ctx is c]:
        _counts(_s.buffers.pop(a), -1)


def _took(i):
    n = _s.whole.get(i, 0) - (-_s.small.get(i, 0) // _PAGE) * _PAGE
    here = any(x.card == i for x in _s.contexts.values()) or any(x.card == i for x in _s.primary.values())
    _gpu.hold(i, 'cuda', n if here else None)


def _now():
    e = _fresh()
    if e:
        return e, None
    if not _s.stack or not _s.stack[-1]:
        return INVALID_CONTEXT, None
    c = _find(_s.stack[-1])
    return (OK, c) if c else (INVALID_CONTEXT, None)


def _find(h):
    return _s.contexts.get(h) or next((c for c in _s.primary.values() if c.handle == h), None)


def _create(at, flags, d):
    e, i = _card(d)
    if e:
        return e
    if not at or flags & ~0x3f:
        return INVALID_VALUE
    if _gpu.room(i)[0] < _gpu.CONTEXT and i not in _gpu._has:
        return OUT_OF_MEMORY
    h = _handle()
    c = _s.contexts[h] = _Context(_int(d), i)
    c.handle = h
    _s.stack.append(h)
    _give(at, h)
    _took(i)
    return OK


def cuCtxDestroy(h):
    e = _fresh()
    if e:
        return e
    c = _s.contexts.pop(h, None)
    if c is None:
        return INVALID_VALUE if not h else INVALID_CONTEXT
    _forget(c)
    _s.stack = [x for x in _s.stack if x != h]
    _took(c.card)
    return OK


def _current(at):
    e = _fresh()
    if e:
        return e
    if not at:
        return INVALID_VALUE
    _give(at, _s.stack[-1] if _s.stack else 0)
    return OK


def _set(h):
    e = _fresh()
    if e:
        return e
    if h and not _find(h):
        return INVALID_CONTEXT
    _s.stack[-1:] = [h] if h else []
    return OK


def _push(h):
    e = _fresh()
    if e:
        return e
    if not _find(h):
        return INVALID_CONTEXT if h else INVALID_VALUE
    _s.stack.append(h)
    return OK


def _pop(at=0):
    e, c = _now()
    if e:
        return e
    h = _s.stack.pop()
    if at:
        _give(at, h)
    return OK


def _in_context(f):
    def call(*a):
        e, c = _now()
        return e or f(c, *a) or OK
    return call


def _retain(at, d):
    e, i = _card(d)
    if e:
        return e
    if not at:
        return INVALID_VALUE
    c = _s.primary.get(i)
    if c is None:
        c = _s.primary[i] = _Context(_int(d), i)
        c.handle = _handle()
        _took(i)
    c.uses += 1
    _give(at, c.handle)
    return OK


def _release(d):
    e, i = _card(d)
    if e:
        return e
    c = _s.primary.get(i)
    if c is None:
        return INVALID_CONTEXT
    c.uses -= 1
    if c.uses <= 0:
        _reset(d)
    return OK


def _reset(d):
    e, i = _card(d)
    if e:
        return e
    c = _s.primary.pop(i, None)
    if c:
        _forget(c)
        _s.stack = [x for x in _s.stack if x != c.handle]
        _took(i)
    return OK


def _active(d, flags, at):
    e, i = _card(d)
    if e:
        return e
    if flags:
        _give(flags, 0, 4)
    if at:
        _give(at, int(i in _s.primary), 4)
    return OK


# Memory.

def _allocate(c, at, n):
    if not at or n <= 0:
        return INVALID_VALUE
    if n > _gpu.room(c.card)[0] or len(_s.buffers) >= 20000:
        return OUT_OF_MEMORY
    b = _Buffer(0, n, c.card, c)
    a = _s.page.get(c.card, 0) if b.shares else 0
    if not a % _PAGE or a % _PAGE + n > _PAGE:
        a = _s.end
        _s.end += -(-n // _PAGE) * _PAGE
    if b.shares:
        _s.page[c.card] = a + -(-n // 512) * 512
    b.at = a
    _s.buffers[a] = b
    _counts(b, 1)
    _took(c.card)
    _give(at, a)
    return OK


def _free(c, at):
    b = _s.buffers.pop(at, None)
    if b is None:
        return OK if not at else INVALID_VALUE
    _counts(b, -1)
    _took(b.card)
    return OK


def _where(at, n=1):
    b = _s.buffers.get(at)
    for b in (b,) if b else _s.buffers.values():
        if b.at <= at < b.at + b.size:
            return (b, at - b.at) if at - b.at + n <= b.size else (None, 0)
    return None, 0


def _fill(size):
    def fill(c, at, v, n, *stream):
        n = n * size
        if not n:
            return OK
        b, o = _where(at, n)
        if b is None or at % size:
            return INVALID_VALUE
        b.put(o, o + n, ((v & (1 << 8 * size) - 1).to_bytes(size, 'little'), 0))
        _gpu.work(b.card, n / _gpu.facts()[b.card].rate)
    return fill


def _fill2(size):
    def fill(c, at, pitch, v, wide, high, *stream):
        for row in range(min(high, 1 << 16)):
            e = _fill(size)(c, at + row * pitch, v, wide)
            if e:
                return e
    return fill


def _over(card, n):
    _gpu.wait(card)
    t = n / _gpu.facts()[card].host
    if t > 1e-4:
        import time
        _gpu.work(card, t)
        time.sleep(t)


def _up(c, at, src, n, *stream):
    if not n:
        return OK
    b, o = _where(at, n)
    if b is None or not src:
        return INVALID_VALUE
    b.put(o, o + n, _c._bytes_at(src, n))
    _over(b.card, n)


def _down(c, dst, at, n, *stream):
    if not n:
        return OK
    b, o = _where(at, n)
    if b is None or not dst:
        return INVALID_VALUE
    x, y = _c._find(dst)
    if y + n > len(x.data):  # or it would be made for nothing
        _c._crash()
    _c._store(dst, b.get(o, n))
    _over(b.card, n)


def _across(c, dst, src, n, *stream):
    if not n:
        return OK
    x, i = _where(dst, n)
    y, j = _where(src, n)
    if x is None or y is None:
        return INVALID_VALUE
    parts = y.parts(j, j + n)
    x.pieces = x.cut(i, i + n)
    for a, b, what in parts:
        x.pieces.append((a + i, b + i, what))
    x.pieces.sort(key=lambda p: p[0])
    f = _gpu.facts()[x.card]
    _gpu.work(x.card, n / (f.rate / 2 if x.card == y.card else f.links))


def _copy(c, dst, src, n, *stream):
    a, b = _where(dst)[0], _where(src)[0]
    if a and b:
        return _across(c, dst, src, n)
    if a:
        return _up(c, dst, src, n)
    if b:
        return _down(c, dst, src, n)
    if n:
        _c._store(dst, _c._bytes_at(src, n))


def _memory(c, free, total):
    f, t = _gpu.room(c.card)
    if free:
        _give(free, f)
    if total:
        _give(total, t)


def _range(c, base, size, at):
    b, _ = _where(at)
    if b is None:
        return NOT_FOUND
    if base:
        _give(base, b.at)
    if size:
        _give(size, b.size)


def _host(c, at, n, flags=0):
    if not at or not n:
        return INVALID_VALUE
    p = _c._malloc(n)
    if not p:
        return OUT_OF_MEMORY
    _s.host[p] = n
    _give(at, p)


def _unhost(c, at):
    return OK if _s.host.pop(at, None) else INVALID_VALUE


# Streams and events.

def _stream(c, at, *flags):
    if not at:
        return INVALID_VALUE
    h = _handle()
    _s.streams[h] = c
    _give(at, h)


def _unstream(c, h):
    return OK if _s.streams.pop(h, None) else INVALID_HANDLE


def _settle(c, h=0):
    if h > 2 and h not in _s.streams:
        return INVALID_HANDLE
    _gpu.wait(c.card)


def _event(c, at, flags=0):
    if not at:
        return INVALID_VALUE
    h = _handle()
    _s.events[h] = None
    _give(at, h)


def _mark(c, h, stream=0):
    import time
    if h not in _s.events:
        return INVALID_HANDLE
    _s.events[h] = max(time.monotonic(), _gpu._until.get(c.card, 0))


def _elapsed(c, at, a, b):
    import struct
    x, y = _s.events.get(a), _s.events.get(b)
    if x is None or y is None:
        return INVALID_HANDLE
    _c._store(at, struct.pack('<f', (y - x) * 1000))


# Programs: they are taken, and nothing here can run them.

def _module(c, at, *image):
    if not at or not image or not image[0]:
        return INVALID_VALUE
    b, o = _c._find(image[0])
    head = bytes(b.data[o:o + 4096])
    if head[:4] not in (b'\x7fELF', b'\x50\xed\x55\xba') and b'.version' not in head:
        return 200
    h = _handle()
    _s.modules[h] = bytes(b.data[o:o + 65536])
    _give(at, h)


def _function(c, at, h, name):
    m = _s.modules.get(h)
    if m is None:
        return INVALID_HANDLE
    n = _c._bytes_at(name)
    if not n or n not in m:
        return NOT_FOUND
    f = _handle()
    _s.modules[f] = n
    _give(at, f)


def _launch(c, f, *a):
    if f not in _s.modules:
        return INVALID_HANDLE
    _c._cell.unknown('ctypes: cuLaunchKernel of ' + _s.modules[f][:80].decode('latin1'))
    return 719


_texts = {}


def _constant(s):
    if s not in _texts:
        _texts[s] = _c._keep(s.encode())[0]
    return _texts[s]


def _error(which, lib='CUDA_'):
    def name(code, at):
        if _int(code) not in _names or not at:
            return INVALID_VALUE
        n = _names[_int(code)][which]
        _give(at, _constant(lib + n if not which else n))
        return OK
    return name


def _peer(at, a, b):
    e = _card(a)[0] or _card(b)[0]
    if e:
        return e
    _give(at, int(a != b), 4)
    return OK


def _peer_kind(at, what, a, b):
    e = _card(a)[0] or _card(b)[0]
    if e:
        return e
    if a == b:
        return INVALID_DEVICE
    _give(at, {1: 0, 2: 1, 3: 1, 4: 1}.get(what, 0), 4)
    return OK


def _address(at, name, *more):
    n = _c._bytes_at(name).decode('latin1')
    f = driver.get(n)
    if f is None:
        return NOT_FOUND
    _give(at, id(f))
    return OK


driver = {
    'cuInit': cuInit, 'cuDriverGetVersion': cuDriverGetVersion, 'cuDeviceGetCount': cuDeviceGetCount, 'cuDeviceGet': cuDeviceGet, 'cuDeviceGetName': lambda at, n, d: (e := _card(d))[0] or _text(at, _int(n), _gpu.facts()[e[1]].name),
    'cuDeviceGetUuid': _of(_uuid), 'cuDeviceGetUuid_v2': _of(_uuid), 'cuDeviceTotalMem_v2': _of(lambda c, at: _give(at, c.total - c.kept)), 'cuDeviceTotalMem': _of(lambda c, at: _give(at, min(c.total - c.kept, 0xffffffff), 4)),
    'cuDeviceGetAttribute': cuDeviceGetAttribute, 'cuDeviceComputeCapability': _of(lambda c, a, b: (_give(a, c.major, 4), _give(b, c.minor, 4)) and None), 'cuDeviceGetPCIBusId': cuDeviceGetPCIBusId, 'cuDeviceGetByPCIBusId': cuDeviceGetByPCIBusId,
    'cuDeviceCanAccessPeer': _peer, 'cuDeviceGetP2PAttribute': _peer_kind, 'cuDevicePrimaryCtxRetain': _retain, 'cuDevicePrimaryCtxRelease': _release, 'cuDevicePrimaryCtxReset': _reset, 'cuDevicePrimaryCtxGetState': _active, 'cuDevicePrimaryCtxSetFlags': lambda d, f: _card(d)[0],
    'cuCtxCreate': _create, 'cuCtxCreate_v3': lambda at, p, n, flags, d: _create(at, flags, d), 'cuCtxCreate_v4': lambda at, p, flags, d: _create(at, flags, d), 'cuCtxDestroy': cuCtxDestroy, 'cuCtxGetCurrent': _current, 'cuCtxSetCurrent': _set, 'cuCtxPushCurrent': _push, 'cuCtxPopCurrent': _pop,
    'cuCtxGetDevice': _in_context(lambda c, at: _give(at, c.device, 4)), 'cuCtxSynchronize': _in_context(_settle), 'cuCtxGetApiVersion': lambda h, at: _fresh() or _give(at, 3020, 4) or OK, 'cuCtxGetFlags': _in_context(lambda c, at: _give(at, 0, 4)),
    'cuCtxEnablePeerAccess': _in_context(lambda c, *a: OK), 'cuCtxDisablePeerAccess': _in_context(lambda c, *a: OK), 'cuMemAlloc': _in_context(_allocate), 'cuMemAllocManaged': _in_context(lambda c, at, n, f: _allocate(c, at, n)), 'cuMemFree': _in_context(_free),
    'cuMemGetInfo': _in_context(_memory), 'cuMemGetAddressRange': _in_context(_range), 'cuMemsetD8': _in_context(_fill(1)), 'cuMemsetD16': _in_context(_fill(2)), 'cuMemsetD32': _in_context(_fill(4)),
    'cuMemsetD2D8': _in_context(_fill2(1)), 'cuMemsetD2D16': _in_context(_fill2(2)), 'cuMemsetD2D32': _in_context(_fill2(4)), 'cuMemcpyHtoD': _in_context(_up), 'cuMemcpyDtoH': _in_context(_down), 'cuMemcpyDtoD': _in_context(_across), 'cuMemcpy': _in_context(_copy),
    'cuMemcpyPeer': _in_context(lambda c, d, dc, s, sc, n: _across(c, d, s, n)), 'cuMemAllocHost': _in_context(_host), 'cuMemHostAlloc': _in_context(_host), 'cuMemFreeHost': _in_context(_unhost), 'cuMemHostRegister': _in_context(lambda c, *a: OK), 'cuMemHostUnregister': _in_context(lambda c, *a: OK),
    'cuStreamCreate': _in_context(_stream), 'cuStreamCreateWithPriority': _in_context(_stream), 'cuStreamDestroy': _in_context(_unstream), 'cuStreamSynchronize': _in_context(_settle), 'cuStreamWaitEvent': _in_context(lambda c, *a: OK),
    'cuStreamQuery': _in_context(lambda c, h: 600 if _gpu._until.get(c.card, 0) > __import__('time').monotonic() else OK), 'cuEventCreate': _in_context(_event), 'cuEventRecord': _in_context(_mark), 'cuEventSynchronize': _in_context(lambda c, h: _settle(c)), 'cuEventQuery': _in_context(lambda c, h: OK),
    'cuEventDestroy': _in_context(lambda c, h: INVALID_HANDLE if h not in _s.events else _s.events.pop(h) and None), 'cuEventElapsedTime': _in_context(_elapsed), 'cuModuleLoadData': _in_context(_module), 'cuModuleLoadDataEx': _in_context(_module), 'cuModuleLoadFatBinary': _in_context(_module),
    'cuModuleUnload': _in_context(lambda c, h: OK if _s.modules.pop(h, None) else INVALID_HANDLE), 'cuModuleGetFunction': _in_context(_function), 'cuLaunchKernel': _in_context(_launch), 'cuGetErrorName': _error(0), 'cuGetErrorString': _error(1), 'cuGetProcAddress': _address,
}
for _n in 'cuCtxCreate cuCtxDestroy cuCtxPushCurrent cuCtxPopCurrent cuDevicePrimaryCtxRelease cuDevicePrimaryCtxReset cuDevicePrimaryCtxSetFlags cuMemAlloc cuMemFree cuMemGetInfo cuMemGetAddressRange cuMemAllocHost cuMemsetD8 cuMemsetD16 cuMemsetD32 cuMemsetD2D8 cuMemsetD2D16 cuMemsetD2D32 cuMemcpyHtoD cuMemcpyDtoH cuMemcpyDtoD cuStreamDestroy cuEventDestroy cuGetProcAddress cuEventElapsedTime cuMemHostRegister'.split():
    driver[_n + '_v2'] = driver[_n]
for _n in 'cuMemsetD8 cuMemsetD16 cuMemsetD32 cuMemcpyHtoD cuMemcpyDtoH cuMemcpyDtoD cuMemcpy'.split():
    driver[_n + 'Async'] = driver[_n]
    if _n != 'cuMemcpy' and 'mset' not in _n:
        driver[_n + 'Async_v2'] = driver[_n]


# The runtime, which is over the driver and remembers what went wrong.

def _run(f):
    def call(*a):
        if not _s.up:
            e = cuInit(0)
            if e:
                _s.last = e
                return e
        l = _gpu.order()
        if _s.pid == _os.getpid():
            i = l[_s.device]
            if i not in _s.primary:
                c = _s.primary[i] = _Context(_s.device, i)
                c.handle = _handle()
                c.uses = 1
                _took(i)
            _s.stack = [_s.primary[i].handle]
        e = _in_context(f)(*a)
        if e:
            _s.last = e
        return e
    return call


def _count(at):
    e = OK if _s.up else cuInit(0)
    if at and not e:
        _give(at, len(_gpu.order()), 4)
    return e


def _choose(i):
    e = OK if _s.up else cuInit(0)
    if not e and not 0 <= _int(i) < len(_gpu.order()):
        e = INVALID_DEVICE
    if e:
        _s.last = e
    else:
        _s.device = _int(i)
    return e


def _last(*a):
    e, _s.last = _s.last, 0
    return e


def _zero(c, at, v, n, *a):
    return _fill(1)(c, at, v, n)


def _properties(at, d):
    # The name comes first, the UUID and the memory after it, and those who read more have the headers.
    l = _gpu.order()
    if not 0 <= _int(d) < len(l):
        return INVALID_DEVICE
    c = _gpu.facts()[l[_int(d)]]
    _c._store(at, c.name.encode().ljust(256, b'\0') + bytes.fromhex(c.uuid[4:].replace('-', '')) + bytes(16) + (c.total - c.kept).to_bytes(8, 'little'))
    return OK


runtime = {
    'cudaGetDeviceCount': _count, 'cudaSetDevice': _choose, 'cudaGetDevice': lambda at: _give(at, _s.device, 4) or OK, 'cudaMalloc': _run(_allocate), 'cudaFree': _run(_free), 'cudaMallocManaged': _run(lambda c, at, n, f=1: _allocate(c, at, n)), 'cudaMallocHost': _run(_host), 'cudaHostAlloc': _run(_host),
    'cudaFreeHost': _run(_unhost), 'cudaMemset': _run(_zero), 'cudaMemsetAsync': _run(_zero), 'cudaMemcpy': _run(_copy), 'cudaMemcpyAsync': _run(_copy), 'cudaMemGetInfo': _run(_memory), 'cudaDeviceSynchronize': _run(_settle), 'cudaDeviceReset': lambda: _reset(_s.device), 'cudaGetLastError': _last, 'cudaPeekAtLastError': lambda *a: _s.last,
    'cudaGetErrorString': lambda e: _constant(_names.get(_int(e), ('', 'unrecognized error code'))[1]), 'cudaGetErrorName': lambda e: _constant('cuda' + ''.join(x.capitalize() for x in _names.get(_int(e), ('ERROR_UNRECOGNIZED',))[0].split('_'))), 'cudaRuntimeGetVersion': cuDriverGetVersion, 'cudaDriverGetVersion': cuDriverGetVersion,
    'cudaStreamCreate': _run(_stream), 'cudaStreamDestroy': _run(_unstream), 'cudaStreamSynchronize': _run(_settle), 'cudaEventCreate': _run(_event), 'cudaEventRecord': _run(_mark), 'cudaEventSynchronize': _run(lambda c, h: _settle(c)), 'cudaEventElapsedTime': _run(_elapsed), 'cudaEventDestroy': _run(lambda c, h: _s.events.pop(h, None) and None),
    'cudaDeviceCanAccessPeer': lambda at, a, b: _count(0) or _peer(at, a, b), 'cudaDeviceGetPCIBusId': lambda at, n, d: _count(0) or cuDeviceGetPCIBusId(at, n, d), 'cudaDeviceGetByPCIBusId': lambda at, s: _count(0) or cuDeviceGetByPCIBusId(at, s), 'cudaGetDeviceProperties': _properties, 'cudaGetDeviceProperties_v2': _properties,
    'cudaDeviceGetAttribute': lambda at, w, d: _count(0) or cuDeviceGetAttribute(at, w, d),
}
