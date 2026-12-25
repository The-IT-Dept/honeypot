# libnvidia-ml.so.1: what the cards say of themselves, for ctypes, and for the pynvml in dist, which asks the same.
import struct as _struct

import _gpu
import _num

UNINITIALIZED, INVALID_ARGUMENT, NOT_SUPPORTED, NO_PERMISSION, NOT_FOUND, INSUFFICIENT_SIZE, DRIVER_NOT_LOADED = 1, 2, 3, 4, 6, 7, 9
TEXTS = {0: 'Success', 1: 'Uninitialized', 2: 'Invalid Argument', 3: 'Not Supported', 4: 'Insufficient Permissions', 5: 'Already Initialized', 6: 'Not Found', 7: 'Insufficient Size', 8: 'Insufficient External Power', 9: 'Driver Not Loaded',
         10: 'Timeout', 11: 'Interrupt Request Issue', 12: 'NVML Shared Library Not Found', 13: 'Function Not Found', 14: 'Corrupted infoROM', 15: 'GPU is lost', 16: 'GPU requires restart', 17: 'The operating system has blocked the request.',
         18: 'RM has detected an NVML/RM version mismatch.', 20: 'Insufficient Memory', 999: 'Unknown Error'}
used = [0]


class Fault(Exception):
    def __init__(self, code):
        self.code = code


def init():
    if not _gpu.facts():
        raise Fault(DRIVER_NOT_LOADED)
    used[0] += 1


def shutdown():
    if not used[0]:
        raise Fault(UNINITIALIZED)
    used[0] -= 1


def card(i, now=True):
    if not used[0]:
        raise Fault(UNINITIALIZED)
    l = _gpu.every() if now else _gpu.facts()
    if not isinstance(i, int) or not 0 <= i < len(l):
        raise Fault(INVALID_ARGUMENT)
    return l[i]


def _clock(c, which, most=False):
    l = {0: c.max_clock, 1: c.max_clock, 2: c.mem_clock, 3: 1755} if most else {0: c.clock, 1: c.clock, 2: c.mem_clock, 3: 1410 if c.users else 600}
    if which not in l:
        raise Fault(INVALID_ARGUMENT)
    return l[which]


def _threshold(c, which):
    l = {0: 92, 1: 90, 2: 95, 3: 87}
    if which not in l:
        raise Fault(NOT_SUPPORTED)
    return l[which]


def _link(link, v):
    if not 0 <= link < 18:
        raise Fault(INVALID_ARGUMENT)
    return v


def _never(code=NOT_SUPPORTED):
    def f(*a):
        raise Fault(code)
    return f


def cuda():
    a, b = _num._cuda()[0].split('.')
    return int(a) * 1000 + int(b) * 10


def core():
    return '13.' + _num._cuda()[1]


def _reasons(c):
    return 4 if c.users else 1


# name: (how the answer is written, what is asked besides the card, the question). Answers: I and Q for one number of
# four or eight bytes, II for two of them, and s for text.
ASK = {
    'Name': ('s', 0, lambda c: c.name), 'UUID': ('s', 0, lambda c: c.uuid), 'Serial': ('s', 0, lambda c: c.serial), 'VbiosVersion': ('s', 0, lambda c: c.vbios), 'BoardPartNumber': ('s', 0, lambda c: c.device[2:6] + '-886-A1'),
    'Index': ('I', 0, None), 'MinorNumber': ('I', 0, lambda c: c.number), 'Brand': ('I', 0, lambda c: 14), 'Architecture': ('I', 0, lambda c: 10), 'BoardId': ('I', 0, lambda c: int(c.bus.split(':')[1], 16) << 8), 'MultiGpuBoard': ('I', 0, lambda c: 0),
    'Temperature': ('I', 1, lambda c, k: c.temperature if k == 0 else _never(INVALID_ARGUMENT)()), 'TemperatureThreshold': ('I', 1, _threshold), 'PowerUsage': ('I', 0, lambda c: c.draw), 'PowerManagementLimit': ('I', 0, lambda c: c.limit * 1000), 'EnforcedPowerLimit': ('I', 0, lambda c: c.limit * 1000),
    'PowerManagementDefaultLimit': ('I', 0, lambda c: c.limit * 1000), 'PowerManagementLimitConstraints': ('II', 0, lambda c: (200000, c.limit * 1000)), 'PowerManagementMode': ('I', 0, lambda c: 1), 'PowerState': ('I', 0, lambda c: 0), 'PerformanceState': ('I', 0, lambda c: 0),
    'ClockInfo': ('I', 1, _clock), 'MaxClockInfo': ('I', 1, lambda c, k: _clock(c, k, True)), 'Clock': ('I', 2, lambda c, k, x: _clock(c, k)), 'MaxCustomerBoostClock': ('I', 1, lambda c, k: _clock(c, k, True)), 'ApplicationsClock': ('I', 1, lambda c, k: _clock(c, k, True)),
    'FanSpeed': ('I', 0, _never()), 'NumFans': ('I', 0, lambda c: 0), 'ComputeMode': ('I', 0, lambda c: 0), 'PersistenceMode': ('I', 0, lambda c: 1), 'DisplayMode': ('I', 0, lambda c: 1), 'DisplayActive': ('I', 0, lambda c: 0),
    'EccMode': ('II', 0, lambda c: (1, 1)), 'MigMode': ('II', 0, lambda c: (0, 0)), 'CudaComputeCapability': ('II', 0, lambda c: (c.major, c.minor)), 'EncoderUtilization': ('II', 0, lambda c: (0, 167000)), 'DecoderUtilization': ('II', 0, lambda c: (0, 167000)), 'GpuOperationMode': ('II', 0, _never()),
    'TotalEccErrors': ('Q', 2, lambda c, k, n: 0), 'MemoryErrorCounter': ('Q', 3, lambda c, *a: 0), 'CurrentClocksEventReasons': ('Q', 0, _reasons), 'CurrentClocksThrottleReasons': ('Q', 0, _reasons), 'SupportedClocksEventReasons': ('Q', 0, lambda c: 0x1ff), 'SupportedClocksThrottleReasons': ('Q', 0, lambda c: 0x1ff),
    'CurrPcieLinkGeneration': ('I', 0, lambda c: c.pcie), 'MaxPcieLinkGeneration': ('I', 0, lambda c: c.pcie), 'GpuMaxPcieLinkGeneration': ('I', 0, lambda c: c.pcie), 'CurrPcieLinkWidth': ('I', 0, lambda c: 16), 'MaxPcieLinkWidth': ('I', 0, lambda c: 16), 'PcieSpeed': ('I', 0, lambda c: 32000 << c.pcie - 5), 'PcieReplayCounter': ('I', 0, lambda c: 0),
    'PcieThroughput': ('I', 1, lambda c, k: c.load * (12091 if k == 0 else 9552) + (993 if k == 0 else 817)), 'NumGpuCores': ('I', 0, lambda c: c.units * 128), 'MemoryBusWidth': ('I', 0, lambda c: 8192), 'NumaNodeId': ('I', 0, lambda c: int(c.number > 3)), 'AccountingMode': ('I', 0, lambda c: 0),
    'NvLinkState': ('I', 1, lambda c, l: _link(l, 1)), 'NvLinkVersion': ('I', 1, lambda c, l: _link(l, 5)), 'NvLinkCapability': ('I', 2, lambda c, l, k: _link(l, 1)), 'NvLinkErrorCounter': ('Q', 2, lambda c, l, k: _link(l, 0)), 'NvLinkRemoteDeviceType': ('I', 1, lambda c, l: _link(l, 1)), 'VirtualizationMode': ('I', 0, lambda c: 0),
    'GspFirmwareVersion': ('s', 0, lambda c: _num._cuda()[1]), 'InforomImageVersion': ('s', 0, lambda c: 'G530.0200.00.04' if c.minor else 'G525.0220.00.03'), 'GspFirmwareMode': ('II', 0, lambda c: (1, 1)),
}


def ask(name, i, *a):
    how, n, f = ASK[name]
    c = card(i, name not in ('Name', 'UUID', 'Serial'))
    return i if f is None else f(c, *a)


def memory(c, v2=False):
    """total, reserved, free, used. The first version counts what the driver has among what is used."""
    return c.total, c.kept, c.total - c.kept - c.used, c.used if v2 else c.used + c.kept


def pci(c):
    d, b, x = c.bus.split(':')
    return c.bus, int(d, 16), int(b, 16), 0, int(c.device, 16), int(c.sub, 16)


def index(**by):
    """The card that has something: name=value, compared as text."""
    if not used[0]:
        raise Fault(UNINITIALIZED)
    (k, v), = by.items()
    for i, c in enumerate(_gpu.facts()):
        x = getattr(c, k)
        if x.lower() == v.lower() or k == 'bus' and x.lower().split(':')[-2:] == v.lower().split(':')[-2:]:
            return i
    raise Fault(NOT_FOUND if k == 'uuid' else INVALID_ARGUMENT)


def process(pid):
    for c in _gpu.every():
        for p, _, name in c.users:
            if p == pid:
                return name
    raise Fault(NOT_FOUND)


def _table():
    import _ctypes as c
    base = c._alloc(0x9000)  # a card's handle is an address in here
    keep = {}

    def number(h):
        i, rest = divmod(h - base - 0x100, 0x1100)
        if rest or not 0 <= i < 32:
            raise Fault(INVALID_ARGUMENT)
        return i

    def out(at, v, size=4):
        if not at:
            raise Fault(INVALID_ARGUMENT)
        c._store(at, (int(v) & (1 << 8 * size) - 1).to_bytes(size, 'little'))

    def text(at, n, s):
        if not at:
            raise Fault(INVALID_ARGUMENT)
        b = s.encode() + b'\0'
        if len(b) > n:
            raise Fault(INSUFFICIENT_SIZE)
        c._store(at, b)

    def safe(f):
        def call(*a):
            try:
                return f(*a) or 0
            except Fault as e:
                return e.code
            except TypeError:  # fewer arguments than there are
                return INVALID_ARGUMENT
        return call

    def asked(name):
        how, n, _ = ASK[name]

        def f(h, *a):
            v = ask(name, number(h), *[c._signed(x) for x in a[:n]])
            a = a[n:]
            if how == 's':
                text(a[0], a[1], v)
            elif how == 'II':
                out(a[0], v[0])
                out(a[1], v[1])
            else:
                out(a[0], v, 8 if how == 'Q' else 4)
        return f

    def handle(at, i):
        card(i, False)
        out(at, base + 0x100 + i * 0x1100, 8)

    def memory1(h, at):
        t, _, f, u = memory(card(number(h)))
        c._store(at, _struct.pack('<QQQ', t, f, u))

    def memory2(h, at):
        c._store(at + 8, _struct.pack('<QQQQ', *memory(card(number(h)), True)))

    def use(h, at):
        x = card(number(h))
        c._store(at, _struct.pack('<II', x.load, x.busy))

    def bus(h, at):
        b, d, n, x, dev, sub = pci(card(number(h), False))
        c._store(at, b[4:].encode().ljust(16, b'\0') + _struct.pack('<IIIII', d, n, x, dev, sub) + b.encode().ljust(32, b'\0'))

    def running(shape):
        def f(h, count, at):
            l = card(number(h)).users
            most = int.from_bytes(c._bytes_at(count, 4), 'little')
            out(count, len(l))
            if not l:
                return 0
            if most < len(l) or not at:
                return INSUFFICIENT_SIZE
            c._store(at, b''.join(_struct.pack('<IIQII', p, 0, n << 20, 0xffffffff, 0xffffffff)[:shape] for p, n, _ in l))
        return f

    def count(at):
        if not used[0]:
            raise Fault(UNINITIALIZED)
        out(at, len(_gpu.facts()))

    def by(k):
        return lambda s, at: handle(at, index(**{k: c._bytes_at(s).decode('latin1')}))

    def told(code):
        s = TEXTS.get(c._signed(code), 'Unknown Error')
        if s not in keep:
            keep[s] = c._keep(s.encode())[0]
        return keep[s]

    def ancestor(a, b, at):
        a, b = number(a), number(b)
        out(at, 0 if a == b else 40 if (a > 3) == (b > 3) else 50)

    t = {'nvmlDeviceGet' + n: safe(asked(n)) for n in ASK}
    t.update({
        'nvmlInit': safe(init), 'nvmlInit_v2': safe(init), 'nvmlInitWithFlags': safe(lambda f: init()), 'nvmlShutdown': safe(shutdown), 'nvmlErrorString': told, 'nvmlDeviceGetCount': safe(count), 'nvmlDeviceGetCount_v2': safe(count),
        'nvmlDeviceGetHandleByIndex': safe(lambda i, at: handle(at, i)), 'nvmlDeviceGetHandleByUUID': safe(by('uuid')), 'nvmlDeviceGetHandleBySerial': safe(by('serial')), 'nvmlDeviceGetHandleByPciBusId': safe(by('bus')),
        'nvmlSystemGetDriverVersion': safe(lambda at, n: text(at, n, _num._cuda()[1])), 'nvmlSystemGetNVMLVersion': safe(lambda at, n: text(at, n, core())), 'nvmlSystemGetCudaDriverVersion': safe(lambda at: out(at, cuda())),
        'nvmlSystemGetProcessName': safe(lambda p, at, n: text(at, n, process(p))), 'nvmlDeviceGetMemoryInfo': safe(memory1), 'nvmlDeviceGetMemoryInfo_v2': safe(memory2), 'nvmlDeviceGetUtilizationRates': safe(use), 'nvmlDeviceGetPciInfo': safe(bus),
        'nvmlDeviceGetComputeRunningProcesses': safe(running(16)), 'nvmlDeviceGetComputeRunningProcesses_v2': safe(running(24)), 'nvmlDeviceGetGraphicsRunningProcesses': safe(lambda h, n, at: out(n, 0)), 'nvmlDeviceGetTopologyCommonAncestor': safe(ancestor),
        'nvmlDeviceGetP2PStatus': safe(lambda a, b, k, at: out(at, 0)), 'nvmlDeviceSetPersistenceMode': safe(lambda h, k: None),
    })
    for n in 'HandleByIndex_v2 HandleByPciBusId_v2 PciInfo_v3 PciInfo_v2 ComputeRunningProcesses_v3 GraphicsRunningProcesses_v3'.split():
        k = 'nvmlDeviceGet' + n.rsplit('_', 1)[0]
        t['nvmlDeviceGet' + n] = t[k + '_v2' if n.startswith('Compute') else k]
    t['nvmlSystemGetCudaDriverVersion_v2'] = t['nvmlSystemGetCudaDriverVersion']
    return t


def __getattr__(name):
    if name == 'table':
        globals()['table'] = _table()
        return table  # noqa: F821
    raise AttributeError(name)
