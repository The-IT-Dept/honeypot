import types as _types

import _board
import _gpu


class OutOfMemoryError(MemoryError):
    pass


OutOfMemoryError.__module__ = 'cupy.cuda.memory'
_board_ = _board.Board('cupy', lambda n, now, all_: OutOfMemoryError('Out of memory allocating {:,} bytes (allocated so far: {:,} bytes).'.format(n, now)))


memory = _types.SimpleNamespace(OutOfMemoryError=OutOfMemoryError)


class CUDARuntimeError(RuntimeError):
    def __init__(self, status, text):
        self.status = status
        super().__init__(text)


CUDARuntimeError.__module__ = 'cupy_backends.cuda.api.runtime'


def _known(i):
    n = len(_gpu.order())
    if not n:
        raise CUDARuntimeError(100, 'cudaErrorNoDevice: no CUDA-capable device is detected')
    if not 0 <= i < n:
        raise CUDARuntimeError(101, 'cudaErrorInvalidDevice: invalid device ordinal')
    return _gpu.cards()[i]


def _count():
    if not _gpu.order():
        raise CUDARuntimeError(100, 'cudaErrorNoDevice: no CUDA-capable device is detected')
    return len(_gpu.order())


def _properties(i):
    c = _known(i)
    bus = int(c.bus.split(':')[1], 16)
    return {'name': c.name.encode(), 'totalGlobalMem': c.total - c.kept, 'major': c.major, 'minor': c.minor, 'multiProcessorCount': c.units, 'clockRate': c.max_clock * 1000, 'pciBusID': bus, 'pciDeviceID': 0, 'pciDomainID': 0, 'integrated': 0, 'ECCEnabled': 1, 'maxThreadsPerBlock': 1024, 'warpSize': 32, 'sharedMemPerBlock': 49152, 'uuid': bytes.fromhex(c.uuid.removeprefix('GPU-').replace('-', ''))}


def _version():
    import _num
    a, _, b = _num._cuda()[0].partition('.')
    return int(a) * 1000 + int(b or 0) * 10


def _use(i):
    _known(i)
    _board_.at = i


def _info(i=None):
    _known(_board_.at)
    return _gpu.room(_board_.card())


runtime = _types.SimpleNamespace(CUDARuntimeError=CUDARuntimeError, getDeviceCount=_count, getDeviceProperties=_properties, getDevice=lambda: _board_.at, setDevice=_use, memGetInfo=_info, driverGetVersion=_version, runtimeGetVersion=_version,
                                 deviceSynchronize=lambda: _gpu.wait(_board_.card()))


class Device:
    def __init__(self, i=None):
        self.id = _board_.at if i is None else int(i)

    def use(self):
        _use(self.id)

    def __enter__(self):
        self._was = _board_.at
        _use(self.id)
        return self

    def __exit__(self, *a):
        _board_.at = self._was

    def synchronize(self):
        _gpu.wait(_board_.card(self.id))

    __int__ = __index__ = lambda self: self.id
    __eq__ = lambda self, o: isinstance(o, Device) and o.id == self.id
    __hash__ = lambda self: self.id
    mem_info = property(lambda self: _gpu.room(_board_.card(self.id)))
    compute_capability = property(lambda self: '%d%d' % (_known(self.id).major, _known(self.id).minor))
    pci_bus_id = property(lambda self: _known(self.id).bus[4:])
    attributes = property(lambda self: {'ComputeCapabilityMajor': _known(self.id).major, 'ComputeCapabilityMinor': _known(self.id).minor, 'MultiProcessorCount': _known(self.id).units})

    def __repr__(self):
        return '<CUDA Device %d>' % self.id


class Stream:
    null = None

    def __init__(self, *a, **kw):
        pass

    def synchronize(self):
        _gpu.wait(_board_.card())

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


Stream.null = Stream()


def get_current_stream():
    return Stream.null


class MemoryPool:
    def __init__(self, *a, **kw):
        pass

    def used_bytes(self):
        return _board_.used(_board_.at)

    def total_bytes(self):
        return _board_.pool.get(_board_.at, 0)

    def free_bytes(self):
        return self.total_bytes() - self.used_bytes()

    def free_all_blocks(self, *a, **kw):
        _board_.let()

    def malloc(self, n):
        import cupy
        return cupy.zeros(n, dtype='uint8')

    def set_limit(self, *a, **kw):
        pass


def set_allocator(*a):
    pass


set_pinned_memory_allocator = set_allocator


def is_available():
    return bool(_gpu.order())


def get_cuda_path():
    return '/usr/local/cuda'
