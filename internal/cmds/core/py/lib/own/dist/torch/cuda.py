import os as _os
import weakref as _weakref

import _gpu
import _num

from ._base import OutOfMemoryError, _wait
from ._base import device as _device

_held = {}  # of each card: the tensors on it, as weak references
_sum = {}  # at most what those take
_cache = {}  # what PyTorch has taken for them
_top = {}
_most = {}
_share = {}
_at = [0]
_ready = [0]  # the process that began with CUDA
_BLOCK = 2097152


class DeferredCudaCallError(Exception):
    pass


class CudaError(RuntimeError):
    pass


def _cards():
    return _gpu.cards()


def _live(d=None):
    return _gpu.cards(True)[_index(d)]


def is_available():
    return bool(_gpu.order())


def device_count():
    return len(_gpu.order())


def _lazy_init():
    me = _os.getpid()
    if _ready[0] == me:
        return
    if _ready[0]:
        raise RuntimeError("Cannot re-initialize CUDA in forked subprocess. To use CUDA with multiprocessing, you must use the 'spawn' start method")
    if not _gpu.facts():
        raise RuntimeError("Found no NVIDIA driver on your system. Please check that you have an NVIDIA GPU and installed a driver from http://www.nvidia.com/Download/index.aspx")
    if not _gpu.order():
        raise RuntimeError("No CUDA GPUs are available")
    _ready[0] = me


def _anew():
    """Makes this a process that has not begun with CUDA."""
    for d in _held, _sum, _cache, _top, _most:
        d.clear()
    _at[0] = _ready[0] = 0


init = _lazy_init


def is_initialized():
    return _ready[0] == _os.getpid()


def is_built():
    return True


def _index(d):
    if d is None:
        return _at[0]
    i = d if isinstance(d, int) else _device(d).index
    i = _at[0] if i is None else i
    if not 0 <= i < device_count():
        raise AssertionError("Invalid device id") if device_count() else RuntimeError("No CUDA GPUs are available")
    return i


def current_device():
    _lazy_init()
    return _at[0]


def set_device(d):
    _lazy_init()
    i = d if isinstance(d, int) else _device(d).index or 0
    if i >= device_count():
        from ._base import _place
        _place(_device("cuda", i))
    _at[0] = i


def get_device_name(d=None):
    _lazy_init()
    return _cards()[_index(d)].name


class _CudaDeviceProperties:
    __module__ = "torch._C"

    def __init__(self, c):
        self.name, self.uuid, self.major, self.minor, self.total_memory, self.multi_processor_count = c.name, c.uuid.removeprefix("GPU-"), c.major, c.minor, c.total - c.kept, c.units
        self.is_integrated = self.is_multi_gpu_board = 0
        self.pci_bus_id, self.pci_device_id, self.pci_domain_id = int(c.bus.split(":")[1], 16), 0, 0

    def __repr__(self):
        return f"_CudaDeviceProperties(name='{self.name}', major={self.major}, minor={self.minor}, total_memory={self.total_memory // 1048576}MB, multi_processor_count={self.multi_processor_count}, uuid={self.uuid}, pci_bus_id={self.pci_bus_id}, pci_device_id={self.pci_device_id}, pci_domain_id={self.pci_domain_id}, L2_cache_size=126MB)"


def get_device_properties(d=None):
    _lazy_init()
    return _CudaDeviceProperties(_cards()[_index(d)])


def get_device_capability(d=None):
    c = _cards()[_index(d)]
    return c.major, c.minor


def _card(i):
    return _gpu.order()[i]


class _Memory:
    """What the tensors that show the same numbers keep. When it goes, so has their memory."""


def _took(t):
    i, n = t.device.index, -(-t.nbytes // 512) * 512
    l = _held.setdefault(i, {})
    c = _card(i)
    _gpu.work(c, 2e-6 + t.nbytes / _gpu.facts()[c].rate)
    old = l.get(t._g.base)
    if old and (m := old[0]()):
        t._memory = m
        return
    _room(i, n)
    if len(l) > 5000:
        if memory_allocated(i) and len(l) > 5000:
            return
    t._memory = m = _Memory()
    # The end of a large one is looked for as soon as a name has something else.
    l[t._g.base] = (_weakref.ref(m), n, _weakref.ref(t) if n > 1 << 26 else None)
    _sum[i] = _sum.get(i, 0) + n
    if _sum[i] > _cache.get(i, 0):
        now = memory_allocated(i)
        if now > _cache.get(i, 0) or i not in _cache:
            step = _BLOCK if n < _BLOCK // 2 else 10 * _BLOCK
            _cache[i] = _cache.get(i, 0) + max(step if n < step else -(-n // _BLOCK) * _BLOCK, -(-(now - _cache.get(i, 0)) // _BLOCK) * _BLOCK)
            _most[i] = max(_most.get(i, 0), _cache[i])
            _gpu.hold(c, "torch", _cache[i])


def _count(i):
    l = _held.get(i, {})
    for k in [k for k, x in l.items() if x[0]() is None]:
        del l[k]
    _sum[i] = sum(x[1] for x in l.values())
    _top[i] = max(_top.get(i, 0), _sum[i])
    return _sum[i]


def memory_allocated(d=None):
    i = _index(d)
    import gc
    gc.collect()
    return _count(i)


def max_memory_allocated(d=None):
    memory_allocated(d)
    return _top.get(_index(d), 0)


def memory_reserved(d=None):
    return _cache.get(_index(d), 0)


def max_memory_reserved(d=None):
    return _most.get(_index(d), 0)


memory_cached, max_memory_cached = memory_reserved, max_memory_reserved


def mem_get_info(d=None):
    _lazy_init()
    i = _card(_index(d))
    if i not in _gpu._has:
        _gpu.hold(i, "torch", 0)
    return _gpu.room(i)


def device_memory_used(d=None):
    return _live(d).used


def _size(n):
    return f"{n / 1073741824:.2f} GiB" if n >= 1 << 30 else f"{n / 1048576:.2f} MiB" if n >= 1 << 20 else f"{n / 1024:.2f} KiB"


def _room(i, n):
    """Raises the error of a card that is full."""
    if n < 1 << 28:
        return
    if n <= _cache.get(i, 0) - _sum.get(i, 0) and i not in _share:
        return
    mine = memory_allocated(i)
    free, total = mem_get_info(i)
    most = _share.get(i)
    if n <= free + _cache.get(i, 0) - mine and (most is None or mine + n <= most * total):
        return
    kept = _cache.get(i, 0) - mine
    limit = "" if most is None else f" {_size(int(most * total))} allowed;"
    raise OutOfMemoryError(f"CUDA out of memory. Tried to allocate {_size(n)}. GPU {i} has a total capacity of {_size(total)} of which {_size(free)} is free. Including non-PyTorch memory, this process has {_size(_gpu.held(_card(i)))} memory in use.{limit} Of the allocated memory {_size(mine)} is allocated by PyTorch, and {_size(kept)} is reserved by PyTorch but unallocated. If reserved but unallocated memory is large try setting PYTORCH_ALLOC_CONF=expandable_segments:True to avoid fragmentation.  See documentation for Memory Management  (https://pytorch.org/docs/stable/notes/cuda.html#environment-variables)")


def set_per_process_memory_fraction(fraction, device=None):
    if not isinstance(fraction, float):
        raise TypeError("Invalid type for fraction argument, must be `float`")
    if not 0 <= fraction <= 1:
        raise ValueError(f"Invalid fraction value: {fraction}. Allowed range: 0~1")
    _share[_index(device)] = fraction


def empty_cache():
    for i in list(_cache):
        n = -(-memory_allocated(i) // _BLOCK) * _BLOCK
        if n < _cache[i]:
            _cache[i] = n
            _gpu.hold(_card(i), "torch", n)


def reset_peak_memory_stats(d=None):
    i = _index(d)
    _top.pop(i, None)
    _most[i] = _cache.get(i, 0)


reset_max_memory_allocated = reset_max_memory_cached = reset_accumulated_memory_stats = reset_peak_memory_stats


def memory_stats(d=None):
    i = _index(d)
    now, n = memory_allocated(i), len(_held.get(i, ()))
    out = {}
    for name, x, top in (("active", n, n), ("active_bytes", now, _top.get(i, 0)), ("allocated_bytes", now, _top.get(i, 0)), ("allocation", n, n), ("reserved_bytes", _cache.get(i, 0), _most.get(i, 0)), ("segment", int(bool(n)), int(bool(n)))):
        for k, v in (("allocated", top), ("current", x), ("freed", top - x), ("peak", top)):
            out[f"{name}.all.{k}"] = v
    out.update({"num_alloc_retries": 0, "num_ooms": 0, "num_sync_all_streams": 0, "num_device_alloc": out["segment.all.allocated"], "num_device_free": 0, "max_split_size": -1})
    return dict(sorted(out.items()))


def memory_stats_as_nested_dict(d=None):
    out = {}
    for k, v in memory_stats(d).items():
        o = out
        *up, last = k.split(".")
        for x in up:
            o = o.setdefault(x, {})
        o[last] = v
    return out


def memory_summary(d=None, abbreviated=False):
    i = _index(d)
    now, top, have, most = memory_allocated(i), _top.get(i, 0), _cache.get(i, 0), _most.get(i, 0)

    def size(n):
        u = 0
        while n >= 1024 * 8 and u < 4:
            n, u = n // 1024, u + 1
        return f"{n:7d} {['B  ', 'KiB', 'MiB', 'GiB', 'TiB'][u]}"
    line, rule = "|" + "=" * 75 + "|\n", "|" + "-" * 75 + "|\n"
    out = line + f"|{f'PyTorch CUDA memory summary, device ID {i}':^75}|\n" + rule + f"|{'            CUDA OOMs: 0':<37}|{'        cudaMalloc retries: 0':<37}|\n" + line
    out += "|        Metric         | Cur Usage  | Peak Usage | Tot Alloc  | Tot Freed  |\n"
    for name, x, y in (("Allocated memory     ", now, top), ("Active memory        ", now, top), ("Requested memory     ", now, top), ("GPU reserved memory  ", have, most)):
        out += rule + f"| {name} |{size(x)} |{size(y)} |{size(y)} |{size(y - x)} |\n"
    return out + line


def list_gpu_processes(d=None):
    c = _live(d)
    return "\n".join([f"GPU:{_index(d)}"] + [f"process {p:>10d} uses {n:>12.3f} MB GPU memory" for p, n, _ in c.users] or ["no processes are running"])


def synchronize(d=None):
    _wait(_device("cuda", _index(d)))


def ipc_collect():
    pass


def manual_seed(seed):
    global _seed
    _seed = int(seed)


_seed = 0
manual_seed_all = manual_seed


def initial_seed():
    return _seed


def get_rng_state(d="cuda"):
    from . import tensor, uint8
    return tensor(list(_seed.to_bytes(8, "little", signed=_seed < 0)) + [0] * 8, dtype=uint8)


def set_rng_state(state, d="cuda"):
    manual_seed(int.from_bytes(bytes(state.tolist()[:8]), "little"))


get_rng_state_all, set_rng_state_all = lambda: [get_rng_state(i) for i in range(device_count())], lambda l: set_rng_state(l[0]) if l else None


def is_bf16_supported(including_emulation=True):
    return True


def get_arch_list():
    return ["sm_75", "sm_80", "sm_86", "sm_90", "sm_100", "sm_120"] if is_available() else []


def get_gencode_flags():
    return " ".join(f"-gencode compute={a.replace('sm_', 'compute_')},code={a}" for a in get_arch_list())


def temperature(d=None):
    return _live(d).temperature


def power_draw(d=None):
    return _live(d).draw


def utilization(d=None):
    return _live(d).load


def memory_usage(d=None):
    return _live(d).busy


def clock_rate(d=None):
    return _live(d).clock


def can_device_access_peer(device, peer_device):
    _lazy_init()
    a, b = _index(device), _index(peer_device)
    return a != b


class Stream:
    __module__ = "torch.cuda"

    def __init__(self, device=None, priority=0, **kw):
        self._i = _index(device)
        self.priority, self.cuda_stream = priority, 0x5a0000000000 + id(self) % (1 << 32)
        self.device = _device("cuda", self._i)

    def synchronize(self):
        synchronize(self._i)

    def query(self):
        import time
        return _gpu._until.get(_card(self._i), 0) <= time.monotonic()

    def wait_event(self, event):
        pass

    def wait_stream(self, stream):
        pass

    def record_event(self, event=None):
        event = event or Event()
        event.record(self)
        return event

    def __repr__(self):
        return f"<torch.cuda.Stream device={self.device} cuda_stream={self.cuda_stream:#x}>"


def current_stream(d=None):
    _lazy_init()
    return Stream(d)


default_stream = current_stream


class _Within:
    def __init__(self, to=None):
        self._to = to._i if isinstance(to, Stream) else _index(to) if to is not None and to != -1 else None

    def __enter__(self):
        self._was = _at[0]
        if self._to is not None:
            _at[0] = self._to
        return self

    def __exit__(self, *args):
        _at[0] = self._was


device = device_of = stream = _Within


class Event:
    def __init__(self, enable_timing=False, blocking=False, interprocess=False):
        self._t = 0.0

    def record(self, stream=None):
        import time
        self._t = max(time.monotonic(), _gpu._until.get(_card(_at[0]), 0))

    def elapsed_time(self, other):
        return (other._t - self._t) * 1000

    def wait(self, stream=None):
        synchronize()

    def query(self):
        import time
        return self._t <= time.monotonic()

    synchronize = wait


amp = __import__("types").ModuleType("torch.cuda.amp")
__import__("sys").modules["torch.cuda.amp"] = amp


class _Scaler:
    def __init__(self, *args, enabled=True, init_scale=65536.0, **kw):
        self._scale, self._on = init_scale, enabled

    def scale(self, loss):
        return loss

    def unscale_(self, optimizer):
        pass

    def step(self, optimizer, *args, **kw):
        return optimizer.step(*args, **kw)

    def update(self, new_scale=None):
        pass

    def get_scale(self):
        return self._scale

    def is_enabled(self):
        return self._on


amp.GradScaler = _Scaler


def __getattr__(name):
    if not name.startswith("__"):
        _num._unknown("torch.cuda." + name)
    raise AttributeError(f"module 'torch.cuda' has no attribute '{name}'")
