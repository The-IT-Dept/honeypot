import os as _os

import _num

from ._base import OutOfMemoryError, _wait, device

_held = {}  # weak references to the tensors on each card
_top = {}
_at = [0]
_ready = [False]
amp = None


def _cards():
    l = _num._cards()
    seen = _os.environ.get("CUDA_VISIBLE_DEVICES")
    if seen is None:
        return l
    out = []
    for x in seen.split(","):
        x = x.strip()
        found = [c for i, c in enumerate(l) if x == str(i) or x and c[1].startswith(x)]
        if not found:
            break
        out += found[:1]
    return out


def is_available():
    return bool(_cards())


def device_count():
    return len(_cards())


def _lazy_init():
    if not _cards():
        raise RuntimeError("No CUDA GPUs are available")
    _ready[0] = True


init = _lazy_init


def is_initialized():
    return _ready[0]


def _index(d):
    if d is None:
        return _at[0]
    i = d if isinstance(d, int) else device(d).index
    i = _at[0] if i is None else i
    if not 0 <= i < device_count():
        raise AssertionError("Invalid device id") if device_count() else RuntimeError("No CUDA GPUs are available")
    return i


def current_device():
    _lazy_init()
    return _at[0]


def set_device(d):
    _lazy_init()
    i = d if isinstance(d, int) else device(d).index or 0
    if i >= device_count():
        from ._base import _place
        _place(device("cuda", i))
    _at[0] = i


def get_device_name(d=None):
    _lazy_init()
    return _cards()[_index(d)][0]


class _CudaDeviceProperties:
    __module__ = "torch.cuda"

    def __init__(self, c):
        self.name, self.uuid, self.major, self.minor, self.total_memory, self.multi_processor_count = c[0], c[1].removeprefix("GPU-"), c[6], c[7], c[4], c[8]
        self.is_integrated = self.is_multi_gpu_board = 0
        self.pci_bus_id, self.pci_device_id, self.pci_domain_id = int(c[3].split(":")[1], 16), 0, 0

    def __repr__(self):
        return f"_CudaDeviceProperties(name='{self.name}', major={self.major}, minor={self.minor}, total_memory={self.total_memory // 1048576}MB, multi_processor_count={self.multi_processor_count}, uuid={self.uuid}, pci_bus_id={self.pci_bus_id}, pci_device_id={self.pci_device_id}, pci_domain_id={self.pci_domain_id}, L2_cache_size=126MB)"


_CudaDeviceProperties.__name__ = "_CudaDeviceProperties"


def get_device_properties(d=None):
    _lazy_init()
    return _CudaDeviceProperties(_cards()[_index(d)])


def get_device_capability(d=None):
    c = _cards()[_index(d)]
    return c[6], c[7]


def _took(t):
    import weakref
    l = _held.setdefault(t.device.index, {})
    if id(t._g) not in l:
        l[id(t._g)] = (weakref.ref(t._g), t.nbytes)


def memory_allocated(d=None):
    import gc
    i = _index(d)
    if len(_held.get(i, ())) < 5000:
        gc.collect()
    l = _held.get(i, {})
    for k in [k for k, (r, n) in l.items() if r() is None]:
        del l[k]
    n = sum((n + 511) // 512 * 512 for r, n in l.values())
    _top[i] = max(_top.get(i, 0), n)
    return n


def max_memory_allocated(d=None):
    memory_allocated(d)
    return _top.get(_index(d), 0)


def memory_reserved(d=None):
    n = max_memory_allocated(d)
    return -(-n // 2097152) * 2097152


memory_cached = max_memory_reserved = memory_reserved


def mem_get_info(d=None):
    _lazy_init()
    c = _cards()[_index(d)]
    used = c[5] + (memory_reserved(d) + 500 * 1048576 if _held.get(_index(d)) else 0)
    return max(0, c[4] - used), c[4]


def _size(n):
    return f"{n / 1073741824:.2f} GiB" if n >= 1 << 30 else f"{n / 1048576:.2f} MiB" if n >= 1 << 20 else f"{n / 1024:.2f} KiB"


def _room(i, n):
    """Raises the error of a card that is full."""
    if n < 1 << 28:
        return
    free, total = mem_get_info(i)
    if n <= free:
        return
    mine = memory_allocated(i)
    raise OutOfMemoryError(f"CUDA out of memory. Tried to allocate {_size(n)}. GPU {i} has a total capacity of {_size(total)} of which {_size(free)} is free. Including non-PyTorch memory, this process has {_size(mine + 500 * 1048576)} memory in use. Of the allocated memory {_size(mine)} is allocated by PyTorch, and {_size(memory_reserved(i) - mine)} is reserved by PyTorch but unallocated. If reserved but unallocated memory is large try setting PYTORCH_ALLOC_CONF=expandable_segments:True to avoid fragmentation.  See documentation for Memory Management  (https://pytorch.org/docs/stable/notes/cuda.html#environment-variables)")


def empty_cache():
    _top.clear()


def reset_peak_memory_stats(d=None):
    _top.pop(_index(d), None)


reset_max_memory_allocated = reset_peak_memory_stats


def memory_summary(d=None, abbreviated=False):
    return f"|{'PyTorch CUDA memory summary, device ID ' + str(_index(d)):^75}|"


def synchronize(d=None):
    _wait(device("cuda", _index(d)))


def ipc_collect():
    pass


def manual_seed(seed):
    pass


manual_seed_all = manual_seed


def is_bf16_supported(including_emulation=True):
    return True


def get_arch_list():
    return ["sm_75", "sm_80", "sm_86", "sm_90", "sm_100", "sm_120"] if is_available() else []


def temperature(d=None):
    return _cards()[_index(d)][9]


def power_draw(d=None):
    return _cards()[_index(d)][10] * 1000


def utilization(d=None):
    return _cards()[_index(d)][12]


def clock_rate(d=None):
    return _cards()[_index(d)][13]


class Event:
    def __init__(self, enable_timing=False, blocking=False, interprocess=False):
        self._t = 0.0

    def record(self, stream=None):
        import time
        from ._base import _busy
        self._t = max(time.perf_counter(), _busy.get(_at[0], 0))

    def elapsed_time(self, other):
        return (other._t - self._t) * 1000

    def wait(self, stream=None):
        synchronize()

    synchronize = wait


def __getattr__(name):
    if not name.startswith("__"):
        _num._unknown("torch.cuda." + name)
    raise AttributeError(f"module 'torch.cuda' has no attribute '{name}'")
