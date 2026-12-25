# The part of jax that a test of GPUs uses. The arrays are those of numpy; what is compiled runs as it is written.
import os as _os
import sys as _sys

import numpy as _np

import _board
import _gpu
import _num

__version__ = _num._version('jax') or '0.11.0'


class XlaRuntimeError(RuntimeError):
    pass


XlaRuntimeError.__module__ = 'jaxlib._jax'
_state = _board.Board('jax', lambda n, now, all_: XlaRuntimeError('RESOURCE_EXHAUSTED: Out of memory while trying to allocate %d bytes.' % n))


class Device:
    def __init__(self, i, kind='gpu'):
        self.id, self.platform, self.process_index, self.local_hardware_id = i, kind, 0, i
        self.device_kind = _gpu.cards()[i].name if kind == 'gpu' else 'cpu'
        self.client = type('Client', (), {'platform': 'cuda' if kind == 'gpu' else 'cpu', 'platform_version': 'PJRT C API\ncuda ' + _num._cuda()[0]})()

    def memory_stats(self):
        if self.platform == 'cpu':
            return None
        n, (_, all_) = _state.used(self.id), _gpu.room(_state.card(self.id))
        return {'bytes_in_use': n, 'peak_bytes_in_use': max(n, _state.pool.get(self.id, 0)), 'bytes_limit': int(all_ * 0.75), 'num_allocs': len(_state.live.get(self.id, ())), 'largest_alloc_size': n, 'pool_bytes': _state.pool.get(self.id, 0)}

    def __repr__(self):
        return 'CudaDevice(id=%d)' % self.id if self.platform == 'gpu' else 'CpuDevice(id=%d)' % self.id

    def __str__(self):
        return 'cuda:%d' % self.id if self.platform == 'gpu' else 'TFRT_CPU_%d' % self.id

    def __eq__(self, o):
        return isinstance(o, Device) and (o.id, o.platform) == (self.id, self.platform)

    def __hash__(self):
        return hash((self.id, self.platform))


_found = []


def _start():
    """jax takes three quarters of every card with its first breath, as far as there is so much."""
    if _found:
        return
    asked = _os.environ.get('JAX_PLATFORMS', '')
    if 'cpu' not in asked.split(',')[:1]:
        for i, c in enumerate(_gpu.order()):
            _found.append(Device(i))
            free, all_ = _gpu.room(c)
            share = float(_os.environ.get('XLA_PYTHON_CLIENT_MEM_FRACTION') or 0.75)
            _state.pool[i] = 0
            if _os.environ.get('XLA_PYTHON_CLIENT_PREALLOCATE', 'true').lower() != 'false':
                want = int(all_ * share)
                _state.pool[i] = want if want < free else int(free * 0.8)
            _gpu.hold(c, 'jax', _state.pool[i])
    if not _found:
        if 'cuda' in asked or 'gpu' in asked:
            raise RuntimeError("Unable to initialize backend 'cuda': FAILED_PRECONDITION: No visible GPU devices. (you may need to uninstall the failing plugin package, or set JAX_PLATFORMS=cpu to skip this backend.)")
        _found.append(Device(0, 'cpu'))
        _state.at = -1


def devices(backend=None):
    _start()
    if backend == 'cpu':
        return [Device(0, 'cpu')]
    if backend not in (None, 'gpu', 'cuda', _found[0].platform):
        raise RuntimeError('Unknown backend %s' % backend)
    if backend and _found[0].platform == 'cpu':
        raise RuntimeError('Unknown backend: \'%s\' requested, but no platforms that are instances of %s are present. Platforms present are: cpu' % (backend, backend))
    return list(_found)


local_devices = lambda *a, **kw: devices()
device_count = local_device_count = lambda backend=None: len(devices(backend))
process_count, process_index, host_count, host_id = lambda: 1, lambda: 0, lambda: 1, lambda: 0


def default_backend():
    return devices()[0].platform


class Array(_board.Array):
    _board = _state

    def __new__(cls, a, device=None):
        _start()
        a = _np.asarray(a)
        if a.dtype.name in ('float64', 'int64') and not config.jax_enable_x64:
            a = a.astype({'float64': 'float32', 'int64': 'int32'}[a.dtype.name])
        return _board.Array.__new__(cls, a, device)

    device = property(lambda self: (_found[self._i] if self._i >= 0 else Device(0, 'cpu')))
    sharding = property(lambda self: 'SingleDeviceSharding(device=%r, memory_kind=device)' % self.device)

    def devices(self):
        return {self.device}

    def block_until_ready(self):
        if self._i >= 0:
            _gpu.wait(_state.card(self._i))
        return self

    def __array__(self, *a, **kw):
        self.block_until_ready()
        return self._a.copy()

    def __setitem__(self, k, v):
        raise TypeError("JAX arrays are immutable and do not support in-place item assignment. Instead of x[idx] = y, use x = x.at[idx].set(y) or another .at[] method: https://docs.jax.dev/en/latest/_autosummary/jax.numpy.ndarray.at.html")

    def __repr__(self):
        s = repr(self._a)
        return ('Array' + s[5:].replace('\n     ', '\n       ', 0)) if ', dtype=' in s else 'Array' + s[5:-1] + ', dtype=%s)' % self._a.dtype.name

    def __str__(self):
        return str(self._a)


class _Config:
    jax_enable_x64 = _os.environ.get('JAX_ENABLE_X64', '').lower() in ('1', 'true')

    def update(self, k, v):
        setattr(self, k, v)


config = _Config()


def device_put(x, device=None, **kw):
    _start()
    return Array(x._a if isinstance(x, Array) else x, None if device is None or not hasattr(device, 'id') else device.id if device.platform == 'gpu' else -1)


def device_get(x):
    return x.__array__() if isinstance(x, Array) else x


def block_until_ready(x):
    return x.block_until_ready() if hasattr(x, 'block_until_ready') else x


def jit(f=None, **kw):
    return f if f is not None else lambda f: f


def vmap(f, in_axes=0, **kw):
    return lambda *a: Array(_np.stack([_np.asarray(f(*(x[i] for x in a))) if not isinstance(f, Array) else f for i in range(len(a[0]))]))


def grad(f, *a, **kw):
    _num._unknown('jax.grad')
    raise NotImplementedError('Differentiation rule not implemented')


def pmap(f, **kw):
    def run(*a):
        if len(a[0]) > device_count():
            raise ValueError('compiling computation that requires %d logical devices, but only %d XLA devices are available (num_replicas=%d)' % (len(a[0]), device_count(), len(a[0])))
        return Array(_np.stack([f(*(device_put(x[i], _found[i]) for x in a))._a for i in range(len(a[0]))]))
    return run


def print_environment_info(**kw):
    print('jax:    %s\njaxlib: %s\nnumpy:  %s\npython: %s\ndevice info: %s-%d, %d local devices"\nprocess_count: 1' % (__version__, __version__, _np.__version__, _sys.version.replace('\n', ''), devices()[0].device_kind, device_count(), device_count()))


from . import numpy, random  # noqa: E402,F401
