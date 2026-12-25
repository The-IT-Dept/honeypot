# The part of tensorflow that a test of GPUs uses. The tensors are arrays of numpy.
import contextlib as _contextlib
import sys as _sys
import time as _time
import types as _types

import numpy as _np

import _board
import _gpu
import _num

__version__ = _num._version('tensorflow') or '2.22.1'


class ResourceExhaustedError(Exception):
    pass


ResourceExhaustedError.__module__ = 'tensorflow.python.framework.errors_impl'
_state = _board.Board('tensorflow', lambda n, now, all_: ResourceExhaustedError('{{function_node __wrapped__Fill_device_/job:localhost/replica:0/task:0/device:GPU:0}} OOM when allocating tensor of %d bytes on /job:localhost/replica:0/task:0/device:GPU:0 by allocator GPU_0_bfc' % n))
float16, float32, float64, int32, int64, uint8, bfloat16 = map(_np.dtype, ('float16', 'float32', 'float64', 'int32', 'int64', 'uint8', 'float16'))
bool = _np.dtype('bool')
_grow, _seen, _started = set(), [None], []


class PhysicalDevice:
    def __init__(self, name, device_type):
        self.name, self.device_type = name, device_type

    def __repr__(self):
        return "PhysicalDevice(name='%s', device_type='%s')" % (self.name, self.device_type)

    def __eq__(self, o):
        return isinstance(o, PhysicalDevice) and o.name == self.name

    def __hash__(self):
        return hash(self.name)


class LogicalDevice(PhysicalDevice):
    def __repr__(self):
        return "LogicalDevice(name='%s', device_type='%s')" % (self.name, self.device_type)


def _physical(kind=None):
    l = [PhysicalDevice('/physical_device:CPU:0', 'CPU')] + [PhysicalDevice('/physical_device:GPU:%d' % i, 'GPU') for i in range(len(_gpu.order()))]
    return [d for d in l if kind in (None, d.device_type)]


def _visible():
    return list(range(len(_gpu.order()))) if _seen[0] is None else _seen[0]


def _start():
    if _started:
        return
    _started.append(1)
    for i in _visible():
        c = _gpu.order()[i]
        free, _ = _gpu.room(c)
        _state.pool[i] = 0 if i in _grow else max(0, int(free * 0.95) - _gpu.CONTEXT)
        _gpu.hold(c, 'tensorflow', _state.pool[i])
        k = _gpu.facts()[c]
        print('I0000 00:00:%.6f %7d gpu_device.cc:2020] Created device /job:localhost/replica:0/task:0/device:GPU:%d with %d MB memory:  -> device: %d, name: %s, pci bus id: %s, compute capability: %d.%d' % (_time.time(), _num_pid(), i, free * 0.95 // 1048576, i, k.name, k.bus[4:].lower(), k.major, k.minor), file=_sys.stderr)
    if not _visible():
        _state.at = -1


def _num_pid():
    import os
    return os.getpid()


def _logical(kind=None):
    _start()
    return [LogicalDevice('/device:%s:%d' % (t, i), t) for t, n in (('CPU', 1), ('GPU', len(_visible()))) for i in range(n) if kind in (None, t)]


def _set_visible(l, kind=None):
    if _started:
        raise RuntimeError('Visible devices cannot be modified after being initialized')
    _seen[0] = [int(d.name.rsplit(':', 1)[1]) for d in (l if isinstance(l, (list, tuple)) else [l]) if d.device_type == 'GPU']


def _set_growth(d, on):
    if _started:
        raise RuntimeError('Physical devices cannot be modified after being initialized')
    (_grow.add if on else _grow.discard)(int(d.name.rsplit(':', 1)[1]))


def _details(d):
    c = _gpu.cards()[int(d.name.rsplit(':', 1)[1])]
    return {'device_name': c.name, 'compute_capability': (c.major, c.minor)}


def _memory(name):
    i = int(str(name).rsplit(':', 1)[1])
    n = _state.used(i)
    return {'current': n, 'peak': n}


config = _types.SimpleNamespace(
    list_physical_devices=_physical, list_logical_devices=_logical, get_visible_devices=lambda k=None: [d for d in _physical(k) if d.device_type == 'CPU' or int(d.name.rsplit(':', 1)[1]) in _visible()], set_visible_devices=_set_visible,
    experimental=_types.SimpleNamespace(set_memory_growth=_set_growth, get_device_details=_details, get_memory_info=_memory, list_physical_devices=_physical, list_logical_devices=_logical, enable_op_determinism=lambda: None))
test = _types.SimpleNamespace(is_gpu_available=lambda *a, **kw: len(_gpu.order()) > 0, is_built_with_cuda=lambda: True, is_built_with_gpu_support=lambda: True, gpu_device_name=lambda: '/device:GPU:0' if _logical('GPU') else '')
sysconfig = _types.SimpleNamespace(get_build_info=lambda: {'cuda_version': _num._cuda()[0], 'cudnn_version': '9', 'is_cuda_build': True, 'is_rocm_build': False, 'is_tensorrt_build': False})


class InvalidArgumentError(Exception):
    pass


InvalidArgumentError.__module__ = 'tensorflow.python.framework.errors_impl'


errors = _types.SimpleNamespace(InvalidArgumentError=InvalidArgumentError, ResourceExhaustedError=ResourceExhaustedError)


@_contextlib.contextmanager
def device(name):
    _start()
    was, s = _state.at, str(name).upper()
    n = int(s.rsplit(':', 1)[1]) if s[-1:].isdigit() else 0
    if 'GPU' in s and n >= len(_visible()):
        raise InvalidArgumentError('Could not satisfy device specification \'/job:localhost/replica:0/task:0/device:GPU:%d\'. All available devices [%s].' % (n, ', '.join('/job:localhost/replica:0/task:0' + d.name for d in _logical())))
    _state.at = n if 'GPU' in s else -1
    try:
        yield
    finally:
        _state.at = was


class Tensor(_board.Array):
    _board = _state

    def __new__(cls, a, device=None):
        _start()
        return _board.Array.__new__(cls, a, device)

    device = property(lambda self: '/job:localhost/replica:0/task:0/device:%s:%d' % ('GPU' if self._i >= 0 else 'CPU', max(0, self._i)))

    def numpy(self):
        if self._i >= 0:
            _gpu.wait(_state.card(self._i))
        return self._a.copy() if self._a.ndim else self._a[()]

    def __array__(self, *a, **kw):
        return self._a.copy()

    def __repr__(self):
        return '<tf.Tensor: shape=%s, dtype=%s, numpy=%s%s>' % (self._a.shape, self._a.dtype.name, '\n' if self._a.ndim else '', repr(self._a) if self._a.ndim else self._a.item())

    def __str__(self):
        return 'tf.Tensor(%s, shape=%s, dtype=%s)' % (('\n%s' % self._a if self._a.ndim > 1 else self._a), self._a.shape, self._a.dtype.name)


def constant(x, dtype=None, shape=None, name=None):
    a = _np.asarray(Tensor._bare(x))
    if dtype is None and not isinstance(x, _np.ndarray) and a.dtype.name in ('float64', 'int64'):
        dtype = {'float64': 'float32', 'int64': 'int32'}[a.dtype.name]
    a = a.astype(dtype) if dtype is not None else a
    return Tensor(a.reshape(shape) if shape is not None else a)


convert_to_tensor = constant


class Variable(Tensor):
    def __new__(cls, x, dtype=None, **kw):
        return Tensor.__new__(cls, constant(x, dtype)._a)

    def assign(self, x):
        self._a = _np.asarray(self._bare(x)).astype(self._a.dtype)
        return self

    def assign_add(self, x):
        return self.assign(self._a + self._bare(x))

    def assign_sub(self, x):
        return self.assign(self._a - self._bare(x))


def matmul(a, b, transpose_a=False, transpose_b=False, **kw):
    a, b = (x if isinstance(x, Tensor) else constant(x) for x in (a, b))
    a, b = a.T if transpose_a else a, b.T if transpose_b else b
    if a.shape[-1] != b.shape[-2]:
        raise InvalidArgumentError('{{function_node __wrapped__MatMul_device_/job:localhost/replica:0/task:0/device:GPU:0}} Matrix size-incompatible: In[0]: [%s], In[1]: [%s] [Op:MatMul]' % (','.join(map(str, a.shape)), ','.join(map(str, b.shape))))
    return Tensor._mul(_np.matmul, a, b)


def _kinds(name, f):
    def made(shape, *a, dtype='float32', **kw):
        with _state:
            return Tensor._of(_np.asarray(f(shape, *a)).astype(dtype))
    made.__name__ = name
    return made


def _drawn(f, *a, dtype):
    with _state:
        return Tensor._of(_np.asarray(f(*a)).astype(dtype))


random = _types.SimpleNamespace(
    normal=lambda shape, mean=0.0, stddev=1.0, dtype='float32', seed=None, name=None: _drawn(_np.random.normal, mean, stddev, tuple(shape), dtype=dtype),
    uniform=lambda shape, minval=0, maxval=1, dtype='float32', seed=None, name=None: _drawn(_np.random.uniform, minval, maxval, tuple(shape), dtype=dtype),
    set_seed=lambda n: _np.random.seed(n))
zeros, ones = _kinds('zeros', _np.zeros), _kinds('ones', _np.ones)
linalg = _types.SimpleNamespace(matmul=matmul, norm=_board.lent(Tensor, _np.linalg.norm), inv=_board.lent(Tensor, _np.linalg.inv))
math = _types.SimpleNamespace()


def _over(f):
    return lambda x, axis=None, keepdims=False, name=None: Tensor._of(_np.asarray(f(Tensor._bare(x), axis=axis, keepdims=keepdims)), getattr(x, '_i', None))


reduce_sum, reduce_mean, reduce_max, reduce_min = map(_over, (_np.sum, _np.mean, _np.max, _np.min))
for _n, _f in (('add', _np.add), ('subtract', _np.subtract), ('multiply', _np.multiply), ('divide', _np.divide), ('square', _np.square), ('sqrt', _np.sqrt), ('exp', _np.exp), ('transpose', _np.transpose), ('reshape', _np.reshape), ('concat', _np.concatenate), ('eye', _np.eye), ('range', _np.arange), ('abs', _np.abs), ('argmax', _np.argmax), ('stack', _np.stack)):
    globals()[_n] = _board.lent(Tensor, _f, _n in ('eye', 'range'))
for _n in 'add subtract multiply divide square sqrt exp reduce_sum reduce_mean reduce_max reduce_min abs argmax'.split():
    setattr(math, _n, globals()[_n])


def cast(x, dtype):
    return Tensor._of(_np.asarray(Tensor._bare(x)).astype(dtype), getattr(x, '_i', None))


def function(f=None, **kw):
    return f if f is not None else lambda f: f


def print(*a, **kw):  # noqa: A001
    _sys.stderr.write(' '.join(str(x._a) if isinstance(x, Tensor) else str(x) for x in a) + '\n')


_print = print
print = __builtins__['print']
globals()['print'] = _print


def __getattr__(name):
    if name == 'python':
        raise AttributeError("module 'tensorflow' has no attribute 'python'")
    if not name.startswith('_'):
        _num._unknown('tensorflow.' + name)
    raise AttributeError("module 'tensorflow' has no attribute '%s'" % name)
