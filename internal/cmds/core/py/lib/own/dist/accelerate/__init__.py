# The part of accelerate that puts a model on the card and trains it there, in one process.
import contextlib as _contextlib

import _num
import torch as _torch

__version__ = _num._version('accelerate') or '1.16.0'


class Accelerator:
    def __init__(self, mixed_precision=None, cpu=False, gradient_accumulation_steps=1, **kw):
        d = _torch.distributed
        self.num_processes, self.process_index = (d.get_world_size(), d.get_rank()) if d.is_initialized() else (1, 0)
        self.device = _torch.device('cuda', self.process_index) if _torch.cuda.is_available() and not cpu else _torch.device('cpu')
        self.mixed_precision, self.gradient_accumulation_steps = mixed_precision or 'no', gradient_accumulation_steps
        self.is_main_process = self.is_local_main_process = self.process_index == 0
        self.local_process_index, self.sync_gradients = self.process_index, True

    def prepare(self, *l, **kw):
        l = [x.to(self.device) if isinstance(x, _torch.nn.Module) else x for x in l]
        return l[0] if len(l) == 1 else tuple(l)

    def backward(self, loss, **kw):
        loss.backward()

    def print(self, *a, **kw):
        if self.is_main_process:
            print(*a, **kw)

    def unwrap_model(self, m, **kw):
        return m

    @_contextlib.contextmanager
    def accumulate(self, *m):
        yield

    autocast = accumulate

    def clip_grad_norm_(self, params, most, norm_type=2):
        return _torch.nn.utils.clip_grad_norm_(params, most)

    def gather(self, x):
        return x

    def wait_for_everyone(self):
        pass

    def end_training(self):
        pass

    free_memory = clear = lambda self, *a: a


@_contextlib.contextmanager
def init_empty_weights(include_buffers=None):
    yield


def __getattr__(name):
    if not name.startswith('_'):
        _num._unknown('accelerate.' + name)
    raise AttributeError("module 'accelerate' has no attribute '%s'" % name)
