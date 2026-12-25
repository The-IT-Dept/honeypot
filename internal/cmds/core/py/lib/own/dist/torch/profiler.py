import time as _time
from enum import Enum


class ProfilerActivity(Enum):
    CPU, XPU, MTIA, CUDA, HPU = 0, 1, 2, 3, 4


class ProfilerAction(Enum):
    NONE, WARMUP, RECORD, RECORD_AND_SAVE = 0, 1, 2, 3


def schedule(*, wait, warmup, active, repeat=0, skip_first=0, **kw):
    return lambda step: ProfilerAction.RECORD


def tensorboard_trace_handler(dir_name, worker_name=None, use_gzip=False):
    def f(p):
        import os
        import socket
        os.makedirs(dir_name, exist_ok=True)
        p.export_chrome_trace(os.path.join(dir_name, '%s_%d.%d.pt.trace.json' % (socket.gethostname(), os.getpid(), _time.time_ns())))
    return f


class _Averages(list):
    def table(self, sort_by=None, row_limit=100, **kw):
        heads = ['Name', 'Self CPU %', 'Self CPU', 'CPU total %', 'CPU total', 'CPU time avg', '# of Calls']
        rows = [[n, '100.00%', '%.3fms' % (1000 * t), '100.00%', '%.3fms' % (1000 * t), '%.3fms' % (1000 * t / c), str(c)] for n, t, c in self]
        wide = [max([len(h)] + [len(r[i]) for r in rows]) + 2 for i, h in enumerate(heads)]
        bar = '  '.join('-' * w for w in wide)
        return '\n'.join([bar] + ['  '.join(x.rjust(w) for x, w in zip(r, wide)) for r in [heads]] + [bar] + ['  '.join(x.rjust(w) for x, w in zip(r, wide)) for r in rows] + [bar, 'Self CPU time total: %.3fms' % (1000 * sum(t for _, t, _ in self)), ''])


class profile:
    def __init__(self, *, activities=None, schedule=None, on_trace_ready=None, record_shapes=False, profile_memory=False, with_stack=False, with_flops=False, with_modules=False, **kw):
        self._ready, self._steps = on_trace_ready, 0

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *args):
        self.stop()

    def start(self):
        self._t, self._took = _time.time(), 0.0

    def stop(self):
        self._took = _time.time() - self._t
        if self._ready:
            self._ready(self)

    def step(self):
        self._steps += 1

    def key_averages(self, *args, **kw):
        return _Averages([('ProfilerStep*' if self._steps else 'aten::matmul', self._took, max(1, self._steps))])

    def events(self):
        return self.key_averages()

    def export_chrome_trace(self, path):
        with open(path, 'w') as f:
            f.write('{\n  "schemaVersion": 1,\n  "traceEvents": [\n  ],\n  "traceName": "%s"\n}\n' % path)


class record_function:
    def __init__(self, name, args=None):
        self.name = name

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass
