from multiprocessing import *  # noqa: F403
from multiprocessing import Process, set_start_method  # noqa: F401
import multiprocessing as _mp
import os as _os
import signal as _signal


class ProcessException(Exception):
    def __init__(self, msg, error_index, pid):
        super().__init__(msg)
        self.msg, self.error_index, self.pid = msg, error_index, pid


class ProcessRaisedException(ProcessException):
    pass


class ProcessExitedException(ProcessException):
    def __init__(self, msg, error_index, error_pid, exit_code, signal_name=None):
        super().__init__(msg, error_index, error_pid)
        self.exit_code, self.signal_name = exit_code, signal_name


for _c in (ProcessException, ProcessRaisedException, ProcessExitedException):
    _c.__module__ = 'torch.multiprocessing.spawn'


def _begin(fn, i, args, tell):
    from . import cuda
    cuda._anew()  # as in a program that has just started
    try:
        fn(i, *args)
    except KeyboardInterrupt:
        pass
    except Exception:
        import sys
        import traceback
        _os.write(tell, traceback.format_exc().encode())
        sys.exit(1)


class ProcessContext:
    def __init__(self, l):
        self.processes = [p for p, _ in l]
        self._tell = [r for _, r in l]

    def pids(self):
        return [p.pid for p in self.processes]

    def join(self, timeout=None, grace_period=None):
        import time
        end = None if timeout is None else time.monotonic() + timeout
        while True:
            bad = next((i for i, p in enumerate(self.processes) if p.exitcode), None)
            if bad is not None or all(p.exitcode is not None for p in self.processes):
                break
            if end is not None and time.monotonic() > end:
                return False
            time.sleep(0.02)
        if bad is None:
            return True
        for p in self.processes:
            if p.is_alive():
                p.terminate()
            p.join()
        p, said = self.processes[bad], _os.read(self._tell[bad], 65536).decode()
        if said:
            raise ProcessRaisedException('\n\n-- Process %d terminated with the following error:\n' % bad + said, bad, p.pid)
        if p.exitcode < 0:
            name = _signal.Signals(-p.exitcode).name
            raise ProcessExitedException('process %d terminated with signal %s' % (bad, name), bad, p.pid, p.exitcode, name)
        raise ProcessExitedException('process %d terminated with exit code %d' % (bad, p.exitcode), bad, p.pid, p.exitcode)


SpawnContext = ProcessContext


def start_processes(fn, args=(), nprocs=1, join=True, daemon=False, start_method='spawn'):
    l = []
    for i in range(nprocs):
        r, w = _os.pipe()
        p = _mp.Process(target=_begin, args=(fn, i, args, w), daemon=daemon)
        p.start()
        _os.close(w)
        l.append((p, r))
    c = ProcessContext(l)
    if not join:
        return c
    while not c.join():
        pass


def spawn(fn, args=(), nprocs=1, join=True, daemon=False, start_method='spawn'):
    return start_processes(fn, args, nprocs, join, daemon)


def get_all_sharing_strategies():
    return {'file_descriptor', 'file_system'}


def set_sharing_strategy(s):
    pass


def get_sharing_strategy():
    return 'file_descriptor'
