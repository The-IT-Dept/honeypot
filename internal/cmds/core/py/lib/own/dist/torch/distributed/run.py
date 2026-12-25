# torchrun: starts one program for each GPU, and ends all of them when one fails.
import os
import sys
import time

_VALUES = {'nnodes': '1:1', 'nproc_per_node': '1', 'rdzv_backend': 'static', 'rdzv_endpoint': '', 'rdzv_id': 'none', 'rdzv_conf': '', 'max_restarts': '0', 'monitor_interval': '0.1', 'start_method': 'spawn', 'role': 'default', 'log_dir': None, 'redirects': '0', 'tee': '0', 'local_ranks_filter': '', 'node_rank': '0', 'master_addr': '127.0.0.1',
           'master_port': '29500', 'local_addr': None, 'logs_specs': None, 'numa_binding': None}
_FLAGS = ('standalone', 'module', 'no_python', 'run_path', 'use_env')
_USAGE = '''usage: torchrun [-h] [--nnodes NNODES] [--nproc-per-node NPROC_PER_NODE]
                [--rdzv-backend RDZV_BACKEND] [--rdzv-endpoint RDZV_ENDPOINT]
                [--rdzv-id RDZV_ID] [--rdzv-conf RDZV_CONF] [--standalone]
                [--max-restarts MAX_RESTARTS]
                [--monitor-interval MONITOR_INTERVAL]
                [--start-method {spawn,fork,forkserver}] [--role ROLE] [-m]
                [--no-python] [--run-path] [--log-dir LOG_DIR] [-r REDIRECTS]
                [-t TEE] [--local-ranks-filter LOCAL_RANKS_FILTER]
                [--node-rank NODE_RANK] [--master-addr MASTER_ADDR]
                [--master-port MASTER_PORT] [--local-addr LOCAL_ADDR]
                training_script ...'''


def _wrong(what):
    print(_USAGE + '\ntorchrun: error: ' + what, file=sys.stderr)
    sys.exit(2)


def _say(line, text, level='W', file='torch/distributed/run.py'):
    now = time.time()
    print('%s%s.%06d %d %s:%d] %s' % (level, time.strftime('%m%d %H:%M:%S', time.localtime(now)), now % 1 * 1e6, os.getpid(), file, line, text), file=sys.stderr, flush=True)


def _count(s):
    from torch import cuda
    if s in ('gpu', 'auto') and cuda.device_count():
        return cuda.device_count()
    if s == 'gpu':
        raise ValueError('Cuda is not available.')
    if s in ('cpu', 'auto'):
        return os.cpu_count()
    try:
        return int(s)
    except ValueError:
        raise ValueError('Unsupported nproc_per_node value: %s' % s) from None


class _Child:
    """A script in a copy of this program, which has PyTorch already: eight of their own would be too much for a visitor."""

    def __init__(self, line, env):
        import threading
        self.returncode, self.line, self.env, self.wrong = None, line, env, None
        t = threading.Thread(target=self._start)  # below the frames of -m there can be no fork
        t.start()
        t.join()
        if self.wrong:
            raise self.wrong

    def _start(self):
        parent = os.getpid()
        try:
            pid = os.fork()
        except (OSError, MemoryError) as e:
            self.wrong = OSError(12, os.strerror(12)) if isinstance(e, MemoryError) else e
            return
        if pid:
            self.pid = pid
            return
        import threading
        threading.Thread(target=self._orphan, args=(parent,), daemon=True).start()
        code = 0
        try:
            code = self._run()
        except BaseException:  # nothing gets past here
            code = 1
        finally:
            for f in sys.stdout, sys.stderr:
                try:
                    f.flush()
                except Exception:
                    pass
            os._exit(code)

    @staticmethod
    def _orphan(parent):
        """Ends a child whose torchrun is no more, or it would wait for the others and keep its memory until then."""
        while os.getppid() == parent:
            time.sleep(1)
        os._exit(1)

    def _run(self):
        import _raylet
        import atexit
        import types
        from torch import cuda
        cuda._anew()
        os.environ.clear()
        os.environ.update(self.env)
        _raylet.shared().title(' '.join(self.line))
        script, sys.argv = self.line[2], self.line[2:]
        sys.path[0] = os.path.dirname(os.path.abspath(script))
        m = sys.modules['__main__'] = types.ModuleType('__main__')
        m.__file__, m.__builtins__ = script, __builtins__
        code = 0
        try:
            try:
                f = open(script)
            except OSError as e:
                print("%s: can't open file '%s': [Errno %d] %s" % (sys.executable, os.path.abspath(script), e.errno, e.strerror), file=sys.stderr)
                return 2
            with f:
                text = f.read()
            exec(compile(text, script, 'exec'), m.__dict__)
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 0 if e.code is None else 1
            if code and not isinstance(e.code, int):
                print(e.code, file=sys.stderr)
        except BaseException as e:
            import traceback
            tb = e.__traceback__
            traceback.print_exception(type(e), e, tb.tb_next if tb else None)
            code = 1
        atexit._run_exitfuncs()
        return code & 255

    def poll(self):
        if self.returncode is None:
            try:
                pid, st = os.waitpid(self.pid, os.WNOHANG)
            except ChildProcessError:
                pid, st = self.pid, 0
            if pid:
                self.returncode = os.waitstatus_to_exitcode(st)
        return self.returncode

    def wait(self):
        while self.poll() is None:
            time.sleep(0.05)
        return self.returncode

    def terminate(self):
        import signal
        try:
            os.kill(self.pid, signal.SIGTERM)
        except OSError:
            pass


def _begin(line, env):
    if line[0] == sys.executable and line[2] != '-m':
        return _Child(line, env)
    import subprocess
    return subprocess.Popen(line, env=env)


def _place(o, i, n, nodes, at, host, port):
    """What rank i finds in its environment."""
    env = dict(os.environ, LOCAL_RANK=str(i), RANK=str(at * n + i), GROUP_RANK=str(at), ROLE_RANK=str(at * n + i), ROLE_NAME=o['role'], LOCAL_WORLD_SIZE=str(n), WORLD_SIZE=str(n * nodes), GROUP_WORLD_SIZE=str(nodes), ROLE_WORLD_SIZE=str(n * nodes), MASTER_ADDR=host, MASTER_PORT=port,
               TORCHELASTIC_RESTART_COUNT='0', TORCHELASTIC_MAX_RESTARTS=o['max_restarts'], TORCHELASTIC_RUN_ID=o['rdzv_id'], TORCHELASTIC_USE_AGENT_STORE='True', TORCH_NCCL_ASYNC_ERROR_HANDLING='1')
    env.setdefault('OMP_NUM_THREADS', '1')
    return env


def _watch(l):
    """The exit codes of all, or of those that have ended when one failed, and which that was."""
    while True:
        codes = [p.poll() for p in l]
        bad = next((i for i, c in enumerate(codes) if c), None)
        if bad is not None or None not in codes:
            return codes, bad
        time.sleep(0.1)


def main(args=None):
    args, o = list(sys.argv[1:] if args is None else args), dict(_VALUES)
    while args and args[0].startswith('-'):
        k, eq, v = args.pop(0).partition('=')
        k = {'-m': 'module', '-r': 'redirects', '-t': 'tee', '-h': 'help'}.get(k, k.lstrip('-').replace('-', '_'))
        if k == 'help':
            print(_USAGE)
            return 0
        if k in _FLAGS:
            o[k] = True
        elif k in _VALUES:
            if not eq and not args:
                _wrong('argument --%s: expected one argument' % k.replace('_', '-'))
            o[k] = v if eq else args.pop(0)
        else:
            _wrong('unrecognized arguments: --' + k)
    if not args:
        _wrong('the following arguments are required: training_script, training_script_args')
    n, nodes, at = _count(o['nproc_per_node']), int(o['nnodes'].split(':')[-1]), int(o['node_rank'])
    if n > 1 and 'OMP_NUM_THREADS' not in os.environ:
        for s in ('', '*' * 41, 'Setting OMP_NUM_THREADS environment variable for each process to be 1 in default, to avoid your system being overloaded, please further tune the variable for optimal performance in your application as needed. ', '*' * 41):
            _say(852, s)
    host, port = o['master_addr'], o['master_port']
    if o.get('standalone'):
        host, port = 'localhost', str(30000 + os.getpid() % 20000)
    elif o['rdzv_endpoint']:
        host, _, p = o['rdzv_endpoint'].partition(':')
        port = p or port
    if o.get('no_python'):
        line = args
    else:
        line = [sys.executable, '-u'] + (['-m'] if o.get('module') else []) + args
    import signal
    l, start = [], time.time()
    try:
        for i in range(n):
            l.append(_begin(line, _place(o, i, n, nodes, at, host, port)))
        codes, bad = _watch(l)
    except BaseException:
        for p in l:
            p.terminate()
        raise
    if bad is None:
        return 0
    api = 'torch/distributed/elastic/multiprocessing/api.py'
    for p, c in zip(l, codes):
        if c is None:
            _say(906, 'Sending process %d closing signal SIGTERM' % p.pid, file=api)
            p.terminate()
    for p in l:
        p.wait()
    c, name = codes[bad], args[0]
    _say(882, 'failed (exitcode: %d) local_rank: %d (pid: %d) of binary: %s' % (c, bad, l[bad].pid, line[0]), 'E', api)
    bar, rule, stop = '=' * 60, '-' * 60, time.strftime('%Y-%m-%d_%H:%M:%S', time.localtime(start + (time.time() - start)))
    import socket
    what = '\n%s\n%s FAILED\n%s\nFailures:\n  <NO_OTHER_FAILURES>\n%s\nRoot Cause (first observed failure):\n[0]:\n  time      : %s\n  host      : %s\n  rank      : %d (local_rank: %d)\n  exitcode  : %d (pid: %d)\n  error_file: <N/A>\n  traceback : %s\n%s' % (
        bar, name, rule, rule, stop, socket.gethostname(), at * n + bad, bad, c, l[bad].pid, 'To enable traceback see: https://pytorch.org/docs/stable/elastic/errors.html' if c > 0 else 'Signal %d (%s) received by PID %d' % (-c, signal.Signals(-c).name, l[bad].pid), bar)
    raise ChildFailedError(what)


class ChildFailedError(Exception):
    __module__ = 'torch.distributed.elastic.multiprocessing.errors'


def get_args_parser():
    raise NotImplementedError


run = main
if __name__ == '__main__':
    sys.exit(main())
