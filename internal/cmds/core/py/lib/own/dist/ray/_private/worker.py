# A driver or worker of the pretend cluster. What the programs of a visitor share is in _raylet; a worker is a process
# that whoever submits a task forks, so that the function and what it needs are there already.
import atexit as _atexit
import gc as _gc
import os as _os
import pickle as _pickle
import signal as _signal
import sys as _sys
import threading as _threading
import time as _time

import _raylet
from ray import exceptions as _errors

SCRIPT_MODE, WORKER_MODE, LOCAL_MODE = 0, 1, 2
WORKERS = 16   # that a program may have at once
NIL_TASK = 'f' * 40

_facts = _raylet.facts()
_VERSION = _facts.get('version', '2.51.1')
# lines of the source of each release that its messages name: using, connecting, connected, again, the warning
_LINES = {'2.44.1': (1520, 1660, 1843, 1684, 0), '2.49.2': (1630, 1771, 1942, 1789, 0), '2.51.1': (1691, 1832, 2003, 1850, 2051)}.get(_VERSION, (1691, 1832, 2003, 1850, 0))


def _say(line, text, level='INFO', file='worker.py'):
    if _LEVEL[0] <= {'INFO': 20, 'WARNING': 30, 'ERROR': 40}[level]:
        now = _time.time()
        print('%s,%03d\t%s %s:%d -- %s' % (_time.strftime('%Y-%m-%d %H:%M:%S', _time.localtime(now)), now % 1 * 1000, level, file, line, text), file=_sys.stderr, flush=True)


_LEVEL = [20]


def _hex(n):
    return _os.urandom(n // 2).hex()


def _part():
    return _os.urandom(1)[0] / 256


# What inspect knows, without inspect: a worker has a copy of all that its driver has, so ray takes as little as it can.

def _flag(f, bit):
    f = getattr(f, '__func__', f)
    while type(f).__name__ == 'partial':
        f = f.func
    return bool(getattr(getattr(f, '__code__', None), 'co_flags', 0) & bit)


def _yields(f):
    return _flag(f, 0x20 | 0x200)


def _awaits(f):
    return _flag(f, 0x80 | 0x200)


def _signature(f, bound=False):
    """(positional, needed, *args?, **kwargs?), or None for what is not Python's."""
    f = getattr(f, '__func__', f)
    f = getattr(f, '__wrapped__', f)
    c = getattr(f, '__code__', None)
    if c is None:
        return None
    n, k = c.co_argcount, c.co_kwonlyargcount
    names = c.co_varnames[:n + k]
    need = names[:n - len(f.__defaults__ or ())] + tuple(x for x in names[n:] if x not in (f.__kwdefaults__ or ()))
    cut = 1 if bound else 0
    return names[cut:n], tuple(x for x in need if not bound or x != names[0]), names[n:], bool(c.co_flags & 4), bool(c.co_flags & 8)


def _bind(sig, args, kwargs):
    pos, need, only, more, any = sig
    if len(args) > len(pos) and not more:
        raise TypeError('too many positional arguments')
    given = pos[:len(args)]
    for x in given:
        if x in kwargs:
            raise TypeError("multiple values for argument '%s'" % x)
    for x in need:
        if x not in kwargs and x not in given:
            raise TypeError("missing a required argument: '%s'" % x)
    for x in kwargs:
        if x not in pos and x not in only and not any:
            raise TypeError("got an unexpected keyword argument '%s'" % x)


def _job_hex(n):
    return n.to_bytes(4, 'little').hex()


class _ID:
    def __init__(self, id):
        self._id = id if isinstance(id, str) else id.hex()

    def hex(self):
        return self._id

    def binary(self):
        return bytes.fromhex(self._id)

    def is_nil(self):
        return not self._id.strip('f')

    def __repr__(self):
        return '%s(%s)' % (type(self).__name__, self._id)

    __str__ = __repr__

    def __eq__(self, o):
        return type(o) is type(self) and o._id == self._id

    def __hash__(self):
        return hash(self._id)

    def __reduce__(self):
        return type(self), (self._id,)

    @classmethod
    def from_hex(cls, h):
        return cls(h)


def _kind(name, base=_ID):
    return type(name, (base,), {'__module__': 'ray'})


JobID, NodeID, TaskID, ActorID, WorkerID, UniqueID, PlacementGroupID = map(_kind, ('JobID', 'NodeID', 'TaskID', 'ActorID', 'WorkerID', 'UniqueID', 'PlacementGroupID'))


class ObjectRef(_ID):
    __module__ = 'ray'

    def task_id(self):
        return TaskID(self._id[:48])

    def job_id(self):
        return JobID(self._id[40:48])

    def future(self):
        import concurrent.futures
        f = concurrent.futures.Future()

        def wait():
            try:
                f.set_result(get(self))
            except Exception as e:
                f.set_exception(e)
        _threading.Thread(target=wait, daemon=True).start()
        return f

    def __await__(self):
        import asyncio
        while not global_worker.node.wait([self._id], 1, 0):
            yield from asyncio.sleep(0.01).__await__()
        return get(self)


class ObjectRefGenerator:
    """The results of a task that yields, as they come."""
    __module__ = 'ray'

    def __init__(self, ref):
        self._ref, self._i = ref, 1

    def __iter__(self):
        return self

    def __aiter__(self):
        return self

    def _next(self, timeout=None):
        w = global_worker
        ref = ObjectRef(self._ref._id[:48] + _job_hex(self._i + 1))
        there = w.node.wait([ref._id, self._ref._id], 1, timeout)
        if ref._id not in there:
            if not there:
                return ObjectRef('f' * 56)
            if w.node.get(ref._id) is None:
                n = w._load(self._ref._id)
                if n[0] == 'error' and self._i <= n[2]:
                    self._i = n[2] + 1
                    return self._ref
                raise StopIteration
        self._i += 1
        return ref

    def __next__(self):
        return self._next()

    async def __anext__(self):
        try:
            return self._next()
        except StopIteration:
            raise StopAsyncIteration

    def completed(self):
        return self._ref

    def task_id(self):
        return self._ref.task_id()

    def __repr__(self):
        return '<ray.ObjectRefGenerator object at 0x%x>' % id(self)


class DynamicObjectRefGenerator:
    __module__ = 'ray'

    def __init__(self, refs):
        self._refs = refs

    def __iter__(self):
        return iter(self._refs)

    def __len__(self):
        return len(self._refs)


class _Work:
    """A task, or an actor that is to be begun."""

    def __init__(self, id, name, call, args, kwargs, refs, need, options, actor=None):
        self.id, self.name, self.call, self.args, self.kwargs, self.refs, self.need, self.options, self.actor = id, name, call, args, kwargs, refs, need, options, actor
        self.tries = 0
        self.claim = self.pid = self.worker = None
        self.gpus = []
        self.since = _time.monotonic()
        self.waits = [a._id for a in list(args) + list(kwargs.values()) if isinstance(a, ObjectRef)]
        self.group = None
        self.cancelled = False
        self.refused = 0  # since when there is no room for it


class Worker:
    def __init__(self):
        self.node = None
        self.mode = None
        self.job = 0
        self.clear()

    def clear(self):
        self.pending, self.running, self.local = [], {}, {}
        self.lock = _threading.RLock()
        self.thread = None
        self.later = 0
        self.puts = 0
        self.notices = []
        self.actor = self.actor_id = self.work = None
        self.gpus = None
        self.id = ''

    @property
    def connected(self):
        return self.node is not None

    def check_connected(self):
        if self.node is None:
            raise _errors.RaySystemError("Ray has not been started yet. You can start Ray with 'ray.init()'.")

    @property
    def job_hex(self):
        return _job_hex(self.job)

    @property
    def task_id(self):
        return self.work.id if self.work else NIL_TASK + self.job_hex

    # What is stored.

    def store(self, id, kind, *what, job=None):
        try:
            data = _pickle.dumps((kind,) + what)
        except (TypeError, AttributeError, _pickle.PicklingError) as e:
            if kind != 'value':
                raise
            if self.mode == WORKER_MODE:
                raise TypeError('Could not serialize the return value %s for the task %s: %s' % (_short(what[0]), self.work and self.work.name, e)) from None
            self.local[id] = what[0]  # those who are forked from here have it
            data = _pickle.dumps(('here',))
        self.keep(id, data, job)

    def keep(self, id, data, job=None):
        try:
            self.node.put(self.job if job is None else job, id, data)
        except MemoryError:
            raise _errors.ObjectStoreFullError('Failed to put object %s in object store because it is full. Object size is %d bytes.' % (id, len(data))) from None

    def _load(self, id):
        x = _pickle.loads(self.node.get(id))
        return ('value', self.local[id]) if x[0] == 'here' and id in self.local else x

    def put_object(self, value):
        self.puts += 1
        ref = ObjectRef('00' + self.task_id[2:] + (100000000 + self.puts).to_bytes(4, 'little').hex())
        self.store(ref._id, 'value', value)
        return ref

    def get_objects(self, refs, timeout=None):
        ids = [r._id for r in refs]
        want = len(set(ids))
        for i in ids:
            if self.node.get(i) is None:
                there = self.node.wait(list(dict.fromkeys(ids)), want, timeout)
                if len(there) < want:
                    raise _errors.GetTimeoutError('Get timed out: some object(s) not ready.')
                break
        out = []
        for i in ids:
            x = self._load(i)
            if x[0] == 'value':
                out.append(x[1])
            elif x[0] == 'error':
                value = x[1]
                if isinstance(value, _errors.RayTaskError):
                    raise value.as_instanceof_cause()
                raise value
            else:
                raise _errors.ObjectLostError(i)
        return out

    # Who does the work.

    def submit(self, work):
        with self.lock:
            self.pending.append(work)
            self.note(work, 'PENDING_NODE_ASSIGNMENT')
            if self.thread is None:
                self.thread = _threading.Thread(target=self.schedule, name='raylet', daemon=True)
                self.thread.start()
        self.node.wake()

    def schedule(self):
        seen = 0
        if self.mode == SCRIPT_MODE:
            _time.sleep(0.25 + _part() / 5)  # as long as Python takes to begin
        while self.node is not None:
            with self.lock:
                self.reap()
                for w in list(self.pending):
                    if len(self.running) >= WORKERS or _time.monotonic() < self.later or self.running and not _raylet.roomy() and _time.monotonic() - w.since < 1:
                        break
                    self.place(w)
            if _time.monotonic() < self.later:
                _time.sleep(0.05)
            seen = self.node.changed(seen, 0.1 if self.running else 2 if self.pending else 20)

    def place(self, w):
        if w.cancelled:
            self.pending.remove(w)
            return
        if w.waits and len(self.node.wait(w.waits, len(set(w.waits)), 0)) < len(set(w.waits)):
            return
        for i in w.waits:
            x = _pickle.loads(self.node.get(i))
            if x[0] == 'error':  # nothing comes of a task whose argument did not
                self.pending.remove(w)
                self.fail(w, x[1])
                return
        if w.group:
            gpus = w.group._take(w.need, w.options.get('placement_group_bundle_index', -1))
            if gpus is None:
                return
        else:
            got = self.node.take(_os.getpid(), w.need)
            if got is None:
                _gc.collect()  # an actor that nobody has any more has something, too
                self.node.reclaim()
                got = self.node.take(_os.getpid(), w.need)
            if got is None:
                return
            w.claim, gpus = got
        w.gpus, w.worker, w.log = gpus, _hex(56), None
        try:
            pid = _os.fork()
        except OSError:  # there are too many as it is
            self.free(w)
            self.later = _time.monotonic() + 0.2
            w.refused = w.refused or self.later
            if self.later - w.refused > 10:
                self.pending.remove(w)
                self.fail(w, _errors.OutOfMemoryError('Task was killed due to the node running low on memory.\nMemory on the node (IP: %s, ID: %s) where the task was running was above the memory usage threshold of 0.95. Ray killed this worker (ID: %s) because it was the most recently scheduled task; to see more information about memory usage on this node, use `ray logs raylet.out -ip %s`.' % (
                    _facts['ip'], _facts['node'], w.worker, _facts['ip'])))
            return
        if pid == 0:
            self.begin(w)
        w.pid = pid
        if w.claim:
            self.node.belong(w.claim, pid)
        self.pending.remove(w)
        self.running[pid] = w

    def free(self, w):
        if w.group:
            w.group._give(w)
        elif w.claim:
            self.node.give(w.claim)
        w.claim = None

    def reap(self):
        for pid, w in list(self.running.items()):
            try:
                done, status = _os.waitpid(pid, _os.WNOHANG)
            except ChildProcessError:
                done, status = pid, 0
            if done:
                del self.running[pid]
                self.free(w)
                (self.gone if w.actor else self.ended)(w, status)

    def ended(self, w, status):
        if self.node.get(w.refs[0]._id) is not None or w.cancelled:
            return
        retries = w.options.get('max_retries')
        self.died(w, status)
        if w.tries < (3 if retries is None else retries if retries >= 0 else 100):
            w.tries += 1
            self.pending.append(w)
            return
        self.fail(w, _errors.WorkerCrashedError())
        self.note(w, 'FAILED', 'WORKER_DIED')

    def died(self, w, status):
        self.notices.append('A worker died or was killed while executing a task by an unexpected system error. To troubleshoot the problem, check the logs for the dead worker. Lease ID: %s Worker ID: %s Node ID: %s Worker IP address: %s Worker port: %d Worker PID: %d Worker exit type: SYSTEM_ERROR Worker exit detail: Worker unexpectedly exits with a connection error code 2. End of file. There are some potential root causes. (1) The process is killed by SIGKILL by OOM killer due to high memory usage. (2) ray stop --force is called. (3) The worker is crashed unexpectedly due to SIGSEGV or other unexpected errors.' % (
            _job_hex(w.pid % 251) + self.job_hex + 'f' * 40, w.worker, _facts['node'], _facts['ip'], 10002 + w.pid % 400, w.pid))

    def fail(self, w, e):
        if w.actor:
            self.bury(w, e if isinstance(e, _errors.RayActorError) else _errors.ActorDiedError(w.actor, str(e), True))
        for r in w.refs:
            self.store(r._id, 'error', e, 1)

    def gone(self, w, status):
        """An actor's process is over: nobody waits for it any longer."""
        said = self.node.get('dead:' + w.actor)
        if said is None and status and w.options.get('max_restarts') and w.tries != w.options['max_restarts']:
            w.tries += 1
            self.unanswered(w.actor, _errors.ActorUnavailableError('The actor is restarting', w.actor))
            self.pending.append(w)
            return
        if said is None:
            self.died(w, status)
            why = "The actor is dead because its worker process has died. Worker exit type: SYSTEM_ERROR Worker exit detail: Worker unexpectedly exits with a connection error code 2. End of file. There are some potential root causes. (1) The process is killed by SIGKILL by OOM killer due to high memory usage. (2) ray stop --force is called. (3) The worker is crashed unexpectedly due to SIGSEGV or other unexpected errors."
            e = _died(w, self, why)
        else:
            e = _pickle.loads(said)[1]
        self.bury(w, e)

    def unanswered(self, actor, e):
        busy = self.node.get('busy:' + actor)
        for ids in _pickle.loads(busy) if busy else ():
            for i in ids:
                if self.node.get(i) is None:
                    self.store(i, 'error', e, 1)

    def bury(self, w, e):
        job = 1 if w.options.get('lifetime') == 'detached' else None
        self.store('dead:' + w.actor, 'error', e, 1, job=job)
        self.unanswered(w.actor, e)
        for call in self.node.close('actor:' + w.actor):
            for i in _pickle.loads(call)[3]:
                self.store(i, 'error', e, 1)
        if w.options.get('name'):
            self.node.drop(['name:%s/%s' % (w.options.get('namespace') or self.namespace, w.options['name'])])
        self.note(w, 'DEAD', str(e))

    # Inside a worker.

    def begin(self, w):
        """The rest of a forked process's life."""
        status = 1
        try:
            detached = w.options.get('lifetime') == 'detached'
            parent, local, notices = _os.getppid(), self.local, self.notices
            self.clear()
            self.local, self.mode, self.work, self.id, self.gpus = local, WORKER_MODE, w, w.worker, w.gpus
            self.keeps = w.options.get('num_gpus')
            if 'torch' in _sys.modules:
                _sys.modules['torch'].cuda._anew()
            env = dict((self.runtime_env or {}).get('env_vars') or {})
            env.update((w.options.get('runtime_env') or {}).get('env_vars') or {})
            _os.environ.update(env)
            if w.gpus or not _os.environ.get('RAY_ACCEL_ENV_VAR_OVERRIDE_ON_ZERO') == '0':
                _os.environ['CUDA_VISIBLE_DEVICES'] = ','.join(map(str, w.gpus))
            self.logs(w)
            _sys.argv = [__file__.rsplit('/', 1)[0] + '/workers/default_worker.py'] + ['--%s=%s' % (k, v) for k, v in (
                ('node-ip-address', _facts['ip']), ('node-manager-port', _facts['node_port']), ('object-store-name', '/tmp/ray/%s/sockets/plasma_store' % _facts['session']), ('raylet-name', '/tmp/ray/%s/sockets/raylet' % _facts['session']),
                ('redis-address', None), ('metrics-agent-port', _facts['agent_port']), ('logging-rotate-bytes', 536870912), ('logging-rotate-backup-count', 5), ('runtime-env-agent-port', _facts['env_port']), ('gcs-address', _facts['head']),
                ('session-name', _facts['session']), ('temp-dir', '/tmp/ray'), ('webui', _facts['ip'] + ':8265'), ('cluster-id', _facts['cluster']), ('startup-token', _os.getpid() % 97), ('worker-launch-time-ms', int(_time.time() * 1000)), ('node-id', _facts['node']))]
            _signal.signal(_signal.SIGINT, _signal.default_int_handler)
            if not detached:
                _threading.Thread(target=_orphan, args=(parent,), daemon=True).start()
            status = self.act(w) if w.actor else self.do(w)
            while self.pending or self.running:  # what it gave to others
                _time.sleep(0.05)
        except SystemExit as e:
            status = 1
        except BaseException as e:
            _sys.excepthook(type(e), e, e.__traceback__)
        try:
            _sys.stdout.flush()
            _sys.stderr.flush()
        finally:
            _os._exit(status)

    def logs(self, w):
        base = '/tmp/ray/session_latest/logs'
        try:
            _os.makedirs(base, exist_ok=True)
            for fd, ext in (1, 'out'), (2, 'err'):
                f = _os.open('%s/worker-%s-%s-%d.%s' % (base, w.worker, self.job_hex, _os.getpid(), ext), _os.O_WRONLY | _os.O_CREAT | _os.O_APPEND, 0o644)
                _os.dup2(f, fd)
                _os.close(f)
                _os.write(fd, (':job_id:%s\n:%s_name:%s\n' % (self.job_hex, 'actor' if w.actor else 'task', w.name)).encode())
            f = _os.open('/dev/null', _os.O_RDONLY)
            _os.dup2(f, 0)
        except OSError:
            pass
        _sys.stdout = _sys.__stdout__ = open(1, 'w', buffering=1, closefd=False)
        _sys.stderr = _sys.__stderr__ = open(2, 'w', buffering=1, closefd=False)

    def title(self, text):
        self.node.title('ray::' + text)

    def do(self, w):
        self.title(w.name)
        self.note(w, 'RUNNING')
        n = w.options.get('num_returns')
        again = w.options.get('retry_exceptions')
        sent = 0
        while True:
            try:
                args = [get(a) if isinstance(a, ObjectRef) else a for a in w.args]
                kwargs = {k: get(a) if isinstance(a, ObjectRef) else a for k, a in w.kwargs.items()}
                out = w.call(*args, **kwargs)
                if type(out).__name__ == 'coroutine':
                    import asyncio
                    out = asyncio.run(out)
                if n == 'streaming':
                    for x in out:
                        self.store(w.id + _job_hex(sent + 2), 'value', x)
                        sent += 1
                self.answer(w.refs, out if n != 'dynamic' else DynamicObjectRefGenerator([self.put_object(x) for x in out]), n)
                self.note(w, 'FINISHED')
                break
            except SystemExit:
                _sys.stdout.flush()
                return 1
            except KeyboardInterrupt:
                for r in w.refs:
                    self.store(r._id, 'error', _errors.TaskCancelledError(), sent + 1)
                self.note(w, 'FAILED', 'TASK_CANCELLED')
                break
            except BaseException as e:
                if again and w.tries < 3 and (again is True or isinstance(e, tuple(again))):
                    w.tries += 1
                    continue
                self.wrong(w.refs, e, w.name, 'ray::' + w.name, sent)
                self.note(w, 'FAILED', 'TASK_EXECUTION_EXCEPTION', str(e))
                break
        self.free(w)
        return 0

    def answer(self, refs, out, n):
        if len(refs) == 1:
            self.store(refs[0]._id, 'value', None if n == 'streaming' else out)
            return
        try:
            l = list(out)
        except TypeError:
            l = None
        if l is None or len(l) != len(refs):
            raise ValueError('Task returned %s objects, but num_returns=%d.' % ('fewer than expected' if l is None else len(l), len(refs)))
        for r, x in zip(refs, l):
            self.store(r._id, 'value', x)

    def wrong(self, refs, e, name, title, sent=0):
        if isinstance(e, _errors.RayTaskError) and False:
            pass
        x = _errors._of(e, name, title, _os.getpid(), _facts['ip'], _about(self.actor) if self.actor is not None else None, self.actor_id)
        for r in refs:
            try:
                self.store(r._id, 'error', x, sent + 1)
            except Exception:
                x.cause = _errors.RayError("The original cause of the RayTaskError (%s) isn't serializable: %s. Overwriting the cause to a RayError." % (type(e), e))
                self.store(r._id, 'error', x, sent + 1)

    def act(self, w):
        job = 1 if w.options.get('lifetime') == 'detached' else None
        self.actor_id = w.actor
        self.title(w.name)
        self.keep('pid:' + w.actor, str(_os.getpid()).encode(), job)
        self.note(w, 'PENDING_CREATION')
        try:
            args = [get(a) if isinstance(a, ObjectRef) else a for a in w.args]
            kwargs = {k: get(a) if isinstance(a, ObjectRef) else a for k, a in w.kwargs.items()}
            self.actor = w.call.__new__(w.call)
            self.actor.__init__(*args, **kwargs)
        except SystemExit:
            return 1
        except BaseException as e:
            self.actor = self.actor or w.call
            x = _errors._of(e, w.name + '.__init__', 'ray::%s.__init__' % w.name, _os.getpid(), _facts['ip'], _about(self.actor), w.actor)
            self.store('dead:' + w.actor, 'error', _errors.ActorDiedError(w.actor, 'The actor died because of an error raised in its creation task, ' + str(x), True), 1, job=job)
            return 0
        self.note(w, 'ALIVE')
        self.busy, self.guard, self.over = {}, _threading.Lock(), False
        most = w.options.get('max_concurrency')
        try:
            if any(_awaits(getattr(w.call, k, None)) for k in dir(w.call)):
                import asyncio
                asyncio.run(self.serve(w, most or 1000))
            elif (most or 1) > 1:
                there = []
                while (call := self.next(w)) is not None:
                    there = [t for t in there if t.is_alive()]
                    while len(there) >= min(most, 16):
                        _time.sleep(0.01)
                        there = [t for t in there if t.is_alive()]
                    there.append(_threading.Thread(target=self.turn, args=(w, call), daemon=True))
                    there[-1].start()
                for t in there:
                    t.join()
            else:
                while (call := self.next(w)) is not None:
                    self.turn(w, call)
        except _Exit:
            pass
        if self.node.get('dead:' + w.actor) is None:
            self.store('dead:' + w.actor, 'error', _died(w, self, 'The actor is dead because its worker process has died. Worker exit type: INTENDED_USER_EXIT Worker exit detail: Worker exits by an user request. exit_actor() is called.' if self.over else 'The actor is dead because all references to the actor were removed.'), 1, job=job)
        return 0

    def next(self, w):
        while not self.over:
            call = self.node.pop('actor:' + w.actor, 0.05)
            if call is None:
                _raylet.trim()
                call = self.node.pop('actor:' + w.actor, 3600)
            if call is False:
                return None
            if call is not None:
                x = _pickle.loads(call)
                if x[0] is None:  # nobody can call it any more
                    return None
                return x

    def start(self, call):
        name, args, kwargs, refs, n = call
        with self.guard:
            self.busy[refs[0]] = refs
            self.keep('busy:' + self.actor_id, _pickle.dumps(list(self.busy.values())))
        args = [get(a) if isinstance(a, ObjectRef) else a for a in args]
        kwargs = {k: get(a) if isinstance(a, ObjectRef) else a for k, a in kwargs.items()}
        if name == '__ray_ready__':
            return (lambda: True), args, kwargs
        if name == '__ray_terminate__':
            return exit_actor, args, kwargs
        if name == '__ray_call__':
            return (lambda f, *a, **k: f(self.actor, *a, **k)), args, kwargs
        return getattr(self.actor, name), args, kwargs

    def finish(self, w, call, out, e):
        name, _, _, ids, n = call
        refs = [ObjectRef(i) for i in ids]
        title = '%s.%s' % (w.name, name)
        if isinstance(e, _Exit):
            self.over = True
            self.store('dead:' + w.actor, 'error', _died(w, self, 'The actor is dead because its worker process has died. Worker exit type: INTENDED_USER_EXIT Worker exit detail: Worker exits by an user request. exit_actor() is called.'), 1)
        elif e is not None:
            self.wrong(refs, e, title, 'ray::' + title)
        else:
            try:
                sent = 0
                if n == 'streaming':
                    for x in out:
                        self.store(ids[0][:48] + _job_hex(sent + 2), 'value', x)
                        sent += 1
                self.answer(refs, out, n)
            except Exception as e:
                self.wrong(refs, e, title, 'ray::' + title, sent)
        self.record(ids[0][:48], title, 'FAILED' if e is not None else 'FINISHED', 'ACTOR_TASK', None if e is None else 'TASK_EXECUTION_EXCEPTION')
        with self.guard:
            self.busy.pop(ids[0], None)
            self.keep('busy:' + self.actor_id, _pickle.dumps(list(self.busy.values())))

    def turn(self, w, call):
        out = err = None
        try:
            f, args, kwargs = self.start(call)
            self.title('%s.%s' % (w.name, call[0]))
            out = f(*args, **kwargs)
        except SystemExit:
            self.over, err = True, _Exit()
        except BaseException as e:
            err = e
        self.finish(w, call, out, err)
        self.title(w.name)

    async def serve(self, w, most):
        import asyncio
        there, idle = set(), 0.004

        async def turn(call):
            out = err = None
            try:
                f, args, kwargs = self.start(call)
                out = f(*args, **kwargs)
                if hasattr(out, '__await__'):
                    out = await out
                elif hasattr(out, '__aiter__'):
                    out = [x async for x in out]
            except BaseException as e:
                err = e
            self.finish(w, call, out, err)
        while not self.over:
            call = self.node.pop('actor:' + w.actor, 0) if len(there) < most else None
            if call:
                call = _pickle.loads(call)
            if call is False or call and call[0] is None:
                break
            if call:
                t = asyncio.ensure_future(turn(call))
                there.add(t)
                t.add_done_callback(there.discard)
                idle = 0
            await asyncio.sleep(idle)
            idle = min(0.05, idle + 0.002)
            if idle == 0.02:
                _raylet.trim()
        if there:
            await asyncio.wait(there, timeout=5)

    # What the dashboard and `ray list` show.

    def note(self, w, state, kind=None, why=None):
        if w.actor:
            self.node.note(self.job, 'actor', w.actor, {'actor_id': w.actor, 'class_name': w.name, 'job_id': self.job_hex, 'name': w.options.get('name') or '', 'node_id': _facts['node'] if state != 'PENDING_NODE_ASSIGNMENT' else None,
                'pid': (w.pid or _os.getpid()) if self.mode == WORKER_MODE or w.pid else 0, 'ray_namespace': w.options.get('namespace') or self.namespace, 'state': 'DEPENDENCIES_UNREADY' if state == 'PENDING_NODE_ASSIGNMENT' else state,
                'worker_id': w.worker, 'gpus': w.gpus, 'need': w.need, 'time': int(_time.time() * 1000), 'why': kind if state == 'DEAD' else None})
        else:
            self.record(w.id, w.name, state, 'NORMAL_TASK', kind, w, why)

    def record(self, id, name, state, type, kind=None, w=None, why=None):
        self.node.note(self.job, 'task', id, {'task_id': id, 'name': name, 'state': state, 'type': type, 'job_id': self.job_hex, 'actor_id': self.actor_id, 'func_or_class_name': name, 'parent_task_id': NIL_TASK + self.job_hex, 'node_id': _facts['node'] if state != 'PENDING_NODE_ASSIGNMENT' else None,
            'worker_id': w and w.worker or self.id or None, 'worker_pid': _os.getpid() if self.mode == WORKER_MODE else None, 'error_type': kind, 'error_message': (why or '')[:2000] or None, 'language': 'PYTHON', 'attempt_number': w.tries if w else 0, 'required_resources': w.need if w else {}, 'time': int(_time.time() * 1000)})

    # What the workers print, which the driver shows.

    def follow(self):
        at, held, began, told = {}, {}, _time.monotonic(), {}
        self.recent = {}
        tip = False
        while self.node is not None and not self.stopping:
            self.tail(at)
            up = int(_time.monotonic() - began)
            with self.lock:
                stuck = [w for w in self.pending if up >= 5 and not self.node.fits(w.need) and not w.group]
            for w in stuck:
                need = str({k: float(v) for k, v in w.need.items()})
                if told.get(need, -99) + 35 <= up:
                    if not tip:
                        tip = True
                        print('\x1b[36m(autoscaler +%s)\x1b[0m Tip: use `ray status` to view detailed cluster status. To disable these messages, set RAY_SCHEDULER_EVENTS=0.' % _span(up), flush=True)
                    told[need] = up
                    print('\x1b[33m(autoscaler +%s)\x1b[0m Error: No available node types can fulfill resource request %s. Add suitable node types to this cluster to resolve this issue.' % (_span(up), need), flush=True)
            _time.sleep(0.1)
        self.tail(at)
        for r in self.recent.values():
            self.repeated(r)
        self.recent = {}

    def tail(self, at):
        base, mine = '/tmp/ray/session_latest/logs', '-%s-' % self.job_hex
        while self.notices:
            print('\x1b[33m(raylet)\x1b[0m ' + self.notices.pop(0), file=_sys.stderr, flush=True)
        try:
            names = [n for n in _os.listdir(base) if mine in n]
        except OSError:
            return
        for n in sorted(names, key=lambda n: n[-3:] == 'err'):
            pos, part, who = at.get(n) or (0, '', '')
            try:
                if _os.stat(base + '/' + n).st_size == pos:
                    continue
                with open(base + '/' + n, errors='replace', newline='\n') as f:
                    f.seek(pos)
                    text = f.read(1 << 18)
                    pos = f.tell()
            except OSError:
                continue
            lines = (part + text).split('\n')
            pid = n.rsplit('-', 1)[1].split('.')[0]
            for l in lines[:-1]:
                if l.startswith((':job_id:', ':task_name:', ':actor_name:')):
                    who = l.split(':', 2)[2] if not l.startswith(':job_id:') else who
                else:
                    self.show(who, pid, l, _sys.stderr if n.endswith('err') else _sys.stdout)
            at[n] = pos, lines[-1], who

    def show(self, who, pid, line, f):
        now = _time.monotonic()
        key = line.translate(_DIGITS).strip()
        if key and _os.environ.get('RAY_DEDUP_LOGS', '1') != '0':
            r = self.recent.get(key)
            if r is None:
                self.recent[key] = [now, 0, None, {pid}]
            else:
                r[3].add(pid)
                if len(r[3]) > 1:
                    r[1] += 1
                    r[2] = who, pid, line, f
                    line = None
        if line is not None:
            print('\x1b[36m(%s pid=%s)\x1b[0m %s' % (who, pid, line), file=f, flush=True)
        for key, r in list(self.recent.items()):
            if now - r[0] >= 5:
                del self.recent[key]
                self.repeated(r)

    def repeated(self, r):
        if not r[1]:
            return
        who, pid, line, f = r[2]
        note = ''
        if r[1] > 1:
            note = '\x1b[32m [repeated %dx across cluster]%s\x1b[0m' % (r[1], '' if self.told else ' (Ray deduplicates logs by default. Set RAY_DEDUP_LOGS=0 to disable log deduplication, or see https://docs.ray.io/en/master/ray-observability/user-guides/configure-logging.html#log-deduplication for more options.)')
            self.told = True
        print('\x1b[36m(%s pid=%s)\x1b[0m %s%s' % (who, pid, line, note), file=f, flush=True)


_DIGITS = {ord(c): None for c in '0123456789'}


class _Exit(BaseException):
    pass


def exit_actor():
    if global_worker.actor_id is None:
        raise TypeError('exit_actor called on a non-actor worker.')
    raise _Exit


def _about(actor):
    s = repr(actor)
    main = _sys.modules.get('__main__')
    name = _os.path.basename(getattr(main, '__file__', '') or '').removesuffix('.py')
    return s.replace('<__main__.', '<%s.' % name) if name else s


def _died(w, worker, why):
    return _errors.ActorDiedError(w.actor, 'The actor died unexpectedly before finishing this task.\n\tclass_name: %s\n\tactor_id: %s\n\tpid: %s\n%s\tnamespace: %s\n\tip: %s\n%s' % (
        w.name, w.actor, w.pid or _os.getpid(), '\tname: %s\n' % w.options['name'] if w.options.get('name') else '', w.options.get('namespace') or worker.namespace, _facts['ip'], why))


def _short(x):
    s = repr(x)
    return s if len(s) < 200 else s[:200] + '...'


def _span(s):
    return '%dm%ds' % divmod(s, 60) if s >= 60 else '%ds' % s


def _orphan(parent):
    while _os.getppid() == parent:
        _time.sleep(1)
    _os._exit(1)


global_worker = Worker()


class RayContext:
    def __init__(self, url, address):
        self.dashboard_url = url
        self.python_version = _sys.version.split()[0]
        self.ray_version, self.ray_commit = _VERSION, _facts.get('commit', '')
        self.address_info = address

    def __getitem__(self, k):
        return self.address_info[k]

    def _repr_html_(self):
        return repr(self)

    def __repr__(self):
        return 'RayContext(dashboard_url=%r, python_version=%r, ray_version=%r, ray_commit=%r)' % (self.dashboard_url, self.python_version, self.ray_version, self.ray_commit)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        shutdown()

    def disconnect(self):
        shutdown()


RayContext.__module__ = 'ray._private.worker'


def _current():
    try:
        with open('/tmp/ray/ray_current_cluster') as f:
            return f.read().strip() or None
    except OSError:
        return None


def init(address=None, *, num_cpus=None, num_gpus=None, resources=None, labels=None, object_store_memory=None, local_mode=False, ignore_reinit_error=False, include_dashboard=None, dashboard_host='127.0.0.1', dashboard_port=None, job_config=None,
         configure_logging=True, logging_level='INFO', logging_format=None, logging_config=None, log_to_driver=None, namespace=None, runtime_env=None, enable_resource_isolation=False, system_reserved_cpu=None, system_reserved_memory=None, **kwargs):
    w = global_worker
    for k in kwargs:
        if not k.startswith('_') and k != 'storage':
            raise RuntimeError('Unknown keyword argument(s): %s' % ', '.join(kwargs))
    _LEVEL[0] = logging_level if isinstance(logging_level, int) else {'DEBUG': 10, 'INFO': 20, 'WARNING': 30, 'WARN': 30, 'ERROR': 40, 'CRITICAL': 50}.get(str(logging_level).upper(), 20)
    using, connecting, connected, again, warns = _LINES
    env = _os.environ.get('RAY_ADDRESS')
    if env and address in (None, 'auto'):
        address = env
        if address != 'local' and not w.connected:
            _say(using, 'Using address %s set in the environment variable RAY_ADDRESS' % address)
    if address and str(address).startswith('ray://'):
        host = address[6:].partition(':')[0]
        if host not in ('localhost', '127.0.0.1', _facts.get('ip')):
            _time.sleep(20)
            raise ConnectionError('ray client connection timeout')
        address = None
    found = _current()
    fresh = address == 'local' or address is None and not found
    if address == 'auto' and not found:
        raise ConnectionError('Could not find any running Ray instance. Please specify the one to connect to by setting `--address` flag or `RAY_ADDRESS` environment variable.')
    if not fresh:
        if address in (None, 'auto'):
            address = found
        host, _, port = str(address).rpartition(':')
        if not host:
            raise ValueError('Malformed address: %s. Expected \'host:port\'.' % address)
        if host in ('localhost', '127.0.0.1'):
            address = _facts['ip'] + ':' + port
        _say(connecting, 'Connecting to existing Ray cluster at address: %s...' % address)
    if w.connected:
        if not ignore_reinit_error:
            raise RuntimeError("Maybe you called ray.init twice by accident? This error can be suppressed by passing in 'ignore_reinit_error=True' or by calling 'ray.shutdown()' prior to 'ray.init()'.")
        _say(again, 'Calling ray.init() again after it has already been called.')
        return w.context
    if fresh:
        cpus = _facts['cpus'] if num_cpus is None else num_cpus
        gpus = num_gpus
        if gpus is None:
            seen = _os.environ.get('CUDA_VISIBLE_DEVICES')
            gpus = _facts['gpus'] if seen is None else len([x for x in seen.split(',') if x.strip()])
        total = {'CPU': float(cpus), 'memory': float(kwargs.get('_memory') or _facts['memory']), 'object_store_memory': float(object_store_memory or _facts['store']), 'node:__internal_head__': 1.0, 'node:' + _facts['ip']: 1.0}
        if gpus:
            total.update({'GPU': float(gpus), 'accelerator_type:' + _facts['accelerator']: 1.0})
        total.update({k: float(v) for k, v in (resources or {}).items()})
        _time.sleep(1.8 + _part())
        w.node = _raylet.start(total)
        url = '127.0.0.1:%d' % (dashboard_port or 8265)
    else:
        if num_cpus is not None or num_gpus is not None:
            raise ValueError('When connecting to an existing cluster, num_cpus and num_gpus must not be provided.')
        if resources is not None:
            raise ValueError('When connecting to an existing cluster, resources must not be provided.')
        if object_store_memory is not None:
            raise ValueError('When connecting to an existing cluster, object_store_memory must not be provided.')
        w.node = _raylet.join() if address == _facts.get('head') else None
        if w.node is None:
            _time.sleep(5)
            raise ConnectionError('Failed to connect to Ray cluster at address: %s' % address)
        url = _facts['ip'] + ':8265'
    config, text = {}, _os.environ.get('RAY_JOB_CONFIG_JSON_ENV_VAR')
    if text:
        import json
        try:
            config = json.loads(text)
        except ValueError:
            pass
        json = None
    w.mode = SCRIPT_MODE
    w.clear()
    w.runtime_env = dict(config.get('runtime_env') or {}, **(runtime_env or {}))
    w.job = w.node.driver(_os.getpid(), ' '.join(getattr(_sys, 'orig_argv', None) or _sys.argv), (config.get('metadata') or {}).get('job_submission_id') or '')
    w.id = w.job_hex + 'f' * 48
    w.namespace = namespace or '%s-%s-4%s-%s%s-%s' % (_hex(8), _hex(4), _hex(4)[1:], '89ab'[_os.urandom(1)[0] % 4], _hex(4)[1:], _hex(12))
    w.stopping = w.told = False
    w.context = RayContext(url, {'node_ip_address': _facts['ip'], 'node_id': _facts['node'], 'gcs_address': _facts['head'], 'address': _facts['head'], 'session_dir': '/tmp/ray/' + _facts['session'], 'session_name': _facts['session'],
        'object_store_address': '/tmp/ray/%s/sockets/plasma_store' % _facts['session'], 'raylet_socket_name': '/tmp/ray/%s/sockets/raylet' % _facts['session'], 'webui_url': url, 'dashboard_agent_listen_port': 52365, 'metrics_export_port': _facts['metrics_port']})
    w.owner = _os.getpid()
    _say(connected, '%s View the dashboard at \x1b[1m\x1b[32mhttp://%s \x1b[39m\x1b[22m' % ('Started a local Ray instance.' if fresh else 'Connected to Ray cluster.', url))
    if warns and 'RAY_ACCEL_ENV_VAR_OVERRIDE_ON_ZERO' not in _os.environ:
        print('%s:%d: FutureWarning: Tip: In future versions of Ray, Ray will no longer override accelerator visible devices env var if num_gpus=0 or num_gpus=None (default). To enable this behavior and turn off this error message, set RAY_ACCEL_ENV_VAR_OVERRIDE_ON_ZERO=0\n  warnings.warn(' % (__file__, warns), file=_sys.stderr, flush=True)
    w.follower = None
    if log_to_driver is not False:
        w.follower = _threading.Thread(target=w.follow, name='ray_print_logs', daemon=True)
        w.follower.start()
    _atexit.register(shutdown)
    return w.context


def shutdown(_exiting_interpreter=False):
    w = global_worker
    if w.node is None or w.mode != SCRIPT_MODE or w.owner != _os.getpid():
        return
    _atexit.unregister(shutdown)
    if w.follower:
        if w.running or w.recent_any():
            _time.sleep(0.4)
        w.stopping = True
        w.follower.join(2)
    node, w.node = w.node, None
    node.wake()
    with w.lock:
        w.pending.clear()
        for pid, x in w.running.items():
            if x.options.get('lifetime') == 'detached':
                continue
            try:
                _os.kill(pid, _signal.SIGKILL)
                _os.waitpid(pid, 0)
            except OSError:
                pass
            if x.claim:
                node.give(x.claim)
            if x.actor:
                x.pid = pid
                w.node = node
                w.note(x, 'DEAD', "The actor is dead because the owner of the actor has died.")
                w.node = None
    for g in list(_groups.values()):
        node.give(g)
    _groups.clear()
    node.leave(w.job)
    w.mode = None


_groups = {}  # claims of the placement groups


def _recent(self):
    return self.puts or getattr(self, 'recent', None) is not None


Worker.recent_any = _recent


def is_initialized():
    return global_worker.connected


def _auto():
    if not global_worker.connected:
        init()
    return global_worker


def get(object_refs, *, timeout=None, _use_object_store=False):
    w = _auto()
    if isinstance(object_refs, ObjectRefGenerator):
        return object_refs
    one = isinstance(object_refs, ObjectRef)
    if one:
        object_refs = [object_refs]
    if not isinstance(object_refs, list):
        raise ValueError("Invalid type of object refs, %s, is given. 'object_refs' must either be an ObjectRef or a list of ObjectRefs. " % type(object_refs))
    for r in object_refs:
        if not isinstance(r, ObjectRef):
            raise TypeError('Attempting to call `get` on the value %s, which is not an ray.ObjectRef.' % (r,)) if _VERSION < '2.44' else ValueError("Invalid type of object refs, %s, is given. 'object_refs' must either be an ObjectRef or a list of ObjectRefs. " % type(r))
    values = w.get_objects(object_refs, timeout)
    return values[0] if one else values


def put(value, *, _owner=None, _tensor_transport=None):
    w = _auto()
    if isinstance(value, ObjectRef):
        raise TypeError("Calling 'put' on an ray.ObjectRef is not allowed. If you really want to do this, you can wrap the ray.ObjectRef in a list and call 'put' on it.")
    return w.put_object(value)


def wait(ray_waitables, *, num_returns=1, timeout=None, fetch_local=True):
    w = _auto()
    if isinstance(ray_waitables, (ObjectRef, ObjectRefGenerator)):
        raise TypeError('wait() expected a list of ray.ObjectRef or ray.ObjectRefGenerator, got a single ray.ObjectRef or ray.ObjectRefGenerator %s' % ray_waitables)
    if not isinstance(ray_waitables, list):
        raise TypeError('wait() expected a list of ray.ObjectRef or ray.ObjectRefGenerator, got %s' % type(ray_waitables))
    if timeout is not None and timeout < 0:
        raise ValueError("The 'timeout' argument must be nonnegative. Received %s" % timeout)
    for r in ray_waitables:
        if not isinstance(r, (ObjectRef, ObjectRefGenerator)):
            raise TypeError('wait() expected a list of ray.ObjectRef or ray.ObjectRefGenerator, got list containing %s' % type(r))
    if not ray_waitables:
        return [], []
    if len(set(ray_waitables)) != len(ray_waitables):
        raise ValueError('Wait requires a list of unique object refs.')
    if num_returns <= 0:
        raise ValueError('Invalid number of objects to return %d.' % num_returns)
    if num_returns > len(ray_waitables):
        raise ValueError('num_returns cannot be greater than the number of objects provided to ray.wait.')
    ids = {(r._ref if isinstance(r, ObjectRefGenerator) else r)._id: r for r in ray_waitables}
    there = set(w.node.wait(list(ids), num_returns, timeout))
    ready = [r for i, r in ids.items() if i in there][:num_returns]
    return ready, [r for r in ray_waitables if r not in ready]


def kill(actor, *, no_restart=True):
    from ray.actor import ActorHandle
    w = _auto()
    if not isinstance(actor, ActorHandle):
        raise ValueError('ray.kill() only supported for actors. For tasks, try ray.cancel(). Got: %s.' % type(actor))
    i = actor._ray_actor_id
    if w.node.get('dead:' + i) is not None:
        return
    with w.lock:
        for x in w.pending:
            if x.actor == i:
                w.pending.remove(x)
                w.bury(x, _died(x, w, 'The actor is dead because it was killed by `ray.kill`.'))
                return
    pid = w.node.get('pid:' + i)
    if no_restart or pid is None:
        x = _Work('', actor._name, None, (), {}, [], {}, {'name': actor._named, 'namespace': actor._namespace}, i)
        x.pid = int(pid or 0)
        w.store('dead:' + i, 'error', _died(x, w, 'The actor is dead because it was killed by `ray.kill`.'), 1)
    if pid:
        try:
            _os.kill(int(pid), _signal.SIGKILL)
        except OSError:
            pass


def cancel(ray_waitable, *, force=False, recursive=True):
    w = _auto()
    if isinstance(ray_waitable, ObjectRefGenerator):
        ray_waitable = ray_waitable._ref
    if not isinstance(ray_waitable, ObjectRef):
        raise TypeError('ray.cancel() only supported for object refs. For actors, try ray.kill(). Got: %s.' % type(ray_waitable))
    with w.lock:
        for x in w.pending + list(w.running.values()):
            if not any(r == ray_waitable for r in x.refs):
                continue
            if x.pid is None:
                x.cancelled = True
                w.fail(x, _errors.TaskCancelledError())
                w.node.wake()
            elif force:
                x.cancelled = True
                w.fail(x, _errors.WorkerCrashedError())
                _os.kill(x.pid, _signal.SIGKILL)
            else:
                _os.kill(x.pid, _signal.SIGINT)


def get_gpu_ids():
    w = global_worker
    w.check_connected()
    if w.mode != WORKER_MODE:
        return []
    return list(w.gpus)


def get_actor(name, namespace=None):
    w = _auto()
    if not name:
        raise ValueError('Please supply a non-empty value to get_actor')
    x = w.node.get('name:%s/%s' % (namespace or w.namespace, name))
    if x is None:
        raise ValueError("Failed to look up actor with name '%s'. This could because 1. You are trying to look up a named actor you didn't create. 2. The named actor died. 3. You did not use a namespace matching the namespace of the actor." % name)
    return _pickle.loads(x)[1]


def nodes():
    global_worker.check_connected()
    ip, s = _facts['ip'], '/tmp/ray/%s/sockets/' % _facts['session']
    return [{'NodeID': _facts['node'], 'Alive': True, 'NodeManagerAddress': ip, 'NodeManagerHostname': _facts['host'], 'NodeManagerPort': _facts['node_port'], 'ObjectManagerPort': _facts['object_port'], 'ObjectStoreSocketName': s + 'plasma_store', 'RayletSocketName': s + 'raylet',
             'MetricsExportPort': _facts['metrics_port'], 'NodeName': ip, 'RuntimeEnvAgentPort': _facts['env_port'], 'DeathReason': 0, 'DeathReasonMessage': '', 'alive': True, 'Resources': _mixed(global_worker.node.total()), 'Labels': {'ray.io/node-id': _facts['node'], 'ray.io/accelerator-type': _facts['accelerator']}}]


def _mixed(d):  # its maps have no order that means anything
    l = list(d.items())
    l.sort(key=lambda _: _os.urandom(2))
    return dict(l)


def cluster_resources():
    global_worker.check_connected()
    return _mixed(global_worker.node.total())


def available_resources():
    global_worker.check_connected()
    _gc.collect()
    global_worker.node.reclaim()
    return {k: v for k, v in _mixed(global_worker.node.free()).items() if v}


def timeline(filename=None):
    global_worker.check_connected()
    l = []
    import json
    for x in map(json.loads, global_worker.node.noted('task')):
        if x['worker_id']:
            l.append({'cat': 'task::' + x['name'], 'name': 'task::' + x['name'], 'pid': _facts['ip'], 'tid': 'worker:' + x['worker_id'], 'ts': x['time'] * 1e3, 'dur': 1e3, 'ph': 'X', 'cname': 'generic_work', 'args': {'task_id': x['task_id'], 'job_id': x['job_id']}})
    if filename is None:
        return l
    with open(filename, 'w') as f:
        json.dump(l, f)


def remote(*args, **kwargs):
    from ray.remote_function import RemoteFunction, check
    from ray.actor import make_actor, ActorClass

    def make(f, options):
        if isinstance(f, type):
            check(options, True)
            return make_actor(f, options)
        if type(f).__name__ in ('function', 'builtin_function_or_method'):
            check(options, False)
            return RemoteFunction(f, options)
        raise TypeError('The @ray.remote decorator must be applied to either a function or a class.')
    if len(args) == 1 and not kwargs and callable(args[0]):
        return make(args[0], {})
    if args or not kwargs:
        raise AssertionError("The @ray.remote decorator must be applied using either '@ray.remote' with no arguments and no parentheses, or using some of the arguments, for example '@ray.remote(num_returns=2, resources={\"CustomResource\": 1})'.")
    return lambda f: make(f, kwargs)


def method(*args, **kwargs):
    ok = 'num_returns', 'concurrency_group', 'max_task_retries', 'retry_exceptions', '_generator_backpressure_num_objects', 'enable_task_events', 'tensor_transport'
    assert not args and kwargs, "The @ray.method decorator must be applied using no arguments or at least one of the arguments."
    assert all(k in ok for k in kwargs), "The @ray.method decorator must be applied using at least one of the arguments %s." % (ok,)

    def mark(f):
        f.__ray_num_returns__ = kwargs.get('num_returns')
        return f
    return mark
