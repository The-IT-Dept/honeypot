# Processes of one machine that work together. What is small goes from one to the other as it is; what is large takes the
# time that NVLink would need, and is worked out by each for itself.
import atexit as _atexit
import os as _os
import pickle as _pickle
import time as _time

import _gpu
import _raylet

from .._base import Tensor, _new, _restore, tensor

_SMALL = 1 << 16  # bytes that really go over


class DistError(RuntimeError):
    pass


class DistBackendError(DistError):
    pass


class DistStoreError(DistError):
    pass


class DistNetworkError(DistError):
    pass


for _c in (DistError, DistBackendError, DistStoreError, DistNetworkError):
    _c.__module__ = 'torch.distributed'


class _Op(int):
    def __new__(cls, n, name):
        self = int.__new__(cls, n)
        self._name = name
        return self

    def __repr__(self):
        return '<RedOpType.%s: %d>' % (self._name, int(self))


class ReduceOp:
    SUM, AVG, PRODUCT, MIN, MAX, BAND, BOR, BXOR = (_Op(i, n) for i, n in enumerate(('SUM', 'AVG', 'PRODUCT', 'MIN', 'MAX', 'BAND', 'BOR', 'BXOR')))
    RedOpType = _Op


class Backend(str):
    UNDEFINED, GLOO, NCCL, UCC, MPI = 'undefined', 'gloo', 'nccl', 'ucc', 'mpi'


class Work:
    def wait(self, timeout=None):
        return True

    def is_completed(self):
        return True

    is_success = is_completed

    def get_future(self):
        return self


class ProcessGroup:
    def __init__(self, name, ranks, backend, node):
        self._name, self._ranks, self._backend, self._node, self._n, self._mine = name, ranks, backend, node, 0, []
        me = _os.getpid()
        self._at = _state['rank']
        self._pid = me

    def rank(self):
        return self._ranks.index(self._at) if self._at in self._ranks else -1

    def size(self):
        return len(self._ranks)

    def name(self):
        return self._backend

    def _swap(self, obj, to=None, frm=None):
        """Everybody's obj, by rank."""
        self._n += 1
        node, key = self._node, 'dist/%s/%d/' % (self._name, self._n)
        node.put(0, key + str(self._at), _pickle.dumps(obj))
        self._mine.append(key + str(self._at))
        all = [key + str(r) for r in self._ranks]
        left = _state['timeout']
        if len(node.wait(all, len(all), left)) < len(all):
            raise DistBackendError('[Rank %d] Watchdog caught collective operation timeout: WorkNCCL(SeqNum=%d, OpType=ALLREDUCE, NumelIn=1, NumelOut=1, Timeout(ms)=%d) ran for %d milliseconds before timing out.' % (self._at, self._n, left * 1000, left * 1000 + 41))
        out = [_pickle.loads(node.get(k)) for k in all]
        if len(self._mine) > 2:  # everybody has seen these: they have been here since
            node.drop(self._mine[:-2])
            del self._mine[:-2]
        return out


_state = {'rank': -1, 'world': None, 'timeout': 600.0, 'groups': {}, 'made': 0, 'p2p': {}}


def is_available():
    return True


is_nccl_available = is_gloo_available = is_torchelastic_launched = is_available
is_mpi_available = is_ucc_available = is_xccl_available = lambda: False


def is_torchelastic_launched():
    return 'TORCHELASTIC_RUN_ID' in _os.environ


def is_initialized():
    return _state['world'] is not None and _state['world']._pid == _os.getpid()


def _asked(name, given):
    if given is not None and given != -1:
        return int(given)
    if name not in _os.environ:
        raise ValueError('Error initializing torch.distributed using env:// rendezvous: environment variable %s expected, but not set' % name)
    return int(_os.environ[name])


def init_process_group(backend=None, init_method=None, timeout=None, world_size=-1, rank=-1, store=None, group_name='', pg_options=None, device_id=None):
    if is_initialized():
        raise ValueError('trying to initialize the default process group twice!')
    backend = str(backend or 'nccl').lower()
    if backend not in ('nccl', 'gloo', 'ucc', 'mpi', 'cpu:gloo,cuda:nccl'):
        raise ValueError("Invalid backend: '%s'" % backend)
    if backend == 'mpi':
        raise RuntimeError("Distributed package doesn't have MPI built in. MPI is only included if you build PyTorch from source on a host that has MPI installed.")
    if store is not None:
        host, port = store.host, store.port
    elif init_method and init_method.startswith('tcp://'):
        host, _, port = init_method[6:].partition('?')[0].rpartition(':')
        if rank == -1:
            raise ValueError('Error initializing torch.distributed using tcp:// rendezvous: rank parameter missing')
        if world_size == -1:
            raise ValueError('Error initializing torch.distributed using tcp:// rendezvous: world size parameter missing')
    elif init_method and init_method.startswith('file://'):
        host, port = '127.0.0.1', init_method[7:]
    elif init_method not in (None, 'env://'):
        raise RuntimeError('No rendezvous handler for %s://' % init_method.split('://')[0])
    else:
        rank, world_size = _asked('RANK', rank), _asked('WORLD_SIZE', world_size)
        host, port = (_os.environ.get(k) for k in ('MASTER_ADDR', 'MASTER_PORT'))
        for k, v in (('MASTER_ADDR', host), ('MASTER_PORT', port)):
            if v is None:
                raise ValueError('Error initializing torch.distributed using env:// rendezvous: environment variable %s expected, but not set' % k)
    if hasattr(timeout, 'total_seconds'):
        timeout = timeout.total_seconds()
    timeout = float(timeout or 600)
    if rank >= world_size or rank < 0:
        raise ValueError('Invalid rank %d, rank should be in the interval [0, %d]' % (rank, world_size - 1))
    if backend == 'nccl':
        from .. import cuda
        if not cuda.device_count():
            raise ValueError('ProcessGroupNCCL is only supported with GPUs, no GPUs found!')
    node = _raylet.shared()
    _reach(host, port, rank, timeout)
    if world_size > 1:
        _meet(node, 'dist/at/%s/' % port, rank, world_size, timeout)
    name = node.get('dist/at/%s/name' % port).decode() if world_size > 1 else '%d-%d' % (_os.getpid(), _time.time_ns())
    _state.update(rank=rank, timeout=timeout, made=0, p2p={})
    _state['world'] = group.WORLD = ProcessGroup(name, list(range(world_size)), backend, node)
    _atexit.register(_gone)


def _reach(host, port, rank, timeout):
    """A master on another machine is one that nobody can get to from here."""
    if host in ('localhost', '127.0.0.1', '0.0.0.0', '::1', _os.uname().nodename, _raylet.facts().get('ip')):
        return
    import socket
    end = _time.monotonic() + timeout
    while True:
        try:
            socket.create_connection((host, int(port)), min(60, timeout)).close()
            left = end - _time.monotonic()
            if left > 0:
                _time.sleep(left)
        except OSError:
            _time.sleep(max(0, min(5, end - _time.monotonic())))
        if _time.monotonic() >= end:
            raise DistNetworkError('The client socket has timed out after %dms while trying to connect to (%s, %s).' % (timeout * 1000, host, port))


def _meet(node, at, rank, world, timeout):
    me = '%d-%d' % (_os.getpid(), _time.time_ns())
    if rank:
        node.put(0, at + 'come/%d' % rank, me.encode())
        if not node.wait([at + 'go/' + me], 1, timeout):
            node.drop([at + 'come/%d' % rank])
            raise DistNetworkError('The client socket has timed out after %dms while trying to connect to (%s, %s).' % (timeout * 1000, _os.environ.get('MASTER_ADDR', '127.0.0.1'), at.split('/')[2]))
        node.drop([at + 'go/' + me])
        return
    who = [at + 'come/%d' % r for r in range(1, world)]
    end = _time.monotonic() + timeout
    while True:
        there = node.wait(who, len(who), max(0, end - _time.monotonic()))
        if len(there) < len(who):
            raise DistStoreError('Timed out after %d seconds waiting for clients. %d/%d clients joined.' % (timeout + 1, len(there) + 1, world))
        them = [node.get(k).decode() for k in who]
        node.drop(who)
        old = [x for x in them if not _os.path.exists('/proc/' + x.split('-')[0])]
        if not old:
            break
        for k, x in zip(who, them):  # one of an earlier try, which has gone since
            if x not in old:
                node.put(0, k, x.encode())
    node.put(0, at + 'name', me.encode())
    for x in them:
        node.put(0, at + 'go/' + x, b'1')


def _gone():
    if is_initialized():
        destroy_process_group()


def destroy_process_group(group_=None, **kw):
    g = kw.get('group', group_)
    if g is None or g is _state['world']:
        w = _world()
        if w._mine and w.size() > 1:  # the others may still read the last
            _time.sleep(0.05)
        for x in [w] + list(_state['groups'].values()):
            x._node.drop(x._mine[:-1])
        _state.update(world=None, groups={})
        group.WORLD = None


def _world():
    if not is_initialized():
        raise ValueError('Default process group has not been initialized, please make sure to call init_process_group.')
    return _state['world']


def _of(g):
    return g if g is not None else _world()


def get_rank(group=None):
    return _of(group).rank()


def get_world_size(group=None):
    return _of(group).size()


def get_backend(group=None):
    return _of(group)._backend


def get_default_backend_for_device(device):
    return 'gloo' if str(device).startswith('cpu') else 'nccl'


def get_node_local_rank(fallback_rank=None):
    return int(_os.environ['LOCAL_RANK']) if 'LOCAL_RANK' in _os.environ else fallback_rank


def new_group(ranks=None, timeout=None, backend=None, pg_options=None, use_local_synchronization=False, group_desc=None, **kw):
    w = _world()
    _state['made'] += 1
    name = '%s.%d' % (w._name, _state['made'])
    g = _state['groups'][name] = ProcessGroup(name, sorted(ranks) if ranks is not None else list(w._ranks), backend or w._backend, w._node)
    return g if g.rank() >= 0 else GroupMember.NON_GROUP_MEMBER


class GroupMember:
    WORLD, NON_GROUP_MEMBER = None, -100


class group:
    WORLD = None


def _check(t, g):
    if not isinstance(t, Tensor):
        raise TypeError("Invalid function argument. Expected parameter `tensor` of type torch.Tensor\n             but got %s instead." % type(t))
    if g._backend == 'nccl' and t.device.type != 'cuda':
        raise RuntimeError('No backend type associated with device type cpu')


def _took(t, g, times=1):
    from .. import cuda
    if t.device.type == 'cuda' and g.size() > 1:
        c = _gpu.facts()[cuda._card(t.device.index)]
        rate = max(20.0, 0.8 * (c.links or 0) * (c.rate or 0)) * 1e9
        _gpu.work(cuda._card(t.device.index), times * t.nbytes / rate + 2e-5)


def _big(t):
    return t.nbytes > _SMALL


def _plain(t):
    f, a = t.detach().__reduce__()
    return a[:4] + ('cpu', False)


def _like(x, t):
    return _restore(*x).to(t.device)


def _merge(l, op):
    r = l[0]
    for x in l[1:]:
        r = r + x if op in (0, 1) else r * x if op == 2 else r.minimum(x) if op == 3 else r.maximum(x) if op == 4 else r
    return r / len(l) if op == 1 else r


def _all(t, g):
    """Everybody's tensor, or this one's own for each when it is large."""
    if g.size() == 1:
        return [t]
    if _big(t):
        g._swap(None)
        return [t] * g.size()
    return [_like(x, t) for x in g._swap(_plain(t))]


def _done(async_op):
    return Work() if async_op else None


def all_reduce(tensor, op=ReduceOp.SUM, group=None, async_op=False):
    g = _of(group)
    _check(tensor, g)
    l = _all(tensor, g)
    _took(tensor, g, 2)
    if len(l) > 1:
        tensor.copy_(_merge(l, op))
    return _done(async_op)


def reduce(tensor, dst=0, op=ReduceOp.SUM, group=None, async_op=False):
    g = _of(group)
    _check(tensor, g)
    l = _all(tensor, g)
    _took(tensor, g)
    if g._at == dst and len(l) > 1:
        tensor.copy_(_merge(l, op))
    return _done(async_op)


def broadcast(tensor, src=0, group=None, async_op=False):
    g = _of(group)
    _check(tensor, g)
    l = _all(tensor, g)
    _took(tensor, g)
    if g._at != src and len(l) > 1:
        tensor.copy_(l[g._ranks.index(src)])
    return _done(async_op)


def all_gather(tensor_list, tensor, group=None, async_op=False):
    g = _of(group)
    _check(tensor, g)
    for a, b in zip(tensor_list, _all(tensor, g)):
        a.copy_(b)
    _took(tensor, g, g.size())
    return _done(async_op)


def all_gather_into_tensor(output_tensor, input_tensor, group=None, async_op=False):
    from .._base import cat
    g = _of(group)
    _check(input_tensor, g)
    output_tensor.copy_(cat(_all(input_tensor, g)).reshape(output_tensor.shape))
    _took(input_tensor, g, g.size())
    return _done(async_op)


def gather(tensor, gather_list=None, dst=0, group=None, async_op=False):
    g = _of(group)
    _check(tensor, g)
    l = _all(tensor, g)
    _took(tensor, g)
    if g._at == dst:
        for a, b in zip(gather_list or (), l):
            a.copy_(b)
    return _done(async_op)


def scatter(tensor, scatter_list=None, src=0, group=None, async_op=False):
    g = _of(group)
    _check(tensor, g)
    l = g._swap([_plain(x) for x in scatter_list] if scatter_list and not _big(tensor) else None)
    mine = l[g._ranks.index(src)]
    if mine:
        tensor.copy_(_like(mine[g.rank()], tensor))
    return _done(async_op)


def all_to_all(output_tensor_list, input_tensor_list, group=None, async_op=False):
    g = _of(group)
    small = not any(_big(x) for x in input_tensor_list)
    l = g._swap([_plain(x) for x in input_tensor_list] if small else None)
    for a, b in zip(output_tensor_list, l):
        if b:
            a.copy_(_like(b[g.rank()], a))
    for t in input_tensor_list:
        _took(t, g)
    return _done(async_op)


def reduce_scatter(output, input_list, op=ReduceOp.SUM, group=None, async_op=False):
    g = _of(group)
    small = not any(_big(x) for x in input_list)
    l = g._swap([_plain(x) for x in input_list] if small else None)
    output.copy_(_merge([_like(x[g.rank()], output) if x else input_list[g.rank()] for x in l], op))
    _took(output, g, 2)
    return _done(async_op)


def reduce_scatter_tensor(output, input, op=ReduceOp.SUM, group=None, async_op=False):
    g = _of(group)
    return reduce_scatter(output, list(input.chunk(g.size())), op, g, async_op)


def barrier(group=None, async_op=False, device_ids=None):
    g = _of(group)
    if g.size() > 1:
        g._swap(None)
    return _done(async_op)


def monitored_barrier(group=None, timeout=None, wait_all_ranks=False):
    barrier(group)


def all_gather_object(object_list, obj, group=None):
    object_list[:] = _of(group)._swap(obj)


def gather_object(obj, object_gather_list=None, dst=0, group=None):
    g = _of(group)
    l = g._swap(obj)
    if g._at == dst:
        object_gather_list[:] = l


def broadcast_object_list(object_list, src=0, group=None, device=None):
    g = _of(group)
    object_list[:] = g._swap(list(object_list) if g._at == src else None)[g._ranks.index(src)]


def _line(frm, to, tag):
    p = _state['p2p']
    k = '%d>%d#%d' % (frm, to, tag)
    p[k] = p.get(k, 0) + 1
    return 'dist/%s/p2p/%s/%d' % (_world()._name, k, p[k])


def send(tensor, dst=None, group=None, tag=0, group_dst=None):
    g = _of(group)
    _check(tensor, g)
    g._node.put(0, _line(g._at, dst, tag), _pickle.dumps(None if _big(tensor) else _plain(tensor)))
    _took(tensor, g)


def recv(tensor, src=None, group=None, tag=0, group_src=None):
    g = _of(group)
    _check(tensor, g)
    k = _line(src or 0, g._at, tag)
    if not g._node.wait([k], 1, _state['timeout']):
        raise DistBackendError('[Rank %d] recv timed out' % g._at)
    x = _pickle.loads(g._node.get(k))
    g._node.drop([k])
    if x:
        tensor.copy_(_like(x, tensor))
    _took(tensor, g)
    return src


def isend(tensor, dst=None, group=None, tag=0, group_dst=None):
    send(tensor, dst, group, tag)
    return Work()


def irecv(tensor, src=None, group=None, tag=0, group_src=None):
    w = Work()
    w.wait = lambda timeout=None: recv(tensor, src, group, tag) is not None
    return w


class TCPStore:
    def __init__(self, host_name, port, world_size=None, is_master=False, timeout=None, wait_for_workers=True, **kw):
        self.host, self.port, self._node, self._at = host_name, port, _raylet.shared(), 'dist/tcp/%s/' % port

    def set(self, k, v):
        self._node.put(0, self._at + k, v if isinstance(v, bytes) else str(v).encode())

    def get(self, k):
        self._node.wait([self._at + k], 1, 300)
        v = self._node.get(self._at + k)
        if v is None:
            raise DistStoreError('wait timeout after 300000ms, keys: /%s' % k)
        return v

    def add(self, k, n):
        v = int(self._node.get(self._at + k) or b'0') + n
        self.set(k, v)
        return v

    def delete_key(self, k):
        there = self._node.get(self._at + k) is not None
        self._node.drop([self._at + k])
        return there


def __getattr__(name):
    if name in ('default_pg_timeout', 'default_pg_nccl_timeout'):
        import datetime
        return datetime.timedelta(minutes=30 if name == 'default_pg_timeout' else 10)
    if name in ('run', 'launch', 'fsdp', 'elastic'):
        import importlib
        return importlib.import_module('torch.distributed.' + name)
    raise AttributeError("module 'torch.distributed' has no attribute '%s'" % name)
