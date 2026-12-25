import os as _os
import sys as _sys

from ray._private import worker as _w


class RayDeprecationWarning(DeprecationWarning):
    pass


RayDeprecationWarning.__module__ = 'ray._private.utils' if 0 else 'ray.util.annotations'
_LINES = {'task': (208, 'get_task_id'), 'name': (270, 'get_task_name')}


def _old(instead):
    if 'ignore' in _os.environ.get('PYTHONWARNINGS', ''):
        return
    f = _sys._getframe(2)
    import linecache
    line = linecache.getline(f.f_code.co_filename, f.f_lineno).strip()
    print('%s:%d: RayDeprecationWarning: This API is deprecated and may be removed in future Ray releases. You could suppress this warning by setting env variable PYTHONWARNINGS="ignore::DeprecationWarning"\n%s%s' % (f.f_code.co_filename, f.f_lineno, instead, '\n  ' + line if line else ''), file=_sys.stderr, flush=True)


class RuntimeContext:
    def __init__(self, worker):
        self.worker = worker

    def _only(self, line):
        if self.worker.mode != _w.WORKER_MODE:
            _w._say(line, 'This method is only available when the process is a worker. Current mode: %s' % self.worker.mode, 'WARNING', 'runtime_context.py')
            return False
        return True

    def get(self):
        _old('Use get_xxx_id() methods to get relevant ids instead')
        c = {'job_id': _w.JobID(self.get_job_id()), 'node_id': _w.NodeID(self.get_node_id()), 'namespace': self.namespace}
        if self.worker.mode == _w.WORKER_MODE:
            c['task_id'] = _w.TaskID(self.worker.task_id)
            if self.worker.actor_id:
                c['actor_id'] = _w.ActorID(self.worker.actor_id)
        return c

    @property
    def job_id(self):
        _old('Use get_job_id() instead')
        return _w.JobID(self.get_job_id())

    @property
    def node_id(self):
        _old('Use get_node_id() instead')
        return _w.NodeID(self.get_node_id())

    @property
    def task_id(self):
        _old('Use get_task_id() instead')
        return _w.TaskID(self.worker.task_id)

    @property
    def actor_id(self):
        _old('Use get_actor_id() instead')
        return _w.ActorID(self.worker.actor_id or 'f' * 32)

    def get_job_id(self):
        return self.worker.job_hex

    def get_node_id(self):
        return _w._facts['node']

    def get_worker_id(self):
        return self.worker.id

    def get_task_id(self):
        return self.worker.task_id if self._only(208) else None

    def get_task_name(self):
        return self.worker.work.name if self._only(270) else None

    def get_task_function_name(self):
        if not self._only(302):
            return None
        f = self.worker.work.call
        return '%s.%s' % (f.__module__, f.__qualname__)

    def get_actor_id(self):
        return self.worker.actor_id

    def get_actor_name(self):
        return self.worker.work.options.get('name') or '' if self.worker.actor_id else None

    def get_placement_group_id(self):
        g = self.worker.work and self.worker.work.group
        return g.id.hex() if g else None

    def get_session_name(self):
        return _w._facts['session']

    @property
    def namespace(self):
        return self.worker.namespace

    @property
    def was_current_actor_reconstructed(self):
        assert self.worker.mode == _w.WORKER_MODE, 'This method is only available when the process is a                 worker. Current mode: %s' % self.worker.mode
        return self.worker.work.tries > 0

    @property
    def should_capture_child_tasks_in_placement_group(self):
        return False

    def get_assigned_resources(self):
        assert self.worker.mode == _w.WORKER_MODE, 'This method is only available when the process is a                 worker. Current mode: %s' % self.worker.mode
        return dict(self.worker.work.need)

    def get_runtime_env_string(self):
        import json
        return json.dumps(self.worker.runtime_env)

    @property
    def runtime_env(self):
        return dict(self.worker.runtime_env)

    @property
    def current_actor(self):
        if self.worker.actor_id is None:
            raise RuntimeError('This method is only available in an actor.')
        from ray.actor import ActorHandle, _methods
        x = self.worker.work
        return ActorHandle(x.actor, x.name, _methods(x.call), x.options.get('name'), self.worker.namespace)

    @property
    def gcs_address(self):
        return _w._facts['head']

    @property
    def dashboard_url(self):
        return self.worker.context.dashboard_url

    def get_accelerator_ids(self):
        return _w._mixed({'GPU': [str(i) for i in self.worker.gpus or []], 'NPU': [], 'HPU': [], 'neuron_cores': [], 'TPU': [], 'RBLN': []})

    def get_node_labels(self):
        return {'ray.io/node-id': _w._facts['node'], 'ray.io/accelerator-type': _w._facts['accelerator']}


_context = None


def get_runtime_context():
    global _context
    _w._auto()
    if _context is None:
        _context = RuntimeContext(_w.global_worker)
    return _context
