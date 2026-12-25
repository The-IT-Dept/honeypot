# The state of the cluster as the dashboard tells it.
from ray.dashboard.modules.dashboard_sdk import SubmissionClient

COLUMNS = {
    'actors': 'actor_id class_name state job_id name node_id pid ray_namespace | serialized_runtime_env required_resources death_cause is_detached placement_group_id repr_name num_restarts call_site label_selector',
    'jobs': 'job_id submission_id entrypoint type status message error_type driver_info | start_time end_time metadata runtime_env driver_agent_http_address driver_node_id driver_exit_code',
    'nodes': 'node_id node_ip is_head_node state state_message node_name resources_total labels | start_time_ms end_time_ms',
    'tasks': 'task_id attempt_number name state job_id actor_id type func_or_class_name parent_task_id node_id worker_id worker_pid error_type | language required_resources runtime_env_info placement_group_id events profiling_data creation_time_ms start_time_ms end_time_ms',
    'workers': 'worker_id is_alive worker_type exit_type node_id ip pid | exit_detail worker_launch_time_ms worker_launched_time_ms start_time_ms end_time_ms debugger_port num_paused_threads',
    'objects': 'object_id object_size task_status attempt_number reference_type call_site type pid ip |',
    'placement_groups': 'placement_group_id name creator_job_id state | bundles is_detached stats',
    'runtime_envs': 'runtime_env success creation_time_ms node_id | ref_cnt error',
    'cluster_events': 'severity time source_type message event_id | custom_fields',
}
KINDS = {'actors': 'ActorState', 'jobs': 'JobState', 'nodes': 'NodeState', 'tasks': 'TaskState', 'workers': 'WorkerState', 'objects': 'ObjectState', 'placement_groups': 'PlacementGroupState', 'runtime_envs': 'RuntimeEnvState', 'cluster_events': 'ClusterEventState'}


class StateSchema:
    _columns = ()

    def __init__(self, x):
        for k in self._columns:
            setattr(self, k, x.get(k))

    def asdict(self):
        return {k: getattr(self, k) for k in self._columns}

    def __getitem__(self, k):
        return getattr(self, k)

    def get(self, k, default=None):
        return getattr(self, k, default)

    def __eq__(self, o):
        return type(o) is type(self) and o.asdict() == self.asdict()

    def __repr__(self):
        return '%s(%s)' % (type(self).__name__, ', '.join('%s=%r' % x for x in self.asdict().items()))


class RayStateApiException(Exception):
    pass


class ServerUnavailable(RayStateApiException):
    pass


_of = {k: type(v, (StateSchema,), {'__module__': 'ray.util.state.common', '_columns': tuple(COLUMNS[k].replace('|', '').split())}) for k, v in KINDS.items()}
globals().update({v.__name__: v for v in _of.values()})
_ids = {k: v.split()[0] for k, v in COLUMNS.items()}
_ids['jobs'] = 'submission_id'


class StateApiClient(SubmissionClient):
    def __init__(self, address=None, cookies=None, headers=None):
        if address and (address == 'auto' or address.endswith(':6379')):
            address = None
        if not address:
            import _raylet
            if _raylet.join() is None:
                raise ConnectionError('Could not find any running Ray instance. Please specify the one to connect to by setting `--address` flag or `RAY_ADDRESS` environment variable.')
            address = 'http://' + _raylet.facts()['ip'] + ':8265'
        super().__init__(address, cookies=cookies, headers=headers)

    def list(self, kind, filters=None, limit=100, timeout=30, detail=False, raise_on_missing_output=True, _explain=False):
        kind = getattr(kind, 'value', kind)
        try:
            r = self._do_request('GET', '/api/v0/%s?limit=%d&timeout=%d&detail=%s&exclude_driver=True' % (kind, limit, max(1, timeout), detail), timeout=timeout)
        except OSError:
            raise ServerUnavailable(f'Failed to make request to {self._address}/api/v0/{kind}. Failed to connect to API server. Please check the API server log for details. Make sure dependencies are installed with `pip install ray[default]`. Please also check dashboard is available, and included when starting ray cluster, i.e. `ray start --include-dashboard=True --head`.') from None
        if r.status_code != 200:
            self._raise_error(r)
        l = r.json()['data']['result']['result']
        for k, op, v in filters or ():
            k = k.lower()
            if k not in _of[kind]._columns:
                raise ValueError(f'Invalid filter key {k!r}. Available filter keys: {sorted(_of[kind]._columns)}')
            if op not in ('=', '!='):
                raise ValueError(f'Unsupported filter predicate {op!r} is given. Available predicates: =, !=.')
            l = [x for x in l if (str(x.get(k)).lower() == str(v).lower()) == (op == '=')]
        return [_of[kind](x) for x in l[:limit]]

    def get(self, kind, id, timeout=30, _explain=False):
        l = [x for x in self.list(kind, limit=10000, timeout=timeout) if x[_ids[kind]] == id or kind == 'jobs' and x.job_id == id]
        return (l if kind == 'tasks' and len(l) > 1 else l[0]) if l else None


def _lister(kind):
    def f(address=None, filters=None, limit=100, timeout=30, detail=False, raise_on_missing_output=True, _explain=False):
        return StateApiClient(address).list(kind, filters, limit, timeout, detail)
    f.__name__ = f.__qualname__ = 'list_' + kind
    return f


def _getter(kind):
    def f(id, address=None, timeout=30, _explain=False):
        return StateApiClient(address).get(kind, id, timeout)
    f.__name__ = f.__qualname__ = 'get_' + kind[:-1]
    return f


list_actors, list_jobs, list_nodes, list_tasks, list_workers, list_objects, list_placement_groups, list_runtime_envs, list_cluster_events = map(_lister, ('actors', 'jobs', 'nodes', 'tasks', 'workers', 'objects', 'placement_groups', 'runtime_envs', 'cluster_events'))
get_actor, get_job, get_node, get_task, get_worker, get_placement_group = map(_getter, ('actors', 'jobs', 'nodes', 'tasks', 'workers', 'placement_groups'))
get_objects = _getter('objects')


def _count(d, k):
    d[k] = d.get(k, 0) + 1


def summarize_tasks(address=None, timeout=30, raise_on_missing_output=True, _explain=False):
    all, by = StateApiClient(address).list('tasks', limit=10000), {}
    for x in all:
        s = by.setdefault(x.func_or_class_name, {'func_or_class_name': x.func_or_class_name, 'type': x.type, 'state_counts': {}})
        _count(s['state_counts'], x.state)
    n = lambda k: sum(x.type == k for x in all)
    return {'cluster': {'summary': by, 'total_tasks': n('NORMAL_TASK'), 'total_actor_tasks': n('ACTOR_TASK'), 'total_actor_scheduled': n('ACTOR_CREATION_TASK'), 'summary_by': 'func_name'}}


def summarize_actors(address=None, timeout=30, raise_on_missing_output=True, _explain=False):
    all, by = StateApiClient(address).list('actors', limit=10000), {}
    for x in all:
        s = by.setdefault(x.class_name, {'class_name': x.class_name, 'state_counts': {}})
        _count(s['state_counts'], x.state)
    return {'cluster': {'summary': by, 'total_actors': len(all), 'summary_by': 'class'}}


def summarize_objects(address=None, timeout=30, raise_on_missing_output=True, _explain=False):
    return {'cluster': {'summary': {}, 'total_objects': 0, 'total_size_mb': 0.0, 'callsite_enabled': False, 'summary_by': 'callsite'}}


def list_logs(address=None, node_id=None, node_ip=None, glob_filter=None, timeout=30):
    import fnmatch
    import os
    l = [f for f in sorted(os.listdir('/tmp/ray/session_latest/logs')) if fnmatch.fnmatch(f, glob_filter or '*')]
    out = {}
    for f in l:
        stem = f.split('.')[0]
        kind = 'driver' if stem.startswith(('python-core-driver', 'job-driver')) else 'worker_out' if f.endswith('.out') and stem.startswith('worker') else 'worker_err' if stem.startswith('worker') else stem.split('-')[0].split('_')[0] if stem.startswith(('gcs', 'raylet', 'dashboard', 'autoscaler')) else 'internal'
        out.setdefault({'gcs': 'gcs_server'}.get(kind, kind), []).append(f)
    return out


def get_log(address=None, node_id=None, node_ip=None, filename=None, actor_id=None, task_id=None, pid=None, follow=False, tail=-1, timeout=30, suffix='out', encoding='utf-8', errors='strict', submission_id=None, attempt_number=0, **_):
    if submission_id:
        filename = 'job-driver-%s.log' % submission_id
    if not filename:
        raise ValueError('None of actor_id, task_id, pid, or filename is provided. At least one of them is required to fetch logs.')
    with open('/tmp/ray/session_latest/logs/' + filename, encoding=encoding, errors=errors) as f:
        lines = f.readlines()
    yield ''.join(lines[-tail:] if tail > 0 else lines)
