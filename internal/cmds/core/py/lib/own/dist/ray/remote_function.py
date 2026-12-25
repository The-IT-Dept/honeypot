from ray._private import worker as _worker

_BOTH = ('accelerator_type', 'fallback_strategy', 'label_selector', 'memory', 'name', 'num_cpus', 'num_gpus', 'object_store_memory', 'placement_group', 'placement_group_bundle_index', 'placement_group_capture_child_tasks', 'resources', 'runtime_env', 'scheduling_strategy', '_metadata', 'enable_task_events', '_labels')
_TASK = ('max_calls', 'max_retries', 'num_returns', 'retry_exceptions', '_generator_backpressure_num_objects', '_tensor_transport')
_ACTOR = ('concurrency_groups', 'lifetime', 'max_concurrency', 'max_restarts', 'max_task_retries', 'max_pending_calls', 'namespace', 'get_if_exists', 'allow_out_of_order_execution')


def check(options, actor):
    known = _BOTH + (_ACTOR if actor else _TASK)
    for k, v in options.items():
        if k not in known:
            raise ValueError('Invalid option keyword %s for %s. Valid ones are %s.' % (k, 'actors' if actor else 'remote functions', list(known)))
        if k in ('num_cpus', 'num_gpus', 'memory') and v is not None:
            if not isinstance(v, (int, float)):
                raise TypeError("The type of keyword '%s' must be (<class 'int'>, <class 'float'>, <class 'NoneType'>), but received type %s" % (k, type(v)))
            if v < 0:
                raise ValueError("The keyword '%s' only accepts None, 0 or a positive number" % k)
            if k == 'num_gpus' and v > 1 and v != int(v):
                raise ValueError('The precision of the fractional quantity of resource GPU cannot go beyond 0.0001' if 0 else 'GPU resource quantities >1 must be whole numbers. The specified quantity %s is invalid.' % v)
    r = options.get('resources') or {}
    if 'CPU' in r or 'GPU' in r:
        raise ValueError("Use the 'num_cpus' and 'num_gpus' keyword instead of 'CPU' and 'GPU' in 'resources' keyword")


def needs(options, cpus):
    need = {}
    n = options.get('num_cpus')
    need['CPU'] = float(cpus if n is None else n)
    need['GPU'] = float(options.get('num_gpus') or 0)
    need['memory'] = float(options.get('memory') or 0)
    need.update({k: float(v) for k, v in (options.get('resources') or {}).items()})
    if options.get('accelerator_type'):
        need['accelerator_type:' + options['accelerator_type']] = 0.001
    return {k: v for k, v in need.items() if v}


def group(options):
    g = options.get('placement_group')
    s = options.get('scheduling_strategy')
    if g in (None, 'default') and hasattr(s, 'placement_group'):
        g = s.placement_group
        options['placement_group_bundle_index'] = s.placement_group_bundle_index
    return None if g in (None, 'default') else g


def refs(id, n):
    return [_worker.ObjectRef(id + _worker._job_hex(i + 1)) for i in range(n if isinstance(n, int) else 1)]


class RemoteFunction:
    def __init__(self, function, options):
        self._function, self._default_options = function, options
        self._function_name = '%s.%s' % (function.__module__, function.__qualname__)
        self.__name__, self.__doc__, self.__module__ = function.__name__, function.__doc__, function.__module__
        self.__wrapped__ = function

    def __call__(self, *args, **kwargs):
        raise TypeError("Remote functions cannot be called directly. Instead of running '%s()', try '%s.remote()'." % (self._function_name, self._function_name))

    def __repr__(self):
        return '<ray.remote_function.RemoteFunction object at 0x%x>' % id(self)

    def remote(self, *args, **kwargs):
        return self._remote(args, kwargs, self._default_options)

    def options(self, **options):
        check(options, False)
        now, f = dict(self._default_options, **options), self

        class FuncWrapper:
            def remote(self, *args, **kwargs):
                return f._remote(args, kwargs, now)

            def bind(self, *args, **kwargs):
                return f.bind(*args, **kwargs)
        return FuncWrapper()

    def bind(self, *args, **kwargs):
        from ray.dag import FunctionNode
        return FunctionNode(self, args, kwargs)

    def _remote(self, args=(), kwargs=None, options=None):
        w = _worker._auto()
        options = dict(options or {})
        f, kwargs = self._function, kwargs or {}
        sig = _worker._signature(f)
        if sig:
            _worker._bind(sig, args, kwargs)
        n = options.get('num_returns')
        if n is None:
            n = options['num_returns'] = 'streaming' if _worker._yields(f) else 1
        if n == 0:
            n = 0
        id = _worker._hex(16) + 'f' * 24 + w.job_hex
        out = refs(id, n)
        x = _worker._Work(id, options.get('name') or f.__name__, f, args, kwargs, out or refs(id, 1), needs(options, 1), options)
        x.group = group(options)
        w.submit(x)
        if n == 'streaming':
            return _worker.ObjectRefGenerator(out[0])
        return None if n == 0 else out[0] if len(out) == 1 else out
