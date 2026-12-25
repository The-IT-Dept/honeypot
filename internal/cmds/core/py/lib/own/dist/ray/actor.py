import pickle as _pickle

from ray import exceptions as _errors
from ray._private import worker as _worker
from ray._private.worker import _awaits, _bind, _signature, _yields, exit_actor, method
from ray.remote_function import check, group, needs, refs


class ActorMethod:
    def __init__(self, actor, name, n=None):
        self._actor, self._method_name, self._num_returns = actor, name, n

    def __call__(self, *args, **kwargs):
        raise TypeError("Actor methods cannot be called directly. Instead of running 'object.%s()', try 'object.%s.remote()'." % (self._method_name, self._method_name))

    def remote(self, *args, **kwargs):
        return self._remote(args, kwargs)

    def options(self, **options):
        m = self

        class FuncWrapper:
            def remote(self, *args, **kwargs):
                return m._remote(args, kwargs, **options)
        return FuncWrapper()

    def bind(self, *args, **kwargs):
        from ray.dag import ClassMethodNode
        return ClassMethodNode(self, args, kwargs)

    def _remote(self, args=(), kwargs=None, name='', num_returns=None, **_):
        w, a = _worker._auto(), self._actor
        kwargs = kwargs or {}
        sig = a._methods.get(self._method_name)
        if sig and sig[1]:
            _bind(sig[1], args, kwargs)
        n = num_returns if num_returns is not None else self._num_returns if self._num_returns is not None else sig[2] if sig and sig[2] is not None else 'streaming' if sig and sig[0] else 1
        i = a._ray_actor_id
        id = _worker._hex(16) + i
        out = refs(id, n)
        try:
            call = _pickle.dumps((self._method_name, args, kwargs, [r._id for r in out or refs(id, 1)], n))
        except (TypeError, AttributeError, _pickle.PicklingError) as e:
            raise TypeError('Could not serialize the argument %s for a task or actor %s:\n%s' % (_worker._short(args), self._method_name, e)) from None
        if not w.node.push(w.job, 'actor:' + i, call):
            dead = w.node.get('dead:' + i)
            e = _pickle.loads(dead)[1] if dead else _errors.ActorDiedError(i, 'The actor died unexpectedly before finishing this task.')
            for r in out:
                w.store(r._id, 'error', e, 1)
        w.record(id, '%s.%s' % (a._name, self._method_name), 'PENDING_ACTOR_TASK_ARGS_FETCH', 'ACTOR_TASK')
        if n == 'streaming':
            return _worker.ObjectRefGenerator(out[0])
        return None if n == 0 else out[0] if len(out) == 1 else out


def _methods(cls):
    out = {}
    for name in dir(cls):
        if name.startswith('__') and name not in ('__init__', '__call__', '__len__', '__getitem__'):
            continue
        f = getattr(cls, name, None)
        if not callable(f) or isinstance(f, type):
            continue
        kind = next((type(k.__dict__[name]) for k in cls.__mro__ if name in k.__dict__), None)
        out[name] = _yields(f), _signature(f, kind is not staticmethod), getattr(f, '__ray_num_returns__', None)
    return out


class ActorHandle:
    def __init__(self, id, name, methods, named=None, namespace=None, original=False):
        self.__dict__.update(_ray_actor_id=id, _name=name, _methods=methods, _named=named, _namespace=namespace, _original=original, _shared=False)

    @property
    def _actor_id(self):
        return _worker.ActorID(self._ray_actor_id)

    def __getattr__(self, name):
        if name in ('__ray_ready__', '__ray_terminate__', '__ray_call__') or name in self.__dict__.get('_methods', ()):
            return ActorMethod(self, name)
        raise AttributeError("'%s' object has no attribute '%s'" % (type(self).__name__, name))

    def __dir__(self):
        return list(self._methods)

    def __repr__(self):
        return 'Actor(%s, %s)' % (self._name, self._ray_actor_id)

    def __hash__(self):
        return hash(self._ray_actor_id)

    def __eq__(self, o):
        return isinstance(o, ActorHandle) and o._ray_actor_id == self._ray_actor_id

    def __reduce__(self):
        self.__dict__['_shared'] = True
        return ActorHandle, (self._ray_actor_id, self._name, self._methods, self._named, self._namespace)

    def __del__(self):  # an actor that nobody can call is over once it has done what it was given
        d = self.__dict__
        w = _worker.global_worker
        if d.get('_original') == _worker._os.getpid() and not d['_shared'] and not d['_named'] and w.node is not None:
            w.node.push(w.job, 'actor:' + d['_ray_actor_id'], _pickle.dumps((None,)))


class ActorClass:
    def __init__(self, name, bases, attr):
        raise TypeError('Attempted to define subclass \'%s\' of actor class. Inheriting from actor classes is not currently supported. You can inherit from a non-actor base class and make the derived class an actor class (with @ray.remote).' % name)

    def __call__(self, *args, **kwargs):
        n = self._cls.__name__
        raise TypeError("Actors cannot be instantiated directly. Instead of '%s()', use '%s.remote()'." % (n, n))

    def __repr__(self):
        return '<%s.%s object at 0x%x>' % (type(self).__module__, type(self).__name__, id(self))

    def remote(self, *args, **kwargs):
        return self._remote(args, kwargs, self._default_options)

    def options(self, **options):
        check(options, True)
        now, c = dict(self._default_options, **options), self

        class ActorOptionWrapper:
            def remote(self, *args, **kwargs):
                return c._remote(args, kwargs, now)

            def bind(self, *args, **kwargs):
                return c.bind(*args, **kwargs)
        return ActorOptionWrapper()

    def bind(self, *args, **kwargs):
        from ray.dag import ClassNode
        return ClassNode(self, args, kwargs)

    def _remote(self, args=(), kwargs=None, options=None):
        w = _worker._auto()
        options, kwargs, cls = dict(options or {}), kwargs or {}, self._cls
        methods = _methods(cls)
        if methods.get('__init__') and methods['__init__'][1] and cls.__init__ is not object.__init__:
            _bind(methods['__init__'][1], args, kwargs)
        elif args or kwargs:
            raise TypeError('too many positional arguments' if args else "got an unexpected keyword argument '%s'" % next(iter(kwargs)))
        name, space = options.get('name'), options.get('namespace') or w.namespace
        if name is not None:
            if not isinstance(name, str):
                raise TypeError("name must be None or a string, got: '%s'." % type(name))
            if name == '':
                raise ValueError('Actor name cannot be an empty string.')
            try:
                a = _worker.get_actor(name, space)
                if options.get('get_if_exists'):
                    return a
                raise _Taken('The name %s (namespace=%s) is already taken. Please use a different name or get the existing actor using ray.get_actor(\'%s\'%s)' % (name, options.get('namespace'), name, ', namespace=\'%s\'' % options['namespace'] if options.get('namespace') else ''))
            except _Taken as e:
                raise ValueError(str(e)) from None
            except ValueError:
                pass
        if options.get('lifetime') not in (None, 'detached', 'non_detached'):
            raise ValueError("actor `lifetime` argument must be one of 'detached', 'non_detached' and 'None'.")
        said = any(options.get(k) for k in ('num_cpus', 'num_gpus', 'memory', 'resources', 'accelerator_type')) or options.get('num_cpus') is not None
        id = _worker._hex(24) + w.job_hex
        a = ActorHandle(id, cls.__name__, methods, name, space, _worker._os.getpid())
        if name is not None:
            w.store('name:%s/%s' % (space, name), 'value', a, job=1 if options.get('lifetime') == 'detached' else None)
        x = _worker._Work('f' * 16 + id, cls.__name__, cls, args, kwargs, [], needs(options, 1 if said else 0), options, id)
        x.group = group(options)
        w.submit(x)
        return a


class _Taken(ValueError):
    pass


def make_actor(cls, options):
    if not hasattr(cls, '__ray_actor_class__'):
        pass
    kind = type('ActorClass(%s)' % cls.__name__, (ActorClass,), {'__module__': cls.__module__, '__init__': lambda self: None})
    a = kind()
    a._cls, a._default_options, a.__doc__ = cls, options, cls.__doc__
    a.__ray_actor_class__ = cls
    return a
