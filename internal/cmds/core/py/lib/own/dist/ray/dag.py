# A graph of calls that is made first and run later.
import ray


class DAGNode:
    def __init__(self, f, args, kwargs):
        self._f, self._args, self._kwargs = f, args, kwargs

    def execute(self, *args, **kwargs):
        return self._run(args, {})

    def _run(self, given, done):
        if id(self) not in done:
            go = lambda x: x._run(given, done) if isinstance(x, DAGNode) else x
            done[id(self)] = self._call([go(a) for a in self._args], {k: go(a) for k, a in self._kwargs.items()}, given, done)
        return done[id(self)]

    def _call(self, args, kwargs, given, done):
        return self._f.remote(*args, **kwargs)


class FunctionNode(DAGNode):
    pass


class ClassNode(DAGNode):
    def __getattr__(self, name):
        if name.startswith('_'):
            raise AttributeError(name)
        node = self

        class Unbound:
            def bind(self, *args, **kwargs):
                m = ClassMethodNode(None, args, kwargs)
                m._of = node, name
                return m
        return Unbound()


class ClassMethodNode(DAGNode):
    _of = None

    def _call(self, args, kwargs, given, done):
        f = getattr(self._of[0]._run(given, done), self._of[1]) if self._of else self._f
        return f.remote(*args, **kwargs)


class InputNode(DAGNode):
    def __init__(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def _run(self, given, done):
        return given[0] if given else None


class MultiOutputNode(DAGNode):
    def __init__(self, args):
        super().__init__(None, args, {})

    def _call(self, args, kwargs, given, done):
        return args
