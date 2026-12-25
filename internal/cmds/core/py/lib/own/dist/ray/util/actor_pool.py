import ray


class ActorPool:
    """Gives the work to whichever of some actors is free."""

    def __init__(self, actors):
        self._idle, self._todo, self._by, self._refs = list(actors), [], {}, {}
        self._next = self._give = 0

    def submit(self, fn, value):
        if self._idle:
            a = self._idle.pop()
            ref = fn(a, value)
            self._by[ref] = self._next, a
            self._refs[self._next] = ref
            self._next += 1
        else:
            self._todo.append((fn, value))

    def has_next(self):
        return bool(self._by)

    def _back(self, a):
        self._idle.append(a)
        if self._todo:
            self.submit(*self._todo.pop(0))

    def get_next(self, timeout=None, ignore_if_timedout=False):
        if not self.has_next():
            raise StopIteration('No more results to get')
        ref = self._refs[self._give]
        if timeout is not None and not ray.wait([ref], timeout=timeout)[0]:
            raise TimeoutError('Timed out waiting for result')
        del self._refs[self._give]
        self._give += 1
        _, a = self._by.pop(ref)
        self._back(a)
        return ray.get(ref)

    def get_next_unordered(self, timeout=None, ignore_if_timedout=False):
        if not self.has_next():
            raise StopIteration('No more results to get')
        there, _ = ray.wait(list(self._by), num_returns=1, timeout=timeout)
        if not there:
            raise TimeoutError('Timed out waiting for result')
        i, a = self._by.pop(there[0])
        self._refs.pop(i)
        self._give = max(self._give, i + 1)
        self._back(a)
        return ray.get(there[0])

    def map(self, fn, values):
        for v in values:
            self.submit(fn, v)
        while self.has_next():
            yield self.get_next()

    def map_unordered(self, fn, values):
        for v in values:
            self.submit(fn, v)
        while self.has_next():
            yield self.get_next_unordered()

    def has_free(self):
        return bool(self._idle) and not self._todo

    def pop_idle(self):
        return self._idle.pop() if self.has_free() else None

    def push(self, actor):
        self._back(actor)
