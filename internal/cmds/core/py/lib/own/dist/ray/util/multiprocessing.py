import ray


class AsyncResult:
    def __init__(self, refs, one=False):
        self._refs, self._one = refs, one

    def get(self, timeout=None):
        l = ray.get(self._refs, timeout=timeout)
        return l[0] if self._one else l

    def wait(self, timeout=None):
        ray.wait(self._refs, num_returns=len(self._refs), timeout=timeout)

    def ready(self):
        return len(ray.wait(self._refs, num_returns=len(self._refs), timeout=0)[1]) == 0


class Pool:
    def __init__(self, processes=None, initializer=None, initargs=None, maxtasksperchild=None, context=None, ray_address=None, ray_remote_args=None):
        if not ray.is_initialized():
            ray.init(address=ray_address)
        self._options = ray_remote_args or {}

    def _go(self, f, args, kwargs=None):
        r = ray.remote(f)
        return (r.options(**self._options) if self._options else r).remote(*args, **(kwargs or {}))

    def apply(self, func, args=(), kwargs=None):
        return ray.get(self._go(func, args, kwargs))

    def apply_async(self, func, args=(), kwargs=None, callback=None, error_callback=None):
        return AsyncResult([self._go(func, args, kwargs)], True)

    def map(self, func, iterable, chunksize=None):
        return self.map_async(func, iterable).get()

    def map_async(self, func, iterable, chunksize=None, callback=None, error_callback=None):
        return AsyncResult([self._go(func, (x,)) for x in iterable])

    def starmap(self, func, iterable, chunksize=None):
        return ray.get([self._go(func, x) for x in iterable])

    def imap(self, func, iterable, chunksize=1):
        for r in [self._go(func, (x,)) for x in iterable]:
            yield ray.get(r)

    def imap_unordered(self, func, iterable, chunksize=1):
        left = [self._go(func, (x,)) for x in iterable]
        while left:
            (r,), left = ray.wait(left)
            yield ray.get(r)

    def close(self):
        pass

    terminate = join = close

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass
