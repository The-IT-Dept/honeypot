import queue
import threading

import ray


class Empty(queue.Empty):
    pass


class Full(queue.Full):
    pass


class _QueueActor:
    def __init__(self, maxsize):
        self.maxsize, self.l, self.c = maxsize, [], threading.Condition()

    def qsize(self):
        return len(self.l)

    def put(self, item, timeout=None):
        with self.c:
            if not self.c.wait_for(lambda: not 0 < self.maxsize <= len(self.l), timeout):
                raise Full
            self.l.append(item)
            self.c.notify_all()

    def get(self, timeout=None):
        with self.c:
            if not self.c.wait_for(lambda: self.l, timeout):
                raise Empty
            x = self.l.pop(0)
            self.c.notify_all()
            return x


class Queue:
    def __init__(self, maxsize=0, actor_options=None):
        self.maxsize = maxsize
        self.actor = ray.remote(_QueueActor).options(**dict({'num_cpus': 0, 'max_concurrency': 16}, **(actor_options or {}))).remote(maxsize)

    def __len__(self):
        return self.qsize()

    def size(self):
        return self.qsize()

    def qsize(self):
        return ray.get(self.actor.qsize.remote())

    def empty(self):
        return self.qsize() == 0

    def full(self):
        return 0 < self.maxsize <= self.qsize()

    def put(self, item, block=True, timeout=None):
        try:
            ray.get(self.actor.put.remote(item, timeout if block else 0))
        except Full:
            raise Full from None

    def get(self, block=True, timeout=None):
        try:
            return ray.get(self.actor.get.remote(timeout if block else 0))
        except Empty:
            raise Empty from None

    def put_nowait(self, item):
        return self.put(item, block=False)

    def get_nowait(self):
        return self.get(block=False)

    def put_nowait_batch(self, items):
        for x in items:
            self.put(x, False)

    def get_nowait_batch(self, num_items):
        return [self.get(False) for _ in range(num_items)]

    def shutdown(self, force=False, grace_period_s=5):
        if self.actor:
            ray.kill(self.actor)
        self.actor = None
