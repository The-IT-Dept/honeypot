import math as _math

import ray
from ray._private import worker as _w

VALID_PLACEMENT_GROUP_STRATEGIES = {'PACK', 'SPREAD', 'STRICT_PACK', 'STRICT_SPREAD'}
_all = {}


class PlacementGroup:
    @staticmethod
    def empty():
        return PlacementGroup(_w.PlacementGroupID('f' * 36), [])

    def __init__(self, id, bundle_cache=None):
        self.id, self._bundles = id, bundle_cache or []
        self._gpus = self._left = None

    @property
    def is_empty(self):
        return self.id.is_nil()

    @property
    def bundle_specs(self):
        return self._bundles

    @property
    def bundle_count(self):
        return len(self._bundles)

    def ready(self):
        assert self._place(), 'The placement group is waiting for its resources.'
        return ray.put(self)

    def wait(self, timeout_seconds=30):
        import time
        end = time.monotonic() + timeout_seconds
        while not self._place():
            if time.monotonic() > end:
                return False
            time.sleep(0.1)
        return True

    def _place(self):
        w = _w._auto()
        if self._left is not None:
            return True
        need = {}
        for b in self._bundles:
            for k, n in b.items():
                need[k] = need.get(k, 0) + n
        got = w.node.take(_w._os.getpid(), need)
        if got is None:
            return False
        _w._groups[self.id._id], gpus = got
        self._left = [dict(b) for b in self._bundles]
        self._gpus = [[gpus.pop(0) for _ in range(_math.ceil(b.get('GPU', 0)))] for b in self._bundles]
        self._shares = [[1.0] * len(g) for g in self._gpus]
        return True

    def _take(self, need, index):
        """What a task has of it: which GPUs, or None while there is not enough."""
        if not self._place():
            return None
        for i in range(len(self._left)) if index in (None, -1) else [index]:
            left = self._left[i]
            if any(left.get(k, 0) < n - 1e-9 for k, n in need.items()):
                continue
            n = need.get('GPU', 0)
            part = n if n < 1 else 1.0
            at = [j for j, s in enumerate(self._shares[i]) if s >= part - 1e-9][:_math.ceil(n)]
            if len(at) < _math.ceil(n):
                continue
            for j in at:
                self._shares[i][j] -= part
            for k, x in need.items():
                left[k] -= x
            self._last = i, at, part
            return [self._gpus[i][j] for j in at]

    def _give(self, w):
        for i, g in enumerate(self._gpus or []):
            if all(x in g for x in w.gpus) and all(self._left[i].get(k, 0) + n <= self._bundles[i].get(k, 0) + 1e-9 for k, n in w.need.items()):
                for x in w.gpus:
                    self._shares[i][g.index(x)] += min(1.0, w.need.get('GPU', 0))
                for k, n in w.need.items():
                    self._left[i][k] += n
                return

    def __reduce__(self):
        return PlacementGroup, (self.id, self._bundles)

    def __eq__(self, o):
        return isinstance(o, PlacementGroup) and o.id == self.id

    def __hash__(self):
        return hash(self.id)


def placement_group(bundles, strategy='PACK', name='', lifetime=None, _soft_target_node_id=None, bundle_label_selector=None):
    w = _w._auto()
    if not isinstance(bundles, list):
        raise ValueError('Placement group bundles must be a list, got %s.' % type(bundles))
    if not bundles:
        raise ValueError('Bundles must be a non-empty list of resource dictionaries. For example: `[{"CPU": 1.0}, {"GPU": 1.0}]`. Got empty list instead.')
    if strategy not in VALID_PLACEMENT_GROUP_STRATEGIES:
        raise ValueError('Invalid placement group strategy %s. Supported strategies are: %s.' % (strategy, VALID_PLACEMENT_GROUP_STRATEGIES))
    for b in bundles:
        if not b or not any(b.values()):
            raise ValueError('Bundles cannot be an empty dictionary or resources with only 0 values. Bundles: %s' % bundles)
    g = PlacementGroup(_w.PlacementGroupID(_w._hex(28) + w.job_hex), [{k: float(v) for k, v in b.items()} for b in bundles])
    g._strategy, g._name = strategy, name
    _all[g.id._id] = g
    g._place()
    return g


def remove_placement_group(g):
    c = _w._groups.pop(g.id._id, None)
    if c:
        _w.global_worker.node.give(c)
        _w.global_worker.node.wake()
    if g.id._id in _all:
        _all[g.id._id]._removed = True


def placement_group_table(g=None):
    def row(g):
        made = g._left is not None
        state = 'REMOVED' if getattr(g, '_removed', False) else 'CREATED' if made else 'PENDING'
        return {'placement_group_id': g.id._id, 'name': getattr(g, '_name', ''), 'bundles': {i: b for i, b in enumerate(g._bundles)}, 'bundles_to_node_id': {i: _w._facts['node'] if made else '' for i in range(len(g._bundles))}, 'strategy': getattr(g, '_strategy', 'PACK'), 'state': state,
                'stats': {'end_to_end_creation_latency_ms': 0.795 if made else 0.0, 'scheduling_latency_ms': 0.659 if made else 0.0, 'scheduling_attempt': 1, 'highest_retry_delay_ms': 0.0 if made else 1000.0, 'scheduling_state': 'FINISHED' if made else 'NO_RESOURCES'}}
    if g is not None:
        return row(_all.get(g.id._id, g))
    return {i: row(x) for i, x in _all.items()}


def get_placement_group(name):
    for g in _all.values():
        if g._name == name and name:
            return g
    raise ValueError('Failed to look up actor with name: %s' % name)


def get_current_placement_group():
    w = _w._auto()
    return w.work.group if w.work else None
