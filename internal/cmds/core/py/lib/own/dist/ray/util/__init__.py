from ray._private.services import get_node_ip_address
from ray._private import worker as _w
from ray.util.actor_pool import ActorPool
from ray.util.placement_group import get_current_placement_group, get_placement_group, placement_group, placement_group_table, remove_placement_group


def list_named_actors(all_namespaces=False):
    import json
    w = _w._auto()
    l = [a for a in map(json.loads, w.node.noted('actor')) if a['name'] and a['state'] != 'DEAD']
    if all_namespaces:
        return [{'name': a['name'], 'namespace': a['ray_namespace']} for a in l]
    return [a['name'] for a in l if a['ray_namespace'] == w.namespace]


def inspect_serializability(base_obj, name=None, depth=3, print_file=None):
    import pickle
    try:
        pickle.dumps(base_obj)
        return True, set()
    except Exception:
        return False, {base_obj}


def log_once(key, _seen=set()):
    if key in _seen:
        return False
    _seen.add(key)
    return True


def __getattr__(name):
    if name in ('state', 'queue', 'scheduling_strategies', 'multiprocessing'):
        import importlib
        return importlib.import_module('ray.util.' + name)
    raise AttributeError("module 'ray.util' has no attribute '%s'" % name)
