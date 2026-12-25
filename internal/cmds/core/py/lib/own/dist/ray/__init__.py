import _raylet as _ours

from ray._private import worker as _worker
from ray._private.worker import (ActorID, DynamicObjectRefGenerator, JobID, LOCAL_MODE, NodeID, ObjectRef, ObjectRefGenerator, PlacementGroupID, SCRIPT_MODE, TaskID, UniqueID, WORKER_MODE, WorkerID, available_resources, cancel, cluster_resources, get,
                                 get_actor, get_gpu_ids, init, is_initialized, kill, method, nodes, put, remote, shutdown, timeline, wait)
from ray.runtime_context import get_runtime_context
from ray import actor, exceptions, remote_function, runtime_context, util

ObjectID = ObjectRef
__version__ = _worker._VERSION
__commit__ = _worker._facts.get('commit', '')


class Language:
    PYTHON, JAVA, CPP = 'PYTHON', 'JAVA', 'CPP'


class LoggingConfig:
    def __init__(self, encoding='TEXT', log_level='INFO', additional_log_standard_attrs=()):
        self.encoding, self.log_level, self.additional_log_standard_attrs = encoding, log_level, list(additional_log_standard_attrs)


def client(address=None):
    class Builder:
        def namespace(self, n):
            return self

        def env(self, e):
            return self

        def connect(self):
            return init(address)
    return Builder()


def show_in_dashboard(message, key='', dtype='text'):
    pass


def java_function(class_name, function_name):
    raise NotImplementedError


__all__ = ['__version__', '_config', 'get_runtime_context', 'autoscaler', 'available_resources', 'cancel', 'client', 'cluster_resources', 'get', 'get_actor', 'get_gpu_ids', 'init', 'is_initialized', 'java_actor_class', 'java_function', 'cpp_function', 'kill', 'Language', 'method', 'nodes', 'put', 'remote', 'shutdown',
           'show_in_dashboard', 'timeline', 'wait', 'SCRIPT_MODE', 'WORKER_MODE', 'LoggingConfig', 'ObjectRef', 'ObjectRefGenerator'][:0] or [n for n in globals() if not n.startswith('_')]


def __getattr__(name):  # those that are read when they are first asked for
    if name in ('job_submission', 'dag', 'autoscaler'):
        import importlib
        return importlib.import_module('ray.' + name)
    raise AttributeError("module 'ray' has no attribute '%s'" % name)
