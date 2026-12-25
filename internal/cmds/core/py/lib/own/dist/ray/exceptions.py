# What ray raises.

CYAN, RESET = '\x1b[36m', '\x1b[39m'


class RayError(Exception):
    pass


class CrossLanguageError(RayError):
    pass


class TaskCancelledError(RayError):
    def __init__(self, task_id=None, error_message=None):
        self.task_id, self.error_message = task_id, error_message

    def __str__(self):
        return ('Task: %s was cancelled. ' % self.task_id if self.task_id else '') + (self.error_message or '')


class RayTaskError(RayError):
    def __init__(self, function_name, traceback_str, cause, proctitle=None, pid=None, ip=None, actor_repr=None, actor_id=None):
        self.function_name, self.traceback_str, self.cause = function_name, traceback_str, cause
        self.proctitle, self.pid, self.ip, self.actor_repr, self._actor_id = proctitle, pid, ip, actor_repr, actor_id
        self.args = (function_name, traceback_str, cause, proctitle, pid, ip)

    def __reduce__(self):
        return RayTaskError, (self.function_name, self.traceback_str, self.cause, self.proctitle, self.pid, self.ip, self.actor_repr, self._actor_id)

    def __str__(self):
        who = ', actor_id=%s, repr=%s' % (self._actor_id, self.actor_repr) if self.actor_repr else ''
        first = '%s%s()%s (pid=%s, ip=%s%s)' % (CYAN, self.proctitle, RESET, self.pid, self.ip, who)
        if self.actor_repr:
            first += ('\n' + ' ' * 11 + '^' * 36) * 2
        return '\n'.join(first if l.startswith('Traceback ') else l for l in self.traceback_str.strip().split('\n'))

    def as_instanceof_cause(self):
        kind = type(self.cause)
        if issubclass(RayTaskError, kind):
            return self
        try:
            return _dual(kind, str(self))(self.cause)
        except TypeError:
            return self


def _dual(kind, text):
    class cls(RayTaskError, kind):
        def __init__(self, cause):
            self.cause = cause
            self.args = (cause,)

        def __reduce__(self):
            return _again, (self.cause, text)

        def __getattr__(self, name):
            return getattr(self.cause, name)

        def __str__(self):
            return text
    cls.__name__ = cls.__qualname__ = 'RayTaskError(%s)' % kind.__name__
    return cls


def _again(cause, text):
    return _dual(type(cause), text)(cause)


class LocalRayletDiedError(RayError):
    def __str__(self):
        return "The task's local raylet died. Check raylet.out for more information."


class WorkerCrashedError(RayError):
    def __str__(self):
        return 'The worker died unexpectedly while executing this task. Check python-core-worker-*.log files for more information.'


class RayActorError(RayError):
    BASE_ERROR_MSG = 'The actor experienced an error before finishing this task.'

    def __init__(self, actor_id=None, error_msg=BASE_ERROR_MSG, actor_init_failed=False, preempted=False):
        self._actor_id, self.error_msg, self._actor_init_failed, self._preempted = actor_id, error_msg, actor_init_failed, preempted
        self.args = (actor_id, error_msg, actor_init_failed, preempted)

    def __str__(self):
        return self.error_msg

    @property
    def actor_id(self):
        return self._actor_id

    @property
    def preempted(self):
        return self._preempted


class ActorDiedError(RayActorError):
    pass


class ActorUnavailableError(RayActorError):
    def __init__(self, error_message=None, actor_id=None):
        super().__init__(actor_id, 'The actor %s is unavailable: %s. The task may or may not have been executed on the actor.' % (actor_id, error_message))


class RaySystemError(RayError):
    def __init__(self, client_exc='', traceback_str=None):
        self.client_exc, self.traceback_str = client_exc, traceback_str
        self.args = (client_exc, traceback_str)

    def __str__(self):
        return 'System error: %s' % self.client_exc + ('\ntraceback: %s' % self.traceback_str if self.traceback_str else '')


class UserCodeException(RayError):
    pass


class ObjectStoreFullError(RayError):
    def __str__(self):
        return super().__str__() + '\nThe local object store is full of objects that are still in scope and cannot be evicted. Tip: Use the `ray memory` command to list active objects in the cluster.'


class OutOfDiskError(RayError):
    pass


class OutOfMemoryError(RayError):
    def __init__(self, message=''):
        self.message = message
        self.args = (message,)

    def __str__(self):
        return self.message


class NodeDiedError(RayError):
    def __init__(self, message=''):
        self.message = message
        self.args = (message,)

    def __str__(self):
        return self.message


class ObjectLostError(RayError):
    def __init__(self, object_ref_hex='', owner_address=None, call_site=''):
        self.object_ref_hex, self.owner_address, self.call_site = object_ref_hex, owner_address, call_site
        self.args = (object_ref_hex, owner_address, call_site)

    def __str__(self):
        return ('Failed to retrieve object %s. To see information about where this ObjectRef was created in Python, set the environment variable RAY_record_ref_creation_sites=1 during `ray start` and `ray.init()`.\n\n'
                'All copies of %s have been lost due to node failure. Check cluster logs (`/tmp/ray/session_latest/logs`) for more information about the failure.' % (self.object_ref_hex, self.object_ref_hex))


class ObjectFetchTimedOutError(ObjectLostError):
    pass


class ReferenceCountingAssertionError(ObjectLostError, AssertionError):
    pass


class ObjectFreedError(ObjectLostError):
    def __str__(self):
        return 'Failed to retrieve object %s. The object was manually freed using the internal `free` call.' % self.object_ref_hex


class OwnerDiedError(ObjectLostError):
    def __str__(self):
        return ("Failed to retrieve object %s. The object's owner has exited. This is the Python worker that first created the ObjectRef via `.remote()` or `ray.put()`. "
                'Check cluster logs (`/tmp/ray/session_latest/logs/*`) for more information about the Python worker failure.' % self.object_ref_hex)


class ObjectReconstructionFailedError(ObjectLostError):
    pass


class ObjectReconstructionFailedMaxAttemptsExceededError(ObjectLostError):
    pass


class ObjectReconstructionFailedLineageEvictedError(ObjectLostError):
    pass


class GetTimeoutError(RayError, TimeoutError):
    pass


class PlasmaObjectNotAvailable(RayError):
    pass


class AsyncioActorExit(RayError):
    pass


class RuntimeEnvSetupError(RayError):
    def __init__(self, error_message=None):
        self.error_message = error_message
        self.args = (error_message,)

    def __str__(self):
        return 'Failed to set up runtime environment.' + ('\n' + self.error_message if self.error_message else '')


class TaskPlacementGroupRemoved(RayError):
    def __str__(self):
        return 'The placement group corresponding to this task has been removed.'


class ActorPlacementGroupRemoved(RayError):
    def __str__(self):
        return 'The placement group corresponding to this Actor has been removed.'


class PendingCallsLimitExceeded(RayError):
    pass


class TaskUnschedulableError(RayError):
    def __init__(self, error_message=''):
        self.error_message = error_message
        self.args = (error_message,)

    def __str__(self):
        return 'The task is not schedulable: %s' % self.error_message


class ActorUnschedulableError(RayError):
    def __init__(self, error_message=''):
        self.error_message = error_message
        self.args = (error_message,)

    def __str__(self):
        return 'The actor is not schedulable: %s' % self.error_message


class ObjectRefStreamEndOfStreamError(RayError):
    pass


class RayChannelError(RaySystemError):
    pass


class RayChannelTimeoutError(RayChannelError, TimeoutError):
    pass


class RayCgraphCapacityExceeded(RaySystemError):
    pass


def _of(e, name, title, pid, ip, actor=None, actor_id=None):
    """What came out of a task, without the frames that are ray's own."""
    tb = e.__traceback__
    while tb is not None and '/ray/' in tb.tb_frame.f_code.co_filename and tb.tb_next is not None:
        tb = tb.tb_next
    if tb is not None and '/ray/' in tb.tb_frame.f_code.co_filename:
        tb = None
    import traceback
    text = ''.join(traceback.format_exception(type(e), e, tb))
    if not text.startswith('Traceback '):
        text = 'Traceback (most recent call last):\n' + text
    return RayTaskError(name, text, e, title, pid, ip, actor, actor_id)
