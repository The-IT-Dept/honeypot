from enum import Enum

from ray.dashboard.modules.job.common import JobStatus


class JobType(str, Enum):
    SUBMISSION = 'SUBMISSION'
    DRIVER = 'DRIVER'


class _Model:
    _fields = ()

    def __init__(self, **kwargs):
        for k in self._fields:
            setattr(self, k, kwargs.get(k))

    def model_dump(self):
        return {k: v.model_dump() if isinstance(v, _Model) else v for k, v in ((k, getattr(self, k)) for k in self._fields)}

    dict = model_dump

    def __eq__(self, o):
        return type(o) is type(self) and o.model_dump() == self.model_dump()

    def __repr__(self):
        return '%s(%s)' % (type(self).__name__, ', '.join('%s=%r' % (k, getattr(self, k)) for k in self._fields))

    def __str__(self):
        return ' '.join('%s=%r' % (k, getattr(self, k)) for k in self._fields)


class DriverInfo(_Model):
    _fields = ('id', 'node_ip_address', 'pid')


class JobDetails(_Model):
    _fields = ('type', 'job_id', 'submission_id', 'driver_info', 'status', 'entrypoint', 'message', 'error_type', 'start_time', 'end_time', 'metadata', 'runtime_env', 'driver_agent_http_address', 'driver_node_id', 'driver_exit_code')

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.type, self.status = JobType(self.type), JobStatus(self.status)
        if isinstance(self.driver_info, dict):
            self.driver_info = DriverInfo(**self.driver_info)
