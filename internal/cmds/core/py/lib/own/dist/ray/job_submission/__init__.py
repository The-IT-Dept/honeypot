from ray.dashboard.modules.job.common import JobErrorType, JobStatus
from ray.dashboard.modules.job.pydantic_models import DriverInfo, JobDetails, JobType
from ray.dashboard.modules.job.sdk import JobSubmissionClient


class JobInfo(JobDetails):
    pass


__all__ = ['JobSubmissionClient', 'JobStatus', 'JobErrorType', 'JobInfo', 'JobDetails', 'DriverInfo', 'JobType']
