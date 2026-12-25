import os
import time

from ray.dashboard.modules.dashboard_sdk import SubmissionClient
from ray.dashboard.modules.job.common import JobStatus
from ray.dashboard.modules.job.pydantic_models import JobDetails


class JobSubmissionClient(SubmissionClient):
    """A client of the Ray Jobs API."""

    def __init__(self, address=None, create_cluster_if_needed=False, cookies=None, metadata=None, headers=None, verify=True):
        if address is not None and not isinstance(address, str):
            raise TypeError(f'address must be a string, got {type(address)}')
        import _raylet
        address = address or os.environ.get('RAY_API_SERVER_ADDRESS') or os.environ.get('RAY_ADDRESS')
        if address and '://' not in address or address and address.startswith('ray://'):  # of the cluster, which knows where its dashboard is
            host = address.split('://')[-1].rsplit(':', 1)
            if address.startswith('ray://') or host[-1] in ('6379', 'auto'):
                here = host[0] in ('auto', 'localhost', '127.0.0.1', _raylet.facts().get('ip'))
                address = None if here else 'http://%s:8265' % host[0]
        if not address:
            address = 'http://' + _raylet.facts().get('dashboard', '127.0.0.1:8265')
        super().__init__(address, create_cluster_if_needed, cookies, metadata, headers, verify)
        self._check_connection_and_version(min_version='1.9', version_error_message='Jobs API is not supported on the Ray cluster. Please ensure the cluster is running Ray 1.9 or higher.')

    def submit_job(self, *, entrypoint, job_id=None, runtime_env=None, metadata=None, submission_id=None, entrypoint_num_cpus=None, entrypoint_num_gpus=None, entrypoint_memory=None, entrypoint_resources=None, entrypoint_label_selector=None):
        runtime_env = dict(runtime_env or {})
        metadata = {**self._default_metadata, **(metadata or {})}
        self._upload_working_dir_if_needed(runtime_env)
        said = {'entrypoint': entrypoint, 'submission_id': submission_id or job_id, 'runtime_env': runtime_env, 'metadata': metadata}
        for k, v in (('entrypoint_num_cpus', entrypoint_num_cpus), ('entrypoint_num_gpus', entrypoint_num_gpus), ('entrypoint_memory', entrypoint_memory), ('entrypoint_resources', entrypoint_resources)):
            if v:
                said[k] = v
        return self._ask('POST', '/api/jobs/', said)['submission_id']

    def _ask(self, method, path, said=None):
        r = self._do_request(method, path, json_data=said)
        if r.status_code == 200:
            return r.json()
        self._raise_error(r)

    def stop_job(self, job_id):
        return self._ask('POST', f'/api/jobs/{job_id}/stop')['stopped']

    def delete_job(self, job_id):
        return self._ask('DELETE', f'/api/jobs/{job_id}')['deleted']

    def get_job_info(self, job_id):
        r = self._do_request('GET', f'/api/jobs/{job_id}')
        if r.status_code == 200:
            return JobDetails(**r.json())
        self._raise_error(r)

    def list_jobs(self):
        return [JobDetails(**x) for x in self._ask('GET', '/api/jobs/')]

    def get_job_status(self, job_id):
        return self.get_job_info(job_id).status

    def get_job_logs(self, job_id):
        return self._ask('GET', f'/api/jobs/{job_id}/logs')['logs']

    def _follow(self, job_id):
        seen = 0
        while True:
            over = self.get_job_info(job_id).status.is_terminal()
            logs = self.get_job_logs(job_id)
            if len(logs) > seen:
                yield logs[seen:]
                seen = len(logs)
            if over:
                return
            yield ''

    async def tail_job_logs(self, job_id):
        import asyncio
        for part in self._follow(job_id):
            if part:
                yield part
            else:
                await asyncio.sleep(0.5)

    def _wait(self, job_id, say):
        for part in self._follow(job_id):
            say(part) if part else time.sleep(0.5)
        return JobStatus(self.get_job_status(job_id))
