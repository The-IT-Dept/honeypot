import http.client
import json
import logging
import os

logger = logging.getLogger(__name__)
DEFAULT_DASHBOARD_ADDRESS = 'http://localhost:8265'


class _Response:
    def __init__(self, status, body):
        self.status_code, self.content = status, body
        self.text = body.decode('utf-8', 'replace')

    def json(self):
        return json.loads(self.content)


class SubmissionClient:
    def __init__(self, address=None, create_cluster_if_needed=False, cookies=None, metadata=None, headers=None, verify=True):
        if address is None:
            address = DEFAULT_DASHBOARD_ADDRESS
        address = address.rstrip('/')
        if '://' not in address:
            address = 'http://' + address
        kind, rest = address.split('://', 1)
        if kind not in ('http', 'https'):
            raise RuntimeError('Module: %s does not exist.\nThis module was parsed from address: %s' % (kind, address))
        self._address, self._cookies, self._default_metadata, self._headers, self._verify = address, cookies, metadata or {}, headers, verify

    def get_address(self):
        return self._address

    def _check_connection_and_version(self, min_version='1.9', version_error_message=None):
        try:
            r = self._do_request('GET', '/api/version')
        except OSError:
            raise ConnectionError('Failed to connect to Ray at address: %s.' % self._address) from None
        if r.status_code == 404:
            raise RuntimeError(version_error_message or 'Please ensure the cluster is running Ray %s or higher.' % min_version)
        if r.status_code != 200:
            self._raise_error(r)

    def _raise_error(self, r):
        raise RuntimeError(f'Request failed with status code {r.status_code}: {r.text}.')

    def _do_request(self, method, endpoint, *, data=None, json_data=None, **kwargs):
        kind, host = self._address.split('://', 1)
        host, _, root = host.partition('/')
        c = (http.client.HTTPSConnection if kind == 'https' else http.client.HTTPConnection)(host, timeout=kwargs.get('timeout', 60))
        head = {'User-Agent': 'python-requests/2.31.0', 'Accept': '*/*', **(self._headers or {})}
        if json_data is not None:
            data, head['Content-Type'] = json.dumps(json_data).encode(), 'application/json'
        try:
            c.request(method, (root and '/' + root) + endpoint, data, head)
            r = c.getresponse()
            return _Response(r.status, r.read())
        finally:
            c.close()

    def _upload_working_dir_if_needed(self, runtime_env):
        at = runtime_env.get('working_dir')
        if not at or '://' in at:
            return
        if not os.path.isdir(at):
            raise ValueError('directory %s must be an existing directory' % os.path.abspath(at) if not at.endswith('.zip') else '%s is not a valid path' % at)
        runtime_env['working_dir'] = self._upload(at, runtime_env.get('excludes') or [])

    def _upload(self, at, excludes):
        import hashlib
        import io
        import zipfile
        out, sum = io.BytesIO(), hashlib.sha1()
        with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
            for folder, dirs, files in os.walk(at):
                dirs[:] = sorted(d for d in dirs if d not in ('.git', '.venv', 'venv', '__pycache__') and d not in excludes)
                for f in sorted(files):
                    if f in excludes:
                        continue
                    path = os.path.join(folder, f)
                    with open(path, 'rb') as x:
                        body = x.read()
                    name = os.path.relpath(path, at)
                    sum.update(name.encode() + body)
                    z.writestr(name, body)
        name = '_ray_pkg_%s.zip' % sum.hexdigest()[:16]
        if self._do_request('GET', '/api/packages/gcs/' + name).status_code == 404:
            logger.info('Uploading package gcs://%s.', name)
            r = self._do_request('PUT', '/api/packages/gcs/' + name, data=out.getvalue())
            if r.status_code != 200:
                self._raise_error(r)
        else:
            logger.info('Package gcs://%s already exists, skipping upload.', name)
        return 'gcs://' + name

    def get_version(self):
        r = self._do_request('GET', '/api/version')
        if r.status_code != 200:
            self._raise_error(r)
        return r.json()['version']
