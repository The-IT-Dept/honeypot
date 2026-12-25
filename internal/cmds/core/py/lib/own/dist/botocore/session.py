import os

from .client import _make
from .credentials import Credentials, _found, _profiles, _settings
from .exceptions import PartialCredentialsError


class Session:
    def __init__(self, session_vars=None, event_hooks=None, include_builtin_handlers=True, profile=None):
        self.profile = profile
        self._keys, self._config = None, None

    @property
    def available_profiles(self):
        return list(_profiles())

    @property
    def full_config(self):
        return {"profiles": _profiles()}

    def _profile(self):
        return self.profile or os.environ.get("AWS_PROFILE") or os.environ.get("AWS_DEFAULT_PROFILE")

    def set_config_variable(self, name, value):
        if name == "profile":
            self.profile = value
        elif name == "region":
            self._region = value

    def get_config_variable(self, name):
        if name == "region":
            return getattr(self, "_region", None) or os.environ.get("AWS_DEFAULT_REGION") or _settings(self._profile()).get("region")
        return self._profile() if name == "profile" else None

    def set_credentials(self, access_key, secret_key, token=None, account_id=None):
        self._keys = Credentials(access_key, secret_key, token)

    def get_credentials(self):
        if self._keys is None:
            self._keys = _found(self._profile(), self.profile is not None)
        return self._keys

    def set_default_client_config(self, config):
        self._config = config

    def create_client(self, service_name, region_name=None, api_version=None, use_ssl=True, verify=None, endpoint_url=None, aws_access_key_id=None, aws_secret_access_key=None, aws_session_token=None, config=None, aws_account_id=None):
        if aws_access_key_id and aws_secret_access_key:
            keys = Credentials(aws_access_key_id, aws_secret_access_key, aws_session_token)
        elif aws_access_key_id or aws_secret_access_key:
            raise PartialCredentialsError(provider="explicit", cred_var="aws_secret_access_key" if aws_access_key_id else "aws_access_key_id")
        else:
            keys = self.get_credentials()
        if self._config and config:
            config = self._config.merge(config)
        return _make(service_name, region_name or self.get_config_variable("region"), endpoint_url or os.environ.get("AWS_ENDPOINT_URL"), keys, config or self._config)


def get_session(env_vars=None):
    return Session(env_vars)
