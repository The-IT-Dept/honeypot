import botocore.session
from botocore.exceptions import PartialCredentialsError

from ._things import _resource


class Session:
    def __init__(self, aws_access_key_id=None, aws_secret_access_key=None, aws_session_token=None, region_name=None, botocore_session=None, profile_name=None, aws_account_id=None):
        self._session = s = botocore_session or botocore.session.Session()
        if profile_name is not None:
            s.profile = profile_name
            s.get_config_variable("region")
        if aws_access_key_id or aws_secret_access_key or aws_session_token:
            if not (aws_access_key_id and aws_secret_access_key):
                raise PartialCredentialsError(provider="explicit", cred_var="aws_secret_access_key" if aws_access_key_id else "aws_access_key_id")
            s.set_credentials(aws_access_key_id, aws_secret_access_key, aws_session_token)
        if region_name is not None:
            s.set_config_variable("region", region_name)

    def __repr__(self):
        return f"Session(region_name={self.region_name!r})"

    @property
    def region_name(self):
        return self._session.get_config_variable("region")

    @property
    def profile_name(self):
        return self._session._profile() or "default"

    @property
    def available_profiles(self):
        return self._session.available_profiles

    def get_credentials(self):
        return self._session.get_credentials()

    def get_available_services(self):
        from botocore.client import _services
        return sorted(_services)

    def get_available_resources(self):
        return ["cloudformation", "cloudwatch", "dynamodb", "ec2", "glacier", "iam", "s3", "sns", "sqs"]

    def get_available_regions(self, service_name, partition_name="aws", allow_non_regional=False):
        from botocore.client import _regions
        return list(_regions)

    def client(self, service_name, region_name=None, api_version=None, use_ssl=True, verify=None, endpoint_url=None, aws_access_key_id=None, aws_secret_access_key=None, aws_session_token=None, config=None, aws_account_id=None):
        return self._session.create_client(service_name, region_name, api_version, use_ssl, verify, endpoint_url, aws_access_key_id, aws_secret_access_key, aws_session_token, config)

    def resource(self, service_name, *args, **kw):
        return _resource(service_name, self.client(service_name, *args, **kw))

