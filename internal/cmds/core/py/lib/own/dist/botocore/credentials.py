import configparser
import json
import os
import urllib.request
from collections import namedtuple

from .exceptions import PartialCredentialsError, ProfileNotFound

ReadOnlyCredentials = namedtuple("ReadOnlyCredentials", ["access_key", "secret_key", "token", "account_id"], defaults=[None])


class Credentials:
    def __init__(self, access_key, secret_key, token=None, method=None, account_id=None):
        self.access_key, self.secret_key, self.token, self.method, self.account_id = access_key, secret_key, token, method or "explicit", account_id

    def get_frozen_credentials(self):
        return ReadOnlyCredentials(self.access_key, self.secret_key, self.token, self.account_id)


def _read(env, path):
    c = configparser.RawConfigParser()
    try:
        c.read(os.path.expanduser(os.environ.get(env) or path))
    except configparser.Error:
        pass
    return {n.removeprefix("profile ").strip(): dict(c.items(n)) for n in c.sections()}


def _profiles():
    """What the two files say of each profile, the one with the keys first."""
    all = _read("AWS_CONFIG_FILE", "~/.aws/config")
    for n, v in _read("AWS_SHARED_CREDENTIALS_FILE", "~/.aws/credentials").items():
        all[n] = {**all.get(n, {}), **v, "_keys": True}
    return all


def _settings(name):
    all = _profiles()
    if name and name not in all:
        raise ProfileNotFound(profile=name)
    return all.get(name or "default", {})


def _instance():
    """The keys of the role that the machine has, when it has one."""
    at = "http://169.254.169.254/latest/"
    try:
        t = urllib.request.urlopen(urllib.request.Request(at + "api/token", b"", {"X-aws-ec2-metadata-token-ttl-seconds": "21600"}, method="PUT"), timeout=1).read().decode()
        ask = lambda p: urllib.request.urlopen(urllib.request.Request(at + "meta-data/iam/security-credentials/" + p, headers={"X-aws-ec2-metadata-token": t}), timeout=1).read().decode()
        k = json.loads(ask(ask("").split("\n")[0]))
        return Credentials(k["AccessKeyId"], k["SecretAccessKey"], k["Token"], "iam-role")
    except (OSError, ValueError, KeyError):
        return None


def _found(profile, explicit):
    e = os.environ
    if not explicit and e.get("AWS_ACCESS_KEY_ID"):
        if not e.get("AWS_SECRET_ACCESS_KEY"):
            raise PartialCredentialsError(provider="env", cred_var="AWS_SECRET_ACCESS_KEY")
        return Credentials(e["AWS_ACCESS_KEY_ID"], e["AWS_SECRET_ACCESS_KEY"], e.get("AWS_SESSION_TOKEN") or e.get("AWS_SECURITY_TOKEN"), "env")
    s = _settings(profile)
    if s.get("aws_access_key_id"):
        if not s.get("aws_secret_access_key"):
            raise PartialCredentialsError(provider="shared-credentials-file", cred_var="aws_secret_access_key")
        return Credentials(s["aws_access_key_id"], s["aws_secret_access_key"], s.get("aws_session_token"), "shared-credentials-file" if s.get("_keys") else "config-file")
    return _instance()
