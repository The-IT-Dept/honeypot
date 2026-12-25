"""The things that boto3.resource gives: buckets and what is in them, instances and users."""
from .exceptions import ResourceNotExistsError


class _Thing:
    _shown = ()

    def __init__(self, client, *ids, **data):
        self._client, self._data = client, data
        for k, v in zip(self._shown, ids):
            setattr(self, k, v)

    @property
    def meta(self):
        return type("ResourceMeta", (), {"client": self._client})()

    def __eq__(self, other):
        return repr(self) == repr(other)

    def __hash__(self):
        return hash(repr(self))

    def __repr__(self):
        return f"{self._kind}({', '.join(f'{k}={getattr(self, k)!r}' for k in self._shown)})"

    def _get(self):
        raise AttributeError(self._kind)

    def load(self):
        self._data = self._get()

    reload = load

    def __getattr__(self, name):
        if name.startswith("_") or name in ("client",):
            raise AttributeError(name)
        if not self._data:
            self.load()
        for k, v in self._data.items():
            if k.lower() == name.replace("_", ""):
                return v
        raise AttributeError(f"'{self._kind}' object has no attribute '{name}'")


class _Many:
    """A collection, which asks when it is gone through."""

    def __init__(self, ask, kw=None, most=None):
        self._ask, self._kw, self._most = ask, kw or {}, most

    def all(self):
        return self

    def filter(self, **kw):
        return _Many(self._ask, {**self._kw, **kw}, self._most)

    def limit(self, count):
        return _Many(self._ask, self._kw, count)

    def page_size(self, count):
        return self

    def __iter__(self):
        for i, x in enumerate(self._ask(**self._kw)):
            if self._most is not None and i >= self._most:
                return
            yield x

    def _each(self, do):
        return [do(x) for x in self]

    def delete(self):
        return self._each(lambda x: x.delete())

    def stop(self):
        return self._each(lambda x: x.stop())

    def terminate(self):
        return self._each(lambda x: x.terminate())


class Object(_Thing):
    _kind, _shown = "s3.Object", ("bucket_name", "key")

    def _at(self):
        return {"Bucket": self.bucket_name, "Key": self.key}

    def _get(self):
        return self._client.head_object(**self._at())

    def get(self, **kw):
        return self._client.get_object(**self._at(), **kw)

    def put(self, **kw):
        return self._client.put_object(**self._at(), **kw)

    def delete(self):
        return self._client.delete_object(**self._at())

    def upload_file(self, Filename, **kw):
        self._client.upload_file(Filename, self.bucket_name, self.key, **kw)

    def download_file(self, Filename, **kw):
        self._client.download_file(self.bucket_name, self.key, Filename, **kw)

    def Object(self):
        return Object(self._client, self.bucket_name, self.key)


class ObjectSummary(Object):
    _kind = "s3.ObjectSummary"


class Bucket(_Thing):
    _kind, _shown = "s3.Bucket", ("name",)

    @property
    def objects(self):
        def ask(**kw):
            for p in self._client.get_paginator("list_objects_v2").paginate(Bucket=self.name, **kw):
                for o in p.get("Contents", []):
                    yield ObjectSummary(self._client, self.name, o["Key"], **o)
        return _Many(ask)

    def _get(self):
        return next((b for b in self._client.list_buckets()["Buckets"] if b["Name"] == self.name), {"CreationDate": None})

    def Object(self, key):
        return Object(self._client, self.name, key)

    def put_object(self, **kw):
        self._client.put_object(Bucket=self.name, **kw)
        return self.Object(kw["Key"])

    def create(self, **kw):
        return self._client.create_bucket(Bucket=self.name, **kw)

    def delete(self):
        return self._client.delete_bucket(Bucket=self.name)

    def upload_file(self, Filename, Key, **kw):
        self._client.upload_file(Filename, self.name, Key, **kw)

    def download_file(self, Key, Filename, **kw):
        self._client.download_file(self.name, Key, Filename, **kw)


class Instance(_Thing):
    _kind, _shown = "ec2.Instance", ("id",)

    def _get(self):
        return self._client.describe_instances(InstanceIds=[self.id])["Reservations"][0]["Instances"][0]

    def start(self):
        return self._client.start_instances(InstanceIds=[self.id])

    def stop(self):
        return self._client.stop_instances(InstanceIds=[self.id])

    def terminate(self):
        return self._client.terminate_instances(InstanceIds=[self.id])

    def wait_until_running(self, **kw):
        self._client.get_waiter("instance_running").wait(InstanceIds=[self.id], **kw)
        self.load()


class User(_Thing):
    _kind, _shown = "iam.User", ("name",)

    def _get(self):
        return self._client.get_user(UserName=self.name)["User"]


class _S3Resource(_Thing):
    _kind = "s3.ServiceResource"

    @property
    def buckets(self):
        return _Many(lambda **kw: [Bucket(self._client, b["Name"], **b) for b in self._client.list_buckets(**kw)["Buckets"]])

    def Bucket(self, name):
        return Bucket(self._client, name)

    def Object(self, bucket_name, key):
        return Object(self._client, bucket_name, key)

    def create_bucket(self, **kw):
        self._client.create_bucket(**kw)
        return Bucket(self._client, kw["Bucket"])


class _EC2Resource(_Thing):
    _kind = "ec2.ServiceResource"

    @property
    def instances(self):
        return _Many(lambda **kw: [Instance(self._client, i["InstanceId"], **i) for r in self._client.describe_instances(**kw)["Reservations"] for i in r["Instances"]])

    def Instance(self, id):
        return Instance(self._client, id)

    def create_instances(self, **kw):
        return [Instance(self._client, i["InstanceId"], **i) for i in self._client.run_instances(**kw)["Instances"]]


class _IAMResource(_Thing):
    _kind = "iam.ServiceResource"

    @property
    def users(self):
        return _Many(lambda **kw: [User(self._client, u["UserName"], **u) for u in self._client.list_users(**kw)["Users"]])

    def User(self, name):
        return User(self._client, name)


def _resource(service, client):
    c = {"s3": _S3Resource, "ec2": _EC2Resource, "iam": _IAMResource}.get(service)
    if c is None:
        raise ResourceNotExistsError(service, ["cloudformation", "cloudwatch", "dynamodb", "ec2", "glacier", "iam", "s3", "sns", "sqs"], True)
    return c(client)
