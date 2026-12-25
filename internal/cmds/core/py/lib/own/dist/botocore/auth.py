import datetime
import hashlib
import hmac
import urllib.parse

from .exceptions import NoCredentialsError

_q = lambda s, safe="-_.~": urllib.parse.quote(s, safe=safe)


class SigV4Auth:
    """The signature that every request to Amazon has, in version 4."""

    def __init__(self, credentials, service_name, region_name):
        self.credentials, self._service, self._region = credentials, service_name, region_name

    def _sign(self, method, url, names, head, body, now):
        k, u = self.credentials, urllib.parse.urlsplit(url)
        path = u.path or "/"
        if self._service != "s3":
            path = _q(path, "/-_.~")
        query = "&".join(sorted(f"{a}={b}" for a, _, b in (x.partition("=") for x in u.query.split("&") if x)))
        canon = "\n".join([method, path, query, *(f"{n}:{' '.join(str(head[n]).split())}" for n in names), "", ";".join(names), body])
        scope = f"{now[:8]}/{self._region}/{self._service}/aws4_request"
        key = ("AWS4" + k.secret_key).encode()
        for part in scope.split("/"):
            key = hmac.digest(key, part.encode(), "sha256")
        said = "\n".join(["AWS4-HMAC-SHA256", now, scope, hashlib.sha256(canon.encode()).hexdigest()])
        return scope, hmac.digest(key, said.encode(), "sha256").hex()

    def add_auth(self, request):
        if self.credentials is None:
            raise NoCredentialsError()
        if hasattr(request, "prepare"):
            request.prepare()
        now, h = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), request.headers
        h["X-Amz-Date"] = now
        if self.credentials.token:
            h["X-Amz-Security-Token"] = self.credentials.token
        body = hashlib.sha256(request.body or b"").hexdigest()
        if self._service == "s3":
            h["X-Amz-Content-SHA256"] = body
        low = {n.lower(): v for n, v in h.items() if n.lower() not in ("expect", "user-agent", "x-amzn-trace-id", "authorization", "accept")}
        low.setdefault("host", urllib.parse.urlsplit(request.url).netloc)
        names = sorted(low)
        scope, sum = self._sign(request.method, request.url, names, low, body, now)
        h["Authorization"] = f"AWS4-HMAC-SHA256 Credential={self.credentials.access_key}/{scope}, SignedHeaders={';'.join(names)}, Signature={sum}"

    def _presigned(self, method, url, seconds):
        if self.credentials is None:
            raise NoCredentialsError()
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        more = {"X-Amz-Algorithm": "AWS4-HMAC-SHA256", "X-Amz-Credential": f"{self.credentials.access_key}/{now[:8]}/{self._region}/{self._service}/aws4_request", "X-Amz-Date": now, "X-Amz-Expires": str(seconds), "X-Amz-SignedHeaders": "host"}
        if self.credentials.token:
            more["X-Amz-Security-Token"] = self.credentials.token
        url += ("&" if "?" in url else "?") + "&".join(f"{k}={_q(v)}" for k, v in more.items())
        _, sum = self._sign(method, url, ["host"], {"host": urllib.parse.urlsplit(url).netloc}, "UNSIGNED-PAYLOAD", now)
        return url + "&X-Amz-Signature=" + sum


class S3SigV4Auth(SigV4Auth):
    pass
