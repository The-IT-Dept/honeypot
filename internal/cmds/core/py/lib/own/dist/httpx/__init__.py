import http as _http
import json as _json

import requests as _requests
from requests.structures import CaseInsensitiveDict as _Dict

from _num import _unknown, _version

__version__ = _version("httpx") or "0.29.0"


class HTTPError(Exception):
    def __init__(self, message, *, request=None):
        super().__init__(message)
        self.request = request


class RequestError(HTTPError):
    pass


class TransportError(RequestError):
    pass


class TimeoutException(TransportError):
    pass


class ConnectTimeout(TimeoutException):
    pass


class ReadTimeout(TimeoutException):
    pass


class NetworkError(TransportError):
    pass


class ConnectError(NetworkError):
    pass


class ReadError(NetworkError):
    pass


class RemoteProtocolError(TransportError):
    pass


class UnsupportedProtocol(TransportError):
    pass


class TooManyRedirects(RequestError):
    pass


class InvalidURL(Exception):
    pass


class HTTPStatusError(HTTPError):
    def __init__(self, message, *, request, response):
        super().__init__(message, request=request)
        self.response = response


for _c in list(globals().values()):
    if isinstance(_c, type) and issubclass(_c, Exception):
        _c.__module__ = "httpx"


class Headers(_Dict):
    def __repr__(self):
        return "Headers(" + repr({k.lower(): v for k, v in self.items()}) + ")"


class Timeout:
    def __init__(self, timeout=5.0, *, connect=None, read=None, write=None, pool=None):
        self.connect, self.read, self.write, self.pool = (x if x is not None else timeout for x in (connect, read, write, pool))

    def __repr__(self):
        return f"Timeout(timeout={self.read})"


class Limits:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class Request:
    def __init__(self, method, url, headers=None):
        self.method, self.url, self.headers = method.upper(), url, Headers(headers or {})

    def __repr__(self):
        return f"<Request({self.method!r}, {str(self.url)!r})>"


class Response:
    def __init__(self, r, request):
        self._r, self.request, self.status_code, self.headers, self.url = r, request, r.status_code, Headers(r.headers), r.url
        self.http_version, self.elapsed, self.encoding, self.cookies = "HTTP/1.1", r.elapsed, r.encoding or "utf-8", r.cookies
        self.history = []

    reason_phrase = property(lambda self: _http.HTTPStatus(self.status_code).phrase if self.status_code in _http.HTTPStatus._value2member_map_ else "")
    content = property(lambda self: self._r.content)
    text = property(lambda self: self._r.content.decode(self.encoding, "replace"))
    is_success = property(lambda self: 200 <= self.status_code < 300)
    is_error = property(lambda self: self.status_code >= 400)
    is_redirect = property(lambda self: 300 <= self.status_code < 400)

    def json(self, **kw):
        return _json.loads(self.content, **kw)

    def read(self):
        return self.content

    def iter_bytes(self, chunk_size=None):
        yield from self._r.iter_content(chunk_size or 4096)

    iter_raw = iter_bytes

    def iter_text(self, chunk_size=None):
        for b in self.iter_bytes(chunk_size):
            yield b.decode(self.encoding, "replace")

    def iter_lines(self):
        for b in self._r.iter_lines():
            yield b.decode(self.encoding, "replace")

    def raise_for_status(self):
        if self.is_success:
            return self
        kind = {3: "Redirect response", 4: "Client error", 5: "Server error"}.get(self.status_code // 100, "Invalid status code")
        raise HTTPStatusError(f"{kind} '{self.status_code} {self.reason_phrase}' for url '{self.url}'\nFor more information check: https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/{self.status_code}", request=self.request, response=self)

    def close(self):
        self._r.close()

    def __repr__(self):
        return f"<Response [{self.status_code} {self.reason_phrase}]>"

    async def aread(self):
        return self.content

    async def aclose(self):
        self.close()

    async def aiter_lines(self):
        for x in self.iter_lines():
            yield x

    async def aiter_bytes(self, chunk_size=None):
        for x in self.iter_bytes(chunk_size):
            yield x

    async def aiter_text(self, chunk_size=None):
        for x in self.iter_text(chunk_size):
            yield x


class _Stream:
    def __init__(self, ask):
        self._ask = ask

    def __enter__(self):
        self._r = self._ask()
        return self._r

    def __exit__(self, *args):
        self._r.close()

    async def __aenter__(self):
        import asyncio
        self._r = await asyncio.to_thread(self._ask)
        return self._r

    async def __aexit__(self, *args):
        self._r.close()


_unset = object()


class Client:
    def __init__(self, *, auth=None, params=None, headers=None, cookies=None, verify=True, cert=None, http1=True, http2=False, proxy=None, timeout=5.0, follow_redirects=False, limits=None, base_url="", transport=None, trust_env=True, event_hooks=None, **kw):
        self._s = _requests.Session()
        self._s.headers.clear()
        self._s.headers.update({"Accept": "*/*", "Accept-Encoding": "gzip, deflate", "Connection": "keep-alive", "User-Agent": "python-httpx/" + __version__})
        self._s.headers.update(headers or {})
        self._s.cookies.update(cookies or {})
        self._s.verify, self._s.cert, self._s.auth = verify is not False, cert, auth
        if proxy:
            self._s.proxies = {"http": str(proxy), "https": str(proxy)}
        self.base_url, self.timeout, self._follow, self._params = str(base_url), timeout, follow_redirects, params
        self.is_closed = False

    headers = property(lambda self: self._s.headers)
    cookies = property(lambda self: self._s.cookies)

    def _send(self, method, url, *, content=None, data=None, files=None, json=None, params=None, headers=None, cookies=None, auth=_unset, follow_redirects=None, timeout=_unset, extensions=None, stream=False):
        url = str(url)
        if self.base_url and "://" not in url:
            url = self.base_url.rstrip("/") + "/" + url.lstrip("/")
        if "://" not in url:
            raise UnsupportedProtocol("Request URL is missing an 'http://' or 'https://' protocol.")
        wait = self.timeout if timeout is _unset else timeout
        if isinstance(wait, Timeout):
            wait = (wait.connect, wait.read)
        request = Request(method, url, headers)
        head = dict(headers or {})
        if json is not None:
            data = _json.dumps(json, ensure_ascii=False, separators=(",", ":")).encode()
            head.setdefault("Content-Type", "application/json")
        elif content is not None:
            data = content
        kw = {} if auth is _unset else {"auth": auth}
        try:
            r = self._s.request(method.upper(), url, params=params or self._params, data=data, files=files, headers=head, cookies=cookies, timeout=wait, allow_redirects=self._follow if follow_redirects is None else follow_redirects, stream=stream, **kw)
        except _requests.exceptions.ConnectTimeout:
            raise ConnectTimeout("timed out", request=request) from None
        except _requests.exceptions.Timeout:
            raise ReadTimeout("The read operation timed out", request=request) from None
        except _requests.exceptions.TooManyRedirects:
            raise TooManyRedirects("Exceeded maximum allowed redirects.", request=request) from None
        except _requests.exceptions.ConnectionError as e:
            why = str(e)
            for said, shown in (("Name or service not known", "[Errno -2] Name or service not known"), ("Temporary failure", "[Errno -3] Temporary failure in name resolution"), ("Connection refused", "[Errno 111] Connection refused"), ("CERTIFICATE_VERIFY_FAILED", "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate (_ssl.c:1000)"), ("without response", "")):
                if said in why:
                    if not shown:
                        raise RemoteProtocolError("Server disconnected without sending a response.", request=request) from None
                    raise ConnectError(shown, request=request) from None
            raise ConnectError("All connection attempts failed", request=request) from None
        return Response(r, request)

    def request(self, method, url, **kw):
        return self._send(method, url, **kw)

    def stream(self, method, url, **kw):
        return _Stream(lambda: self._send(method, url, stream=True, **kw))

    def close(self):
        self.is_closed = True
        self._s.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class AsyncClient(Client):
    async def request(self, method, url, **kw):
        import asyncio
        return await asyncio.to_thread(self._send, method, url, **kw)

    async def aclose(self):
        self.close()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        self.close()


def _verb(name):
    def ask(self, url, **kw):
        return self.request(name.upper(), url, **kw)

    def once(url, **kw):
        return request(name.upper(), url, **kw)

    ask.__name__ = once.__name__ = name
    setattr(Client, name, ask)
    return once


get, options, head, post, put, patch, delete = (_verb(x) for x in ("get", "options", "head", "post", "put", "patch", "delete"))


def _split(kw):
    own = {k: kw.pop(k) for k in ("verify", "cert", "proxy", "trust_env", "follow_redirects") if k in kw}
    return Client(**own), kw


def request(method, url, **kw):
    c, kw = _split(kw)
    with c:
        return c.request(method, url, **kw)


def stream(method, url, **kw):
    c, kw = _split(kw)
    return c.stream(method, url, **kw)


def __getattr__(name):
    if not name.startswith("_"):
        _unknown("httpx." + name)
    raise AttributeError(f"module 'httpx' has no attribute '{name}'")
