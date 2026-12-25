import json as _json
import os as _os
import time as _time
import urllib.error as _error
import urllib.request as _request

from _num import _unknown, _version

__version__ = _version("anthropic") or "2.25.0"


class AnthropicError(Exception):
    pass


class APIError(AnthropicError):
    def __init__(self, message, request=None, *, body=None):
        super().__init__(message)
        self.message, self.request, self.body = message, request, body


class APIConnectionError(APIError):
    def __init__(self, *, message="Connection error.", request=None):
        super().__init__(message, request)


class APITimeoutError(APIConnectionError):
    def __init__(self, request=None):
        super().__init__(message="Request timed out or interrupted. This could be due to a network timeout, dropped connection, or request cancellation. See https://docs.anthropic.com/en/api/errors#long-requests for more details.", request=request)


class APIStatusError(APIError):
    def __init__(self, message, *, status, body, request_id=None):
        super().__init__(message, body=body)
        self.status_code, self.request_id = status, request_id


class BadRequestError(APIStatusError):
    pass


class AuthenticationError(APIStatusError):
    pass


class PermissionDeniedError(APIStatusError):
    pass


class NotFoundError(APIStatusError):
    pass


class RateLimitError(APIStatusError):
    pass


class InternalServerError(APIStatusError):
    pass


for _c in list(globals().values()):
    if isinstance(_c, type) and issubclass(_c, Exception):
        _c.__module__ = "anthropic"
_statuses = {400: BadRequestError, 401: AuthenticationError, 403: PermissionDeniedError, 404: NotFoundError, 429: RateLimitError}

_names = {
    "message": "Message", "model": "ModelInfo", "text": "TextBlock", "tool_use": "ToolUseBlock", "usage": "Usage", "message_start": "RawMessageStartEvent", "message_delta": "RawMessageDeltaEvent", "message_stop": "RawMessageStopEvent",
    "content_block_start": "RawContentBlockStartEvent", "content_block_delta": "RawContentBlockDeltaEvent", "content_block_stop": "RawContentBlockStopEvent", "text_delta": "TextDelta", "input_json_delta": "InputJSONDelta", "data": "SyncPage[ModelInfo]",
}


class BaseModel:
    def __init__(self, data, name="BaseModel"):
        name = _names.get(data.get("type"), _names.get(name, name))
        self.__class__ = _models.setdefault(name, type(name, (BaseModel,), {}))
        self.__dict__["_data"] = data
        for k, v in data.items():
            self.__dict__[k] = v if k == "input" else _made(v, k)

    def model_dump(self, **kw):
        return self._data

    to_dict = dict = model_dump

    def model_dump_json(self, indent=None, **kw):
        return _json.dumps(self._data, indent=indent, separators=None if indent else (",", ":"), ensure_ascii=False)

    to_json = json = model_dump_json

    def __iter__(self):
        return iter(self.data if "data" in self.__dict__ else self.__dict__.items())

    def __repr__(self):
        return f"{type(self).__name__}({', '.join(f'{k}={v!r}' for k, v in self.__dict__.items() if k != '_data')})"

    __str__ = __repr__


_models = {}


def _made(v, k):
    if isinstance(v, dict):
        return BaseModel(v, k)
    return [_made(x, k) for x in v] if isinstance(v, list) else v


class Stream:
    def __init__(self, response):
        self.response = response

    def __iter__(self):
        for line in self.response:
            line = line.decode().strip()
            if line.startswith("data:") and '"type":"ping"' not in line:
                yield BaseModel(_json.loads(line[5:]))
        self.close()

    def close(self):
        self.response.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class _Told(Stream):
    """What messages.stream gives: the events, or only the words of them, and the whole message at the end."""

    def __init__(self, response):
        super().__init__(response)
        self._whole = None

    def __iter__(self):
        for e in super().__iter__():
            if e.type == "message_start":
                self._whole = e._data["message"]
            elif e.type == "content_block_start":
                self._whole["content"].append(dict(e._data["content_block"]))
            elif e.type == "content_block_delta" and e.delta.type == "text_delta":
                self._whole["content"][e.index]["text"] += e.delta.text
            elif e.type == "message_delta":
                self._whole.update(e._data["delta"])
                self._whole["usage"].update(e._data["usage"])
            yield e

    @property
    def text_stream(self):
        for e in self:
            if e.type == "content_block_delta" and e.delta.type == "text_delta":
                yield e.delta.text

    def until_done(self):
        for _ in self:
            pass

    def get_final_message(self):
        self.until_done()
        return BaseModel(self._whole)

    def get_final_text(self):
        return "".join(b.text for b in self.get_final_message().content if b.type == "text")


class NotGiven:
    def __bool__(self):
        return False

    def __repr__(self):
        return "NOT_GIVEN"


NOT_GIVEN = NotGiven()


class Messages:
    def __init__(self, client):
        self._client = client

    def _body(self, kw, needs):
        missing = [k for k in needs if k not in kw]
        if missing:
            raise TypeError("Missing required arguments; Expected either ('max_tokens', 'messages' and 'model') or ('max_tokens', 'messages', 'model' and 'stream') arguments to be given" if len(needs) > 2 else f"Missing required argument: {missing[0]!r}")
        kw.update(kw.pop("extra_body", None) or {})
        return {k: v for k, v in kw.items() if v is not None and v is not NOT_GIVEN and k not in ("extra_headers", "timeout")}

    def create(self, **kw):
        return self._client._ask("POST", "/v1/messages", self._body(kw, ("max_tokens", "messages", "model")), kw.get("extra_headers"), kw.get("timeout"))

    def stream(self, **kw):
        return self._client._ask("POST", "/v1/messages", {**self._body(kw, ("max_tokens", "messages", "model")), "stream": True}, kw.get("extra_headers"), kw.get("timeout"), _Told)

    def count_tokens(self, **kw):
        return self._client._ask("POST", "/v1/messages/count_tokens", self._body(kw, ("messages", "model")), kw.get("extra_headers"), kw.get("timeout"))


class Models:
    def __init__(self, client):
        self._client = client

    def list(self, *, limit=20, **kw):
        return self._client._ask("GET", f"/v1/models?limit={limit}")

    def retrieve(self, model_id, **kw):
        return self._client._ask("GET", "/v1/models/" + model_id)


class Anthropic:
    def __init__(self, *, api_key=None, auth_token=None, base_url=None, timeout=600, max_retries=2, default_headers=None, http_client=None, **kw):
        self.api_key, self.auth_token = api_key or _os.environ.get("ANTHROPIC_API_KEY"), auth_token or _os.environ.get("ANTHROPIC_AUTH_TOKEN")
        self.max_retries, self.timeout, self._more = max_retries, timeout, default_headers or {}
        self.base_url = str(base_url or _os.environ.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com").rstrip("/")
        self.messages, self.models = Messages(self), Models(self)

    def _ask(self, method, path, body=None, more=None, wait=None, stream=Stream):
        if not self.api_key and not self.auth_token:
            raise TypeError('"Could not resolve authentication method. Expected either api_key or auth_token to be set. Or for one of the `X-Api-Key` or `Authorization` headers to be explicitly omitted"')
        head = {"Accept": "application/json", "Content-Type": "application/json", "User-Agent": f"Anthropic/Python {__version__}", "anthropic-version": "2023-06-01", "X-Stainless-Lang": "python", "X-Stainless-Package-Version": __version__}
        if self.api_key:
            head["X-Api-Key"] = self.api_key
        else:
            head["Authorization"] = "Bearer " + self.auth_token
        head.update(self._more)
        head.update(more or {})
        for left in range(self.max_retries, -1, -1):
            r = _request.Request(self.base_url + path, _json.dumps(body).encode() if body is not None else None, head, method=method)
            try:
                f = _request.urlopen(r, timeout=wait or self.timeout)
                break
            except _error.HTTPError as e:
                text = e.read().decode("utf-8", "replace")
                try:
                    said = _json.loads(text)
                    shown = f"Error code: {e.code} - {said}"
                except ValueError:
                    said, shown = text, text or f"Error code: {e.code}"
                if left and (e.code in (408, 409, 429) or e.code >= 500):
                    _time.sleep(0.5)
                    continue
                raise _statuses.get(e.code, InternalServerError if e.code >= 500 else APIStatusError)(shown, status=e.code, body=said, request_id=e.headers.get("request-id")) from None
            except TimeoutError as e:
                if not left:
                    raise APITimeoutError(request=r) from e
            except OSError as e:
                if not left:
                    raise APIConnectionError(request=r) from e
            _time.sleep(0.5)
        if body and body.get("stream"):
            return stream(f)
        with f:
            return BaseModel(_json.loads(f.read()), "data" if path.startswith("/v1/models?") else "BaseModel")

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


Client = Anthropic


class _Later:
    """The same, for a program that awaits it."""

    def __init__(self, part):
        self._part = part

    def __getattr__(self, name):
        v = getattr(self._part, name)

        async def ask(*args, **kw):
            import asyncio
            r = await asyncio.to_thread(v, *args, **kw)
            return _Lines(r) if isinstance(r, Stream) else r
        return ask


class _Lines:
    def __init__(self, stream):
        self._it = iter(stream)

    def __aiter__(self):
        return self

    async def __anext__(self):
        import asyncio
        x = await asyncio.to_thread(next, self._it, None)
        if x is None:
            raise StopAsyncIteration
        return x


class AsyncAnthropic(Anthropic):
    def __init__(self, **kw):
        super().__init__(**kw)
        self.messages, self.models = _Later(self.messages), _Later(self.models)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        pass


HUMAN_PROMPT, AI_PROMPT = "\n\nHuman:", "\n\nAssistant:"


def __getattr__(name):
    if not name.startswith("_"):
        _unknown("anthropic." + name)
    raise AttributeError(f"module 'anthropic' has no attribute '{name}'")
