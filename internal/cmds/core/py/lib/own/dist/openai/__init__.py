import json as _json
import os as _os
import time as _time
import urllib.error as _error
import urllib.request as _request

from _num import _unknown, _version

__version__ = _version("openai") or "2.3.0"


class OpenAIError(Exception):
    pass


class APIError(OpenAIError):
    def __init__(self, message, request=None, *, body=None):
        super().__init__(message)
        self.message, self.request, self.body = message, request, body
        for k in ("code", "param", "type"):
            setattr(self, k, body.get(k) if isinstance(body, dict) else None)


class APIConnectionError(APIError):
    def __init__(self, *, message="Connection error.", request=None):
        super().__init__(message, request)


class APITimeoutError(APIConnectionError):
    def __init__(self, request=None):
        super().__init__(message="Request timed out.", request=request)


class APIStatusError(APIError):
    def __init__(self, message, *, status, body):
        super().__init__(message, body=body)
        self.status_code = status


class BadRequestError(APIStatusError):
    pass


class AuthenticationError(APIStatusError):
    pass


class PermissionDeniedError(APIStatusError):
    pass


class NotFoundError(APIStatusError):
    pass


class UnprocessableEntityError(APIStatusError):
    pass


class RateLimitError(APIStatusError):
    pass


class InternalServerError(APIStatusError):
    pass


for _c in list(globals().values()):
    if isinstance(_c, type) and issubclass(_c, Exception):
        _c.__module__ = "openai"
_statuses = {400: BadRequestError, 401: AuthenticationError, 403: PermissionDeniedError, 404: NotFoundError, 422: UnprocessableEntityError, 429: RateLimitError}

_names = {
    "chat.completion": "ChatCompletion", "chat.completion.chunk": "ChatCompletionChunk", "text_completion": "Completion", "list": "SyncPage", "model": "Model", "embedding": "Embedding",
    "choices": "Choice", "message": "ChatCompletionMessage", "usage": "CompletionUsage", "delta": "ChoiceDelta", "tool_calls": "ChatCompletionMessageToolCall", "function": "Function",
}


class BaseModel:
    def __init__(self, data, name="BaseModel"):
        name = _names.get(data.get("object"), _names.get(name, name))
        self.__class__ = _models.setdefault(name, type(name, (BaseModel,), {}))
        self.__dict__["_data"] = data
        for k, v in data.items():
            self.__dict__[k] = _made(v, k)

    def __getattr__(self, name):
        if name in ("content", "tool_calls", "refusal", "role", "usage", "finish_reason", "system_fingerprint", "reasoning_content"):
            return None
        raise AttributeError(f"'{type(self).__name__}' object has no attribute '{name}'")

    @property
    def output_text(self):  # of a Response
        return "".join(p.text for x in self.output if x.type == "message" for p in x.content if p.type == "output_text")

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
            if line == "data: [DONE]":
                break
            if line.startswith("data:"):
                yield BaseModel(_json.loads(line[5:]))
        self.close()

    def close(self):
        self.response.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class _Part:
    def __init__(self, client, **parts):
        self._client = client
        self.__dict__.update(parts)

    def __getattr__(self, name):
        _unknown("openai." + name)
        raise AttributeError(f"'{type(self).__name__.strip('_')}' object has no attribute '{name}'")


class Completions(_Part):
    path = "/chat/completions"
    needs = "messages", "model"

    def create(self, **kw):
        missing = [k for k in self.needs if k not in kw]
        if missing:
            raise TypeError("Missing required arguments; Expected either ('messages' and 'model') or ('messages', 'model' and 'stream') arguments to be given" if len(self.needs) > 1 else f"Missing required argument: {missing[0]!r}")
        kw.update(kw.pop("extra_body", None) or {})
        wait = kw.pop("timeout", None)
        return self._client._ask("POST", self.path, {k: v for k, v in kw.items() if v is not None and v is not NOT_GIVEN and k != "extra_headers"}, kw.get("extra_headers"), wait)


class _Texts(Completions):
    path, needs = "/completions", ("model",)


class Embeddings(Completions):
    path, needs = "/embeddings", ("model",)


class Responses(Completions):
    path, needs = "/responses", ("model",)


class Models(_Part):
    def list(self, **kw):
        return self._client._ask("GET", "/models")

    def retrieve(self, model):
        return self._client._ask("GET", "/models/" + model)


class NotGiven:
    def __bool__(self):
        return False

    def __repr__(self):
        return "NOT_GIVEN"


NOT_GIVEN = NotGiven()


class OpenAI:
    def __init__(self, *, api_key=None, organization=None, project=None, base_url=None, timeout=600, max_retries=2, default_headers=None, http_client=None, **kw):
        api_key = api_key or _os.environ.get("OPENAI_API_KEY")
        if api_key is None:
            raise OpenAIError("The api_key client option must be set either by passing api_key to the client or by setting the OPENAI_API_KEY environment variable")
        self.api_key, self.max_retries, self.timeout, self._more = api_key, max_retries, timeout, default_headers or {}
        self.base_url = str(base_url or _os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/") + "/"
        self.chat, self.completions, self.embeddings, self.models, self.responses = _Part(self, completions=Completions(self)), _Texts(self), Embeddings(self), Models(self), Responses(self)

    def _ask(self, method, path, body=None, more=None, wait=None):
        head = {"Accept": "application/json", "Content-Type": "application/json", "User-Agent": f"OpenAI/Python {__version__}", "Authorization": "Bearer " + self.api_key, "X-Stainless-Lang": "python", "X-Stainless-Package-Version": __version__, **self._more, **(more or {})}
        for left in range(self.max_retries, -1, -1):
            r = _request.Request(self.base_url + path[1:], _json.dumps(body).encode() if body is not None else None, head, method=method)
            try:
                f = _request.urlopen(r, timeout=wait or self.timeout)
                break
            except _error.HTTPError as e:
                text = e.read().decode("utf-8", "replace")
                try:
                    said = _json.loads(text)
                    shown = f"Error code: {e.code} - {said}"
                    said = said.get("error", said) if isinstance(said, dict) else said
                except ValueError:
                    said, shown = text, text or f"Error code: {e.code}"
                if left and (e.code in (408, 409, 429) or e.code >= 500):
                    _time.sleep(0.5)
                    continue
                raise _statuses.get(e.code, InternalServerError if e.code >= 500 else APIStatusError)(shown, status=e.code, body=said) from None
            except TimeoutError as e:
                if not left:
                    raise APITimeoutError(request=r) from e
            except OSError as e:
                if not left:
                    raise APIConnectionError(request=r) from e
            _time.sleep(0.5)
        if body and body.get("stream"):
            return Stream(f)
        with f:
            return BaseModel(_json.loads(f.read()))

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


Client = OpenAI


class _Later:
    """The same, for a program that awaits it."""

    def __init__(self, part):
        self._part = part

    def __getattr__(self, name):
        v = getattr(self._part, name)
        if not callable(v):
            return _Later(v)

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


class AsyncOpenAI(OpenAI):
    def __init__(self, **kw):
        super().__init__(**kw)
        for k in ("chat", "completions", "embeddings", "models", "responses"):
            setattr(self, k, _Later(getattr(self, k)))

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        pass


class AzureOpenAI(OpenAI):
    def __init__(self, *, azure_endpoint=None, api_version=None, api_key=None, azure_deployment=None, **kw):
        api_key, api_version = api_key or _os.environ.get("AZURE_OPENAI_API_KEY"), api_version or _os.environ.get("OPENAI_API_VERSION")
        if api_key is None:
            raise OpenAIError("Missing credentials. Please pass one of `api_key`, `azure_ad_token`, `azure_ad_token_provider`, or the `AZURE_OPENAI_API_KEY` or `AZURE_OPENAI_AD_TOKEN` environment variables.")
        if api_version is None:
            raise ValueError("Must provide either the `api_version` argument or the `OPENAI_API_VERSION` environment variable")
        self._version, self._at = api_version, azure_deployment
        super().__init__(api_key=api_key, base_url=(azure_endpoint or _os.environ.get("AZURE_OPENAI_ENDPOINT", "")).rstrip("/") + "/openai", default_headers={"api-key": api_key}, **kw)

    def _ask(self, method, path, body=None, more=None, wait=None):
        at = self._at or (body or {}).get("model")
        if at and path in ("/chat/completions", "/completions", "/embeddings"):  # where the model is a part of the address
            path = f"/deployments/{at}{path}"
        return super()._ask(method, f"{path}?api-version={self._version}", body, more, wait)


def __getattr__(name):
    if name in ("ChatCompletion", "Completion", "Embedding"):
        raise AttributeError(f"\n\nYou tried to access openai.{name}, but this is no longer supported in openai>=1.0.0 - see the README at https://github.com/openai/openai-python for the API.\n")
    if not name.startswith("_"):
        _unknown("openai." + name)
    raise AttributeError(f"module 'openai' has no attribute '{name}'")
