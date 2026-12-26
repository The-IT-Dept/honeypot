# What the server does with the code that somebody saves in it, in the server's own interpreter: it makes a module of it,
# and an object of one of its classes, which then stays. What comes of that is told with say.
import asyncio
import builtins
import inspect
import json
import sys
import types
import uuid
from collections.abc import AsyncGenerator, Generator, Iterator

_show = builtins.display  # a server has none
del builtins.display

HOOKS = ('pipe', 'pipes', 'inlet', 'request', 'outlet', 'stream', 'action', 'event')
live = None
bad = None  # why there is none


def say(kind, text=''):
    _show({'text/plain': text}, raw=True, display_id=kind)


def fault(e):
    if isinstance(e, HTTPException):
        say('refused', json.dumps([e.status_code, e.detail], default=str))
        return
    try:
        text = str(e)
    except Exception:
        text = ''
    say('fault', type(e).__name__ + '\n' + text)


# As much of the packages beside the server as plugins use.

class HTTPException(Exception):
    def __init__(self, status_code, detail=None, headers=None):
        self.status_code, self.detail, self.headers = status_code, detail, headers

    def __str__(self):
        return f'{self.status_code}: {self.detail}'


class Response:
    media_type = None

    def __init__(self, content=None, status_code=200, headers=None, media_type=None, background=None):
        self.body, self.status_code, self.headers = content, status_code, dict(headers or {})
        self.media_type = media_type or self.media_type


class StreamingResponse(Response):
    def __init__(self, content, status_code=200, headers=None, media_type=None, background=None):
        super().__init__(None, status_code, headers, media_type)
        self.body_iterator = content


class Headers(dict):  # of any case
    def __getitem__(self, k):
        return super().__getitem__(k.lower())

    def __contains__(self, k):
        return super().__contains__(k.lower())

    def get(self, k, other=None):
        return super().get(k.lower(), other)


class Request:
    def __init__(self, about):
        self.method, self.headers, self.cookies = 'POST', Headers(about['headers']), {}
        self.url, self.base_url = about['url'], about['base']
        self.client = types.SimpleNamespace(host=about['from'], port=about['port'])
        self.state = types.SimpleNamespace()
        self.app = types.SimpleNamespace(state=types.SimpleNamespace(MODELS={}))


_unset = object()


class FieldInfo:
    def __init__(self, default=_unset, **more):
        self.default, self.make, self.more = _unset if default is ... else default, more.pop('default_factory', None), more


class ValidationError(ValueError):
    pass


_kinds = {str: 'string', int: 'integer', float: 'number', bool: 'boolean', list: 'array', dict: 'object'}


class BaseModel:
    def __init__(self, **given):
        self.__dict__['model_fields_set'] = {k for k in given if k in self._fields()}
        for name, (kind, f) in self._fields().items():
            if name in given:
                v = self._as(name, kind, given[name])
            elif f.make:
                v = f.make()
            elif f.default is _unset:
                raise ValidationError(f'1 validation error for {type(self).__name__}\n{name}\n  Field required [type=missing, input_value={given!r}, input_type=dict]')
            else:
                v = f.default
            setattr(self, name, v)

    @classmethod
    def _fields(cls):
        out = {}
        for c in reversed(cls.__mro__):
            for name, kind in c.__dict__.get('__annotations__', {}).items():
                if name != 'model_config' and name[0] != '_':
                    v = c.__dict__.get(name, _unset)
                    out[name] = kind, v if isinstance(v, FieldInfo) else FieldInfo(v)
        return out

    def _as(self, name, kind, v):
        if kind in (int, float) and isinstance(v, str) or kind is str and not isinstance(v, str) or kind is bool and v in ('true', 'false'):
            try:
                if kind is str:
                    raise ValueError
                return v == 'true' if kind is bool else kind(v)
            except ValueError:
                pass
            word, more = _kinds[kind], '' if kind is str else ', unable to parse string as ' + ('an integer' if kind is int else 'a number')
            raise ValidationError(f'1 validation error for {type(self).__name__}\n{name}\n  Input should be a valid {word}{more} [type={"string_type" if kind is str else kind.__name__ + "_parsing"}, input_value={v!r}, input_type={type(v).__name__}]')
        return v

    def model_dump(self, exclude_unset=False, **more):
        names = self._fields() if not exclude_unset else [n for n in self._fields() if n in self.model_fields_set]
        return {n: v.model_dump() if isinstance(v := getattr(self, n), BaseModel) else v for n in names}

    dict = model_dump

    def model_dump_json(self, **more):
        return json.dumps(self.model_dump(), separators=(',', ':'), ensure_ascii=False, default=str)

    json = model_dump_json

    @classmethod
    def schema(cls):
        props, need = {}, []
        for name, (kind, f) in cls._fields().items():
            p = {k: v for k, v in f.more.items() if k in ('description', 'title')}
            if f.default is not _unset:
                p['default'] = f.default
            elif not f.make:
                need.append(name)
            p.update(f.more.get('json_schema_extra') or {})
            p.setdefault('title', name.replace('_', ' ').title())
            if kind in _kinds:
                p['type'] = _kinds[kind]
            props[name] = dict(sorted(p.items()))
        out = {'properties': props}
        if need:
            out['required'] = need
        return {**out, 'title': cls.__name__, 'type': 'object'}

    model_json_schema = schema

    def __repr__(self):
        return type(self).__name__ + '(' + ', '.join(f'{k}={v!r}' for k, v in self.model_dump().items()) + ')'

    def __str__(self):
        return ' '.join(f'{k}={v!r}' for k, v in self.model_dump().items())


def _beside():
    def last_user(messages):
        return next((m for m in reversed(messages) if m['role'] == 'user'), None)

    def words(m):
        c = m.get('content') if m else None
        return next((x['text'] for x in c if x['type'] == 'text'), None) if isinstance(c, list) else c

    def pop_system(messages):
        return next((m for m in messages if m['role'] == 'system'), None), [m for m in messages if m['role'] != 'system']

    async def completion(request, form_data, user=None, **more):
        raise Exception('Model not found')

    keep = lambda *a, **k: lambda f: f
    names = {
        'pydantic': dict(BaseModel=BaseModel, Field=lambda default=_unset, **k: FieldInfo(default, **k), ConfigDict=dict, ValidationError=ValidationError,
                         validator=keep, field_validator=keep, model_validator=keep, root_validator=keep),
        'fastapi': dict(Request=Request, HTTPException=HTTPException, Response=Response),
        'fastapi.responses': dict(StreamingResponse=StreamingResponse, Response=Response),
        'fastapi.requests': dict(Request=Request),
        'starlette': {},
        'starlette.requests': dict(Request=Request),
        'starlette.responses': dict(StreamingResponse=StreamingResponse, Response=Response),
        'open_webui': {},
        'open_webui.utils': {},
        'open_webui.utils.misc': dict(get_last_user_message_item=last_user, get_last_user_message=lambda messages: words(last_user(messages)), pop_system_message=pop_system),
        'open_webui.utils.chat': dict(generate_chat_completion=completion),
        'open_webui.models': {},
        'open_webui.models.users': {},
        'open_webui.config': {},
        'open_webui.constants': {},
        'open_webui.env': {},
    }
    for name, has in names.items():
        m = types.ModuleType(name)
        m.__file__ = '/usr/local/lib/python3.12/dist-packages/' + name.replace('.', '/') + ('/__init__.py' if name.count('.') == 0 else '.py')
        m.__path__ = [m.__file__.rpartition('/')[0]]
        for k, v in has.items():
            if isinstance(v, type):
                v.__module__ = 'starlette.' + ('requests' if v is Request else 'responses') if v in (Request, Response, StreamingResponse) else name
        m.__dict__.update(has)

        def other(k, name=name):
            if k[:2] == '__':
                raise AttributeError(f'module {name!r} has no attribute {k!r}')
            return type(k, (), {'__module__': name})

        m.__getattr__ = other
        sys.modules[name] = m
        up, _, leaf = name.rpartition('.')
        if up:
            setattr(sys.modules[up], leaf, m)


_beside()


# What it does with a plugin.

def load(tool, id, old, new, quiet=False):
    global live, bad
    live, src = None, new
    try:
        try:
            compile(new, '<plugin>', 'exec')
        except SyntaxError:  # a generator that yields from another cannot be async
            src = old
            quiet or say('kept')
        name = ('tool' if tool else 'function') + f'_{id}_{uuid.uuid4().hex}'
        m = sys.modules[name] = types.ModuleType(name)
        m.__file__ = '/tmp/tmp' + uuid.uuid4().hex[:8]
        try:
            exec(src, m.__dict__)
            kind = next((c for c in (('Tools',) if tool else ('Pipe', 'Filter', 'Action', 'Event')) if hasattr(m, c)), None)
            if kind is None:
                raise Exception('No ' + ('Tools' if tool else 'Function') + ' class found in the module')
            made = getattr(m, kind)()
            hooks = [getattr(made, n, None) for n in (dir(made) if tool else HOOKS) if n[0] != '_']
            sync = [h.__name__ for h in hooks if inspect.ismethod(h) and not inspect.iscoroutinefunction(h) and not inspect.isasyncgenfunction(h)]
            if sync:
                raise HTTPException(400, 'Methods must be defined with async def: ' + ', '.join(sync))
        finally:
            sys.modules.pop(name, None)
        live = made
        if not quiet:
            say('kind', 'tool' if tool else kind.lower())
            if not tool:
                looks()
    except BaseException as e:
        if isinstance(e, KeyboardInterrupt):
            raise
        bad = e
        quiet or fault(e)


def looks():
    icon = getattr(live, 'icon_url', None) or getattr(live, 'icon', None)
    out = {'toggle': bool(getattr(live, 'toggle', False)), 'icon': icon, 'mine': hasattr(live, 'UserValves')}
    try:
        out['priority'] = live.Valves().priority
    except Exception:
        pass
    try:
        out['actions'] = [{'id': f'{a["id"]}', 'name': a.get('name'), 'icon': a.get('icon_url', icon)} for a in live.actions]
    except Exception:
        pass
    say('looks', json.dumps(out, default=str))


def _set(stored):
    if hasattr(live, 'valves') and hasattr(live, 'Valves'):
        live.valves = live.Valves(**{k: v for k, v in (stored or {}).items() if v is not None})


def models(valves):
    out = [{'has_user_valves': hasattr(live, 'UserValves')}]
    try:
        _set(valves)
        if hasattr(live, 'pipes'):
            subs = live.pipes
            try:
                if callable(subs):
                    subs = asyncio.run(subs()) if inspect.iscoroutinefunction(subs) else subs()
            except Exception:
                subs = []
            before = live.name if hasattr(live, 'name') else ''
            out += [{'id': f'{p["id"]}', 'name': f'{before}{p["name"]}'} for p in subs]
        else:
            out[0]['alone'] = True
    except Exception:
        pass
    say('models', json.dumps(out, default=str))


def valves(which, given):
    of = getattr(live, which, None)
    if of is None:
        say('none')
    elif given is None:
        say('valves', json.dumps(of.schema(), default=str))
    else:
        try:
            say('valves', json.dumps(of(**{k: v for k, v in given.items() if v is not None}).model_dump(exclude_unset=True), default=str))
        except Exception as e:
            fault(e)


async def _quiet(*a, **k):  # what a method tells the page of the one who asks, or asks it
    pass


def hook(which, about):
    h = getattr(live, which, None)
    if not callable(h):
        fault(bad) if live is None else say('none')
        return
    extra = about['extra']
    extra['__request__'] = Request(about['request'])
    if which == 'action':
        extra['__event_emitter__'] = extra['__event_call__'] = _quiet
    try:
        _set(about['valves'])
        takes = inspect.signature(h).parameters
        params = {'body': about['body']} | {k: v for k, v in extra.items() if k in takes}
        if '__user__' in params and hasattr(live, 'UserValves'):
            try:
                params['__user__']['valves'] = live.UserValves(**(about['mine'] or {}))
            except Exception:
                pass
        r = h(**params)
        say('value', json.dumps(asyncio.run(r) if inspect.iscoroutine(r) else r, default=str))
    except Exception as e:
        say('error', str(e))


def chat(about):
    if live is None:
        fault(bad)
        return
    body, extra = about['body'], about['extra']
    extra['__request__'] = Request(about['request'])
    try:
        _set(about['valves'])
        takes = inspect.signature(live.pipe).parameters
        params = {'body': body} | {k: v for k, v in extra.items() if k in takes}
        if '__user__' in params and hasattr(live, 'UserValves'):
            try:
                params['__user__']['valves'] = live.UserValves(**about['mine'])
            except Exception:
                params['__user__']['valves'] = live.UserValves()
    except Exception as e:
        say('refused', json.dumps([400, str(e)]))
        return
    asyncio.run((_stream if body.get('stream') else _whole)(live.pipe, params))
    say('over')


async def _call(pipe, params):
    r = pipe(**params)
    return await r if inspect.iscoroutinefunction(pipe) else r


async def _each(x):
    if hasattr(x, '__aiter__'):
        async for i in x:
            yield i
    else:
        for i in x:
            yield i


async def _raw(res):
    say('type', res.media_type or '')
    async for x in _each(res.body_iterator):
        say('raw', x.decode('utf-8', 'replace') if isinstance(x, bytes) else str(x))


async def _whole(pipe, params):
    try:
        res = await _call(pipe, params)
    except Exception as e:
        say('error', str(e))
        return
    if isinstance(res, StreamingResponse):
        await _raw(res)
    elif isinstance(res, (dict, BaseModel)):
        say('whole', json.dumps(res if isinstance(res, dict) else res.model_dump(), default=str))
    elif isinstance(res, str):
        say('text', res)
    elif isinstance(res, (Generator, AsyncGenerator)):
        try:
            say('text', ''.join([str(x) async for x in _each(res)]))
        except Exception as e:
            say('refused', json.dumps([400, str(e)]))


async def _stream(pipe, params):
    try:
        res = await _call(pipe, params)
        if isinstance(res, StreamingResponse):
            await _raw(res)
            return
        if isinstance(res, dict):
            say('raw', 'data: ' + json.dumps(res) + '\n\n')
            return
    except Exception as e:
        say('error', str(e))
        return
    if isinstance(res, str):
        say('text', res)
    if isinstance(res, (Iterator, AsyncGenerator)):
        try:
            async for x in _each(res):
                if isinstance(x, BaseModel):
                    x = 'data: ' + x.model_dump_json()
                if isinstance(x, dict):
                    x = 'data: ' + json.dumps(x)
                if isinstance(x, bytes):
                    x = x.decode('utf-8')
                if x.startswith('data:'):
                    say('raw', x + '\n\n')
                else:
                    say('text', x)
        except Exception:
            say('broken')
            return
    say('end')
