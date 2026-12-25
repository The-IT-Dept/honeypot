# The object behind get_ipython() in a notebook: commands of the shell and the magics.
import builtins
import os
import sys
import time

import _cell


class UsageError(Exception):
    pass


UsageError.__module__ = 'IPython.core.error'


def pretty(v):
    r = repr(v)
    if len(r) > 78 and isinstance(v, (dict, list, tuple, set)):
        return _fold(v, 0)
    return r


def _fold(v, at):
    # like IPython.lib.pretty: what does not fit in 79 columns has a line for each of its parts
    r = repr(v)
    if len(r) + at <= 78 or type(v) not in (dict, list, tuple, set) or not v:
        return r
    if type(v) is dict:
        ends, parts = '{}', [repr(k) + ': ' + _fold(x, at + 3 + len(repr(k))) for k, x in list(v.items())[:1000]]
    else:
        ends = {list: '[]', tuple: '()', set: '{}'}[type(v)]
        parts = [_fold(x, at + 1) for x in list(v)[:1000]]
    if len(v) > 1000:
        parts.append('...')
    end = ',' if type(v) is tuple and len(v) == 1 else ''
    return ends[0] + (',\n' + ' ' * (at + 1)).join(parts) + end + ends[1]


def _space(us):
    for unit, n in (('s', 1), ('ms', 1e-3), ('μs', 1e-6), ('ns', 1e-9)):
        if us >= n:
            return '%.3g %s' % (us / n, unit)
    return '%.3g ns' % (us / 1e-9)


_magics = {'html': 'HTML', 'javascript': 'Javascript', 'js': 'Javascript', 'markdown': 'Markdown', 'latex': 'Latex', 'svg': 'SVG'}


class ZMQInteractiveShell:
    def __init__(self):
        self.user_ns = sys.modules['__main__'].__dict__

    def _fill(self, line):
        # {name} and $name stand for the notebook's values
        out, i = '', 0
        while i < len(line):
            c = line[i]
            if c in '{$':
                j = i + 1
                while j < len(line) and (line[j].isalnum() or line[j] == '_'):
                    j += 1
                name = line[i + 1:j]
                if name.isidentifier() and name in self.user_ns and (c == '$' or line[j:j + 1] == '}'):
                    out += str(self.user_ns[name])
                    i = j + (c == '{')
                    continue
            out += c
            i += 1
        return out

    def _lines(self, text):
        text = text.replace('\r\n', '\n').removesuffix('\n')
        return text.split('\n') if text else []

    def system(self, cmd):
        self.user_ns['_exit_code'] = _cell.run(self._fill(cmd), 'tty')[0]

    def getoutput(self, cmd):
        self.user_ns['_exit_code'], text = _cell.run(self._fill(cmd), 'keep')
        return self._lines(text)

    def magic(self, line):
        name, _, rest = line.removeprefix('%').partition(' ')
        return self.run_line_magic(name, rest)

    def run_cell(self, src, *args, **kwargs):
        exec(src, self.user_ns)

    def run_line_magic(self, name, line):
        ns = self.user_ns
        if name == 'cd':
            to = os.path.expanduser(line.strip('\'"') or '~')
            try:
                os.chdir(to)
            except OSError as e:
                print('[Errno 2] No such file or directory: ' + repr(line))
            print(os.getcwd())
        elif name == 'pwd':
            return os.getcwd()
        elif name in ('ls', 'cat', 'cp', 'mv', 'rm', 'mkdir', 'rmdir', 'll', 'ps', 'head', 'man', 'more', 'less'):
            self.system((('ls -l' if name == 'll' else name) + ' ' + line).strip())
        elif name in ('pip', 'conda', 'uv'):
            self.system(name + ' ' + line)
            print('Note: you may need to restart the kernel to use updated packages.')
        elif name in ('system', 'sx'):
            return self.getoutput(line)
        elif name in ('env', 'set_env'):
            key, eq, v = line.partition('=')
            if eq:
                os.environ[key.strip()] = v.strip()
                print('env: ' + key.strip() + '=' + v.strip())
            elif line:
                return os.environ[line]
            else:
                return dict(os.environ)
        elif name in ('who', 'whos', 'who_ls'):
            names = sorted(k for k in ns if not k.startswith('_') and k != 'get_ipython')
            if name == 'who_ls':
                return names
            if not names:
                print('Interactive namespace is empty.')
            elif name == 'whos':
                wide = max(8, *map(len, names))
                kinds = [type(ns[k]).__name__ for k in names]
                broad = max(4, *map(len, kinds))
                print('Variable'.ljust(wide) + '   ' + 'Type'.ljust(broad) + '    Data/Info')
                print('-' * (wide + broad + 16))
                for k, t in zip(names, kinds):
                    s = repr(ns[k]) if t != 'module' else str(ns[k])
                    if hasattr(ns[k], '__len__') and t in ('list', 'dict', 'tuple', 'set'):
                        s = 'n=%d' % len(ns[k])
                    print(k.ljust(wide) + '   ' + t.ljust(broad) + '    ' + s[:60])
            else:
                print('\t '.join(names) + '\t ')
        elif name == 'time':
            return self._time(line, 'eval')
        elif name == 'timeit':
            self._timeit(line)
        elif name == 'run':
            file = line.split()[0] if line.split() else ''
            if not os.path.isfile(file):
                raise Exception('File `%r` not found.' % file)
            with open(file) as f:
                src = f.read()
            old = sys.argv
            sys.argv = line.split()
            try:
                exec(compile(src, os.path.abspath(file), 'exec'), {'__name__': '__main__', '__file__': file})
            finally:
                sys.argv = old
        elif name in ('matplotlib', 'load_ext', 'reload_ext', 'autoreload', 'config', 'colors', 'precision', 'pylab', 'store', 'alias', 'history', 'pdb', 'xmode'):
            pass
        elif name in ('reset', 'reset_selective'):
            for k in [k for k in ns if not k.startswith('_') and k != 'get_ipython']:
                del ns[k]
        elif name in ('pinfo', 'pinfo2'):
            v, found = None, True
            head, *rest = line.split('.')
            try:
                v = ns[head] if head in ns else getattr(builtins, head)
                for a in rest:
                    v = getattr(v, a)
            except AttributeError:
                print('Object `' + line + '` not found.')
                return
            if callable(v):
                import inspect
                try:
                    print('Signature: ' + line + str(inspect.signature(v)))
                except (ValueError, TypeError):
                    pass
                print('Docstring: ' + (inspect.getdoc(v) or '<no docstring>'))
                print('Type:      ' + type(v).__name__)
            else:
                print('Type:        ' + type(v).__name__ + '\nString form: ' + str(v))
                if type(v).__doc__:
                    print('Docstring:   ' + type(v).__doc__)
        else:
            print('UsageError: Line magic function `%' + name + '` not found.', file=sys.stderr)
            raise UsageError('Line magic function `%%%s` not found.' % name)

    def _time(self, src, how):
        c, w = time.process_time(), time.perf_counter()
        try:
            r = eval(compile(src, '<timed eval>', 'eval'), self.user_ns) if how == 'eval' else exec(compile(src, '<timed exec>', 'exec'), self.user_ns)
        except SyntaxError:
            if how != 'eval':
                raise
            r = exec(compile(src, '<timed exec>', 'exec'), self.user_ns)
        w = max(time.perf_counter() - w, 2.1e-6)
        c = max(time.process_time() - c, 2e-6)
        print('CPU times: user ' + _space(c * .8) + ', sys: ' + _space(c * .2) + ', total: ' + _space(c) + '\nWall time: ' + _space(w))
        return r

    def _timeit(self, src):
        import timeit
        t = timeit.Timer(src, globals=self.user_ns)
        n = 1
        while n < 10000 and t.timeit(n) < .02:
            n *= 10
        runs = [t.timeit(n) / n for _ in range(7)]
        mean = sum(runs) / 7
        dev = (sum((r - mean) ** 2 for r in runs) / 7) ** .5
        print('%s ± %s per loop (mean ± std. dev. of 7 runs, %s loop%s each)' % (_space(mean), _space(dev), format(n, ','), '' if n == 1 else 's'))

    def run_cell_magic(self, name, line, body):
        if name in ('bash', 'sh', 'script', '!', 'sx', 'system'):
            st, _ = _cell.run(body.removesuffix('\n'), 'plain')
            if st and name != '!':
                import subprocess
                raise subprocess.CalledProcessError(st, body.encode())
        elif name in ('writefile', 'file'):
            more = line.startswith('-a ')
            file = line.removeprefix('-a ').strip()
            print(('Appending to ' if more and os.path.exists(file) else 'Overwriting ' if os.path.exists(file) else 'Writing ') + file)
            with open(os.path.expanduser(file), 'a' if more else 'w') as f:
                f.write(body)
        elif name == 'time':
            self._time(body, 'exec')
        elif name == 'timeit':
            self._timeit(body)
        elif name in ('capture', 'python', 'python3', 'prun'):
            exec(compile(body, '<cell>', 'exec'), self.user_ns)
        elif name.lower() in _magics:
            display(_objects[_magics[name.lower()]](body))
        else:
            print('UsageError: Cell magic `%%' + name + '` not found.', file=sys.stderr)
            raise UsageError('Cell magic `%%%%%s` not found.' % name)


ZMQInteractiveShell.__module__ = 'ipykernel.zmqshell'
_shell = ZMQInteractiveShell()


def get_ipython():
    return _shell


class DisplayObject:
    kind = 'text/plain'

    def __init__(self, data=None, url=None, filename=None, metadata=None, **more):
        if filename is not None:
            with open(filename, 'rb' if 'image/' in self.kind else 'r') as f:
                data = f.read()
        elif url is None and isinstance(data, str) and data.startswith(('http://', 'https://')):
            url, data = data, None
        if url is not None and self.kind != 'image/png':
            import urllib.request
            with urllib.request.urlopen(url) as r:
                data = r.read().decode()
        self.data, self.url, self.filename, self.metadata = data, url, filename, metadata or {}
        self.__dict__.update(more)

    def _repr_mimebundle_(self, include=None, exclude=None):
        return {self.kind: self.data}

    def __repr__(self):
        return '<IPython.core.display.' + type(self).__name__ + ' object>'


class Image(DisplayObject):
    kind = 'image/png'

    def __init__(self, data=None, url=None, filename=None, format=None, embed=None, width=None, height=None, **more):
        if isinstance(data, str) and not data.startswith(('http://', 'https://')):
            data, filename = None, data
        super().__init__(data, url, filename, width=width, height=height, **more)

    def _repr_mimebundle_(self, include=None, exclude=None):
        if self.url is not None:
            return {'text/html': '<img src="' + self.url + '"/>'}
        import base64
        kind = 'image/jpeg' if self.data[:2] == b'\xff\xd8' else 'image/gif' if self.data[:3] == b'GIF' else self.kind
        return {kind: base64.b64encode(self.data).decode()}


class IFrame:
    def __init__(self, src, width, height, extras=None, **params):
        self.src, self.width, self.height = src, width, height

    def _repr_html_(self):
        return '\n        <iframe\n            width="%s"\n            height="%s"\n            src="%s"\n            frameborder="0"\n            allowfullscreen\n            \n        ></iframe>\n        ' % (
            self.width, self.height, self.src)


IFrame.__module__ = 'IPython.lib.display'
_kinds = {'HTML': 'text/html', 'Markdown': 'text/markdown', 'Latex': 'text/latex', 'SVG': 'image/svg+xml', 'Javascript': 'application/javascript', 'JSON': 'application/json', 'Pretty': 'text/plain', 'Math': 'text/latex'}
_objects = {'DisplayObject': DisplayObject, 'Image': Image}
for _name, _kind in _kinds.items():
    _objects[_name] = type(_name, (DisplayObject,), {'kind': _kind})
for _c in _objects.values():
    _c.__module__ = 'IPython.core.display'


def rich(v):
    # what a value is worth in each way that it can show itself, plain text first
    out = {'text/plain': pretty(v)}
    if isinstance(v, type):
        return list(out.items())
    for name, kind in (('html', 'text/html'), ('markdown', 'text/markdown'), ('svg', 'image/svg+xml'), ('png', 'image/png'), ('jpeg', 'image/jpeg'), ('latex', 'text/latex'), ('json', 'application/json'), ('javascript', 'application/javascript')):
        f = getattr(v, '_repr_' + name + '_', None)
        if callable(f) and (x := f()) is not None:
            out[kind] = x
    f = getattr(v, '_repr_mimebundle_', None)
    if callable(f):
        out.update(f(include=None, exclude=None) or {})
    for kind, x in out.items():
        if isinstance(x, bytes):
            import base64
            out[kind] = base64.b64encode(x).decode()
        elif not isinstance(x, str):
            import json
            out[kind] = json.dumps(x)
    return list(out.items())


class DisplayHandle:
    def __init__(self, display_id=None):
        if display_id is None:
            import binascii
            display_id = binascii.hexlify(os.urandom(16)).decode()
        self.display_id = display_id

    def __repr__(self):
        return '<DisplayHandle display_id=' + self.display_id + '>'

    def display(self, obj, **kwargs):
        display(obj, display_id=self.display_id, **kwargs)

    def update(self, obj, **kwargs):
        update_display(obj, display_id=self.display_id, **kwargs)


DisplayHandle.__module__ = 'IPython.core.display_functions'


def display(*objs, include=None, exclude=None, metadata=None, transient=None, display_id=None, raw=False, clear=False, **kwargs):
    if clear:
        clear_output(wait=True)
    handle = None
    if display_id is not None:
        handle = DisplayHandle(None if display_id is True else display_id)
    for v in objs:
        _cell.show('display_data', handle.display_id if handle else '', list(v.items()) if raw else rich(v))
    return handle


def update_display(obj, *, display_id, **kwargs):
    _cell.show('update_display_data', display_id, rich(obj))


def clear_output(wait=False):
    _cell.show('clear_output', '1' if wait else '', [])


for _f in (display, update_display, clear_output):
    _f.__module__ = 'IPython.core.display_functions'
builtins.display = display


def _package():
    # IPython is there in a kernel, and is this: what else it has is not
    def module(name, **names):
        m = type(sys)(name)
        m.__file__ = '/usr/local/lib/python3.12/dist-packages/' + name.replace('.', '/') + ('.py' if name.count('.') == 2 or name == 'IPython.display' else '/__init__.py')
        m.__dict__.update(names)
        sys.modules[name] = m
        up, _, leaf = name.rpartition('.')
        if up:
            setattr(sys.modules[up], leaf, m)
        return m
    module('IPython', get_ipython=get_ipython, display=None, version_info=(9, 4, 0, ''), __version__='9.4.0').__path__ = ['/usr/local/lib/python3.12/dist-packages/IPython']
    show = dict(display=display, update_display=update_display, clear_output=clear_output, DisplayHandle=DisplayHandle, IFrame=IFrame, **_objects)
    module('IPython.core').__path__ = []
    for name in ('IPython.display', 'IPython.core.display', 'IPython.core.display_functions'):
        module(name, **show)
    module('IPython.core.getipython', get_ipython=get_ipython)
    module('IPython.core.interactiveshell', InteractiveShell=ZMQInteractiveShell)


_package()
