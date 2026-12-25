# What importlib needs of the import system, whose work is done by _import and _locate.
import sys
import _imp

path_sep = '/'
path_separators = '/'
SOURCE_SUFFIXES = ['.py']
BYTECODE_SUFFIXES = ['.pyc']
OPTIMIZED_BYTECODE_SUFFIXES = DEBUG_BYTECODE_SUFFIXES = BYTECODE_SUFFIXES
EXTENSION_SUFFIXES = _imp.extension_suffixes()
_RAW_MAGIC_NUMBER = 3531 | 0x0a0d0000
MAGIC_NUMBER = b'\xcb\r\r\n'


class WindowsRegistryFinder:
    pass


def _path_join(*parts):
    return '/'.join([p.rstrip('/') for p in parts if p])


def _path_split(path):
    head, _, tail = path.rpartition('/')
    return head, tail


def _path_stat(path):
    import posix
    return posix.stat(path)


class _LoaderBasics:
    def is_package(self, fullname):
        return self.get_filename(fullname).endswith('/__init__.py')

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        exec(self.get_code(module.__name__), module.__dict__)

    def load_module(self, fullname):
        return _load_module_shim(self, fullname)


def _resolve_name(name, package, level):
    bits = package.rsplit('.', level - 1)
    if len(bits) < level:
        raise ImportError('attempted relative import beyond top-level package')
    return f'{bits[0]}.{name}' if name else bits[0]


def _gcd_import(name, package=None, level=0):
    if not isinstance(name, str):
        raise TypeError(f'module name must be str, not {type(name)}')
    if level > 0:
        name = _resolve_name(name, package, level)
    if not name and level == 0:
        raise ValueError('Empty module name')
    return _import(name)


def spec_from_loader(name, loader, *, origin=None, is_package=None):
    if origin is None and hasattr(loader, 'get_filename'):
        return spec_from_file_location(name, loader=loader)
    if is_package is None:
        try:
            is_package = loader.is_package(name)
        except (AttributeError, ImportError):
            is_package = False
    return ModuleSpec(name, loader, origin=origin, is_package=is_package)


_unset = object()


def spec_from_file_location(name, location=None, *, loader=None, submodule_search_locations=_unset):
    if location is None:
        location = loader.get_filename(name)
    else:
        import posix
        location = posix.fspath(location)
        if not location.startswith('/'):
            location = _path_join(posix.getcwd(), location)
    if loader is None:
        if location.endswith('.py'):
            loader = SourceFileLoader(name, location)
        elif location.endswith('.pyc'):
            loader = SourcelessFileLoader(name, location)
        elif location.endswith('.so'):
            loader = ExtensionFileLoader(name, location)
        else:
            return None
    spec = ModuleSpec(name, loader, origin=location)
    spec._set_fileattr = True
    if location.endswith('.py'):
        spec.cached = cache_from_source(location)
    if submodule_search_locations is _unset:
        try:
            if loader.is_package(name):
                spec.submodule_search_locations = [_path_split(location)[0]]
        except (AttributeError, ImportError):
            pass
    else:
        spec.submodule_search_locations = submodule_search_locations
    return spec


def _init_module_attrs(spec, module, *, override=False):
    module.__name__ = spec.name
    module.__loader__ = spec.loader
    module.__package__ = spec.parent
    module.__spec__ = spec
    if spec.submodule_search_locations is not None:
        module.__path__ = spec.submodule_search_locations
    if spec.has_location:
        module.__file__ = spec.origin
        if spec.cached is not None:
            module.__cached__ = spec.cached
    return module


def module_from_spec(spec):
    module = None
    if hasattr(spec.loader, 'create_module'):
        module = spec.loader.create_module(spec)
    if module is None:
        module = type(sys)(spec.name)
    return _init_module_attrs(spec, module)


def _exec(spec, module):
    _init_module_attrs(spec, module)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return sys.modules[spec.name]


def _load(spec):
    if spec.loader is not None and not hasattr(spec.loader, 'exec_module'):
        return spec.loader.load_module(spec.name)
    module = module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        if spec.loader is not None:
            spec.loader.exec_module(module)
    except:
        sys.modules.pop(spec.name, None)
        raise
    return sys.modules.get(spec.name, module)


_load_unlocked = _load


def _load_module_shim(self, fullname):
    return _load(spec_from_loader(fullname, self))


def _find_native(name, path=None):
    found = _locate(name, path)
    if found is None:
        return None
    where, package = found
    if where == 'built-in':
        return ModuleSpec(name, BuiltinImporter, origin='built-in')
    return spec_from_file_location(name, where, submodule_search_locations=[_path_split(where)[0]] if package else None)


def _find_spec(name, path=None, target=None):
    for finder in list(sys.meta_path):
        find = getattr(finder, 'find_spec', None)
        if find is not None:
            spec = find(name, path, target)
            if spec is not None:
                return spec
    return None


class SourceLoader(_LoaderBasics):
    def path_mtime(self, path):
        raise OSError

    def path_stats(self, path):
        return {'mtime': self.path_mtime(path)}

    def set_data(self, path, data):
        pass

    def get_source(self, fullname):
        return decode_source(self.get_data(self.get_filename(fullname)))

    def source_to_code(self, data, path, *, _optimization=-1):
        return compile(data, path, 'exec', dont_inherit=True, optimize=_optimization)

    def get_code(self, fullname):
        path = self.get_filename(fullname)
        return self.source_to_code(self.get_data(path), path)


class FileLoader:
    def __init__(self, fullname, path):
        self.name = fullname
        self.path = path

    def load_module(self, fullname):
        return _load_module_shim(self, fullname)

    def get_filename(self, fullname):
        return self.path

    def get_data(self, path):
        with open(path, 'rb') as file:
            return file.read()


class FileFinder:
    def __init__(self, path, *loader_details):
        self.path = path or '.'

    def find_spec(self, fullname, target=None):
        return _find_native(fullname, [self.path])

    def invalidate_caches(self):
        pass

    @classmethod
    def path_hook(cls, *loader_details):
        return lambda path: cls(path, *loader_details)

    def __repr__(self):
        return f'FileFinder({self.path!r})'


def cache_from_source(path, debug_override=None, *, optimization=None):
    head, tail = _path_split(path)
    base = tail.rpartition('.')[0] or tail
    return _path_join(head, '__pycache__', f'{base}.cpython-312.pyc') if head else f'__pycache__/{base}.cpython-312.pyc'


def source_from_cache(path):
    head, tail = _path_split(path)
    return _path_join(_path_split(head)[0], tail.partition('.')[0] + '.py')


def decode_source(source_bytes):
    import tokenize
    import io
    encoding = tokenize.detect_encoding(io.BytesIO(source_bytes).readline)
    return io.IncrementalNewlineDecoder(None, True).decode(source_bytes.decode(encoding[0]))


def _verbose_message(*args, **kwargs):
    pass


def _set_bootstrap_module(module):
    pass


def _calc_mode(path):
    return 0o644


def _write_atomic(path, data, mode=0o666):
    with open(path, 'wb') as file:
        file.write(data)


def _code_to_timestamp_pyc(code, mtime=0, source_size=0):
    import marshal
    return MAGIC_NUMBER + bytes(4) + (int(mtime) & 0xFFFFFFFF).to_bytes(4, 'little') + (source_size & 0xFFFFFFFF).to_bytes(4, 'little') + marshal.dumps(code)


def _pack_uint32(x):
    return (int(x) & 0xFFFFFFFF).to_bytes(4, 'little')


def _unpack_uint32(data):
    return int.from_bytes(data, 'little')


_unpack_uint16 = _unpack_uint64 = _unpack_uint32


def _fix_up_module(ns, name, pathname, cpathname=None):
    ns['__file__'] = pathname
    ns['__cached__'] = cpathname or cache_from_source(pathname)


def _path_isfile(path):
    import os
    return os.path.isfile(path)


def _path_isdir(path):
    import os
    return os.path.isdir(path)


def _path_isabs(path):
    return path.startswith('/')


def _code_to_hash_pyc(code, source_hash, checked=True):
    return _code_to_timestamp_pyc(code)


def _get_supported_file_loaders():
    return [(ExtensionFileLoader, EXTENSION_SUFFIXES), (SourceFileLoader, SOURCE_SUFFIXES), (SourcelessFileLoader, BYTECODE_SUFFIXES)]


import builtins as _builtins
__import__ = _builtins.__import__
del _builtins
