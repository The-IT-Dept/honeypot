# The part of the module typing that CPython has in C.
import sys


def _idfunc(x):
    return x


def _typing(name):
    import typing
    return getattr(typing, name)


def _caller():
    return sys._getframe(2).f_globals.get('__name__')


def _no_base(self, bases):
    raise TypeError(f'Cannot subclass an instance of {type(self).__name__}')


class _Var:
    def _setup(self, name, module, bound=None, covariant=False, contravariant=False, infer_variance=False):
        if covariant and contravariant:
            raise ValueError('Bivariant types are not supported.')
        self.__name__ = name
        self.__bound__ = _typing('_type_check')(bound, 'Bound must be a type.') if bound is not None else None
        self.__covariant__ = bool(covariant)
        self.__contravariant__ = bool(contravariant)
        self.__infer_variance__ = bool(infer_variance)
        if module != 'typing':
            self.__module__ = module

    def __repr__(self):
        if self.__infer_variance__:
            return self.__name__
        return ('+' if self.__covariant__ else '-' if self.__contravariant__ else '~') + self.__name__

    def __or__(self, other):
        return _typing('_make_union')(self, other)

    def __ror__(self, other):
        return _typing('_make_union')(other, self)

    def __reduce__(self):
        return self.__name__

    __mro_entries__ = _no_base


class TypeVar(_Var):
    def __init__(self, name, *constraints, bound=None, covariant=False, contravariant=False, infer_variance=False):
        if len(constraints) == 1:
            raise TypeError('A single constraint is not allowed')
        if constraints and bound is not None:
            raise TypeError('Constraints cannot be combined with bound=...')
        self._setup(name, _caller(), bound, covariant, contravariant, infer_variance)
        self.__constraints__ = constraints

    def __typing_subst__(self, arg):
        return _typing('_typevar_subst')(self, arg)


class _Part:
    def __init__(self, origin):
        self.__origin__ = origin

    def __eq__(self, other):
        return type(self) is type(other) and self.__origin__ == other.__origin__

    def __hash__(self):
        return hash((type(self).__name__, self.__origin__))

    __mro_entries__ = _no_base


class ParamSpecArgs(_Part):
    def __repr__(self):
        return f'{self.__origin__.__name__}.args'


class ParamSpecKwargs(_Part):
    def __repr__(self):
        return f'{self.__origin__.__name__}.kwargs'


class ParamSpec(_Var):
    def __init__(self, name, *, bound=None, covariant=False, contravariant=False, infer_variance=False):
        self._setup(name, _caller(), bound, covariant, contravariant, infer_variance)

    args = property(lambda self: ParamSpecArgs(self))
    kwargs = property(lambda self: ParamSpecKwargs(self))

    def __typing_subst__(self, arg):
        return _typing('_paramspec_subst')(self, arg)

    def __typing_prepare_subst__(self, alias, args):
        return _typing('_paramspec_prepare_subst')(self, alias, args)


class TypeVarTuple:
    def __init__(self, name):
        self.__name__ = name
        self.__module__ = _caller()

    def __repr__(self):
        return self.__name__

    def __iter__(self):
        yield _typing('Unpack')[self]

    def __reduce__(self):
        return self.__name__

    def __typing_subst__(self, arg):
        raise TypeError('Substitution of bare TypeVarTuple is not supported')

    def __typing_prepare_subst__(self, alias, args):
        return _typing('_typevartuple_prepare_subst')(self, alias, args)

    __mro_entries__ = _no_base


class TypeAliasType:
    def __init__(self, name, value, *, type_params=()):
        self.__name__ = name
        self.__type_params__ = type_params
        self._value = value
        self.__module__ = _caller()

    @property
    def __value__(self):
        if '_lazy' in self.__dict__:
            self._value = self.__dict__.pop('_lazy')()
        return self._value

    @property
    def __parameters__(self):
        return self.__type_params__

    def __repr__(self):
        return self.__name__

    def __getitem__(self, args):
        if not self.__type_params__:
            raise TypeError('Only generic type aliases are subscriptable')
        return type(list[int])(self, args)

    def __or__(self, other):
        return _typing('Union')[self, other]

    def __ror__(self, other):
        return _typing('Union')[other, self]

    def __reduce__(self):
        return self.__name__


class Generic:
    __slots__ = ()

    def __class_getitem__(cls, params):
        return _typing('_generic_class_getitem')(cls, params)

    def __init_subclass__(cls, *args, **kwargs):
        return _typing('_generic_init_subclass')(cls, *args, **kwargs)


def _alias(name, params, value):
    a = TypeAliasType(name, None, type_params=params)
    a.__module__ = value.__module__
    a._lazy = value
    return a


def _param(kind, name, bound):
    if kind == 'S':
        return TypeVarTuple(name)
    p = (TypeVar if kind == 'T' else ParamSpec)(name, infer_variance=True)
    if type(bound) is tuple:
        p.__constraints__ = bound
    else:
        p.__bound__ = bound
    return p


for _c in TypeVar, ParamSpec, TypeVarTuple, ParamSpecArgs, ParamSpecKwargs, TypeAliasType, Generic:
    _c.__module__ = 'typing'
del _c
