# What CPython has in C for sqlite3, with a small SQLite below it: it reads the files that SQLite writes, keeps what is in
# them in memory, and writes the whole file again at a commit. The limits on what it may cost are those of the program.
import datetime as _dt
import json as _json
import math as _math
import os as _os
import re as _re
import struct as _struct
try:
    from _cell import unknown as _unknown
except ImportError:  # the Python that this is tested in
    _unknown = print

sqlite_version = '3.45.1'
_deprecated_version = '2.6.0'
threadsafety = 3
PARSE_DECLTYPES, PARSE_COLNAMES, LEGACY_TRANSACTION_CONTROL = 1, 2, -1
SQLITE_OK, SQLITE_ERROR, SQLITE_PERM, SQLITE_BUSY, SQLITE_READONLY, SQLITE_CANTOPEN, SQLITE_CONSTRAINT, SQLITE_NOTADB = 0, 1, 3, 5, 8, 14, 19, 26
SQLITE_DENY, SQLITE_IGNORE, SQLITE_LIMIT_SQL_LENGTH, SQLITE_LIMIT_VARIABLE_NUMBER = 1, 2, 1, 9
SQLITE_CONSTRAINT_UNIQUE, SQLITE_CONSTRAINT_PRIMARYKEY, SQLITE_CONSTRAINT_NOTNULL = 2067, 1555, 1299
adapters, converters = {}, {}


def _of(cls):
    cls.__module__ = 'sqlite3'
    return cls


@_of
class Warning(Exception):
    pass


@_of
class Error(Exception):
    pass


InterfaceError = _of(type('InterfaceError', (Error,), {}))
DatabaseError = _of(type('DatabaseError', (Error,), {}))
InternalError, OperationalError, ProgrammingError, IntegrityError, DataError, NotSupportedError = [
    _of(type(n, (DatabaseError,), {})) for n in ('InternalError', 'OperationalError', 'ProgrammingError', 'IntegrityError', 'DataError', 'NotSupportedError')]


def _fail(text, code=1, name='SQLITE_ERROR', kind=OperationalError):
    e = kind(text)
    e.sqlite_errorcode, e.sqlite_errorname = code, name
    return e


@_of
class PrepareProtocol:
    pass


def register_adapter(type, adapter, /):
    adapters[type, PrepareProtocol] = adapter


def register_converter(typename, converter, /):
    converters[typename.upper()] = converter


def adapt(obj, proto=PrepareProtocol, *alt):
    f = adapters.get((type(obj), proto))
    if f:
        return f(obj)
    if hasattr(obj, '__conform__'):
        v = obj.__conform__(proto)
        if v is not None:
            return v
    if alt:
        return alt[0]
    raise ProgrammingError("can't adapt")


def enable_callback_tracebacks(enable, /):
    pass


# The words of SQL.

_token = _re.compile(r'''\s+|--[^\n]*|/\*.*?(?:\*/|\Z)|(?P<blob>[xX]'[0-9a-fA-F]*')|(?P<str>'(?:[^']|'')*')|(?P<id>"(?:[^"]|"")*"|`(?:[^`]|``)*`|\[[^\]]*\])'''
                     r'''|(?P<num>0[xX][0-9a-fA-F]+|(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)|(?P<word>[^\W\d][\w$]*)|(?P<par>\?\d*|[:@$]\w+)|(?P<op>->>|->|\|\||<<|>>|<=|>=|<>|!=|==|[-+*/%&|~<>=(),.;])''', _re.S)
_reserved = set('''ADD ALL ALTER AND AS BETWEEN CASE CHECK COLLATE COMMIT CONSTRAINT CREATE CROSS DEFAULT DELETE DISTINCT DROP ELSE ESCAPE EXCEPT EXISTS FOREIGN FROM FULL GROUP
HAVING IN INDEX INNER INSERT INTERSECT INTO IS ISNULL JOIN LEFT LIMIT NATURAL NOT NOTNULL NULL OFFSET ON OR ORDER OUTER PRIMARY REFERENCES RETURNING RIGHT SELECT SET TABLE THEN TO TRANSACTION UNION
UNIQUE UPDATE USING VALUES WHEN WHERE WINDOW'''.split())


def _lex(sql):
    out, at = [], 0
    while at < len(sql):
        m = _token.match(sql, at)
        if not m:
            raise _fail(f'unrecognized token: "{sql[at:at + (60 if sql[at] in chr(39) + chr(34) else 1)]}"')
        k = m.lastgroup
        if k:
            s = m[k]
            if k == 'word':
                out.append((k, s, s.upper(), at, m.end()))
            elif k == 'id':
                s = s[1:-1].replace(s[0] * 2, s[0]) if s[0] != '[' else s[1:-1]
                out.append((k, s, None, at, m.end()))
            else:
                out.append((k, s, s if k == 'op' else None, at, m.end()))
        at = m.end()
    return out


def complete_statement(statement):
    try:
        l = _lex(statement)
    except OperationalError:
        return False
    return bool(l) and l[-1][2] == ';'


# Values.

def _num(s):
    m = _re.match(r'\s*[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?', s)
    if not m:
        return 0
    s = m[0].strip()
    return float(s) if set('.eE') & set(s) else int(s)


def _n(v):
    if isinstance(v, bytes):
        v = v.decode('utf-8', 'replace')
    return _num(v) if isinstance(v, str) else v


def _text(v):
    if isinstance(v, bytes):
        return v.decode('utf-8', 'replace')
    if isinstance(v, float):
        if v in (_math.inf, -_math.inf):
            return 'Inf' if v > 0 else '-Inf'
        s = f'{v:.15g}'
        return s if set('.e') & set(s) else s + '.0'
    return str(v)


def _kept(v, aff):  # as a column of that affinity keeps it
    if aff in ('INTEGER', 'NUMERIC', 'REAL') and isinstance(v, str):
        if _re.fullmatch(r'\s*[-+]?(\d+(\.\d*)?|\.\d+)([eE][-+]?\d+)?\s*', v):
            v = _num(v)
    if aff in ('INTEGER', 'NUMERIC') and isinstance(v, float) and v == v and abs(v) < 2 ** 53 and v == int(v):
        return int(v)
    if aff == 'REAL' and isinstance(v, int):
        return float(v)
    if aff == 'TEXT' and isinstance(v, (int, float)):
        return _text(v)
    return v


def _affinity(t):
    t = t.upper()
    if 'INT' in t:
        return 'INTEGER'
    if 'CHAR' in t or 'CLOB' in t or 'TEXT' in t:
        return 'TEXT'
    if 'BLOB' in t or not t:
        return 'BLOB'
    return 'REAL' if 'REAL' in t or 'FLOA' in t or 'DOUB' in t else 'NUMERIC'


def _key(v):  # puts values in SQLite's order
    if v is None:
        return 0, 0
    if isinstance(v, (int, float)):
        return 1, v
    return (2, v) if isinstance(v, str) else (3, v)


def _true(v):
    return None if v is None else _n(v) != 0


class _Desc:
    def __init__(self, k):
        self.k = k

    def __lt__(self, o):
        return o.k < self.k

    def __eq__(self, o):
        return self.k == o.k


def _pattern(p, esc, glob):
    out, i = [], 0
    while i < len(p):
        c = p[i]
        if esc and c == esc and i + 1 < len(p):
            i += 1
            out.append(_re.escape(p[i]))
        elif c == ('*' if glob else '%'):
            if out[-1:] != ['.*']:
                out.append('.*')
        elif c == ('?' if glob else '_'):
            out.append('.')
        elif glob and c == '[' and p.find(']', i + 2) > 0:
            j = p.find(']', i + 2)
            out.append('[' + p[i + 1:j].replace('\\', '\\\\') + ']')
            i = j
        else:
            out.append(_re.escape(c))
        i += 1
    return _re.compile(''.join(out), _re.S if glob else _re.S | _re.I | _re.A).fullmatch


# Functions.

def _when(args):
    now = _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None)
    v, mods = (args[0], args[1:]) if args else ('now', ())
    if v is None:
        return None
    epoch, julian = _dt.datetime(1970, 1, 1), 2440587.5
    if isinstance(v, (int, float)) or _re.fullmatch(r'\d+(\.\d*)?', v):
        v = float(v)
        d = epoch + _dt.timedelta(seconds=v) if 'unixepoch' in mods else epoch + _dt.timedelta(days=v - julian)
    elif v == 'now':
        d = now
    else:
        m = _re.fullmatch(r'(?:(\d{4})-(\d\d)-(\d\d))?[T ]?(?:(\d\d):(\d\d)(?::(\d\d)(?:\.(\d+))?)?)?(Z|[-+]\d\d:\d\d)?', v.strip())
        if not m:
            return None
        g = [int(x) if x else None for x in m.groups()[:6]]
        try:
            d = _dt.datetime(g[0] or 2000, g[1] or 1, g[2] or 1, g[3] or 0, g[4] or 0, g[5] or 0, int((m[7] or '0')[:6].ljust(6, '0')))
        except ValueError:
            return None
        if m[8] and m[8] != 'Z':
            d -= _dt.timedelta(hours=int(m[8][:3]), minutes=int(m[8][0] + m[8][4:]))
    for x in mods:
        x = str(x).strip().lower()
        m = _re.fullmatch(r'([-+]?\d+(?:\.\d+)?)\s*(second|minute|hour|day|month|year)s?', x)
        if m and m[2] in ('month', 'year'):
            n = d.year * 12 + d.month - 1 + int(float(m[1])) * (12 if m[2] == 'year' else 1)
            d = d.replace(year=n // 12, month=n % 12 + 1, day=1) + _dt.timedelta(days=d.day - 1)
        elif m:
            d += _dt.timedelta(**{m[2] + 's': float(m[1])})
        elif x.startswith('start of '):
            d = d.replace(hour=0, minute=0, second=0, microsecond=0, **{'day': {}, 'month': {'day': 1}, 'year': {'day': 1, 'month': 1}}.get(x[9:], {}))
        elif _re.fullmatch(r'weekday [0-6]', x):
            d += _dt.timedelta(days=(int(x[8]) - d.isoweekday()) % 7)
        elif x not in ('unixepoch', 'utc', 'localtime', 'auto', 'subsec', 'subsecond'):
            return None
    return d


def _strftime(form, *args):
    d = _when(args)
    if d is None or form is None:
        return None
    secs = (d - _dt.datetime(1970, 1, 1)).total_seconds()
    own = {'f': lambda: f'{d.second:02}.{d.microsecond // 1000:03}', 's': lambda: str(_math.floor(secs)), 'J': lambda: _text(secs / 86400 + 2440587.5), 'w': lambda: str(d.isoweekday() % 7)}
    return _re.sub('%(.)', lambda m: own[m[1]]() if m[1] in own else '%' if m[1] == '%' else d.strftime(m[0]), form)


def _julian(*a):
    s = _strftime('%J', *a)
    return s and float(s)


def _substr(s, at, n=None):
    if s is None or at is None:
        return None
    s = s if isinstance(s, bytes) else _text(s)
    at, n = int(_n(at)), len(s) + abs(int(_n(at))) + 1 if n is None else int(_n(n))
    begin = at - 1 if at > 0 else len(s) + at if at < 0 else -1
    begin, end = (begin, begin + n) if n >= 0 else (begin + n, begin)
    return s[max(begin, 0):max(end, 0)]


def _quote(v):
    if v is None:
        return 'NULL'
    if isinstance(v, bytes):
        return "X'" + v.hex().upper() + "'"
    return "'" + v.replace("'", "''") + "'" if isinstance(v, str) else _text(v)


def _round(v, n=0):
    if v is None or n is None:
        return None
    n = max(0, int(_n(n)))
    v = float(_n(v))
    return float(f'{v + _math.copysign(10 ** -(n + 12), v):.{n}f}') if abs(v) < 2 ** 52 else v


def _printf(form, *args):
    args = list(args)

    def one(m):
        if m[4] == '%':
            return '%'
        v = args.pop(0) if args else None
        c = m[4]
        if c in 'di':
            return ('%' + m[1].replace(',', '') + m[2] + 'd') % int(_n(v or 0)) if ',' not in m[1] else f'{int(_n(v or 0)):,}'
        if c in 'fgeEGxXo':
            return ('%' + m[1] + m[2] + m[3] + c) % (_n(v or 0) if c in 'fgeEG' else int(_n(v or 0)))
        if c in 'qQw':
            return 'NULL' if v is None and c == 'Q' else (_quote(_text(v)) if c == 'Q' else _text(v or '').replace("'", "''"))
        return ('%' + m[1] + m[2] + m[3] + 's') % ('' if v is None else _text(v))
    return None if form is None else _re.sub(r'%([-+ 0#,!]*)(\d*)((?:\.\d+)?)([a-zA-Z%])', one, _text(form))


def _path(doc, path):
    v = _json.loads(doc)
    for m in _re.finditer(r'\.("[^"]*"|[^.\[]+)|\[(#-)?(\d+)\]', path[1:]):
        try:
            v = v[m[1].strip('"')] if m[1] else v[-int(m[3])] if m[2] else v[int(m[3])]
        except (KeyError, IndexError, TypeError):
            return False, None
    return True, v


def _dumps(v):
    return _json.dumps(v, separators=(',', ':'), ensure_ascii=False)


def _plain(v):
    return _dumps(v) if isinstance(v, (dict, list)) else int(v) if isinstance(v, bool) else v


def _extract(doc, *paths):
    if doc is None:
        return None
    try:
        if len(paths) > 1:
            return _dumps([_path(doc, p)[1] for p in paths])
        return _plain(_path(doc, paths[0])[1])
    except ValueError:
        raise _fail('malformed JSON') from None


def _arrow(doc, p):
    if doc is None or p is None:
        return None
    p = f'$[{p}]' if isinstance(p, int) else p if p[:1] == '$' else f'$."{p}"'
    try:
        there, v = _path(doc, p)
    except ValueError:
        raise _fail('malformed JSON') from None
    return _dumps(v) if there else None


def _valid(doc):
    try:
        _json.loads(doc)
        return 1
    except (ValueError, TypeError):
        return None if doc is None else 0


def _s(f):
    return lambda v, *a: None if v is None or None in a else f(_text(v), *map(_text, a))


_scalars = {
    'length': lambda v: None if v is None else len(v if isinstance(v, bytes) else _text(v)), 'lower': _s(str.lower), 'upper': _s(str.upper), 'substr': _substr, 'substring': _substr,
    'trim': _s(lambda s, c=' ': s.strip(c)), 'ltrim': _s(lambda s, c=' ': s.lstrip(c)), 'rtrim': _s(lambda s, c=' ': s.rstrip(c)), 'replace': _s(lambda s, a, b: s.replace(a, b) if a else s),
    'instr': _s(lambda s, x: s.find(x) + 1), 'hex': lambda v: ('' if v is None else v if isinstance(v, bytes) else _text(v).encode()).hex().upper() if v is not None else '', 'quote': _quote,
    'abs': lambda v: None if v is None else abs(_n(v)), 'round': _round, 'coalesce': lambda *a: next((v for v in a if v is not None), None), 'ifnull': lambda a, b: b if a is None else a,
    'iif': lambda c, a, b: a if _true(c) else b, 'nullif': lambda a, b: None if a is not None and _key(a) == _key(b) else a,
    'typeof': lambda v: {type(None): 'null', int: 'integer', float: 'real', str: 'text', bytes: 'blob'}[type(v)], 'printf': _printf, 'format': _printf,
    'char': lambda *a: ''.join(chr(int(_n(x))) for x in a), 'unicode': _s(lambda s: ord(s[0]) if s else None), 'random': lambda: _struct.unpack('q', _os.urandom(8))[0],
    'randomblob': lambda n: _os.urandom(max(1, int(_n(n)))), 'zeroblob': lambda n: bytes(int(_n(n))), 'sqlite_version': lambda: sqlite_version,
    'min': lambda *a: None if None in a else min(a, key=_key), 'max': lambda *a: None if None in a else max(a, key=_key), 'likely': lambda v: v, 'unlikely': lambda v: v,
    'date': lambda *a: _strftime('%Y-%m-%d', *a), 'time': lambda *a: _strftime('%H:%M:%S', *a), 'datetime': lambda *a: _strftime('%Y-%m-%d %H:%M:%S', *a), 'strftime': _strftime,
    'julianday': _julian, 'unixepoch': lambda *a: (s := _strftime('%s', *a)) and int(s), 'json_extract': _extract, 'json_valid': _valid,
    'json': lambda v: None if v is None else _dumps(_json.loads(v)), 'json_array': lambda *a: _dumps(list(a)), 'json_object': lambda *a: _dumps(dict(zip(a[::2], a[1::2]))),
    'json_array_length': lambda v, p='$': None if v is None else (len(x) if isinstance(x := _path(v, p)[1], list) else 0),
    'json_type': lambda v, p='$': None if v is None else {type(None): 'null', bool: 'true', int: 'integer', float: 'real', str: 'text', list: 'array', dict: 'object'}[type(_path(v, p)[1])],
}


def _sum(l):
    l = [_n(v) for v in l if v is not None]
    return sum(l) if l else None


_aggregates = {
    'count': lambda l, *r: sum(v is not None for v in l), 'sum': _sum, 'total': lambda l: float(_sum(l) or 0), 'avg': lambda l: (s := [_n(v) for v in l if v is not None]) and sum(s) / len(s) or (0.0 if s else None),
    'min': lambda l: min((v for v in l if v is not None), key=_key, default=None), 'max': lambda l: max((v for v in l if v is not None), key=_key, default=None),
    'group_concat': lambda l, sep=',': _text(sep).join(s) if (s := [_text(v) for v in l if v is not None]) else None, 'json_group_array': lambda l: _dumps(list(l)),
}
_aggregates['string_agg'] = _aggregates['group_concat']


# Tables.

class _Table:
    def __init__(self, name, sql, cols, uniques=(), rowid=True, auto=False, key=()):
        self.name, self.sql, self.cols, self.uniques, self.auto, self.key = name, sql, cols, list(uniques), auto, list(key)
        self.alias = next((i for i, c in enumerate(cols) if c.alias), None) if rowid else None
        self.rowid, self.rows, self.last, self.root, self.checks = rowid, {}, 0, 0, []
        self.top, self.mixed, self.index, self.was = None, False, {}, []

    def put(self, row):
        """Adds a row."""
        id = row[-1]
        self.was.append((id, None, self.last))
        if self.rows and id < self.high():
            self.mixed = True
        else:
            self.top = id
        self.rows[id] = row
        self.note(row, id)

    def drop(self, id):
        row = self.rows.pop(id)
        self.was.append((id, row, self.last))
        self.note(row, None)
        if id == self.top:
            self.top = None

    def change(self, row, new):
        """Makes a row another, which may have another number."""
        if new[-1] != row[-1]:
            self.drop(row[-1])
            self.was[-1] = (row[-1], list(row), self.last)
            row[:] = new
            return self.put(row)
        self.was.append((row[-1], list(row), self.last))
        self.note(row, None)
        row[:] = new
        self.note(row, row[-1])

    def note(self, row, id):
        for u, l in self.index.items():
            k = tuple([self.fold(i, row[i]) for i in u])
            if id is not None:
                l[k] = id
            elif l.get(k) == row[-1]:
                del l[k]

    def high(self):
        if self.top is None:
            self.top = max(self.rows, default=0)
        return self.top

    def scan(self):
        """The rows in the order of their numbers."""
        if self.mixed:
            self.rows, self.mixed = {id: self.rows[id] for id in sorted(self.rows)}, False
        return list(self.rows.values())

    def twin(self, u, key):
        """The row that has these values in columns which are unique together."""
        l = self.index.get(tuple(u))
        if l is None:
            l = self.index[tuple(u)] = {tuple([self.fold(i, r[i]) for i in u]): id for id, r in self.rows.items()}
        return l.get(tuple(key))

    def undo(self):
        for id, row, last in reversed(self.was):
            self.rows.pop(id, None)
            if row is not None:
                self.rows[id] = row
            self.last = last
        self.top, self.mixed, self.index, self.was = None, True, {}, []

    def fold(self, i, v):
        return v.lower() if self.cols[i].nocase and isinstance(v, str) else v

    def find(self, name):
        name = name.lower()
        for i, c in enumerate(self.cols):
            if c.name.lower() == name:
                return i
        return len(self.cols) if name in ('rowid', 'oid', '_rowid_') and self.rowid else None

    def copy(self):
        t = _Table.__new__(_Table)
        t.__dict__.update(self.__dict__)
        t.rows, t.cols, t.uniques = {k: list(v) for k, v in self.rows.items()}, list(self.cols), list(self.uniques)
        t.index, t.was = {}, []
        return t


class _Col:
    def __init__(self, name, type=''):
        self.name, self.type, self.aff = name, type, _affinity(type)
        self.notnull, self.default, self.said, self.pk, self.alias, self.nocase = False, None, None, 0, False, False


class _Store:
    """One file, or memory."""

    def __init__(self):
        self.tables, self.others, self.path, self.stamp, self.version, self.count, self.dirty = {}, [], None, None, 0, 0, False

    def table(self, name):
        n = name.lower()
        if n in ('sqlite_master', 'sqlite_schema'):
            t = _Table('sqlite_master', '', [_Col(n, 'INT' if n == 'rootpage' else 'TEXT') for n in ('type', 'name', 'tbl_name', 'rootpage', 'sql')])
            t.rows = {i + 1: [*r, i + 1] for i, r in enumerate(self.schema())}
            return t
        return self.tables.get(n)

    def schema(self):
        own = lambda name: [x for x in self.others if x[4] is None and x[2] == name]
        return [r for t in self.tables.values() for r in (['table', t.name, t.name, t.root, t.sql], *own(t.name))] + [x for x in self.others if x[4] is not None]

    def save(self):
        return {k: t.copy() for k, t in self.tables.items()}, [list(x) for x in self.others], self.version

    # The file.

    def read(self):
        try:
            with open(self.path, 'rb') as f:
                b = f.read()
        except OSError:
            raise _fail('unable to open database file', 14, 'SQLITE_CANTOPEN') from None
        self.stamp, self.tables, self.others = self.seen(), {}, []
        if not b:
            return
        if b[:16] != b'SQLite format 3\0':
            raise _fail('file is not a database', 26, 'SQLITE_NOTADB', DatabaseError)
        size = int.from_bytes(b[16:18]) if b[16:18] != b'\0\1' else 65536
        self.b, self.size, self.usable, self.version, self.count = b, size, size - b[20], int.from_bytes(b[60:64]), int.from_bytes(b[24:28])
        try:
            for _, r in self.walk(1, True):
                kind, name, tbl, root, sql = r[:5]
                if kind == 'table' and not (sql or '').upper().startswith('CREATE VIRTUAL'):
                    t = _Parser(None, sql).definition()
                    t.name, t.root = name, root
                    self.tables[name.lower()] = t
                    n = len(t.cols)
                    reals = [i for i, c in enumerate(t.cols) if c.aff == 'REAL']  # whose whole numbers are kept as such
                    if t.rowid:
                        for id, v in self.walk(root, True):
                            v += [c.default for c in t.cols[len(v):]]
                            if t.alias is not None:
                                v[t.alias] = id
                            t.rows[id] = v[:n] + [id]
                    else:
                        order = t.key + [i for i in range(n) if i not in t.key]
                        for id, (_, v) in enumerate(self.walk(root, False), 1):
                            t.rows[id] = [v[order.index(i)] if order.index(i) < len(v) else None for i in range(n)] + [id]
                    for v in t.rows.values() if reals else ():
                        for i in reals:
                            if isinstance(v[i], int):
                                v[i] = float(v[i])
                    t.last = max(t.rows, default=0)
                else:
                    self.others.append([kind, name, tbl, root, sql])
        except (IndexError, _struct.error, ValueError, OverflowError):
            raise _fail('database disk image is malformed', 11, 'SQLITE_CORRUPT', DatabaseError) from None
        finally:
            self.b = None
        seq = self.tables.get('sqlite_sequence')
        for name, n, _ in seq.rows.values() if seq else ():
            if name and name.lower() in self.tables:
                self.tables[name.lower()].last = max(n or 0, self.tables[name.lower()].last)
        for _, name, tbl, _, sql in self.others:
            m = _re.match(r'(?is)CREATE\s+UNIQUE\s+INDEX.*?\((.*?)\)\s*$', sql or '')
            t = self.tables.get((tbl or '').lower())
            if m and t:
                l = [t.find(x.strip().strip('"`[]')) for x in m[1].split(',')]
                if None not in l:
                    t.uniques.append(l)

    def seen(self):
        try:
            s = _os.stat(self.path)
            return s.st_ino, s.st_size, s.st_mtime_ns
        except OSError:
            return None

    def varint(self, at):
        v = 0
        for i in range(9):
            c = self.b[at + i]
            if i == 8:
                return v << 8 | c, at + 9
            v = v << 7 | c & 0x7f
            if c < 0x80:
                return v, at + i + 1

    def walk(self, root, table):
        todo, seen = [root], set()
        while todo:
            n = todo.pop()
            if isinstance(n, tuple):
                yield n
                continue
            if n in seen:
                raise ValueError
            seen.add(n)
            at = (n - 1) * self.size
            h = at + (100 if n == 1 else 0)
            kind, cells = self.b[h], int.from_bytes(self.b[h + 3:h + 5])
            inner = kind in (2, 5)
            here = []
            for i in range(cells):
                p = h + (12 if inner else 8) + 2 * i
                c = at + int.from_bytes(self.b[p:p + 2])
                if inner:
                    here.append(int.from_bytes(self.b[c:c + 4]))
                    c += 4
                if kind != 5:
                    size, c = self.varint(c)
                    id = 0
                    if table:
                        id, c = self.varint(c)
                        id -= (id >> 63) << 64
                    here.append((id, self.record(self.payload(c, size, table))))
            if inner:
                here.append(int.from_bytes(self.b[h + 8:h + 12]))
            todo += here[::-1]

    def payload(self, at, size, table):
        u = self.usable
        most = u - 35 if table else (u - 12) * 64 // 255 - 23
        if size <= most:
            return self.b[at:at + size]
        least = (u - 12) * 32 // 255 - 23
        n = least + (size - least) % (u - 4)
        n = n if n <= most else least
        out, next, hops = [self.b[at:at + n]], int.from_bytes(self.b[at + n:at + n + 4]), 0
        while next and hops * u <= size:
            p = (next - 1) * self.size
            out.append(self.b[p + 4:p + u])
            next, hops = int.from_bytes(self.b[p:p + 4]), hops + 1
        return b''.join(out)[:size]

    def record(self, b):
        self.b, old = b, self.b
        try:
            head, at = self.varint(0)
            out, body = [], head
            while at < head:
                k, at = self.varint(at)
                if k >= 12:
                    n = (k - 12) // 2
                    v = b[body:body + n]
                    v = v.decode('utf-8', 'surrogateescape') if k & 1 else v
                elif k in (8, 9):
                    n, v = 0, k - 8
                else:
                    n = (0, 1, 2, 3, 4, 6, 8, 8)[k]
                    v = None if k == 0 else _struct.unpack('>d', b[body:body + 8])[0] if k == 7 else int.from_bytes(b[body:body + n], signed=True)
                body += n
                out.append(v)
            return out
        finally:
            self.b = old

    def write(self):
        w = _Writer()
        seq = self.tables.get('sqlite_sequence')
        if seq:
            l = [t for t in self.tables.values() if t.auto and t.last]
            seq.rows = {i + 1: [t.name, t.last, i + 1] for i, t in enumerate(l)}
        for t in self.tables.values():
            n = len(t.cols)
            if t.rowid:
                t.root = w.tree([_varint(len(p)) + _varint(id) + w.over(p, len(p), True) for id in sorted(t.rows)
                                 for p in (_record([None if i == t.alias else v for i, v in enumerate(t.rows[id][:n])]),)], True)
            else:
                order = t.key + [i for i in range(n) if i not in t.key]
                t.root = w.keys([[r[i] for i in order] for r in t.rows.values()], lambda r: [_key(t.fold(i, v)) for i, v in zip(order, r)])
        for x in self.others:
            t = self.tables.get((x[2] or '').lower())
            if x[0] == 'index' and t:
                m = _re.search(r'\((.*)\)', x[4] or '', _re.S)
                cols = [t.find(c.split()[0].strip('"`[]')) for c in m[1].split(',') if c.split()] if m else t.uniques[int(x[1].rsplit('_', 1)[1]) - 1]
                x[3] = w.keys([[r[i] for i in cols] + [r[-1]] for r in t.rows.values()] if None not in cols else [], lambda r: [_key(t.fold(i, v)) for i, v in zip(cols, r)] + [_key(r[-1])])
        schema = self.schema()
        w.tree([_varint(len(p)) + _varint(i + 1) + w.over(p, len(p), True) for i, r in enumerate(schema) for p in (_record(r),)], True, True)
        self.count = self.count % 0xffffffff + 1  # of the changes to the file
        head = b'SQLite format 3\0' + _struct.pack('>HBBBBBB12I20x2I', 4096, 1, 1, 0, 64, 32, 32, self.count, len(w.pages), 0, 0, len(schema), 4, 0, 0, 1, self.version, 0, 0, self.count, 3045001)
        w.pages[0][:100] = head[:100]
        try:
            with open(self.path, 'r+b' if _os.path.exists(self.path) else 'wb') as f:
                f.write(b''.join(w.pages))
                f.truncate()
        except OSError:
            raise _fail('attempt to write a readonly database', 8, 'SQLITE_READONLY') from None
        self.stamp = self.seen()


def _varint(v):
    v &= 2 ** 64 - 1
    if v >> 56:
        out = [v & 0xff]
        v >>= 8
        for _ in range(8):
            out.append(v & 0x7f | 0x80)
            v >>= 7
        return bytes(out[::-1])
    out = [v & 0x7f]
    while v := v >> 7:
        out.append(v & 0x7f | 0x80)
    return bytes(out[::-1])


def _record(row):
    kinds, body = [], []
    for v in row:
        if v is None:
            kinds.append(b'\0')
        elif isinstance(v, int):
            if v in (0, 1):
                kinds.append(bytes([8 + v]))
                continue
            k, n = next((k, n) for k, n in ((1, 1), (2, 2), (3, 3), (4, 4), (5, 6), (6, 8)) if -1 << 8 * n - 1 <= v < 1 << 8 * n - 1)
            kinds.append(bytes([k]))
            body.append(v.to_bytes(n, signed=True))
        elif isinstance(v, float):
            kinds.append(b'\7')
            body.append(_struct.pack('>d', v))
        else:
            b = v.encode('utf-8', 'surrogateescape') if isinstance(v, str) else v
            kinds.append(_varint(2 * len(b) + 12 + isinstance(v, str)))
            body.append(b)
    k = b''.join(kinds)
    n = len(k) + 1
    return _varint(n + (n > 127)) + k + b''.join(body)


class _Writer:
    def __init__(self):
        self.pages = [bytearray(4096)]

    def page(self, b):
        self.pages.append(b)
        return len(self.pages)

    def over(self, p, size, table):
        most = 4061 if table else 1002
        if size <= most:
            return p
        n = 489 + (size - 489) % 4092
        n = n if n <= most else 489
        next, rest = 0, [p[i:i + 4092] for i in range(n, size, 4092)]
        for part in rest[::-1]:
            next = self.page(bytearray(next.to_bytes(4) + part.ljust(4092, b'\0')))
        return p[:n] + next.to_bytes(4)

    def keys(self, rows, order):
        rows.sort(key=order)
        return self.tree([_varint(len(p)) + self.over(p, len(p), False) for p in map(_record, rows)], False)

    def tree(self, cells, table, first=False):
        kind, right = 13 if table else 10, None
        while True:
            groups, now, room = [], [], 4096 - 112
            for c in cells:
                if room < len(c) + 2 and now:
                    groups.append(now)
                    now, room = [], 4096 - 112
                now.append(c)
                room -= len(c) + 2
            groups.append(now)
            up = []
            for i, g in enumerate(groups):
                last = i == len(groups) - 1
                link = right if last else None
                if not last:
                    if kind in (5, 2):  # the last cell's child goes to the right end
                        link = int.from_bytes(g[-1][:4])
                    key = g[-1]
                    if kind != 13:
                        g = g[:-1]
                at = self.leaf(kind, g, link, first and len(groups) == 1)
                if not last:
                    up.append(at.to_bytes(4) + (self.id(key) if kind == 13 else key[4:] if kind in (5, 2) else key))
            if len(groups) == 1:
                return at
            cells, kind, right = up, 5 if table else 2, at

    def id(self, cell):
        i = 0
        while cell[i] & 0x80 and i < 8:
            i += 1
        j = i + 1
        while cell[j] & 0x80 and j < i + 9:
            j += 1
        return cell[i + 1:j + 1]

    def leaf(self, kind, cells, right, first):
        b = bytearray(4096)
        h = 100 if first else 0
        at, p = 4096, h + (12 if right is not None else 8)
        for c in cells:
            at -= len(c)
            b[at:at + len(c)] = c
            b[p:p + 2] = at.to_bytes(2)
            p += 2
        b[h:h + 8] = _struct.pack('>BHHHB', kind, 0, len(cells), at, 0)
        if right is not None:
            b[h + 8:h + 12] = right.to_bytes(4)
        if first:
            self.pages[0] = b
            return 1
        return self.page(b)


# Queries. An expression is compiled to a function of the rows that are looked at.

class _X:
    __slots__ = 'f', 'aff', 'name', 'nocase', 'const', 'decl'

    def __init__(self, f, aff=None, name=None, nocase=False, const=False, decl=None):
        self.f, self.aff, self.name, self.nocase, self.const, self.decl = f, aff, name, nocase, const, decl


class _Env:
    __slots__ = 'r', 'up', 'group'

    def __init__(self, r, up=None, group=None):
        self.r, self.up, self.group = r, up, group


class _Scope:
    def __init__(self, up=None):
        self.up, self.sources, self.aliases, self.aggregates, self.hidden, self.best = up, [], {}, None, set(), None

    def find(self, table, name):
        depth, s = 0, self
        while s:
            hits = [(i, j, c) for i, (n, cols) in enumerate(s.sources) if table is None or n.lower() == table.lower()
                    for j, c in enumerate(cols) if c and c.name.lower() == name.lower() and not (table is None and (i, j) in s.hidden)]
            if len(hits) > 1:
                raise _fail(f'ambiguous column name: {table + "." if table else ""}{name}')
            if hits:
                return depth, *hits[0]
            if name.lower() in ('rowid', 'oid', '_rowid_'):
                for i, (n, cols) in enumerate(s.sources):
                    if (table is None or n.lower() == table.lower()) and cols and cols[-1] is None:
                        return depth, i, len(cols) - 1, next((c for c in cols if c and c.alias), None) or _Col('rowid', 'INTEGER')
            depth, s = depth + 1, s.up
        return None


class _Parser:
    def __init__(self, con, sql, params=()):
        self.con, self.sql, self.t, self.i, self.params, self.used, self.views, self.withs, self.names = con, sql, _lex(sql), 0, params, 0, 0, {}, []

    # Reading.

    def peek(self, *words):
        t = self.t[self.i] if self.i < len(self.t) else None
        return t is not None and t[2] in words

    def take(self, *words):
        if self.peek(*words):
            self.i += 1
            return self.t[self.i - 1][2]

    def run(self, *words):
        if [t[2] for t in self.t[self.i:self.i + len(words)]] == list(words):
            self.i += len(words)
            return True

    def bad(self):
        if self.i >= len(self.t):
            return _fail('incomplete input')
        t = self.t[self.i]
        return _fail(f'near "{self.sql[t[3]:t[4]]}": syntax error')

    def need(self, *words):
        for w in words:
            if not self.take(w):
                raise self.bad()

    def ident(self, strict=True):
        t = self.t[self.i] if self.i < len(self.t) else None
        if t and (t[0] == 'id' or t[0] == 'word' and t[2] not in _reserved or t[0] == 'str' and strict):
            self.i += 1
            return t[1][1:-1].replace("''", "'") if t[0] == 'str' else t[1]
        if strict:
            raise self.bad()

    def named(self):
        n = self.ident()
        return self.ident() if self.take('.') else n

    def list(self, f):
        l = [f()]
        while self.take(','):
            l.append(f())
        return l

    # Expressions.

    def expr(self, s, level=0):
        if level == len(_levels):
            return self.unary(s)
        a = self.word_not(s) if level == 2 and self.peek('NOT') else self.expr(s, level + 1)
        while True:
            t = self.t[self.i][2] if self.i < len(self.t) else None
            if t is None or t not in _levels[level]:
                return a
            if t == 'NOT' and (self.i + 1 >= len(self.t) or self.t[self.i + 1][2] not in ('IN', 'LIKE', 'GLOB', 'REGEXP', 'MATCH', 'BETWEEN', 'NULL')):
                return a
            self.i += 1
            a = self.then(s, a, t, level)

    def word_not(self, s):
        self.need('NOT')
        x = self.expr(s, 2).f
        return _X(lambda e: None if (v := _true(x(e))) is None else int(not v))

    def then(self, s, a, op, level):
        f = a.f
        if op == 'COLLATE':
            name = self.ident().upper()
            if name not in ('NOCASE', 'BINARY', 'RTRIM') and (self.con is None or name not in self.con._collations):
                raise _fail(f'no such collation sequence: {name}')
            return _X(f, a.aff, a.name, name == 'NOCASE', a.const)
        if op == 'ISNULL' or op == 'NOTNULL':
            want = op == 'ISNULL'
            return _X(lambda e: int((f(e) is None) == want))
        no = False
        if op == 'NOT':
            no, op = True, self.take('IN', 'LIKE', 'GLOB', 'REGEXP', 'MATCH', 'BETWEEN', 'NULL')
            if op == 'NULL':
                return _X(lambda e: int(f(e) is not None))
        if op == 'IS':
            no = bool(self.take('NOT'))
            if self.run('DISTINCT', 'FROM'):
                no = not no
            g = self.expr(s, level + 1).f
            return _X(lambda e: int((_key(f(e)) == _key(g(e))) != no))
        turn = (lambda v: None if v is None else int(not v)) if no else (lambda v: None if v is None else int(v))
        if op == 'BETWEEN':
            lo = self.compare(a, self.expr(s, level + 1), '>=')
            self.need('AND')
            hi = self.compare(a, self.expr(s, level + 1), '<=')
            return _X(lambda e: turn(None if (x := lo(e)) is None or (y := hi(e)) is None else x and y))
        if op == 'IN':
            return self.among(s, a, turn)
        b = self.expr(s, level + 1)
        g = b.f
        if op in ('LIKE', 'GLOB', 'REGEXP', 'MATCH'):
            esc = self.expr(s, level + 1).f if self.take('ESCAPE') else None
            if op in ('REGEXP', 'MATCH'):
                own = self.con._functions.get((op.lower(), 2)) or self.con._functions.get((op.lower(), -1))
                if not own:
                    raise _fail(f'no such function: {op}')
                return _X(lambda e: turn(_true(own(g(e), f(e)))))
            cache = {}

            def like(e):
                v, p = f(e), g(e)
                if v is None or p is None:
                    return None
                if p not in cache:
                    cache.clear()
                    cache[p] = _pattern(_text(p), esc and esc(e), op == 'GLOB')
                return turn(cache[p](_text(v)) is not None)
            return _X(like)
        if op == 'AND':
            return _X(lambda e: 0 if (x := _true(f(e))) is False else 0 if (y := _true(g(e))) is False else None if x is None or y is None else 1)
        if op == 'OR':
            return _X(lambda e: 1 if (x := _true(f(e))) else 1 if (y := _true(g(e))) else None if x is None or y is None else 0)
        if op == '||':
            return _X(lambda e: None if (x := f(e)) is None or (y := g(e)) is None else _text(x) + _text(y))
        if op == '->':
            return _X(lambda e: _arrow(f(e), g(e)))
        if op == '->>':
            return _X(lambda e: None if (x := _arrow(f(e), g(e))) is None else _plain(_json.loads(x)))
        if op in _compares:
            return _X(self.compare(a, b, op))
        do = _maths[op]

        def maths(e):
            x, y = f(e), g(e)
            if x is None or y is None:
                return None
            v = do(_n(x), _n(y))
            return float(v) if isinstance(v, int) and not -2 ** 63 <= v < 2 ** 63 else v
        return _X(maths)

    def compare(self, a, b, op):
        f, g, do = a.f, b.f, _compares[op]
        aff = 'NUMERIC' if {a.aff, b.aff} & {'INTEGER', 'REAL', 'NUMERIC'} else 'TEXT' if 'TEXT' in (a.aff, b.aff) and None in (a.aff, b.aff) else None
        fold = a.nocase or b.nocase

        def test(e):
            x, y = f(e), g(e)
            if x is None or y is None:
                return None
            if aff:
                x, y = _kept(x, aff) if type(x) is not type(y) or aff != 'TEXT' else x, _kept(y, aff) if type(x) is not type(y) or aff != 'TEXT' else y
            if fold and isinstance(x, str) and isinstance(y, str):
                x, y = x.lower(), y.lower()
            return int(do(_key(x), _key(y)))
        return test

    def among(self, s, a, turn):
        f = a.f
        aff = a.aff
        if not self.take('('):
            q = self.source_table(self.named(), s)
            rows = lambda e: [r[0] for r in q[1](e)]
        elif self.peek('SELECT', 'WITH', 'VALUES'):
            cols, run, _ = self.query(s)
            self.need(')')
            rows = lambda e: [r[0] for r in run(e)]
        else:
            l = [] if self.peek(')') else self.list(lambda: self.expr(s).f)
            self.need(')')
            rows = lambda e: [x(e) for x in l]

        def test(e):
            v = f(e)
            l = rows(e)
            if v is None:
                return None if l else turn(False)
            keys = {_key(_kept(x, aff)) for x in l}
            return turn(True) if _key(v) in keys else None if (0, 0) in keys else turn(False)
        return _X(test)

    def unary(self, s):
        op = self.take('-', '+', '~')
        if op:
            x = self.unary(s)
            f = x.f
            return x if op == '+' else _X(lambda e: None if (v := f(e)) is None else -_n(v) if op == '-' else ~int(_n(v)), const=x.const)
        return self.primary(s)

    def primary(self, s):
        if self.i >= len(self.t):
            raise self.bad()
        kind, text, up, *_ = self.t[self.i]
        self.i += 1
        if kind == 'num':
            v = int(text, 16) if text[:2] in ('0x', '0X') else float(text) if set('.eE') & set(text) else int(text)
            v = float(v) if isinstance(v, int) and v >= 2 ** 63 else v
            return _X(lambda e: v, const=True)
        if kind == 'str':
            v = text[1:-1].replace("''", "'")
            return _X(lambda e: v, const=True)
        if kind == 'blob':
            v = bytes.fromhex(text[2:-1])
            return _X(lambda e: v, const=True)
        if kind == 'par':
            return self.bind(text)
        if up == '(':
            if self.peek('SELECT', 'WITH', 'VALUES'):
                cols, run, _ = self.query(s)
                self.need(')')
                return _X(lambda e: next((r[0] for r in run(e)), None))
            x = self.expr(s)
            self.need(')')
            return x
        if kind == 'word' and up in ('NULL', 'CASE', 'CAST', 'EXISTS', 'CURRENT_TIMESTAMP', 'CURRENT_DATE', 'CURRENT_TIME', 'TRUE', 'FALSE') and not self.peek('.'):
            if up in ('NULL', 'TRUE', 'FALSE'):
                v = {'NULL': None, 'TRUE': 1, 'FALSE': 0}[up]
                return _X(lambda e: v, const=True)
            if up[0:7] == 'CURRENT':
                f = _scalars[{'CURRENT_TIMESTAMP': 'datetime', 'CURRENT_DATE': 'date', 'CURRENT_TIME': 'time'}[up]]
                return _X(lambda e: f())
            if up == 'CASE':
                return self.case(s)
            self.need('(')
            if up == 'EXISTS':
                run = self.query(s)[1]
                self.need(')')
                return _X(lambda e: int(any(True for _ in run(e))))
            f = self.expr(s).f
            self.need('AS')
            aff = _affinity(self.type())
            self.need(')')
            return _X(lambda e: _cast(f(e), aff), aff)
        if kind not in ('id', 'word') or up in _reserved and not (up in ('REPLACE', 'LEFT', 'RIGHT') and self.peek('(')):
            self.i -= 1
            raise self.bad()
        if kind == 'word' and self.take('('):
            return self.function(s, text)
        table = None
        if self.take('.'):
            table, text = text, self.ident()
            if self.take('.'):
                table, text = text, self.ident()
        return self.column(s, table, text, kind == 'id' and self.sql[self.t[self.i - 1][3]] == '"' and table is None)

    def column(self, s, table, name, quoted=False):
        at = s and s.find(table, name)
        if not at:
            if s and table is None and name.lower() in s.aliases:
                return s.aliases[name.lower()]
            if quoted:
                return _X(lambda e: name, const=True)
            raise _fail(f'no such column: {table + "." if table else ""}{name}')
        depth, i, j, c = at
        if depth == 0:
            f = lambda e: e.r[i][j]
        elif depth == 1:
            f = lambda e: e.up.r[i][j]
        else:
            def f(e):
                for _ in range(depth):
                    e = e.up
                return e.r[i][j]
        return _X(f, c.aff, c.name, c.nocase, decl=c.type)

    def bind(self, text):
        p = self.params
        if text[0] == '?':
            n = int(text[1:]) if text[1:] else self.used + 1
            self.used = max(self.used, n)
            i = n - 1
            if isinstance(p, dict):
                raise ProgrammingError(f'Binding {n} has no name, but you supplied a dictionary (which has only names).')
        elif isinstance(p, dict) or not isinstance(p, (list, tuple)):
            if text[1:] not in p:
                raise ProgrammingError(f'You did not supply a value for binding parameter {text}.')
            self.used += 1
            i = text[1:]
        else:
            if text not in self.names:
                self.names.append(text)
                self.used += 1
            i = self.names.index(text)
        return _X(lambda e: self.value(self.params[i], i), const=True)

    def value(self, v, i=0):
        if v is None or type(v) in (int, float, str, bytes):
            if type(v) is int and not -2 ** 63 <= v < 2 ** 63:
                raise OverflowError('Python int too large to convert to SQLite INTEGER')
            return v
        if (type(v), PrepareProtocol) in adapters or hasattr(v, '__conform__'):
            v = adapt(v, PrepareProtocol, v)
        if isinstance(v, (bytearray, memoryview)):
            return bytes(v)
        if isinstance(v, bool) or isinstance(v, int):
            return int(v)
        if v is None or isinstance(v, (float, str, bytes)):
            return v
        raise ProgrammingError(f"Error binding parameter {i + 1 if isinstance(i, int) else ':' + i}: type '{type(v).__name__}' is not supported")

    def case(self, s):
        what = None if self.peek('WHEN') else self.expr(s)
        l, other = [], lambda e: None
        while self.take('WHEN'):
            c = self.expr(s)
            self.need('THEN')
            l.append((self.compare(what, c, '=') if what else c.f, self.expr(s).f))
        if self.take('ELSE'):
            other = self.expr(s).f
        self.need('END')
        return _X(lambda e: next((g(e) for f, g in l if _true(f(e))), None) if any(_true(f(e)) for f, _ in l) else other(e))

    def type(self):
        l = []
        while self.i < len(self.t) and self.t[self.i][0] in ('word', 'id') and self.t[self.i][2] not in _reserved | {'GENERATED', 'AUTOINCREMENT'}:
            l.append(self.t[self.i][1])
            self.i += 1
        t = ' '.join(l)
        if l and self.take('('):
            n = []
            while not self.take(')'):
                if self.i >= len(self.t):
                    raise self.bad()
                n.append(self.t[self.i][1])
                self.i += 1
            t += '(' + ''.join(n) + ')'
        return t

    def function(self, s, name):
        low = name.lower()
        star = self.take('*')
        distinct = self.take('DISTINCT')
        args = [] if star or self.peek(')') else self.list(lambda: self.expr(s))
        self.need(')')
        fs = [a.f for a in args]
        own = self.con and (self.con._functions.get((low, len(fs))) or self.con._functions.get((low, -1)))
        made = self.con and (self.con._aggregates.get((low, len(fs))) or self.con._aggregates.get((low, -1)))
        only = None
        if self.run('FILTER', '('):
            self.need('WHERE')
            only = self.expr(s).f
            self.need(')')
        if self.peek('OVER'):
            _unknown('sqlite3: a window function')
            raise self.bad()
        if made or low in _aggregates and not own and (low not in ('min', 'max') or len(fs) == 1):
            if not s or s.aggregates is None:
                raise _fail(f'misuse of aggregate function {name.upper()}()')
            s.aggregates.append(low)
            if low in ('min', 'max') and not only and not made:
                s.best = low, fs[0]

            def total(e):
                l = e.group
                if only:
                    l = [x for x in l if _true(only(x))]
                if star or not fs:
                    return len(l)
                vals = [fs[0](x) for x in l]
                if distinct:
                    vals = list({_key(v): v for v in vals}.values())
                if made:
                    o = made()
                    for x in l:
                        o.step(*[f(x) for f in fs])
                    return o.finalize()
                return _aggregates[low](vals, *([fs[1](l[0])] if len(fs) > 1 and l else []))
            return _X(total)
        f = own or _scalars.get(low)
        if low in ('last_insert_rowid', 'changes', 'total_changes'):
            con = self.con
            return _X(lambda e: {'last_insert_rowid': con._last, 'changes': con._changed, 'total_changes': con.total_changes}[low])
        if not f:
            raise _fail(f'no such function: {name}')
        if low in ('like', 'glob'):
            return _X(lambda e: int(bool(_pattern(_text(fs[0](e)), None, low == 'glob')(_text(fs[1](e))))))

        def call(e):
            a = [x(e) for x in fs]
            try:
                return f(*a)
            except DatabaseError:
                raise
            except TypeError:
                if own:
                    raise _fail('user-defined function raised exception') from None
                raise _fail(f'wrong number of arguments to function {name}()') from None
            except ValueError:
                raise _fail('malformed JSON' if low[:4] == 'json' else 'user-defined function raised exception') from None
        return _X(call)

    # SELECT. A query is its columns, a function that gives its rows, and how it was ordered.

    def query(self, up=None):
        saved = self.withs
        if self.take('WITH'):
            again = self.take('RECURSIVE')
            self.withs = dict(saved)
            self.list(lambda: self.common(up, again))
        cols, run, scope = self.core(up)
        parts = [(None, run)]
        while op := self.take('UNION', 'INTERSECT', 'EXCEPT'):
            if op == 'UNION' and self.take('ALL'):
                op = 'ALL'
            more = self.core(up)
            if len(more[0]) != len(cols):
                raise _fail(f'SELECTs to the left and right of {"UNION ALL" if op == "ALL" else op} do not have the same number of result columns')
            parts.append((op, more[1]))
        if len(parts) > 1:
            def run(e, parts=parts):
                out = []
                for op, r in parts:
                    l = [x[:len(cols)] for x in r(e)]
                    if op in (None, 'ALL'):
                        out += l
                        continue
                    keys = {tuple(map(_key, x)) for x in l}
                    if op == 'UNION':
                        out += l
                    out = [x for x in {tuple(map(_key, x)): x for x in out}.values() if op == 'UNION' or (tuple(map(_key, x)) in keys) == (op == 'INTERSECT')]
                return out
            scope = None
        if self.run('ORDER', 'BY'):
            run = self.ordered(cols, run, scope, up)
        if self.take('LIMIT'):
            a, b = self.expr(up).f, None
            if self.take('OFFSET'):
                b = self.expr(up).f
            elif self.take(','):
                a, b = self.expr(up).f, a
            all = run

            def run(e):
                n, skip = _n(a(e)), max(0, _n(b(e))) if b else 0
                for i, r in enumerate(all(e)):
                    if n >= 0 and i >= skip + n:
                        return
                    if i >= skip:
                        yield r
        self.withs = saved
        return cols, (lambda e: (r[:len(cols)] for r in run(e))), None

    def ordered(self, cols, run, scope, up):
        terms = []

        def one():
            begin = self.i
            t = self.t[begin] if begin < len(self.t) else None
            after = self.t[begin + 1][2] if begin + 1 < len(self.t) else None
            x = None
            if t and t[0] == 'num' and after in (None, ',', 'ASC', 'DESC', 'LIMIT', ')', ';', 'NULLS'):
                self.i += 1
                n = int(t[1])
                if not 1 <= n <= len(cols):
                    raise _fail(f'{len(terms) + 1}{"st" if not terms else "th"} ORDER BY term out of range - should be between 1 and {len(cols)}')
                x = n - 1
            elif t and t[0] in ('word', 'id') and after != '.' and after != '(' and any(c.name.lower() == t[1].lower() for c in cols) and after in (None, ',', 'ASC', 'DESC', 'LIMIT', ')', ';', 'NULLS', 'COLLATE'):
                self.i += 1
                x = next(i for i, c in enumerate(cols) if c.name.lower() == t[1].lower())
            fold = False
            if x is None:
                if not scope:
                    raise _fail(f'{len(terms) + 1}st ORDER BY term does not match any column in the result set')
                y = self.expr(scope)
                x, fold = y.f, y.nocase
            elif self.take('COLLATE'):
                fold = self.ident().upper() == 'NOCASE'
            down = self.take('ASC', 'DESC') == 'DESC'
            nulls = self.take('NULLS') and (self.take('LAST') or self.ident().upper())
            terms.append((x, fold, down, nulls))
        self.list(one)
        n = len(cols)

        def key(r):
            out = []
            for x, fold, down, nulls in terms:
                v = r[x] if isinstance(x, int) else x(r[n])
                k = _key(v.lower() if fold and isinstance(v, str) else v)
                if nulls:
                    out.append((v is None) == (nulls == 'LAST'))
                out.append(_Desc(k) if down else k)
            return out
        return lambda e: sorted(run(e), key=key)

    def common(self, up, again):
        name = self.ident()
        names = None
        if self.take('('):
            names = self.list(self.ident)
            self.need(')')
        self.need('AS')
        self.take('NOT')
        self.take('MATERIALIZED')
        self.need('(')
        if again:
            cols = [_Col(n) for n in names or ()]
            box = [[]]
            self.withs[name.lower()] = cols or [_Col('')], lambda e: box[0]
            first, run, _ = self.core(up)
            cols = cols or first
            self.withs[name.lower()] = cols, lambda e: box[0]
            op = self.take('UNION')
            all = op and self.take('ALL')
            step = self.core(up)[1] if op else None

            def loop(e):
                out = [r[:len(cols)] for r in run(e)]
                seen = {tuple(r) for r in out}
                while step and out:
                    yield from out
                    box[0] = out  # not before: the same may be read in two places at a time
                    new = [r[:len(cols)] for r in step(e)]
                    out = new if all else [r for r in new if tuple(r) not in seen and not seen.add(tuple(r))]
                yield from out
            got = cols, loop
        else:
            cols, run, _ = self.query(up)
            if names:
                cols = [_named(c, n) for c, n in zip(cols, names)]
            got = cols, run
        self.need(')')
        self.withs[name.lower()] = got

    def core(self, up):
        if self.take('VALUES'):
            def row():
                self.need('(')
                l = self.list(lambda: self.expr(up).f)
                self.need(')')
                return l
            rows = self.list(row)
            if len({len(r) for r in rows}) > 1:
                raise _fail('all VALUES must have the same number of terms')
            return [_Col(f'column{i + 1}') for i in range(len(rows[0]))], lambda e: ([x(e) for x in r] for r in rows), None
        self.need('SELECT')
        distinct = self.take('DISTINCT', 'ALL') == 'DISTINCT'
        begin = self.i
        # What is after FROM says what the columns before it are.
        depth = 0
        while self.i < len(self.t) and not (depth == 0 and self.peek('FROM', ';', 'UNION', 'EXCEPT', 'INTERSECT', 'WHERE', 'ORDER', 'LIMIT', 'GROUP')) and depth >= 0:
            depth += 1 if self.peek('(') else -1 if self.peek(')') else 0
            self.i += 1
        if depth < 0:
            self.i -= 1
        s, joins, used = _Scope(up), [], self.used
        s.aggregates = []
        if self.take('FROM'):
            joins = self.sources(s, up)
        after, self.i = self.i, begin
        self.used, later = used, self.used
        items = []
        self.list(lambda: self.item(s, items))
        if self.i != after and not self.peek('FROM'):
            raise self.bad()
        self.i, self.used = after, max(self.used, later)
        for c, x in items:
            if c.said:
                s.aliases[c.name.lower()] = x
        cols, fs = [c for c, _ in items], [x.f for _, x in items]
        where = group = having = None
        n = len(s.aggregates)
        if self.take('WHERE'):
            where = self.expr(s).f
            if len(s.aggregates) > n:
                raise _fail(f'misuse of aggregate: {s.aggregates[-1]}()')
        if self.run('GROUP', 'BY'):
            def term():
                x = self.expr(s)
                v = x.f(None) if x.const else None
                return fs[v - 1] if isinstance(v, int) and 1 <= v <= len(fs) else x.f
            group = self.list(term)
        if self.take('HAVING'):
            having = self.expr(s).f
        begin = self.i  # ORDER BY may hold an aggregate too
        words = {t[1].lower() for t in self.t[begin:]} if self.peek('ORDER') else set()
        whole = bool(s.aggregates) or group is not None or having is not None or self.peek('ORDER') and bool(words & {'count', 'sum', 'avg', 'total'}) and len(s.sources) > 0 and group is not None

        def rows(e):
            for r in _joined(joins, 0, _Env([None] * len(joins), e)) if joins else [_Env([], e)]:
                if where is None or _true(where(r)):
                    yield r

        def run(e):
            envs = rows(e)
            if whole:
                groups = {}
                for r in envs:
                    r = _Env(list(r.r), e)
                    groups.setdefault(tuple(_key(g(r)) for g in group) if group else (), []).append(r)
                if not groups and not group:
                    groups[()] = []
                if group:
                    groups = dict(sorted(groups.items()))
                width = [len(c) for _, c in s.sources]
                best = s.best if len(s.aggregates) == 1 else None
                envs = []
                for l in groups.values():
                    if best and len(l) > 1:  # the other columns are those of the row with it
                        v = _key(_aggregates[best[0]]([best[1](x) for x in l]))
                        l = sorted(l, key=lambda x: _key(best[1](x)) != v)
                    x = _Env(l[0].r if l else [[None] * w for w in width], e, l)
                    envs.append(x)
                envs = [x for x in envs if having is None or _true(having(x))]
            seen = set()
            for r in envs:
                out = [f(r) for f in fs]
                if distinct:
                    k = tuple(map(_key, out))
                    if k in seen:
                        continue
                    seen.add(k)
                out.append(r if whole else _Env(list(r.r), e))
                yield out
        return cols, run, s

    def item(self, s, items):
        t = self.t[self.i:self.i + 3]
        star = t and t[0][2] == '*'
        of = len(t) == 3 and t[1][2] == '.' and t[2][2] == '*'
        if star or of:
            self.i += 3 if of else 1
            if star and not s.sources:
                raise _fail('no tables specified')
            hit = False
            for i, (n, cols) in enumerate(s.sources):
                if star or n.lower() == t[0][1].lower():
                    hit = True
                    for j, c in enumerate(cols):
                        if c and not (star and (i, j) in s.hidden):
                            items.append((c, _X(lambda e, i=i, j=j: e.r[i][j], c.aff, c.name, decl=c.type)))
            if not hit:
                raise _fail(f'no such table: {t[0][1]}')
            return
        begin = self.t[self.i][3] if self.i < len(self.t) else 0
        x = self.expr(s)
        text = self.sql[begin:self.t[self.i - 1][4]]
        name = self.ident() if self.take('AS') else self.ident(False)
        c = _named(x, name or x.name or text)
        c.said = name
        items.append((c, x))

    def sources(self, s, up):
        joins = []
        kind, natural = '', False
        while True:
            if self.take('('):
                if self.peek('SELECT', 'WITH', 'VALUES'):
                    cols, rows, _ = self.query(up)
                    name = None
                    self.need(')')
                else:
                    joins += self.sources(s, up)
                    self.need(')')
                    cols = None
            else:
                name = self.named()
                cols, rows = self.source_table(name, s)
            if cols is not None:
                name = (self.ident() if self.take('AS') else self.ident(False)) or name or ''
                if self.run('INDEXED', 'BY'):
                    self.ident()
                self.run('NOT', 'INDEXED')
                s.sources.append((name, cols))
                on, i = [], len(s.sources) - 1
                both = [c.name for c in cols if c and any(d and d.name.lower() == c.name.lower() for _, l in s.sources[:-1] for d in l)] if natural else []
                if self.take('ON'):
                    on.append(self.expr(s).f)
                elif self.run('USING', '('):
                    both = self.list(self.ident)
                    self.need(')')
                for b in both:
                    j = next((j for j, c in enumerate(cols) if c and c.name.lower() == b.lower()), None)
                    k = next(((k, m) for k, (_, l) in enumerate(s.sources[:-1]) for m, d in enumerate(l) if d and d.name.lower() == b.lower()), None)
                    if j is None or k is None:
                        raise _fail(f'cannot join using column {b} - column not present in both tables')
                    s.hidden.add((i, j))
                    on.append(lambda e, i=i, j=j, k=k: int((v := e.r[i][j]) is not None and _key(v) == _key(e.r[k[0]][k[1]])))
                joins.append((rows, on, kind, len(cols)))
            natural = bool(self.take('NATURAL'))
            if self.take(','):
                kind = ''
                continue
            kind = self.take('LEFT', 'INNER', 'CROSS', 'RIGHT', 'FULL') or ''
            if kind in ('RIGHT', 'FULL'):
                _unknown('sqlite3: a RIGHT or FULL join')
                raise _fail('RIGHT and FULL OUTER JOINs are not currently supported')
            self.take('OUTER')
            if not self.take('JOIN'):
                if kind or natural:
                    raise self.bad()
                return joins

    def source_table(self, name, s):
        low = name.lower()
        if low in self.withs:
            cols, run = self.withs[low]
            return cols, run
        if low in ('json_each', 'pragma_table_info') and self.take('('):
            args = self.list(lambda: self.expr(s).f)  # which may name the tables before it
            self.need(')')
            if low == 'json_each':
                def rows(e):
                    v = args[0](e)
                    if v is not None and len(args) > 1:
                        v = _extract(v, args[1](e))
                    if v is None:
                        return
                    v = _json.loads(v) if isinstance(v, str) else v
                    for i, (k, v) in enumerate(v.items() if isinstance(v, dict) else enumerate(v if isinstance(v, list) else [v])):
                        yield [k, _plain(v), _scalars['json_type'](_dumps(v)), None if isinstance(v, (list, dict)) else _plain(v), i + 1, None, f'$[{k}]' if isinstance(k, int) else f'$.{k}', '$']
                cols = 'key value type atom id parent fullkey path'
            else:
                def rows(e):
                    return self.con._info(args[0](e))
                cols = 'cid name type notnull dflt_value pk'
            rows.near = True
            return [_Col(n) for n in cols.split()], rows
        t = self.con._store.table(name)
        if t:
            self.con._reads(t.name)
            return t.cols + ([None] if t.rowid else []), lambda e: t.scan()
        for kind, n, _, _, sql in self.con._store.others:
            if kind == 'view' and n.lower() == low:
                p = _Parser(self.con, sql, ())
                p.views = self.views + 1
                if p.views > 20:
                    raise _fail(f'view {n} is circularly defined')
                while not p.take('AS'):
                    p.i += 1
                cols, run, _ = p.query()
                return cols, run
            m = kind == 'table' and n.lower() == low and _re.search(r'(?is)USING\s+fts5\s*\((.*)\)', sql)
            held = m and self.con._store.table(n + '_content')  # the texts of an index of words are in a table of their own
            if held:
                names = [x.strip().split()[0].strip('"`[]\'') for x in m[1].split(',') if x.strip() and '=' not in x]
                return [_Col(x) for x in names] + [None], lambda e: [[*(r[1:-1] + [None] * len(names))[:len(names)], r[-1]] for r in held.scan()]
        raise _fail(f'no such table: {name}')

    # What tables are.

    def definition(self):
        self.need('CREATE')
        self.take('TEMP', 'TEMPORARY')
        self.need('TABLE')
        self.run('IF', 'NOT', 'EXISTS')
        name = self.named()
        self.need('(')
        cols, uniques, keys, auto, checks = [], [], [], False, []

        def names():
            self.need('(')
            l = self.list(lambda: (self.ident(), self.take('COLLATE') and self.ident(), self.take('ASC', 'DESC'))[0])
            self.need(')')
            return l

        def check():
            self.need('(')
            begin = self.t[self.i][3] if self.i < len(self.t) else 0
            self.skip()
            checks.append(self.sql[begin:self.t[self.i][3] if self.i < len(self.t) else None].strip())
            self.need(')')

        def part():
            nonlocal auto, keys
            if self.peek('CONSTRAINT', 'PRIMARY', 'UNIQUE', 'CHECK', 'FOREIGN'):
                if self.take('CONSTRAINT'):
                    self.ident()
                if self.run('PRIMARY', 'KEY'):
                    keys = names()
                elif self.take('UNIQUE'):
                    uniques.append(names())
                elif self.take('CHECK'):
                    check()
                return self.skip()
            c = _Col(self.ident())
            t = self.type()
            c.type, c.aff = t, _affinity(t)
            cols.append(c)
            while self.i < len(self.t) and not self.peek(',', ')'):
                if self.run('PRIMARY', 'KEY'):
                    down = self.take('ASC', 'DESC') == 'DESC'
                    keys = [c.name]
                    if self.take('AUTOINCREMENT'):
                        auto = True
                    c.alias = t.upper() == 'INTEGER' and not down
                elif self.run('NOT', 'NULL'):
                    c.notnull = True
                elif self.take('UNIQUE'):
                    uniques.append([c.name])
                elif self.take('CHECK'):
                    check()
                elif self.take('COLLATE'):
                    c.nocase = self.ident().upper() == 'NOCASE'
                elif self.take('DEFAULT'):
                    begin = self.t[self.i][3] if self.i < len(self.t) else 0
                    x = self.unary(None) if not self.peek('CURRENT_TIMESTAMP', 'CURRENT_DATE', 'CURRENT_TIME') else self.primary(None)
                    c.said = self.sql[begin:self.t[self.i - 1][4]]
                    c.default = x.f(None) if x.const else None
                    if not x.const:
                        c.make = x.f
                elif self.peek('('):
                    self.skip()
                else:
                    self.i += 1
        self.list(part)
        self.need(')')
        rowid = not self.run('WITHOUT', 'ROWID')
        self.take(',')
        self.take('STRICT')
        by = {c.name.lower(): i for i, c in enumerate(cols)}
        keys = [by[k.lower()] for k in keys if k.lower() in by]
        for n, k in enumerate(keys):
            cols[k].pk = n + 1
        if len(keys) == 1 and cols[keys[0]].type.upper() == 'INTEGER' and not any(c.alias for c in cols):
            cols[keys[0]].alias = True
        alias = next((i for i, c in enumerate(cols) if c.alias), None)
        l = [[by[x.lower()] for x in u if x.lower() in by] for u in uniques]
        if keys and (alias is None or not rowid):
            l.insert(0, keys)
        t = _Table(name, self.sql.strip().rstrip(';'), cols, l, rowid, auto, keys)
        t.checks = checks
        return t

    def skip(self):  # to the end of what stands in brackets here
        depth = 0
        while self.i < len(self.t) and not (depth == 0 and self.peek(',', ')')):
            depth += 1 if self.peek('(') else -1 if self.peek(')') else 0
            self.i += 1


_levels = [('OR',), ('AND',), ('=', '==', '<>', '!=', 'IS', 'IN', 'LIKE', 'GLOB', 'MATCH', 'REGEXP', 'BETWEEN', 'ISNULL', 'NOTNULL', 'NOT'), ('<', '<=', '>', '>='), ('&', '|', '<<', '>>'), ('+', '-'), ('*', '/', '%'), ('||', '->', '->>', 'COLLATE')]
_compares = {'=': lambda a, b: a == b, '==': lambda a, b: a == b, '<>': lambda a, b: a != b, '!=': lambda a, b: a != b, '<': lambda a, b: a < b, '<=': lambda a, b: a <= b, '>': lambda a, b: a > b, '>=': lambda a, b: a >= b}


def _divide(a, b):
    if b == 0:
        return None
    return a / b if isinstance(a, float) or isinstance(b, float) else abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)


_maths = {'+': lambda a, b: a + b, '-': lambda a, b: a - b, '*': lambda a, b: a * b, '/': _divide, '%': lambda a, b: None if int(b) == 0 else int(_math.fmod(int(a), int(b))),
          '&': lambda a, b: int(a) & int(b), '|': lambda a, b: int(a) | int(b), '<<': lambda a, b: int(a) << min(63, int(b)), '>>': lambda a, b: int(a) >> int(b)}


def _cast(v, aff):
    if v is None:
        return None
    if aff == 'TEXT':
        return _text(v)
    if aff == 'BLOB':
        return v if isinstance(v, bytes) else _text(v).encode()
    v = _n(v)
    return int(v) if aff == 'INTEGER' else float(v) if aff == 'REAL' else _kept(v, 'NUMERIC')


def _named(x, name):
    c = _Col(name)
    c.aff, c.type, c.nocase = getattr(x, 'aff', None), getattr(x, 'decl', None) or getattr(x, 'type', '') or '', x.nocase
    return c


def _joined(joins, i, env):
    if i == len(joins):
        yield env
        return
    rows, on, kind, width = joins[i]
    hit = False
    for r in rows(env if getattr(rows, 'near', False) else env.up):
        env.r[i] = r
        if all(_true(f(env)) for f in on):
            hit = True
            yield from _joined(joins, i + 1, env)
    if kind == 'LEFT' and not hit:
        env.r[i] = [None] * width
        yield from _joined(joins, i + 1, env)


# What Python sees.

@_of
class Row:
    def __new__(cls, cursor, data, /):
        r = object.__new__(cls)
        r._k, r._v = tuple(d[0] for d in cursor.description or ()), data
        return r

    def keys(self):
        return list(self._k)

    def __getitem__(self, i):
        if isinstance(i, str):
            for k, v in zip(self._k, self._v):
                if k.lower() == i.lower():
                    return v
            raise IndexError('No item with that key')
        return self._v[i]

    def __len__(self):
        return len(self._v)

    def __iter__(self):
        return iter(self._v)

    def __eq__(self, o):
        return isinstance(o, Row) and (self._k, self._v) == (o._k, o._v)

    def __hash__(self):
        return hash(self._k) ^ hash(self._v)

    def __repr__(self):
        return f'<sqlite3.Row object at {id(self):#x}>'


@_of
class Blob:
    pass


@_of
class Cursor:
    def __init__(self, connection, /):
        self.connection, self.description, self.rowcount, self.lastrowid, self.arraysize = connection, None, -1, None, 1
        self.row_factory, self._rows, self._closed = connection.row_factory, None, False

    def _open(self):
        if self._closed:
            raise ProgrammingError('Cannot operate on a closed cursor.')
        self.connection._open()

    def execute(self, sql, parameters=(), /):
        self._open()
        if not isinstance(sql, str):
            raise TypeError(f'execute() argument 1 must be str, not {type(sql).__name__}')
        self.rowcount, self.description, self._rows = -1, None, None
        self.connection._run(self, sql, parameters)
        return self

    def executemany(self, sql, seq_of_parameters, /):
        self._open()
        n = 0
        if _re.match(r'(?is)\s*(select|pragma|values)\b', sql):
            raise ProgrammingError('executemany() can only execute DML statements.')
        for p in seq_of_parameters:
            self.connection._run(self, sql, p)
            n += max(self.rowcount, 0)
        self.rowcount, self.description, self._rows = n, None, None
        return self

    def executescript(self, sql_script, /):
        self._open()
        con = self.connection
        if con.in_transaction:
            con.commit()
        for s in _split(sql_script):
            con._run(Cursor(con), s, (), True)
        return self

    def __iter__(self):
        return self

    def __next__(self):
        self._open()
        if self._rows is None:
            raise StopIteration
        try:
            r = next(self._rows)
        except StopIteration:
            self._rows = None
            raise
        return r

    def fetchone(self):
        return next(self, None)

    def fetchmany(self, size=None):
        out = []
        for _ in range(self.arraysize if size is None else size):
            r = next(self, self)
            if r is self:
                break
            out.append(r)
        return out

    def fetchall(self):
        return list(self)

    def close(self):
        self._closed, self._rows = True, None

    def setinputsizes(self, sizes, /):
        pass

    def setoutputsize(self, size, column=None, /):
        pass


def _split(sql):
    begin, depth, l = 0, 0, _lex(sql)
    first = True
    for i, t in enumerate(l):
        if t[2] in ('BEGIN', 'CASE') and not (t[2] == 'BEGIN' and first):
            depth += 1
        elif t[2] == 'END' and depth:
            depth -= 1
        first = False
        if t[2] == ';' and depth == 0:
            if sql[begin:t[3]].strip():
                yield sql[begin:t[3]]
            begin, first = t[4], True
    if any(t[3] >= begin for t in l):
        yield sql[begin:]


@_of
class Connection:
    Warning, Error, InterfaceError, DatabaseError, InternalError, OperationalError, ProgrammingError, IntegrityError, DataError, NotSupportedError = (
        Warning, Error, InterfaceError, DatabaseError, InternalError, OperationalError, ProgrammingError, IntegrityError, DataError, NotSupportedError)

    def __init__(self, database, timeout=5.0, detect_types=0, isolation_level='', check_same_thread=True, cached_statements=128, uri=False, *, autocommit=LEGACY_TRANSACTION_CONTROL):
        self._closed, self._detect, self.isolation_level, self.autocommit = False, detect_types, isolation_level, autocommit
        self.row_factory, self.text_factory, self.total_changes = None, str, 0
        self._functions, self._aggregates, self._collations, self._last, self._changed = {}, {}, {}, 0, 0
        self._store, self._saved, self._ro, self._points, self._authorizer = _Store(), None, False, [], None
        path = _os.fsdecode(database)
        mode = 'rwc'
        if uri and path[:5] == 'file:':
            from urllib.parse import parse_qs, unquote
            path, _, q = path[5:].partition('?')
            q, path = parse_qs(q), unquote(path[path.find('/', 2):] if path[:2] == '//' else path)
            mode = q.get('mode', ['rwc'])[0]
            self._ro = mode == 'ro' or 'immutable' in q
        if path in (':memory:', '') or mode == 'memory':
            return
        path = _os.path.join(_os.getcwd(), path)
        try:
            if not _os.path.exists(path) and mode == 'rwc':
                open(path, 'xb').close()
            open(path, 'rb').close()
        except OSError:
            raise _fail('unable to open database file', 14, 'SQLITE_CANTOPEN') from None
        self._store.path = path

    def _open(self):
        if self._closed:
            raise ProgrammingError('Cannot operate on a closed database.')

    def _reads(self, name):
        if self._authorizer and self._authorizer(20, name, '', 'main', None) == SQLITE_DENY:
            raise _fail(f'access to {name} is prohibited', 23, 'SQLITE_AUTH', DatabaseError)

    @property
    def in_transaction(self):
        return self._saved is not None

    def cursor(self, factory=Cursor):
        self._open()
        return factory(self)

    def execute(self, *a):
        return self.cursor().execute(*a)

    def executemany(self, *a):
        return self.cursor().executemany(*a)

    def executescript(self, *a):
        return self.cursor().executescript(*a)

    def commit(self):
        self._open()
        if self._saved is not None:
            if self._store.dirty and self._store.path:
                self._store.write()
            self._store.dirty, self._saved, self._points = False, None, []

    def rollback(self):
        self._open()
        if self._saved is not None:
            self._store.tables, self._store.others, self._store.version = self._saved
            self._store.dirty, self._saved, self._points = False, None, []

    def close(self):
        if not self._closed and self._saved is not None:
            self.rollback()
        self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, kind, value, trace):
        if kind is None:
            self.commit()
        else:
            self.rollback()
        return False

    def __call__(self, sql):
        return sql

    def interrupt(self):
        pass

    def create_function(self, name, narg, func, /, *, deterministic=False):
        self._functions[name.lower(), narg] = func

    def create_aggregate(self, name, n_arg, aggregate_class, /):
        self._aggregates[name.lower(), n_arg] = aggregate_class

    def create_collation(self, name, callback, /):
        self._collations[name.upper()] = callback

    def set_authorizer(self, authorizer_callback):
        self._authorizer = authorizer_callback

    def set_trace_callback(self, trace_callback):
        self._trace = trace_callback

    def set_progress_handler(self, progress_handler, n):
        pass

    def enable_load_extension(self, enable, /):
        pass

    def load_extension(self, name, /, *, entrypoint=None):
        raise _fail(f'{name}.so: cannot open shared object file: No such file or directory')

    def getlimit(self, category, /):
        return {0: 1000000000, 1: 1000000000, 2: 2000, 9: 250000}.get(category, 1000)

    def iterdump(self):
        from sqlite3.dump import _iterdump
        return _iterdump(self)

    def backup(self, target, *, pages=-1, progress=None, name='main', sleep=0.25):
        self._fresh()
        target._store.tables, target._store.others, target._store.version = self._store.save()
        if target._store.path:
            target._store.write()
        if progress:
            progress(101, 0, 1)

    def serialize(self, *, name='main'):
        self._fresh()
        s, was = self._store, self._store.path
        s.path = '/tmp/etilqs_' + _os.urandom(8).hex()
        try:
            s.write()
            with open(s.path, 'rb') as f:
                return f.read()
        finally:
            _os.unlink(s.path)
            s.path = was

    def _fresh(self):
        s = self._store
        if s.path and self._saved is None and s.stamp != (s.seen() or 0):
            s.read()

    def _info(self, name):
        t = self._store.table(_text(name))
        return [[i, c.name, c.type.upper() if c.type.upper() in ('ANY', 'BLOB', 'INT', 'INTEGER', 'REAL', 'TEXT') else c.type, int(c.notnull), c.said, c.pk] for i, c in enumerate(t.cols)] if t else []

    # Statements.

    def _run(self, cur, sql, params, script=False):
        l = list(_split(sql))
        if len(l) > 1:
            raise ProgrammingError('You can only execute one statement at a time.')
        if not l:
            return
        self._fresh()
        if getattr(self, '_trace', None):
            self._trace(sql)
        p = _Parser(self, l[0].strip(), params)
        if p.t and p.t[-1][2] == ';':
            p.t.pop()
        word = p.t[0][2]
        if word in ('INSERT', 'REPLACE', 'UPDATE', 'DELETE') or word == 'WITH' and any(t[2] in ('INSERT', 'UPDATE', 'DELETE') for t in p.t):
            self._write()
            if self._saved is None and not script and self.isolation_level is not None and self.autocommit in (-1, False):
                self._begin()
            st, alone = self._store, self._saved is None
            if alone:  # what it changes, the tables note themselves
                self._saved = st.tables, st.others, st.version
            try:
                self._change(cur, p)
            except BaseException:
                for t in st.tables.values():
                    t.undo() if t.was else None
                if alone:
                    self.rollback()
                raise
            finally:
                for t in st.tables.values():
                    t.was = []
            if alone:
                self.commit()
            return
        do = getattr(self, '_do_' + (word or '').lower(), None)
        if word in ('SELECT', 'WITH', 'VALUES'):
            cols, run, _ = p.query()
            self._end(p, params)
            cur.description = tuple((c.name.split(' [')[0] if self._detect & PARSE_COLNAMES else c.name, None, None, None, None, None, None) for c in cols)
            cur._rows = self._out(cur, cols, run(None))
            first = next(cur._rows, cur)  # so that a mistake shows at once
            if first is not cur:
                rest = cur._rows
                cur._rows = _with(first, rest)
            else:
                cur._rows = iter(())
        elif do:
            do(cur, p)
        else:
            raise p.bad()

    def _end(self, p, params):
        if p.i < len(p.t):
            raise p.bad()
        if isinstance(params, (list, tuple)) and p.used != len(params) or p.used and not isinstance(params, dict) and len(params) != p.used:
            raise ProgrammingError(f'Incorrect number of bindings supplied. The current statement uses {p.used}, and there are {len(params)} supplied.')

    def _out(self, cur, cols, rows):
        how = []
        for c in cols:
            f = None
            if self._detect & PARSE_COLNAMES and (m := _re.search(r'\[(\S+?)\]', c.name)):
                f = converters.get(m[1].upper())
            if not f and self._detect & PARSE_DECLTYPES and c.type:
                f = converters.get(_re.split(r'[ (]', c.type)[0].upper())
            how.append(f)
        plain = not any(how)
        for r in rows:
            if self.text_factory is not str:
                r = [(v.encode('utf-8', 'surrogateescape') if self.text_factory is bytes else self.text_factory(v.encode('utf-8', 'surrogateescape'))) if isinstance(v, str) else v for v in r]
            if not plain:
                r = [f(v if isinstance(v, bytes) else _text(v).encode()) if f and v is not None else v for f, v in zip(how, r)]
            r = tuple(r)
            make = cur.row_factory
            yield make(cur, r) if make else r

    def _begin(self):
        self._saved = self._store.save()

    def _write(self):
        if self._ro or self._store.path and not _os.access(self._store.path, _os.W_OK):
            raise _fail('attempt to write a readonly database', 8, 'SQLITE_READONLY')

    def _change(self, cur, p):
        if p.take('WITH'):
            p.list(lambda: p.common(None, False))
        word = p.take('INSERT', 'REPLACE', 'UPDATE', 'DELETE')
        do = 'REPLACE' if word == 'REPLACE' else None
        if p.take('OR'):
            do = p.ident().upper()
        p.take('INTO') if word in ('INSERT', 'REPLACE') else p.take('FROM')
        name = p.named()
        t = self._store.table(name)
        if not t:
            raise _fail(f'no such table: {name}')
        if t.name == 'sqlite_master':
            raise _fail('table sqlite_master may not be modified')
        alias = p.ident() if p.take('AS') else None
        s = _Scope()
        s.sources.append((alias or t.name, t.cols + [None]))
        done = (self._insert if word in ('INSERT', 'REPLACE') else self._update if word == 'UPDATE' else self._delete)(p, t, s, do)
        back = None
        if p.take('RETURNING'):
            items = []
            p.list(lambda: p.item(s, items))
            back = items
        self._end(p, p.params)
        t.was.append((None, None, t.last))
        self._changed = 0
        rows = done()
        self._store.dirty = True
        cur.rowcount = self._changed = len(rows)
        self.total_changes += len(rows)
        if word in ('INSERT', 'REPLACE'):
            cur.lastrowid = self._last
        if back:
            cols = [c for c, _ in back]
            cur.description = tuple((c.name,) + (None,) * 6 for c in cols)
            cur._rows = self._out(cur, cols, [[x.f(_Env([r])) for _, x in back] for r in rows])

    def _insert(self, p, t, s, do):
        n = len(t.cols)
        into = list(range(n))
        if p.take('('):
            into = []
            for c in p.list(p.ident):
                i = t.find(c)
                if i is None:
                    raise _fail(f'table {t.name} has no column named {c}')
                into.append(i)
            p.need(')')
        if p.run('DEFAULT', 'VALUES'):
            into, rows = [], lambda e: [[]]
        else:
            cols, rows, _ = p.query()
            if len(cols) != len(into):
                raise _fail(f'{len(cols)} values for {len(into)} columns' if len(into) != n else f'table {t.name} has {n} columns but {len(cols)} values were supplied')
        other = aim = None
        if p.run('ON', 'CONFLICT'):
            if p.take('('):
                aim = {t.find(c) for c in p.list(p.ident)}
                p.need(')')
                if t.alias in aim or n in aim:
                    aim = {n}
                elif not any(set(u) == aim for u in t.uniques):
                    raise _fail('ON CONFLICT clause does not match any PRIMARY KEY or UNIQUE constraint')
            p.need('DO')
            do = 'IGNORE'
            if p.take('UPDATE'):
                p.need('SET')
                s.sources.append(('excluded', t.cols + [None]))
                other = p.list(lambda: self._set(p, t, s))
                where = p.expr(s).f if p.take('WHERE') else None
                s.sources = s.sources[:1]

        def run():
            out = []
            for given in list(rows(None)):
                row = [c.make(None) if hasattr(c, 'make') else c.default for c in t.cols] + [None]
                for i, v in zip(into, given):
                    row[i] = v
                if t.alias is not None and row[-1] is None:
                    row[-1] = row[t.alias]
                if row[-1] is None:
                    row[-1] = (max(t.last, t.high()) if t.auto else t.high()) + 1
                    if t.auto:
                        t.last = row[-1]
                elif not isinstance(_kept(row[-1], 'INTEGER'), int):
                    raise _fail('datatype mismatch', 20, 'SQLITE_MISMATCH', IntegrityError)
                row[-1] = _kept(row[-1], 'INTEGER')
                clash = self._check(t, row, None, do, aim)
                if clash and other:
                    old = t.rows[next(iter(clash))]
                    e = _Env([old, row])
                    if where is None or _true(where(e)):
                        self._put(t, old, [(i, f(e)) for i, f in other], None)
                        out.append(old)
                    continue
                if clash and do == 'IGNORE':
                    continue
                for id in clash:
                    t.drop(id)
                t.put(row)
                t.last, self._last = max(t.last, row[-1]), row[-1]
                out.append(row)
            return out
        return run

    def _set(self, p, t, s):
        name = p.ident()
        i = t.find(name)
        if i is None:
            raise _fail(f'no such column: {name}')
        p.need('=')
        return i, p.expr(s).f

    def _check(self, t, row, own, do, aim=None):
        """Puts row in the form it is kept in, and returns the rows that it cannot be beside."""
        for i, c in enumerate(t.cols):
            row[i] = _kept(row[i], c.aff)
            if i == t.alias:
                row[i] = row[-1]
            if row[i] is None and (c.notnull or c.pk and not t.rowid):
                if do == 'IGNORE':
                    return {None: 1}
                raise _fail(f'NOT NULL constraint failed: {t.name}.{c.name}', 1299, 'SQLITE_CONSTRAINT_NOTNULL', IntegrityError)
        for text in t.checks:
            v = _true(_Parser(self, text).expr(self._over(t)).f(_Env([row])))
            if v is False:
                if do == 'IGNORE':
                    return {None: 1}
                raise _fail(f'CHECK constraint failed: {text}', 275, 'SQLITE_CONSTRAINT_CHECK', IntegrityError)
        clash = {}
        if row[-1] in t.rows and row[-1] != own:
            clash[row[-1]] = f'{t.name}.{t.cols[t.alias].name}' if t.alias is not None else f'{t.name}.rowid'
            if aim == {len(t.cols)}:
                return clash
            if aim:
                do = None
        for u in t.uniques:
            k = [t.fold(i, row[i]) for i in u]
            if None in k:
                continue
            id = t.twin(u, k)
            if id is not None and id != own:
                clash.setdefault(id, ', '.join(f'{t.name}.{t.cols[i].name}' for i in u))
                if aim and aim != set(u):  # what comes after ON CONFLICT is only for one of them
                    clash, do = {id: ', '.join(f'{t.name}.{t.cols[i].name}' for i in u)}, None
                    break
        if clash and do not in ('REPLACE', 'IGNORE'):
            what = next(iter(clash.values()))
            main = what == ', '.join(f'{t.name}.{t.cols[i].name}' for i in t.key) or t.alias is not None and what == f'{t.name}.{t.cols[t.alias].name}'
            raise _fail('UNIQUE constraint failed: ' + what, 1555 if main else 2067, 'SQLITE_CONSTRAINT_PRIMARYKEY' if main else 'SQLITE_CONSTRAINT_UNIQUE', IntegrityError)
        return clash

    def _put(self, t, row, values, do):
        new, own = list(row), row[-1]
        for i, v in values:
            new[i] = v
            if i == t.alias:
                new[-1] = v
        clash = self._check(t, new, own, do)
        if clash and do == 'IGNORE':
            return False
        for id in clash:
            t.drop(id)
        t.change(row, new)
        return True

    def _update(self, p, t, s, do):
        p.need('SET')
        sets = p.list(lambda: self._set(p, t, s))
        where = p.expr(s).f if p.take('WHERE') else None

        def run():
            hit = [r for r in t.scan() if where is None or _true(where(_Env([r])))]
            return [r for r in hit if t.rows.get(r[-1]) is r and self._put(t, r, [(i, f(_Env([r]))) for i, f in sets], do)]
        return run

    def _delete(self, p, t, s, do):
        where = p.expr(s).f if p.take('WHERE') else None

        def run():
            hit = [r for r in t.scan() if where is None or _true(where(_Env([r])))]
            for r in hit:
                t.drop(r[-1])
            return hit
        return run

    def _schema(self):
        self._write()
        self._store.dirty = True
        if self._saved is None:
            self._begin()
            return self.commit
        return lambda: None

    def _do_create(self, cur, p):
        st, begin = self._store, p.i
        p.i += 1
        p.take('TEMP', 'TEMPORARY')
        unique = p.take('UNIQUE')
        kind = p.take('TABLE', 'INDEX', 'VIEW') or (p.ident(False) or '').upper()
        if kind not in ('TABLE', 'INDEX', 'VIEW', 'TRIGGER'):
            raise p.bad() if kind != 'VIRTUAL' else _fail('no such module: ' + p.t[-1][1])
        if kind == 'TRIGGER':
            _unknown('sqlite3: a trigger')  # it is kept, and does nothing
        quiet = p.run('IF', 'NOT', 'EXISTS')
        name = p.named()
        if name.lower() in st.tables or any(x[1].lower() == name.lower() for x in st.others):
            if quiet:
                return
            raise _fail(f'{"index" if kind == "INDEX" else "table" if name.lower() in st.tables else "view"} {name} already exists')
        if name.lower()[:7] == 'sqlite_':
            raise _fail(f'object name reserved for internal use: {name}')
        sql = _re.sub(r'(?is)^(CREATE)\s+(?:TEMP(?:ORARY)?\s+)?((?:UNIQUE\s+)?\w+)\s+(?:IF\s+NOT\s+EXISTS\s+)?', lambda m: f'CREATE {m[2].upper()} ', p.sql.strip().rstrip(';'))
        if kind == 'TABLE':
            if p.take('AS'):
                cols, run, _ = p.query()
                rows = list(run(None))
                t = _Table(name, f'CREATE TABLE {name}(' + ','.join('\n  ' + c.name + (' ' + {'INTEGER': 'INT', 'NUMERIC': 'NUM'}.get(c.aff, c.aff) if c.aff and c.aff != 'BLOB' else '') for c in cols) + '\n)', [_named(c, c.name) for c in cols])
                t.rows = {i + 1: [*r, i + 1] for i, r in enumerate(rows)}
            else:
                p.i = begin
                t = p.definition()
                t.sql = sql
                if p.i < len(p.t):
                    raise p.bad()
            t.name = name
            end = self._schema()
            st.tables[name.lower()] = t
            if t.auto and 'sqlite_sequence' not in st.tables:
                st.tables['sqlite_sequence'] = _Table('sqlite_sequence', 'CREATE TABLE sqlite_sequence(name,seq)', [_Col('name'), _Col('seq')])
            for i in range(len(t.uniques)):
                if t.rowid or i:
                    st.others.append(['index', f'sqlite_autoindex_{name}_{i + 1}', name, 0, None])
            return end()
        of = name
        if kind == 'INDEX':
            p.need('ON')
            of = p.ident()
            t = st.tables.get(of.lower())
            if not t:
                raise _fail(f'no such table: main.{of}')
            p.need('(')
            l = p.list(lambda: (t.find(p.t[p.i][1]), p.expr(self._over(t)), p.take('ASC', 'DESC'))[0])
            p.need(')')
            of = t.name
            if unique and None not in l:
                keys = [k for k in (tuple(t.fold(i, r[i]) for i in l) for r in t.rows.values()) if None not in k]
                if len(set(keys)) < len(keys):
                    raise _fail('UNIQUE constraint failed: ' + ', '.join(f'{t.name}.{t.cols[i].name}' for i in l), 2067, 'SQLITE_CONSTRAINT_UNIQUE', IntegrityError)
        end = self._schema()
        if kind == 'INDEX' and unique and None not in l:
            st.tables[of.lower()].uniques.append(l)
        st.others.append([kind.lower(), name, of, 0, sql])
        end()

    def _over(self, t):
        s = _Scope()
        s.sources.append((t.name, t.cols + [None]))
        return s

    def _do_drop(self, cur, p):
        p.i += 1
        kind = p.take('TABLE', 'INDEX') or p.ident().upper()
        quiet, st = p.run('IF', 'EXISTS'), self._store
        name = p.named()
        low = name.lower()
        there = low in st.tables if kind == 'TABLE' else any(x[0] == kind.lower() and x[1].lower() == low for x in st.others)
        if not there:
            if quiet:
                return
            raise _fail(f'no such {kind.lower()}: {name}')
        end = self._schema()
        if kind == 'TABLE':
            del st.tables[low]
        st.others = [x for x in st.others if not (x[1].lower() == low or kind == 'TABLE' and (x[2] or '').lower() == low)]
        end()

    def _do_alter(self, cur, p):
        p.i += 1
        p.need('TABLE')
        name = p.named()
        t = self._store.tables.get(name.lower())
        if not t:
            raise _fail(f'no such table: {name}')
        end = self._schema()
        t = self._store.tables[name.lower()]
        head = t.sql.index('(') if '(' in t.sql else len(t.sql)
        word = p.take('ADD', 'DROP') or p.ident().upper()
        p.run('COLUMN')
        if word == 'RENAME' and p.take('TO'):
            new = p.ident()
            del self._store.tables[name.lower()]
            t.name, t.sql = new, f'CREATE TABLE "{new}" ' + t.sql[head:]
            self._store.tables[new.lower()] = t
            for x in self._store.others:
                if (x[2] or '').lower() == name.lower():
                    x[2] = new
                    x[4] = x[4] and _re.sub(rf'(?i)(\sON\s+)["`\[]?{_re.escape(name)}["`\]]?', lambda m: f'{m[1]}"{new}"', x[4], count=1)
                    x[1] = x[1] if x[4] else x[1].replace(name, new)
        elif word == 'ADD':
            text = p.sql[p.t[p.i][3]:]
            c = _Parser(self, f'CREATE TABLE x ({text})').definition().cols[0]
            if t.find(c.name) is not None:
                raise _fail(f'duplicate column name: {c.name}')
            t.cols.append(c)
            for r in t.rows.values():
                r.insert(-1, c.default)
            t.sql = t.sql[:t.sql.rindex(')')] + ', ' + text + ')'
        else:
            i = t.find(p.ident())
            if i is None or i >= len(t.cols):
                raise _fail('no such column: "' + p.t[p.i - 1][1] + '"')
            old = t.cols[i].name
            if word == 'RENAME':
                p.need('TO')
                t.cols[i].name = new = p.ident()
                t.sql = t.sql[:head] + _re.sub(rf'(?i)(?<!\w)["`\[]?{_re.escape(old)}["`\]]?(?!\w)', new, t.sql[head:], count=1)
            else:
                t.cols.pop(i)
                for r in t.rows.values():
                    r.pop(i)
                t.alias = next((i for i, c in enumerate(t.cols) if c.alias), None)
                t.uniques, t.index = [[j - (j > i) for j in u] for u in t.uniques if i not in u], {}
                t.sql = f'CREATE TABLE {t.name} (' + ', '.join(f'{c.name} {c.type}'.strip() + (' PRIMARY KEY' if c.alias else '') for c in t.cols) + ')'
        end()

    def _do_begin(self, cur, p):
        if self._saved is not None:
            raise _fail('cannot start a transaction within a transaction')
        self._begin()

    def _do_commit(self, cur, p):
        if self._saved is None:
            raise _fail('cannot commit - no transaction is active')
        self.commit()

    _do_end = _do_commit

    def _do_rollback(self, cur, p):
        p.i += 1
        p.take('TRANSACTION')
        if p.take('TO'):
            p.run('SAVEPOINT')
            name = p.ident()
            self._points = self._points[:self._point(name) + 1]
            self._store.tables, self._store.others, self._store.version = self._points[-1][1]
            self._points[-1][1] = self._store.save()
            return
        if self._saved is None:
            raise _fail('cannot rollback - no transaction is active')
        self.rollback()

    def _do_savepoint(self, cur, p):
        p.i += 1
        if first := self._saved is None:
            self._begin()
        self._points.append([p.ident(), self._store.save(), first])

    def _point(self, name):
        for i in range(len(self._points) - 1, -1, -1):
            if self._points[i][0].lower() == name.lower():
                return i
        raise _fail(f'no such savepoint: {name}')

    def _do_release(self, cur, p):
        p.i += 1
        p.take('SAVEPOINT')
        i = self._point(p.ident())
        first, self._points = self._points[i][2], self._points[:i]
        if first:  # which began the transaction, too
            self.commit()

    def _do_vacuum(self, cur, p):
        if self._saved is not None:
            raise _fail('cannot VACUUM from within a transaction')

    def _do_analyze(self, cur, p):
        pass

    _do_reindex = _do_detach = _do_analyze

    def _do_attach(self, cur, p):
        raise _fail('unable to open database: ' + p.t[-1][1])

    def _do_explain(self, cur, p):
        cur.description = tuple((n,) + (None,) * 6 for n in ('id', 'parent', 'notused', 'detail'))
        names = [t[1] for t in p.t if t[0] in ('word', 'id') and self._store.table(t[1])]
        cur._rows = iter([(2 + 4 * i, 0, 0, f'SCAN {n}') for i, n in enumerate(names)])

    def _origin(self, x):  # of an index that no statement made
        t = self._store.tables[x[2].lower()]
        return 'pk' if t.key and t.uniques[int(x[1].rsplit('_', 1)[1]) - 1] == t.key else 'u'

    def _do_pragma(self, cur, p):
        p.i += 1
        name = p.ident()
        name, st = (p.ident() if p.take('.') else name).lower(), self._store
        arg = None
        if p.take('=', '('):
            p.take('-')
            arg = p.t[p.i][1].strip("'\"") if p.i < len(p.t) else None
        cols = None
        if name in ('table_info', 'table_xinfo'):
            cols, rows = ['cid', 'name', 'type', 'notnull', 'dflt_value', 'pk'] + (['hidden'] if name[6] == 'x' else []), [r + [0] * (name[6] == 'x') for r in self._info(arg)]
        elif name == 'table_list':
            cols, rows = ['schema', 'name', 'type', 'ncol', 'wr', 'strict'], [['main', t.name, 'table', len(t.cols), int(not t.rowid), 0] for t in st.tables.values()] + [['main', 'sqlite_schema', 'table', 5, 0, 0], ['temp', 'sqlite_temp_schema', 'table', 5, 0, 0]]
        elif name == 'database_list':
            cols, rows = ['seq', 'name', 'file'], [[0, 'main', st.path or '']]
        elif name == 'index_list':
            l = [x for x in st.others if x[0] == 'index' and x[2].lower() == (arg or '').lower()][::-1]
            cols, rows = ['seq', 'name', 'unique', 'origin', 'partial'], [[i, x[1], int(not x[4] or 'UNIQUE' in x[4].upper()), 'c' if x[4] else self._origin(x), 0] for i, x in enumerate(l)]
        elif name == 'index_info':
            t, x = next(((st.tables.get(x[2].lower()), x) for x in st.others if x[0] == 'index' and x[1].lower() == (arg or '').lower()), (None, None))
            m = x and _re.search(r'\((.*)\)', x[4] or '', _re.S)
            at = [] if not t else [t.find(c.split()[0].strip('"`[]')) for c in m[1].split(',')] if m else t.uniques[int(x[1].rsplit('_', 1)[1]) - 1]
            cols, rows = ['seqno', 'cid', 'name'], [[i, -2 if c is None else c, None if c is None else t.cols[c].name] for i, c in enumerate(at)]
        elif name == 'foreign_key_list':
            cols, rows = ['id', 'seq', 'table', 'from', 'to', 'on_update', 'on_delete', 'match'], []
        elif name in ('integrity_check', 'quick_check'):
            cols, rows = [name], [['ok']]
        elif name == 'user_version' and arg is not None:
            end = self._schema()
            st.version = int(arg)
            end()
        elif name == 'journal_mode':
            cols, rows = [name], [[(arg or ('delete' if st.path else 'memory')).lower() if st.path else 'memory']]
        elif arg is None:
            v = {'user_version': st.version, 'page_size': 4096, 'page_count': (_os.path.getsize(st.path) if st.path else 0) // 4096, 'encoding': 'UTF-8', 'foreign_keys': 0, 'schema_version': len(st.tables) + len(st.others),
                 'synchronous': 2, 'cache_size': -2000, 'busy_timeout': 5000, 'auto_vacuum': 0, 'freelist_count': 0, 'application_id': 0, 'temp_store': 0, 'query_only': 0, 'secure_delete': 2}.get(name)
            if v is not None:
                cols, rows = [name], [[v]]
        if cols:
            cur.description = tuple((c,) + (None,) * 6 for c in cols)
            cur._rows = self._out(cur, [_Col(c) for c in cols], rows)


def _with(first, rest):
    yield first
    yield from rest


def connect(database, timeout=5.0, detect_types=0, isolation_level='', check_same_thread=True, factory=Connection, cached_statements=128, uri=False, *, autocommit=LEGACY_TRANSACTION_CONTROL):
    return factory(database, timeout, detect_types, isolation_level, check_same_thread, cached_statements, uri, autocommit=autocommit)
