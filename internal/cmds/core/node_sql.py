import base64, json, re, sqlite3, sys
from _sqlite3 import _split

_open = {}
_words = 'SELECT INSERT UPDATE DELETE REPLACE CREATE DROP ALTER PRAGMA BEGIN COMMIT END ROLLBACK SAVEPOINT RELEASE WITH VALUES ATTACH DETACH VACUUM ANALYZE REINDEX EXPLAIN'.split()


def _in(v):
    if isinstance(v, dict):
        return int(v['i']) if 'i' in v else base64.b64decode(v['b'])
    return v


def _out(v):
    if isinstance(v, int):
        return {'i': str(v)}
    if isinstance(v, bytes):
        return {'b': base64.b64encode(v).decode()}
    return v


def _check(con, sql):
    # What is wrong with a statement is said when it is prepared; most of it here only when it runs.
    word = re.match(r'\s*(\w*)', sql).group(1)
    if word.upper() not in _words:
        raise sqlite3.OperationalError(f'near "{word}": syntax error' if word else 'incomplete input')
    if word.upper() == 'WITH':
        return
    for name in re.findall(r'(?i)\b(?:from|join|into|update)\s+"?(\w+)', sql):
        if not name.lower().startswith(('sqlite_', 'json_', 'pragma_', 'generate_')) and name.lower() not in ('set', 'select', 'values') and not con.execute('select 1 from sqlite_master where lower(name) = ?', (name.lower(),)).fetchone():
            raise sqlite3.OperationalError('no such table: ' + name)


def _do(r):
    path, what, sql = r['path'], r['do'], r.get('sql')
    if what == 'close':
        con = _open.pop(path, None)
        if con:
            con.close()
        return {}
    con = _open.get(path)
    if con is None:
        if path[:4] == 'mem:':
            con = sqlite3.connect(':memory:', autocommit=True)
        elif r.get('ro'):
            con = sqlite3.connect('file:' + path.replace('?', '%3f') + '?mode=ro', uri=True, autocommit=True)
        else:
            con = sqlite3.connect(path, autocommit=True)
        _open[path] = con
    if what == 'open':
        return {}
    if what == 'exec':
        for s in _split(sql):
            con.execute(s)
        return {}
    if what == 'check':
        _check(con, sql)
        return {}
    args = [_in(v) for v in r.get('args') or ()]
    if r.get('named') is not None:
        args = {k: _in(v) for k, v in r['named'].items()}
    before = con.total_changes
    cur = con.execute(sql, args)
    cols = [d[0] for d in cur.description or ()]
    rows = []
    if what == 'get':
        row = cur.fetchone()
        rows = [] if row is None else [row]
    elif what == 'all':
        rows = cur.fetchall()
    return {'cols': cols, 'rows': [[_out(v) for v in row] for row in rows], 'last': cur.lastrowid or con._last, 'changes': con.total_changes - before}


def _answer(text):
    try:
        a = _do(json.loads(text))
    except sqlite3.Error as e:
        a = {'error': str(e), 'code': getattr(e, 'sqlite_errorcode', 1) or 1}
    except (ValueError, TypeError, OverflowError) as e:
        a = {'error': str(e), 'code': 1}
    sys.stdout.write(json.dumps(a))
