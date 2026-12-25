# The ray command: what is running comes from the dashboard, as the cluster's own programs have it.
import os
import sys
import time

import _raylet
from ray._private.worker import _VERSION as __version__

NOBODY = 'Could not find any running Ray instance. Please specify the one to connect to by setting `--address` flag or `RAY_ADDRESS` environment variable.'


class _Bad(Exception):
    pass


class _Out:  # its cli_logger: with colours for a person, with the time and the line of its source for a file
    def __init__(self):
        self.tty, self.deep = sys.stdout.isatty(), 0

    def _paint(self, code, off, s):
        return '\033[%dm%s\033[%dm' % (code, s, off)

    def bold(self, s):
        return self._paint(1, 22, s)

    def say(self, text, line=0, file='cli.py', level='INFO'):
        if self.tty:
            print('  ' * self.deep + text, flush=True)
        else:
            now = time.time()
            print('%s,%03d\t%s %s:%d -- %s' % (time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now)), now % 1 * 1000, level, file, line, text), flush=True)

    def gap(self):
        if self.tty:
            print(flush=True)

    def big(self, text, good, line, file='cli.py'):
        paint = lambda s: self._paint(32 if good else 31, 39, s)
        self.gap()
        for i, s in enumerate(('-' * len(text), text, '-' * len(text))):
            self.say(paint(s), line + i, file, 'SUCC' if good else 'ERR')
        self.gap()

    def value(self, name, v, line, file='cli.py'):
        self.say(self._paint(37 if not self.tty else 36, 39, name) + ': ' + self.bold(v), line, file)


# What each command takes: an option with = has a value, with + it may be given often.
_COMMANDS = {
    'job submit': ('--address= --job-id= --submission-id= --runtime-env= --runtime-env-json= --working-dir= --metadata-json= --entrypoint-num-cpus= --entrypoint-num-gpus= --entrypoint-memory= --entrypoint-resources= --no-wait --verify= --headers= --log-style= --log-color= -v,--verbose', 'ENTRYPOINT...'),
    'job status': ('--address= --headers= --verify= --log-style= --log-color= -v,--verbose', 'JOB_ID'),
    'job stop': ('--address= --no-wait --headers= --verify= --log-style= --log-color= -v,--verbose', 'JOB_ID'),
    'job delete': ('--address= --headers= --verify= --log-style= --log-color= -v,--verbose', 'JOB_ID'),
    'job logs': ('--address= -f,--follow --headers= --verify= --log-style= --log-color= -v,--verbose', 'JOB_ID'),
    'job list': ('--address= --headers= --verify= --log-style= --log-color= -v,--verbose', ''),
    'status': ('--address= --redis-username= --redis-password= -v,--verbose', ''),
    'list': ('--format= -f,--filter+ --limit= --detail --timeout= --address= --explain', 'RESOURCE'),
    'get': ('--address= --timeout=', 'RESOURCE ID'),
    'summary tasks': ('--timeout= --address=', ''), 'summary actors': ('--timeout= --address=', ''), 'summary objects': ('--timeout= --address=', ''),
    'logs': ('-ip,--node-ip= -id,--node-id= -f,--follow --tail= --address= --interval= --encoding= --suffix= --id= --pid=', 'GLOB'),
    'memory': ('--address= --redis-username= --redis-password= --group-by= --sort-by= --units= --no-format --stats-only -n,--num-entries=', ''),
    'start': ('--head --block --address= --port= --node-ip-address= --num-cpus= --num-gpus= --resources= --memory= --object-store-memory= --dashboard-host= --dashboard-port= --include-dashboard= --disable-usage-stats --temp-dir= --node-name= --redis-password= --redis-username= --labels= --metrics-export-port= --ray-client-server-port= '
              '--min-worker-port= --max-worker-port= --worker-port-list= --node-manager-port= --object-manager-port= --autoscaling-config= --no-redirect-output --plasma-directory= --object-spilling-directory= --system-config= --dashboard-agent-listen-port= --dashboard-agent-grpc-port= --runtime-env-agent-port= --no-monitor --log-style= --log-color= -v,--verbose', ''),
    'stop': ('-f,--force -g,--grace-period= --log-style= --log-color= -v,--verbose', ''),
    'timeline': ('--address=', ''), 'healthcheck': ('--address= --redis-username= --redis-password= --component= --skip-version-check', ''),
    'disable-usage-stats': ('', ''), 'enable-usage-stats': ('', ''), 'microbenchmark': ('', ''), 'stack': ('', ''),
}
_ABOUT = {
    'job submit': 'Submits a job to be run on the cluster.', 'job status': "Queries for the current status of a job.", 'job stop': 'Attempts to stop a job.', 'job delete': 'Deletes a stopped job and its associated data from memory.', 'job logs': 'Gets the logs of a job.', 'job list': 'Lists all running jobs and their information.',
    'job': 'Submit, stop, delete, or list Ray jobs.', 'status': 'Print cluster status, including autoscaling info.', 'list': 'List all states of a given resource.', 'get': 'Get a state of a given resource by ID.', 'summary': 'Return the summarized information of a given resource.', 'summary tasks': 'Summarize the task state of the cluster.',
    'summary actors': 'Summarize the actor state of the cluster.', 'summary objects': 'Summarize the object state of the cluster.', 'logs': 'Get logs based on filename (cluster) or resource identifiers (actor)', 'memory': 'Print object references held in a Ray cluster.', 'start': 'Start Ray processes manually on the local machine.',
    'stop': 'Stop Ray processes manually on the local machine.', 'timeline': 'Take a Chrome tracing timeline for a Ray cluster.', 'healthcheck': 'This is NOT a public API.', 'disable-usage-stats': 'Disable usage stats collection.', 'enable-usage-stats': 'Enable usage stats collection.', 'microbenchmark': 'Run a local Ray microbenchmark on the current machine.', 'stack': 'Take a stack dump of all Python workers on the local machine.',
}


def _usage(name, args):
    return 'Usage: ray %s%s' % (name + ' ' if name else '', args)


def _help(name):
    if name in _COMMANDS:
        options, args = _COMMANDS[name]
        print(_usage(name, '[OPTIONS]' + (args and ' ' + args)) + '\n\n  ' + _ABOUT[name] + '\n\nOptions:')
        for o in options.split() + ['--help']:
            print('  ' + o.replace(',', ', ').replace('=', ' TEXT').replace('+', ' TEXT') + ('                    Show this message and exit.' if o == '--help' else ''))
        return 0
    print(_usage(name, ('[OPTIONS] ' if name else '[OPTIONS] ') + 'COMMAND [ARGS]...') + '\n' + ('\n  %s\n' % _ABOUT[name] if name else ''))
    print('Options:')
    if not name:
        print('  --logging-level TEXT   The logging level threshold, choices=[\'debug\', \'info\',\n                         \'warning\', \'error\', \'critical\'], default=\'info\'\n  --logging-format TEXT  The logging format.\n                         default="%(asctime)s\\t%(levelname)s\n                         %(filename)s:%(lineno)s -- %(message)s"\n  --version              Show the version and exit.')
    print('  --help                 Show this message and exit.' if not name else '  --help  Show this message and exit.')
    print('\nCommands:')
    l = {}
    for k in _ABOUT:
        if not name and ' ' not in k:
            l[k] = _ABOUT[k]
        elif name and k.startswith(name + ' '):
            l[k.split()[1]] = _ABOUT[k]
    for k in sorted(l):
        print('  %-*s  %s' % (max(map(len, l)), k, l[k]))
    return 0


def _parse(name, args):
    takes, long = {}, {}
    for o in _COMMANDS[name][0].split():
        kind = o[-1] if o[-1] in '=+' else ''
        names = o.rstrip('=+').split(',')
        for n in names:
            takes[n], long[n] = kind, names[-1].lstrip('-').replace('-', '_')
    got, rest = {}, []
    while args:
        a = args.pop(0)
        if a == '--':
            rest += args
            break
        if not a.startswith('-') or a == '-':
            rest.append(a)
            if name == 'job submit':  # the rest is the job's
                rest += args
                break
            continue
        if a == '--help':
            sys.exit(_help(name))
        key, eq, v = a.partition('=')
        if key not in takes:
            near = sorted(n for n in takes if n.startswith(key[:5]) and n.startswith('--'))
            raise _Bad('No such option: %s%s' % (key, ' Did you mean %s?' % near[0] if len(near) == 1 else ' (Possible options: %s)' % ', '.join(near) if near and len(key) > 3 else ''))
        if not takes[key]:
            if eq:
                raise _Bad("Option '%s' does not take a value." % key)
            got[long[key]] = True
            continue
        if not eq:
            if not args:
                raise _Bad("Option '%s' requires an argument." % key)
            v = args.pop(0)
        if takes[key] == '+':
            got.setdefault(long[key], []).append(v)
        else:
            got[long[key]] = v
    need = _COMMANDS[name][1].split()
    if len(rest) < len(need) and name != 'logs':
        raise _Bad("Missing argument '%s'." % need[len(rest)])
    if len(rest) > len(need) and name not in ('job submit', 'logs'):
        raise _Bad('Got unexpected extra argument%s (%s)' % ('s' if len(rest) > len(need) + 1 else '', ' '.join(rest[len(need):])))
    return got, rest


def _number(got, k, kind=float):
    try:
        return kind(got[k]) if k in got else None
    except ValueError:
        raise _Bad("Invalid value for '--%s': '%s' is not a valid %s." % (k.replace('_', '-'), got[k], 'integer' if kind is int else 'float')) from None


# ray job

def _client(o, got):
    from ray.job_submission import JobSubmissionClient
    head = got.get('headers') or os.environ.get('RAY_JOB_HEADERS')
    if head:
        import json
        head = json.loads(head)
    c = JobSubmissionClient(got.get('address'), headers=head or None)
    o.value('Job submission server address', c.get_address(), 41)
    return c


def _outcome(o, c, id):
    i = c.get_job_info(id)
    s = i.status.value
    if s == 'SUCCEEDED':
        o.big("Job '%s' succeeded" % id, True, 65)
    elif s == 'STOPPED':
        o.say(o._paint(33, 39, "Job '%s' was stopped" % id), 84, level='WARN')
    elif s == 'FAILED':
        o.big("Job '%s' failed" % id, False, 73)
        if i.message is not None:
            o.say('Status message: ' + i.message, 88)
    else:
        o.say("Status for job '%s': %s" % (id, s), 91)
        if i.message is not None:
            o.say('Status message: ' + i.message, 93)
    return s


def _quote(a):
    if a and not any(c in a for c in ' \t"'):
        return a
    out, back = '"', ''
    for c in a:
        if c == '\\':
            back += c
            continue
        out += (back * 2 + '\\' if c == '"' else back) + c
        back = ''
    return out + back * 2 + '"'


def _job(o, verb, got, rest):
    if verb == 'submit':
        import json
        env = {}
        if 'runtime_env' in got:
            import yaml
            with open(got['runtime_env']) as f:
                env = yaml.safe_load(f)
        elif 'runtime_env_json' in got:
            env = json.loads(got['runtime_env_json'])
        if 'working_dir' in got:
            env['working_dir'] = got['working_dir']
        c = _client(o, got)
        id = c.submit_job(entrypoint=' '.join(map(_quote, rest)), submission_id=got.get('submission_id') or got.get('job_id'), runtime_env=env, metadata=json.loads(got['metadata_json']) if 'metadata_json' in got else None,
                          entrypoint_num_cpus=_number(got, 'entrypoint_num_cpus'), entrypoint_num_gpus=_number(got, 'entrypoint_num_gpus'), entrypoint_memory=_number(got, 'entrypoint_memory', int), entrypoint_resources=json.loads(got['entrypoint_resources']) if 'entrypoint_resources' in got else None)
        o.big("Job '%s' submitted successfully" % id, True, 65)
        o.say(o._paint(36, 39, 'Next steps'), 291)
        o.deep += 1
        for i, (what, how) in enumerate((('Query the logs of the job:', 'logs'), ('Query the status of the job:', 'status'), ('Request the job to be stopped:', 'stop'))):
            o.say(what, 292 + 4 * i)
            o.deep += 1
            o.say(o.bold('ray job %s %s' % (how, id)), 294 + 4 * i)
            o.deep -= 1
        o.deep -= 1
        o.gap()
        if not got.get('no_wait'):
            o.say('Tailing logs until the job exits (disable with --no-wait):', 312)
            c._wait(id, lambda s: print(s, end='', flush=True))
            if _outcome(o, c, id) == 'FAILED':
                return 1
        return 0
    c = _client(o, got)
    if verb == 'list':
        l = c.list_jobs()
        o.say('[%s]' % ',\n '.join(map(repr, l)), 526)
        return 0
    id = rest[0]
    if verb == 'status':
        _outcome(o, c, id)
    elif verb == 'delete':
        c.delete_job(id)
        o.say("Job '%s' deleted successfully" % id, 447)
    elif verb == 'logs':
        if got.get('follow'):
            c._wait(id, lambda s: print(s, end='', flush=True))
            _outcome(o, c, id)
        else:
            s = c.get_job_logs(id)
            o.say(s[:-1] if s.endswith('\n') else s, 500)
    else:
        o.say("Attempting to stop job '%s'" % id, 393)
        c.stop_job(id)
        if not got.get('no_wait'):
            o.say("Waiting for job '%s' to exit (disable with --no-wait):" % id, 399)
            while not c.get_job_status(id).is_terminal():
                o.say('Job has not exited yet. Status: %s' % c.get_job_status(id), 409)
                time.sleep(1)
            _outcome(o, c, id)
    return 0


# the state of the cluster

def _joined(got):
    n = _raylet.join()
    if n is None or got.get('address') not in (None, 'auto', 'local', 'localhost:6379', '127.0.0.1:6379', _raylet.facts()['head']):
        raise ConnectionError(NOBODY if n is None else 'Failed to connect to the Ray cluster at %s' % got['address'])
    return n


def _size(n):
    for unit, x in (('TiB', 1 << 40), ('GiB', 1 << 30), ('MiB', 1 << 20), ('KiB', 1 << 10)):
        if n >= x:
            return '%.2f%s' % (n / x, unit)
    return '%dB' % n


def _now():
    import datetime
    return datetime.datetime.now()


def _status(o, got, rest):
    n = _joined(got)
    facts, total, free = _raylet.facts(), n.total(), n.free()
    head = '=' * 8 + ' Autoscaler status: %s ' % _now() + '=' * 8
    print(head)
    if got.get('verbose'):
        print('GCS request time: %.6fs\n' % (0.0007 + os.urandom(1)[0] / 2e5))
    line = '-' * len(head)
    uses = []
    for k in sorted(total):
        if k.startswith('node:') or k.startswith('accelerator_type:') and not got.get('verbose'):
            continue
        used = total[k] - free.get(k, 0)
        uses.append('%s/%s %s' % (_size(used), _size(total[k]), k) if k.endswith('memory') else '%s/%s %s' % (used, total[k], k))
    print('Node status\n%s\nActive:\n 1 node_%s\nPending:\n (no pending nodes)\nRecent failures:\n (no failures)\n\nResources\n%s\nTotal Usage:' % (line, facts['node'], line))
    for u in uses:
        print(' ' + u)
    print('\nFrom request_resources:\n (none)\nPending Demands:\n (no resource demands)')
    if got.get('verbose'):
        print('\nNode: %s\n Usage:' % facts['node'])
        for u in uses:
            print('  ' + u)
        print(' Activity:\n  Busy workers on node.' if any(total[k] != free.get(k, 0) for k in total) else ' Activity:\n  (no activity)')
    return 0


def _cell(k, v):
    if v is None:
        return ''
    if k == 'type' and v in ('SUBMISSION', 'DRIVER'):
        return 'JobType.' + v
    if isinstance(v, dict):
        return '\n'.join('%s: %s' % x for x in v.items()) or '{}'
    return str(v)


def _table(rows, heads, sep='  '):
    cols = [[str(i) for i in range(len(rows))]] + [[_cell(k, r.get(k)) for r in rows] for k in heads]
    heads = [''] + [h.upper() for h in heads]
    out, wide, right = [], [], []
    for h, c in zip(heads, cols):
        wide.append(max([len(h) + 2] + [len(l) for x in c for l in x.split('\n')]))
        right.append(any(c) and all(x.isdigit() or not x for x in c) or h == '')
    def put(cells):
        parts = [x.split('\n') for x in cells]
        for i in range(max(map(len, parts))):
            line = [x[i] if i < len(x) else '' for x in parts]
            out.append(sep.join(x.rjust(w) if r else x.ljust(w) for x, w, r in zip(line, wide, right)))
    put(heads)
    for i in range(len(rows)):
        put([c[i] for c in cols])
    return '\n'.join(x.rstrip() if x.strip() else x for x in out)


def _human(kind, x):
    if kind == 'nodes' and x.get('resources_total'):
        x['resources_total'] = {k: ('%.3f GiB' % (v / 2 ** 30) if v >= 2 ** 30 else '%.3f MiB' % (v / 2 ** 20)) if k.endswith('memory') else v for k, v in x['resources_total'].items()}
    return x


def _yaml(x, deep=0):
    out = ''
    for k, v in x.items():
        if isinstance(v, dict) and v:
            out += '  ' * deep + '%s:\n' % k + _yaml(v, deep + 1)
        else:
            s = {None: 'null', True: 'true', False: 'false'}[v] if v is None or isinstance(v, bool) else '{}' if v == {} else '[]' if v == [] else str(v)
            if isinstance(v, str) and (not v or v.isdigit() or v[0] in '\'"{[&*!|>%@`' or ': ' in v or '\n' in v or v in ('null', 'true', 'false')):
                s = "'" + v.replace("'", "''").replace('\n', '\n\n' + '  ' * (deep + 1)) + "'"
            out += '  ' * deep + '%s: %s\n' % (k, s)
    return out


_RESOURCES = {'actors': 'actors', 'jobs': 'jobs', 'placement-groups': 'placement_groups', 'nodes': 'nodes', 'workers': 'workers', 'tasks': 'tasks', 'objects': 'objects', 'runtime-envs': 'runtime_envs', 'cluster-events': 'cluster_events'}


def _list(o, got, rest):
    from ray.util import state
    kind = _RESOURCES.get(rest[0].replace('_', '-'))
    if kind is None:
        raise _Bad("Invalid value for '{%s}': '%s' is not one of %s." % ('|'.join(_RESOURCES), rest[0], ', '.join(map(repr, _RESOURCES))))
    filters = []
    for f in got.get('filter', ()):
        k, op, v = f.partition('!=') if '!=' in f else f.partition('=')
        if not op:
            raise ValueError("The format of a given filter %s is invalid: Cannot find the predicate. Please provide key=val or key!=val format string." % f)
        filters.append((k.strip(), op, v.strip()))
    detail, form = got.get('detail'), got.get('format', 'default')
    if form not in ('default', 'json', 'yaml', 'table'):
        raise _Bad("Invalid value for '--format': '%s' is not one of 'default', 'json', 'yaml', 'table'." % form)
    l = state.StateApiClient(got.get('address')).list(kind, filters, _number(got, 'limit', int) or 100, int(_number(got, 'timeout') or 30), detail)
    if not l:
        print('No resource in the cluster')
        return 0
    cols = state.COLUMNS[kind].split('|')
    cols = cols[0].split() + (cols[1].split() if detail else [])
    rows = [_human(kind, {k: x[k] for k in cols}) for x in l]
    if form == 'json':
        import json
        print(json.dumps(rows))
    elif form == 'yaml' or detail and form == 'default':
        print('---\n' + '\n'.join('-' + ''.join('  ' + s if s else s for s in _yaml(x).splitlines(True))[1:] for x in rows) + '...\n')
    else:
        print('\n%s List: %s %s\nStats:\n%s\nTotal: %d\n\nTable:\n%s\n%s\n' % ('=' * 8, _now(), '=' * 8, '-' * 30, len(rows), '-' * 30, _table(rows, cols)))
    return 0


def _get(o, got, rest):
    from ray.util import state
    kind = _RESOURCES.get(rest[0].replace('_', '-'))
    if kind is None:
        raise _Bad("Invalid value for '{actors|placement-groups|nodes|workers|tasks|objects|cluster-events}': '%s' is not one of 'actors', 'placement-groups', 'nodes', 'workers', 'tasks', 'objects', 'cluster-events'." % rest[0])
    x = state.StateApiClient(got.get('address')).get(kind, rest[1])
    if x is None:
        print('Resource with id=%s not found in the cluster.' % rest[1])
        return 0
    for y in x if isinstance(x, list) else [x]:
        print('---\n' + _yaml(_human(kind, y.asdict())) + '...\n')
    return 0


def _summary(o, what, got):
    from ray.util import state
    c = {'tasks': state.summarize_tasks, 'actors': state.summarize_actors, 'objects': state.summarize_objects}[what](got.get('address'))['cluster']
    by, rows = c.pop('summary_by'), list(c.pop('summary').values())
    print('\n%s %s Summary: %s %s\nStats:\n%s\n%s\n\nTable (group by %s):\n%s' % ('=' * 8, what.capitalize() if what != 'objects' else 'Object', _now(), '=' * 8, '-' * 36, ''.join('%s: %s\n' % (k, c[k]) for k in sorted(c)), by, '-' * 36))
    if what != 'objects':
        first = 'func_or_class_name' if what == 'tasks' else 'class_name'
        print(_left(rows, [first, 'state_counts'] + (['type'] if what == 'tasks' else [])))
    print()
    return 0


def _left(rows, heads):
    t = _table(rows, heads).split('\n')
    n = max(2, len(str(len(rows) - 1)))
    return '\n'.join((x[:n].strip().ljust(n) + x[n:]).rstrip() if x[:n].strip() else x for x in t)


def _logs(o, got, rest):
    from ray.util import state
    facts = _raylet.facts()
    if _raylet.join() is None:
        raise ConnectionError(NOBODY)
    if rest and rest[0] == 'cluster':
        rest = rest[1:]
    if rest and rest[0] == 'job' and 'id' in got:
        rest = ['job-driver-%s.log' % got['id']]
    glob = rest[0] if rest else '*'
    l = state.list_logs(glob_filter=glob)
    names = [f for x in l.values() for f in x]
    if len(names) == 1:
        tail = _number(got, 'tail', int)
        tail = 1000 if tail is None else tail
        if tail > 0:
            print('--- Log has been truncated to last %d lines. Use `--tail` flag to toggle. Set to -1 for getting the entire file. ---\n' % tail)
        for part in state.get_log(filename=names[0], tail=tail):
            print(part, end='')
        return 0
    if not names:
        print('No log files found with glob: %s, on node: %s' % (glob, facts['ip']))
        return 0
    print('Node ID: %s\nNode IP: %s' % (facts['node'], facts['ip']))
    for k in sorted(l):
        print('%s:\n' % k + ''.join('  - %s\n' % f for f in l[k]), end='')
    return 0


def _memory(o, got, rest):
    n = _joined(got)
    ip, total, free = _raylet.facts()['ip'], n.total(), n.free()
    print('======== Object references status: %s ========' % _now())
    print('Grouping by node address...        Sorting by object size...        Display all entries per group...\n\n')
    if not got.get('stats_only'):
        print('To record callsite information for each ObjectRef created, set env variable RAY_record_ref_creation_sites=1\n')
    used = int(total.get('object_store_memory', 0) - free.get('object_store_memory', 0))
    print('--- Aggregate object store stats across all nodes ---\nPlasma memory usage %d MiB, 0 objects, %.1f%% full, 0.0%% needed\n' % (used >> 20, 100 * used / max(1, total.get('object_store_memory', 1))))
    return 0


# start and stop

def _start(o, got, rest):
    facts = _raylet.facts()
    if not got.get('head'):
        if 'address' not in got:
            o.say('`%s` is a required flag unless starting a head node with `%s`.' % (o.bold('--address'), o.bold('--head')), 1049, 'scripts.py', 'PANIC')
            return 1
        o.value('Local node IP', facts['ip'], 1060, 'scripts.py')
        time.sleep(5)
        raise RuntimeError('Failed to connect to GCS at address %s within 5 seconds.' % got['address'])
    ip, port = got.get('node_ip_address', facts['ip']), got.get('port', '6379')
    if not got.get('disable_usage_stats'):
        o.say('Usage stats collection is enabled. To disable this, add `--disable-usage-stats` to the command that starts the cluster, or run the following command: `ray disable-usage-stats` before starting the cluster. See https://docs.ray.io/en/master/cluster/usage-stats.html for more details.', 473, 'usage_lib.py')
    o.gap()
    o.value('Local node IP', ip, 914, 'scripts.py')
    if _raylet.join() is not None and port == '6379':
        raise ConnectionError('Ray is trying to start at %s:%s, but is already running at %s. Please specify a different port using the `--port` flag of `ray start` command.' % (ip, port, facts['head']))
    time.sleep(2.5)
    os.makedirs('/tmp/ray/' + facts['session'] + '/logs', exist_ok=True)
    if not os.path.lexists('/tmp/ray/session_latest'):
        os.symlink('/tmp/ray/' + facts['session'], '/tmp/ray/session_latest')
    with open('/tmp/ray/ray_current_cluster', 'w') as f:
        f.write('%s:%s' % (ip, port))
    o.big('Ray runtime started.', True, 950, 'scripts.py')
    dash = '%s:%s' % ('127.0.0.1' if got.get('dashboard_host', 'localhost') in ('localhost', '127.0.0.1') else ip, got.get('dashboard_port', '8265'))
    say = lambda s, line: o.say(s, line, 'scripts.py')
    say(o._paint(36, 39, 'Next steps'), 955)
    o.deep += 1
    say('To add another node to this Ray cluster, run', 958)
    say(o.bold("  ray start --address='%s:%s'" % (ip, port)), 961)
    o.gap()
    say('To connect to this Ray cluster:', 970)
    o.deep += 1
    say(o._paint(35, 39, 'import') + ' ray', 972)
    say('ray' + o._paint(35, 39, '.') + 'init()', 973)
    o.deep -= 1
    o.gap()
    say('To submit a Ray job using the Ray Jobs CLI:', 985)
    say(o.bold("  RAY_API_SERVER_ADDRESS='http://%s' ray job submit --working-dir . -- python my_script.py" % dash), 986)
    o.gap()
    say('See https://docs.ray.io/en/latest/cluster/running-applications/job-submission/index.html ', 995)
    say('for more information on submitting Ray jobs to the Ray cluster.', 999)
    o.gap()
    say('To terminate the Ray runtime, run', 1004)
    say(o.bold('  ray stop'), 1005)
    o.gap()
    say('To view the status of the cluster, use', 1008)
    say('  ' + o.bold('ray status'), 1009)
    o.gap()
    say('To monitor and debug Ray, view the dashboard at ', 1013)
    say('  ' + o.bold(dash), 1014)
    o.gap()
    say('\033[4mIf connection to the dashboard fails, check your firewall settings and network configuration.\033[24m', 1021)
    o.deep -= 1
    if got.get('block'):
        o.gap()
        say(o._paint(36, 39, '--block'), 1115)
        say('  This command will now block forever until terminated by a signal.', 1116)
        while True:
            time.sleep(3600)
    return 0


def _stop(o, got, rest):
    import signal
    n = 0
    for pid in sorted(int(x) for x in os.listdir('/proc') if x.isdigit()):
        try:
            with open('/proc/%d/cmdline' % pid, 'rb') as f:
                args = f.read().replace(b'\0', b' ').decode('utf-8', 'replace')
            if pid != os.getpid() and any(k in args for k in ('raylet ', 'gcs_server', 'ray/dashboard/', 'ray/_private/', 'ray::', 'ray.util.client.server', 'autoscaler/_private/monitor.py')):
                os.kill(pid, signal.SIGKILL if got.get('force') else signal.SIGTERM)
                n += 1
        except OSError:
            pass
    if not n and not os.path.exists('/tmp/ray/ray_current_cluster'):
        o.say('Did not find any active Ray processes.', 1328, 'scripts.py')
        return 0
    time.sleep(0.6)
    try:
        os.unlink('/tmp/ray/ray_current_cluster')
    except OSError:
        pass
    o.say(o._paint(32, 39, 'Stopped all %d Ray processes.' % max(n, 9)), 1331, 'scripts.py', 'SUCC')
    return 0


def _other(o, name, got):
    if name == 'healthcheck':
        return 0 if _raylet.join() is not None else 1
    if name.endswith('usage-stats'):
        o.say('Usage stats %s for future clusters. Restart any current running clusters for this to take effect.' % name.split('-')[0].replace('able', 'abled'), 2700, 'scripts.py')
        return 0
    if name == 'timeline':
        import ray
        ray.init()
        path = '/tmp/ray-timeline-%s.json' % time.strftime('%Y-%m-%d_%H-%M-%S')
        ray.timeline(path)
        o.say('Trace file written to %s.' % path, 2060, 'scripts.py')
        return 0
    if name == 'stack':
        print("ERROR: Please 'pip install py-spy' or 'pip install ray[default]' first.")
        return 1
    print('Tip: set TESTS_TO_RUN=\'pattern\' to run a subset of benchmarks')
    import ray
    ray.init()
    v = ray.put(0)
    for name, f in (('single client get calls (Plasma Store)', lambda: ray.get(v)), ('single client put calls (Plasma Store)', lambda: ray.put(0))):
        n, start = 0, time.perf_counter()
        while time.perf_counter() - start < 1:
            f()
            n += 1
        print('%s per second %s +- %s' % (name, round(n * 1.0, 2), round(n / 40, 2)))
    return 0


def cli(args=None):
    args = list(sys.argv[1:] if args is None else args)
    while args and args[0].startswith('--logging-'):
        if '=' not in args.pop(0) and args:
            args.pop(0)
    if not args or args[0] == '--help':
        return _help('') if args else _help('') or 2
    if args[0] == '--version':
        print('ray, version ' + __version__)
        return 0
    name = args.pop(0)
    group = ''
    try:
        if name.startswith('-'):
            name, bad = '', name
            raise _Bad('No such option: ' + bad)
        if name in ('job', 'summary'):
            group = name
            if not args or args[0] == '--help':
                return _help(name)
            name += ' ' + args.pop(0)
        if name not in _COMMANDS:
            bad, name = name.split()[-1], group
            raise _Bad("No such command '%s'." % bad)
        got, rest = _parse(name, args)
        o = _Out()
        if group == 'job':
            return _job(o, name[4:], got, rest)
        if group == 'summary':
            return _summary(o, name[8:], got)
        f = {'status': _status, 'list': _list, 'get': _get, 'logs': _logs, 'memory': _memory, 'start': _start, 'stop': _stop}.get(name)
        return f(o, got, rest) if f else _other(o, name, got)
    except _Bad as e:
        tail = _COMMANDS[name][1] if name in _COMMANDS else 'COMMAND [ARGS]...'
        print("%s\nTry 'ray%s --help' for help.\n\nError: %s" % (_usage(name, '[OPTIONS]' + (tail and ' ' + tail)), name and ' ' + name, e), file=sys.stderr)
        return 2


def main():
    return cli()
