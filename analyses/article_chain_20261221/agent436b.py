"""Continuity of two observed executions without the current task ID.

Aggregate-only analysis of RISEN Lab AgentLogs, CC BY 4.0, pinned in
agent_run_evidence/audit.py. No code, message bodies, URLs, or actor fields
are projected. Names and references stay in memory and are used for equality.
"""
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import agent_events260 as previous


def check(ok, label):
    if not ok:
        raise ValueError(label)


def load():
    sys.path.append(str(HERE.parents[1] / '.venv' / 'arena254' / 'deps'))
    import pyarrow.parquet as pq
    import polars as pl
    from agent_run_evidence import audit
    check(audit.REVISION == previous.REVISION, 'release')
    for path, pin in audit.SCHEMAS.items():
        audit.fetch(path, pin).close()
    cols = {
        'agent_tasks': ['id', 'repository.full_name', 'created_at', 'sessions'],
        'agent_sessions': previous.COLUMNS['agent_sessions'] + ['workflow_run.repository.full_name',
                                                                  'head.ref', 'updated_at'],
        'workflow_runs': ['id', 'repository.full_name', 'session.id', 'created_at', 'run_started_at',
                          'head_repository.full_name', 'head.ref', 'head.sha', 'event', 'run_attempt'],
    }

    def project(item):
        path, pin = item
        name = path.split('/')[0]
        with audit.fetch(path, pin) as stream:
            raw = pq.ParquetFile(stream).read(columns=cols[name])
            if name == 'agent_sessions':
                check(raw.schema.field('event').type.num_fields == 2, 'projection')
            return name, pl.from_arrow(raw)

    tables = defaultdict(list)
    with ThreadPoolExecutor(max_workers=2) as pool:
        for name, frame in pool.map(project, audit.FILES.items()):
            tables[name].append(frame)
    frames = {name: pl.concat(tables[name]) for name in cols}
    for t in frames.values():
        check(t['id'].null_count() == 0 and t['id'].n_unique() == t.height, 'primary keys')
    return frames


def predict(runs):
    """No session or task columns. Compare strictly adjacent singleton seconds.

    The singleton condition defines a retrospective subset, unavailable live.
    Clocks bound possible visibility only under immediate publication.
    """
    import polars as pl
    c = pl.col
    t = runs.select(
        c('id').alias('rid'), c('repository').struct.field('full_name').alias('repo'),
        c('head_repository').struct.field('full_name').alias('origin'),
        c('head').struct.field('ref').alias('branch'), c('head').struct.field('sha').alias('sha'),
        c('created_at').dt.epoch('ms').alias('created'),
        c('run_started_at').dt.epoch('ms').alias('start'),
        c('event').alias('cause'), c('run_attempt').alias('attempt'))
    check(not t['repo'].null_count() and not t['start'].null_count(), 'run ordering')
    t = t.with_columns((c('start') // 1000).alias('second')).sort('repo', 'second', 'rid')
    t = t.with_columns(pl.len().over('repo', 'second').alias('width'))
    t = t.with_columns([c(k).shift(1).over('repo').alias('p_' + k)
                        for k in t.columns if k != 'repo'])
    eligible = t.filter((c('width') == 1) & (c('p_width') == 1))
    check((eligible['second'] > eligible['p_second']).all(), 'strict adjacency')
    basic = {'runs': t.height, 'projects': t['repo'].n_unique(),
             'adjacent': t.height - t['repo'].n_unique(),
             'unordered': t.height - t['repo'].n_unique() - eligible.height,
             'start_shared': (t['width'] > 1).sum(),
             'run_registry_late': (t['created'] // 1000 >= t['second']).sum(),
             'attempt_gt_one': (t['attempt'] > 1).sum()}

    def same(*fields):
        present = pl.all_horizontal([c(p + k).str.strip_chars().str.len_chars().gt(0)
                                     for k in fields for p in ('', 'p_')])
        return pl.when(present).then(pl.all_horizontal([c(k) == c('p_' + k) for k in fields]))

    x = eligible.with_columns(
        same('origin', 'branch').alias('by_branch'),
        same('sha').alias('by_revision'), same('cause').alias('by_cause'),
        pl.lit(True).alias('carry'), pl.lit(False).alias('restart'),
        pl.min_horizontal(c('second') - c('created') // 1000,
                          c('p_second') - c('p_created') // 1000).alias('lead'))
    check(not x['created'].null_count() and not x['p_created'].null_count(), 'creation clocks')
    x = x.with_columns(
        pl.when(c('lead') >= 1).then(c('by_branch')).alias('early'),
        pl.when(c('lead') >= 2).then(c('by_branch')).alias('delay1'),
        pl.when(c('lead') >= 11).then(c('by_branch')).alias('delay10'))
    return x, basic


def align(frames):
    """Use both relational directions as integrity checks, never independent labels."""
    import polars as pl
    c = pl.col
    t, s, r = (frames[k] for k in ('agent_tasks', 'agent_sessions', 'workflow_runs'))
    links = t.select(c('id').alias('tid'), c('created_at').dt.epoch('ms').alias('assigned'),
                     c('repository').struct.field('full_name').alias('repo'), 'sessions'
                     ).explode('sessions', empty_as_null=True).select(
        'tid', 'assigned', 'repo', c('sessions').struct.field('id').alias('sid'),
        c('sessions').struct.field('session_index').alias('pos')).drop_nulls(['sid', 'pos'])
    check(links['sid'].n_unique() == links.height == s.height, 'session mapping')
    check(links.select('tid', 'pos').n_unique() == links.height, 'task reverse mapping')
    forward = s.select(
        c('id').alias('sid'), c('task').struct.field('id').alias('tid'),
        c('session_index').alias('pos'), c('workflow_run').struct.field('id').alias('rid'),
        c('workflow_run').struct.field('repository').struct.field('full_name').alias('declared'),
        c('created_at').dt.epoch('ms').alias('opened'),
        c('event').struct.field('type').alias('kind'), c('event').struct.field('ids').alias('ids')
    ).join(links, on=['sid', 'tid', 'pos'], validate='1:1')
    check(forward.height == s.height, 'reciprocal task mapping')
    rev = r.select(c('id').alias('rid'), c('session').struct.field('id').alias('sid'),
                   c('repository').struct.field('full_name').alias('repo'),
                   c('run_started_at').dt.epoch('ms').alias('start'))
    valid = forward.filter(c('repo') == c('declared')).join(
        rev, on=['rid', 'sid', 'repo'], validate='1:1')
    check(valid.height == r.height == valid['rid'].n_unique(), 'reciprocal run mapping')
    counts = dict(sessions=s.height, tasks=t.height, complete=valid.height,
                  no_key=forward['rid'].null_count(),
                  no_run=s.height - valid.height - forward['rid'].null_count(),
                  strict=((valid['assigned'] < valid['start']) & (valid['opened'] < valid['start'])).sum())
    check(counts['strict'] == 530552 and counts['complete'] == 554496, '260 control')
    has = ((c('kind').str.strip_chars().str.len_chars() > 0) & (c('ids').list.len() > 0)
           & c('ids').list.eval(pl.element().str.strip_chars().str.len_chars().gt(0)
                                .fill_null(False)).list.all())
    return valid.select('rid', 'tid', 'assigned', 'opened', 'kind', 'ids', has.alias('has')), counts


def score(frames):
    import polars as pl
    c = pl.col
    methods = ('carry', 'restart', 'by_branch', 'by_revision', 'by_cause',
               'early', 'delay1', 'delay10')
    x, data = predict(frames['workflow_runs'].drop('session'))
    data['predictions_sha256'] = sha256(x.select('rid', 'p_rid', *methods).write_csv().encode()).hexdigest()
    valid, refs = align(frames)
    y = x.join(valid, on='rid', validate='1:1').join(
        valid.rename({k: 'p_' + k for k in valid.columns}), on='p_rid', validate='1:1')
    check(y.height == x.height, 'pair reconciliation')
    y = y.with_columns(
        (c('tid') == c('p_tid')).alias('same'),
        pl.when(c('has') & c('p_has')).then((c('kind') == c('p_kind')) &
                                           (c('ids') == c('p_ids'))).alias('by_pointer'),
        pl.all_horizontal([(c(p + k) // 1000 < c(p + 'second'))
                           for k in ('opened', 'assigned') for p in ('', 'p_')]).alias('dated'))
    y = y.with_columns(pl.when(c('dated')).then(c('by_pointer')).alias('early_pointer'))
    methods += ('by_pointer', 'early_pointer')
    groups = {'all': pl.lit(True), 'run_early': c('lead') >= 1,
              'all_early': (c('lead') >= 1) & c('dated'),
              'same_object': c('by_branch') & c('by_revision'),
              'same_branch': c('by_branch'), 'same_revision': c('by_revision'),
              'same_pointer': c('by_pointer'), 'different_pointer': ~c('by_pointer'),
              'same_object_early': c('by_branch') & c('by_revision') & c('dated') & (c('lead') >= 1),
              'same_object_same_cause': c('by_branch') & c('by_revision') & c('by_cause'),
              'same_object_same_pointer': c('by_branch') & c('by_revision') & c('by_pointer'),
              'recent_60s': c('second') - c('p_second') <= 60}
    out = {}
    for key, keep in groups.items():
        frame = y.filter(keep)
        cells = {}
        for label in (True, False):
            a = frame.filter(c('same') == label)
            measures = {}
            for m in methods:
                right, wrong, miss = (a[m] == label).sum(), (a[m] != label).sum(), a[m].null_count()
                check(right + wrong + miss == a.height, 'all outcomes')
                measures[m] = [right, wrong, miss]
            cells['same' if label else 'new'] = {'n': a.height, 'projects': a['repo'].n_unique(),
                                                'scores': measures}
        out[key] = cells
    check(out['all']['same']['n'] + out['all']['new']['n'] + data['unordered'] == data['adjacent'],
          'adjacent conservation')
    return dict(revision=previous.REVISION, references=refs, pairs=data, groups=out,
                columns=['correct', 'wrong', 'unknown'])


def follow_up(frames):
    """Exploratory session branch sensitivity after seeing the run time result.

    Available-at-creation is optimistic. updated_at is also evaluated as
    a conservative proxy. Neither establishes actual field delivery time.
    """
    import polars as pl
    c = pl.col
    runs = frames['workflow_runs']
    ordered, _ = predict(runs.drop('session'))
    valid, _ = align(frames)
    m = frames['agent_sessions'].select(
        c('workflow_run').struct.field('id').alias('rid'),
        c('head').struct.field('ref').alias('name'),
        c('updated_at').dt.epoch('ms').alias('updated'))
    m = valid.join(m.drop_nulls('rid'), on='rid', validate='1:1')
    y = ordered.join(m, on='rid', validate='1:1').join(
        m.rename({k: 'p_' + k for k in m.columns}), on='p_rid', validate='1:1')
    check(y.height == ordered.height, 'post-hoc pairs')
    both = pl.all_horizontal([c(p + 'name').str.strip_chars().str.len_chars() > 0
                              for p in ('', 'p_')])
    y = y.with_columns((c('tid') == c('p_tid')).alias('same'),
                       pl.when(both).then(c('name') == c('p_name')).alias('equal'))
    out = {'run_created_same_ms': (runs['created_at'] == runs['run_started_at']).sum(),
           'run_created_earlier_ms': (runs['created_at'] < runs['run_started_at']).sum(),
           'run_created_later_ms': (runs['created_at'] > runs['run_started_at']).sum()}
    for k, clocks, delay in [('all', (), 0), ('created', ('opened',), 0),
                             ('delay_1s', ('opened',), 1), ('delay_10s', ('opened',), 10),
                             ('last_update', ('opened', 'updated'), 0)]:
        before = pl.all_horizontal([c(p+ts) // 1000 + delay < c(p+'second')
                                    for p in ('', 'p_') for ts in clocks]) if clocks else pl.lit(True)
        out[k] = {}
        for label in (True, False):
            scope = y.filter(c('same') == label)
            a = scope.select(pl.when(before).then(c('equal')).alias('answer'))['answer']
            counts = [(a == label).sum(), (a != label).sum(), a.null_count()]
            check(sum(counts) == scope.height, 'exploratory totals')
            out[k]['same' if label else 'new'] = counts
    return out


def test():
    import polars as pl
    sample = pl.DataFrame({
        'id': list(range(9)), 'repository': [{'full_name': 'p'}]*8 + [{'full_name': 'q'}],
        'head_repository': [{'full_name': 's'}]*6 + [{'full_name': 't'}]*3,
        'head': [{'ref': b, 'sha': 'h'} for b in ('A','A','A','B','B','B','B',None,'B')],
        'event': ['e']*9, 'run_attempt': [1]*9, 'created_at': [0,0,0,0,0,5000,0,0,0],
        'run_started_at': [1000,2000,2000,3000,4000,5000,6000,7000,1000],
    }).with_columns(pl.col('created_at','run_started_at').cast(pl.Datetime('ms')))
    a, d = predict(sample)
    check(d['unordered'] == 3 and a['rid'].to_list() == [4,5,6,7], 'ties')
    check(a['by_branch'].to_list() == [True, True, False, None], 'branch')
    check(a['early'].to_list() == [True, None, None, None], 'visibility')
    check(a['by_revision'].to_list() == [True]*4, 'sha')


if __name__ == '__main__':
    test()
    if sys.argv[1:] == ['--test']:
        print('436B controls passed')
    elif sys.argv[1:] in (['--write'], ['--extend'], ['--verify']):
        inputs = load()
        result = score(inputs)
        dest = HERE / 'agent436b.json'
        if sys.argv[1] == '--extend':
            check(result == json.loads(dest.read_text('utf8')), 'original aggregate mismatch')
        result['exploratory'] = follow_up(inputs)
        if sys.argv[1] in ('--write', '--extend'):
            with dest.open('x' if sys.argv[1] == '--write' else 'w', encoding='utf8', newline='\n') as f:
                json.dump(result, f, indent=1, sort_keys=True)
                f.write('\n')
        else:
            check(result == json.loads(dest.read_text('utf8')), 'aggregate mismatch')
        print(result['references'], result['pairs'], result['exploratory'])
    else:
        raise SystemExit('Specify --test, --write or --verify')
