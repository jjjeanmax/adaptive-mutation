"""Paired, retrospective check of completion evidence in real AgentLogs metadata.

AgentLogs dataset by RISEN Lab, licensed under CC BY 4.0.
https://huggingface.co/datasets/risenlab/agentlogs
No terminal state, outcome or updated_at is used as a predictive feature.
Two registries from the same platform are not independent incident labels.
The grouping matches execution context, not human intent or exact payload.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import sys

import polars as pl
from agent_run_evidence import audit

HERE = Path(__file__).resolve().parent
REV = '26d873c4774c19038b3bfe53acf5931bf5d5798f'
C = pl.col
BASIC = ['repo', 'workflow_id', 'rev', 'origin']
DETAILED = BASIC + ['actor', 'trigger', 'uid', 'kind', 'tid']


def load(item):
    path, pin = item
    with audit.fetch(path, pin) as f:
        if path.startswith('agent_tasks/'):
            frame = pl.read_parquet(f, columns=['id', 'repository', 'sessions', 'created_at'])
            return frame.select(
                C('id').alias('tid'), C('repository').struct.field('full_name').alias('repo'),
                C('created_at').alias('assigned'), 'sessions',
            ).explode('sessions', empty_as_null=True).select(
                'tid', 'repo', 'assigned', C('sessions').struct.field('id').alias('sid'),
                C('sessions').struct.field('session_index').alias('pos')
            ).drop_nulls(['sid', 'pos'])
        if path.startswith('agent_sessions/'):
            frame = pl.read_parquet(f, columns=[
                'id', 'task', 'session_index', 'workflow_run', 'state', 'created_at',
                'completed_at', 'user', 'event'
            ])
            return frame.select(
                C('id').alias('sid'), C('task').struct.field('id').alias('tid'),
                C('session_index').alias('pos'), C('workflow_run').struct.field('id').alias('rid'),
                C('workflow_run').struct.field('repository').struct.field('full_name').alias('reported'),
                'state', 'created_at', 'completed_at', C('user').struct.field('id').alias('uid'),
                C('event').struct.field('type').alias('kind')
            )
        frame = pl.read_parquet(f, columns=[
            'id', 'repository', 'head', 'actor', 'triggering_actor', 'workflow_id',
            'status', 'conclusion', 'run_started_at', 'event', 'session', 'updated_at'
        ])
        return frame.select(
            C('id').alias('rid'), C('session').struct.field('id').alias('sid'),
            C('repository').struct.field('full_name').alias('repo'),
            C('head').struct.field('sha').alias('rev'), C('actor').struct.field('id').alias('actor'),
            C('triggering_actor').struct.field('id').alias('trigger'),
            C('event').alias('origin'), 'workflow_id', 'status', 'conclusion',
            'run_started_at', 'updated_at'
        )

def counts(frame, columns):
    return frame.group_by(columns).len().sort(columns, nulls_last=True).to_dicts()


def repeats(frame, key):
    # A context may have many observations. Report both rows and disjoint
    # opposite-outcome pair capacity within each context, not n x m products.
    data = frame.drop_nulls(key + ['conclusion'])
    strat = data.group_by(key).agg(
        pl.len().alias('n'), C('conclusion').n_unique().alias('distinct'),
        (C('conclusion') == 'success').sum().alias('ok'),
        (C('conclusion') == 'failure').sum().alias('bad'),
        (C('conclusion') == 'cancelled').sum().alias('cancelled')
    )
    out = {'available': data.height, 'groups': strat.height}
    for name, expr in [('multiple', C('n') > 1), ('mixed', C('distinct') > 1),
                       ('success_failure', (C('ok') > 0) & (C('bad') > 0)),
                       ('success_cancelled', (C('ok') > 0) & (C('cancelled') > 0))]:
        part = strat.filter(expr)
        out[name] = dict(groups=part.height, rows=part['n'].sum(), repos=part['repo'].n_unique())
        if name.startswith('success_'):
            col = 'bad' if name.endswith('failure') else 'cancelled'
            out[name]['opposite_pairs'] = part.select(pl.min_horizontal('ok', col).sum()).item()
    return out


def timing(data):
    # A registry update is not guaranteed to be the time of completion.
    start, end, update = C('run_started_at'), C('completed_at'), C('updated_at')
    return dict(total=data.height, no_session_end=data['completed_at'].null_count(),
                end_before_start=data.filter(end < start).height,
                end_equal_start=data.filter(end == start).height,
                end_after_start=data.filter(end > start).height,
                end_before_update=data.filter(end < update).height,
                end_equal_update=data.filter(end == update).height,
                end_after_update=data.filter(end > update).height,
                missing_either=data.filter(end.is_null() | update.is_null()).height)


def analysis(data):
    early = data.filter((C('assigned') < C('run_started_at')) &
                        (C('created_at') < C('run_started_at')))
    terminal = early.filter((C('status') == 'completed') & C('conclusion').is_not_null())
    missing = terminal.filter(C('completed_at').is_null())
    return dict(
        early=early.height, run_completed_with_conclusion=terminal.height,
        timing=timing(terminal),
        status_comparison=counts(terminal, ['state', 'conclusion']),
        session_end_missing=counts(missing, ['state', 'conclusion']),
        basic=repeats(terminal, BASIC), same_task=repeats(terminal, DETAILED)
    )


def main():
    if audit.REVISION != REV:
        raise ValueError('different AgentLogs revision')
    with ThreadPoolExecutor(5) as pool:
        tasks, x, y, z, runs = pool.map(load, audit.FILES.items())
    sessions = pl.concat([x, y, z])
    for frame, key in [(tasks, 'sid'), (sessions, 'sid'), (runs, 'rid'),
                       (sessions.drop_nulls(['rid']), 'rid')]:
        if frame[key].null_count() or frame[key].n_unique() != frame.height:
            raise ValueError('missing or duplicate identifier')
    links = tasks.join(sessions, on=['tid', 'sid', 'pos'], validate='1:1')
    data = runs.join(links, on=['repo', 'sid', 'rid'], validate='1:1')
    if (links.height != sessions.height or data.height != runs.height
            or data.filter(C('repo') == C('reported')).height != runs.height):
        raise ValueError('inconsistent reciprocal references')
    result = dict(revision=REV, files={k:v[1] for k,v in audit.FILES.items()},
                  session_count=sessions.height, run_count=runs.height,
                  basic=BASIC, detailed=DETAILED, evidence=analysis(data),
                  independent_incident_labels=False, event_availability_known=False)
    payload = json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + '\n'
    path = HERE / 'endings214.json'
    if sys.argv[1:] == ['--write']:
        with path.open('x', encoding='utf-8', newline='\n') as f:
            f.write(payload)
    if path.read_text(encoding='utf-8') != payload:
        raise ValueError('aggregate mismatch')
    print('verified', result['run_count'])


if __name__ == '__main__':
    main()
