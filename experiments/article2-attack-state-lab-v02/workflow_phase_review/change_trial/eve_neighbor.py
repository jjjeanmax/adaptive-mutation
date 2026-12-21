"""One and two concurrent jobs. Keep the hidden use count out of the estimator."""
from random import Random

from . import eve_purpose as p
from ..task_purpose import adjacent


PLAN = '7ad9edc9e1f097e86c330417f653386f1d943b26'
GROUPS = {'single_count': (1, 0), 'single_store': (1, 1),
          'counts': (2, 0), 'mixed': (2, 1), 'stores': (2, 2)}
CASES = ('direct', 'invert', 'missing', 'lost', 'both', 'both_invert', 'deferred', 'deferred_invert')
POLICIES = ('control', 'agreement', 'adjacent')


def schedule():
    jobs = [(group, case, resource, policy) for group in GROUPS for case in CASES
            for resource in ('directory', 'file') for policy in POLICIES]
    Random(211907).shuffle(jobs)
    yield from jobs


def placement(case):
    return next((name for name in ('both', 'deferred') if case.startswith(name)), 'direct')


def observation(row):
    """Apply the registered input defects outside the observer."""
    case = row['condition']
    record = row['reservation']
    if case.endswith('invert'):
        record = dict(record, stream={'count': 'buffer', 'buffer': 'count'}[record['stream']])
    if case == 'missing':
        record = None
    return (row['request'], record, None if case == 'lost' else row['probe'], row['challenge'],
            row['start_ns'], row['admitted_ns'], row['asked_ns'], row['available_ns'])


def decide(rows, lane, tick):
    perspectives = [p.judge(*observation(row), tick) for row in rows]
    result = perspectives[lane]
    other = perspectives[1-lane] if len(rows) == 2 else None
    result['methods']['adjacent'] = adjacent(result, other)
    return result
