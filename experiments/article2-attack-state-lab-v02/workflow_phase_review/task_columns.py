"""Passive update from prepared source fields. Never guess from a missing event."""
from .task_continuation import ALL, predict

METHODS = ('fixed', 'portable')


def update(snapshot, message, receipt, method, *, exercise=False):
    """A trusted caller stamps the cut and consumes one event per attempt."""
    result = predict(snapshot, 'strict', exercise=exercise)
    result['updated'] = False
    if exercise is not True or message is None or result['reason'] == 'invalid':
        return result
    try:
        if not (method in METHODS and type(message) is dict and
                set(message) == {'attempt', 'columns', 'at'} and
                message['attempt'] == snapshot['attempt'] and
                type(message['at']) is int and type(receipt) is int and
                snapshot['cut'] < message['at'] < receipt and type(message['columns']) is list):
            return result
        match = {('k', 'body', 'k', 'k'): ('q1', 'q3'),
                 ('k', 'body', 'k', 'body'): ('q2',),
                 ('k', 'body'): ('q4', 'q5') if method == 'fixed' else ALL[1:]}
        group = match.get(tuple(message['columns']))
        if group is None:
            return result
        result.update(phases=[p for p in result['phases'] if p == 'q0' or p in group],
                      updated=True, reason='prepared_columns')
    except (TypeError, KeyError, ValueError):
        return result
    return result
