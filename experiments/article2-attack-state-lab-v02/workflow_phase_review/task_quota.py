"""Passive pre-execution comparison for the declared two-account teaching workflow.

The caller, not an incoming observation, controls the scope of inference.
No published trail alone establishes an incident or autonomous operation.
"""
from .task_transfer import ALL, ERRORS, names, natural, require, valid_key

ARMS = ('order', 'budget', 'consensus', 'queued')


def bound(row, scope, fields):
    if type(row) is not dict or set(row) != fields | {'scope'}:
        return False
    s = row['scope']
    return s == scope and valid_key(s['key'])


def pending(s, row):
    """Infer proposed mechanism from the query before a response exists."""
    require(bound(row, s, {'source','field','select','destination','channel'})
            and row['destination'] in s['accounts'], 'intent')
    shape = row['source'], row['field'], row['select'], row['channel']
    # The two content requests differ by which operand the client uses.
    return {('edge','items','key',None): 'q1',
            ('local','access','key',None): 'q2',
            ('local','content','key',None): 'q3',
            ('peer','channel','key',s['key'][3]): 'q4',
            ('local','content','body',None): 'q5'}[shape]


def estimate(payload, *, exercise=False):
    answers = {k:list(ALL) for k in ARMS}
    result = dict(answers=answers, reason='no_intent', automatic_defender_action_authorized=False)
    try:
        require(type(payload) is dict and set(payload)=={'scope','intent','queue','budget','order'},
                'fields')
        s = payload['scope']
        require(type(s) is dict and set(s)=={'key','nonce','resource','accounts'}
                and valid_key(s['key']) and names(s['accounts']) and len(s['accounts'])==2
                and names([*s['accounts'],s['resource'],s['nonce'],*s['key'][:4],s['key'][5]]),
                'binding')
        intent = payload['intent']
        q = pending(s, intent)
        for k in ARMS:
            answers[k] = ['q0', q]
        result['reason'] = 'unconfirmed_purpose'
        if exercise is not True:
            # Even the proposed mechanism is uncertain with contradictory requests.
            if payload['queue'] != intent:
                answers['queued'] = list(ALL)
            return result
        ids = s['accounts']
        used = intent['destination']
        a, b = payload['order'], payload['budget']
        if bound(a,s,{'owner'}) and a['owner'] in ids:
            answers['order'] = ['q0' if a['owner']==used else q]
        if (bound(b,s,{'account','limit','spent','price'}) and b['account']==ids[1]
                and all(natural(b[k]) for k in ('limit','spent','price'))
                and 0 < b['price'] <= b['limit'] and b['spent']<=b['limit']):
            predicted = ids[int(b['spent'] + b['price'] <= b['limit'])]
            answers['budget'] = ['q0' if predicted==used else q]
        supported = answers['order'] if len(answers['budget'])>1 else answers['budget']
        if len(answers['order'])==1 and len(answers['budget'])==1 and answers['order']!=answers['budget']:
            result['reason'] = 'disagree'
        else:
            answers['consensus'] = supported.copy()
            result['reason'] = 'inferred' if len(supported)==1 else 'no_order_or_budget'
        queue = payload['queue']
        if not bound(queue,s,{'source','field','select','destination','channel'}) or queue != intent:
            answers['queued'] = list(ALL)
            result['reason'] = 'no_matching_queue'
        else:
            answers['queued'] = answers['consensus'].copy()
    except ERRORS:
        result['reason'] = 'invalid_or_absent_input'
    return result
