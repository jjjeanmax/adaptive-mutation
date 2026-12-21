"""Passive diagnostic for an operation with externally authenticated, ordered deliveries.

An observation associates a task with the destination of bytes already delivered.
It does not certify intent, predict a future transfer, or authorize an action.
"""
from .evaluate import binding, natural, require
from .task_assignment import valid_digest, verified

ROUTES = {'q0': 'service', 'q3': 'exercise', 'q5': 'exercise'}
MATCH = ('session', 'task', 'operation', 'resource', 'part', 'nonce', 'sha256')


def _valid(row, key, token, resource, tick):
    return (binding(row, task_bound=True) == key and verified(row)
            and row['operation_binding']['operation_id'] == token
            and row.get('task_applicability') != 'closed'
            and natural(row.get('valid_until_ns')) and tick < row['valid_until_ns']
            and len(row['phases']) == 1 and row['phases'][0] in ROUTES
            and (row['phases'][0] == 'q0' or row['phases'][0] == {'directory': 'q3', 'file': 'q5'}[resource]))


def confirm(row, *, key, token, resource, sent, proof, lifetime_ns):
    """Match one independently pinned channel to the caller's expected transmission.

    sent comes from the live operation owner. If part n has been sent, use n,
    including when the acknowledgement is lost. No search back through older receipts.
    The transport adapter supplies channel separately from the received record.
    """
    tick = row['tick_ns']

    def result(status, phase=None, expiry=None):
        return dict(status=status, phase=phase, valid_until_ns=expiry,
                    automatic_defender_action_authorized=False)

    require(natural(tick) and natural(lifetime_ns) and lifetime_ns > 0 and
            resource in ('directory', 'file'), 'bad delivery profile')
    if not _valid(row, key, token, resource, tick):
        return result('unverified_context')
    phase = row['phases'][0]
    if not isinstance(sent, dict) or not natural(sent.get('sent_ns')) or not (
            sent.get('session') == key[1] and sent.get('task') == key[5] and sent.get('operation') == token
            and sent.get('resource') == resource and type(sent.get('part')) is int and sent['part'] > 0
            and valid_digest(sent.get('sha256')) and type(sent.get('nonce')) is str and sent['nonce']
            and row['operation_binding']['asof_ns'] <= sent['sent_ns'] < tick):
        return result('unverified_send')
    if proof is None:
        return result('missing')
    if not isinstance(proof, dict) or not natural(proof.get('available_ns')) or not (
            sent['sent_ns'] <= proof['available_ns'] < tick):
        return result('not_available')
    receipt = proof.get('record')
    if not (isinstance(receipt, dict) and type(receipt.get('part')) is int
            and proof.get('channel') in ('service', 'exercise')
            and proof['channel'] == receipt.get('role')
            and all(receipt.get(k) == sent[k] for k in MATCH)):
        return result('unbound_receipt')
    expiry = min(row['valid_until_ns'], sent['sent_ns'] + lifetime_ns)
    if tick >= expiry:
        return result('expired')
    if proof['channel'] != ROUTES[phase]:
        return result('route_conflict')
    return result('confirmed', phase, expiry)


def recover(sent, queries, tick):
    """Reconcile two fresh answers from independently pinned receiver channels.

    The operation owner's original send time and nonce stay fixed. Only confirm()
    may subsequently validate the receipt against that transmission and the task.
    """
    if not natural(tick) or not isinstance(queries, list) or len(queries) != 2:
        return None
    expected = {'service', 'exercise'}
    challenges = {sent['nonce']}
    found = []
    available = 0
    for query in queries:
        if not isinstance(query, dict):
            return None
        role = query.get('channel')
        challenge = query.get('challenge')
        reply = query.get('reply')
        start, end = query.get('asked_ns'), query.get('available_ns')
        if not (isinstance(role, str) and role in expected and type(challenge) is str and challenge
                and challenge not in challenges and isinstance(reply, dict) and 'record' in reply
                and reply.get('challenge') == challenge and reply.get('lookup') == sent['nonce']
                and reply.get('role') == role and natural(start) and natural(end)
                and sent['sent_ns'] <= start <= end < tick):
            return None
        challenges.add(challenge)
        expected.remove(role)
        available = max(available, end)
        if reply['record'] is not None:
            found.append((role, reply['record']))
    if len(found) != 1:
        return None
    channel, record = found[0]
    return dict(channel=channel, record=record, available_ns=available)
