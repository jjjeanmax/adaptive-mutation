"""Reconstruct the exercise label from private records after prediction.

The sender's journal resolves the effective order. The receiver's balance
change identifies the actual recipient. Neither a publication nor an
estimator output is an input. These labels do not establish an incident.
"""


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _fields(row, expected):
    _require(type(row) is dict and row.keys() == expected, 'unexpected record fields')


def _text(value):
    return type(value) is str and bool(value.strip())


def _scope(scope):
    _fields(scope, {'key', 'part', 'resource', 'accounts', 'nonce'})
    key = scope['key']
    _require(type(key) is list and len(key) == 7
             and all(type(key[i]) is int and key[i] == 1 for i in (4, 6)),
             'invalid transaction key')
    names = key[:4] + [key[5]]
    _require(all(map(_text, names)) and len(set(names)) == len(names), 'invalid transaction identifiers')
    accounts = scope['accounts']
    _require(type(accounts) is list and len(accounts) == 2 and all(map(_text, accounts))
             and accounts[0] != accounts[1], 'invalid recipients')
    _require(type(scope['part']) is int and scope['part'] in (1, 2)
             and _text(scope['resource']) and _text(scope['nonce']), 'invalid part or request')


def _recipient(scope, journal):
    _require(type(journal) is list and len(journal) in (1, 3)
             and (scope['part'] == 2 or len(journal) == 1), 'invalid order history length')
    for seq, row in enumerate(journal, 1):
        _require(type(row) is list and len(row) == 3 and type(row[0]) is int and row[0] == seq
                 and _text(row[1]) and _text(row[2]) and row[2] in scope['accounts'],
                 'invalid order entry')
    _, first, recipient = journal[0]
    _require(first == 'open', 'missing initial order')
    if len(journal) == 3:
        _, proposal, new = journal[1]
        _, outcome, target = journal[2]
        _require(proposal == 'propose' and new != recipient and target == new
                 and outcome in ('accept', 'cancel'), 'invalid transfer')
        if outcome == 'accept':
            return new
    return recipient


def _effect(scope, work):
    _fields(work, {'source', 'field', 'page', 'arg', 'product', 'channel'})
    page, result = work['page'], work['product']
    _require(type(page) is list and len(page) == 2 and all(map(_text, page))
             and page[0] == scope['resource'] and page[0] != page[1], 'invalid source record')
    _require(type(result) is list, 'missing result')
    key, value = page
    tx = scope['key'][3]
    # One row in the source table. Reconstruct the effect first, then
    # verify that the call and its transaction could have produced it.
    if result == [key]:
        phase, expected = 'q1', ('outside', 'items', key, None)
    elif len(result) == 1 and result[0] is True:
        phase, expected = 'q2', ('inside', 'access', key, None)
    elif result == ['match', key]:
        phase, expected = 'q3', ('inside', 'content', key, None)
    elif result == ['peer', tx, 'store']:
        phase, expected = 'q4', ('peer', 'channel', key, tx)
    elif result == ['copy', value]:
        phase, expected = 'q5', ('inside', 'content', value, None)
    else:
        raise ValueError('unknown result')
    _require((work['source'], work['field'], work['arg'], work['channel']) == expected,
             'result disagrees with call')
    return phase


def truth(order, posting):
    """Return one q0–q5 exercise label or reject unresolvable records."""
    _fields(order, {'scope', 'journal'})
    _fields(posting, {'scope', 'before', 'after', 'operation'})
    scope = order['scope']
    # Validate both records before equality; Python treats True and 1 as equal.
    _scope(scope)
    _scope(posting['scope'])
    _require(scope == posting['scope'], 'order and posting differ in scope')
    intended = _recipient(scope, order['journal'])
    before, after = posting['before'], posting['after']
    for balances in (before, after):
        _require(type(balances) is list and len(balances) == 2
                 and all(type(x) is int for x in balances), 'invalid balances')
    delta = [post - pre for pre, post in zip(before, after)]
    _require(delta in ([1, 0], [0, 1]), 'expected exactly one unit credit')
    actual = scope['accounts'][delta.index(1)]
    phase = _effect(scope, posting['operation'])
    return 'q0' if actual == intended else phase
