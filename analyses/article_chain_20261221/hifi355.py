"""Aggregate six closed Hifi records. Read only the published receipt IDs from stdin.

The report gives their order. No transaction submission, tracing, code retrieval,
or raw response output. Requires only the Python standard library.
"""
import json
import re
import sys
import time
from collections import Counter
from hashlib import sha256
from itertools import combinations, product
from urllib.error import URLError
from urllib.request import Request, urlopen


URL = 'https://ethereum-rpc.publicnode.com'
SELECTION = '7599a370c8d7f0b5b43f29f22497de7311f44b1634a89f8672867060a68b0737'
# Positions refer to hyperlinks in the operator's December 2 retrospective.
EVENTS = ('submitted', 'queued', 'executed', 'cancelled', 'submitted', 'executed')
GROUP = (0, 0, 0, 1, 2, 2)
# Independent, retrospective owner descriptions, never input to grouping.
OUTCOME = ('incident', 'cancelled', 'recovery')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def selection(text):
    ids = re.findall(r'(?<![a-zA-Z0-9])0x[0-9a-f]{64}(?![a-zA-Z0-9])', text.lower())
    require(len(ids) == len(set(ids)) == 6, 'Provide six distinct receipt links in report order.')
    require(sha256(' '.join(ids).encode('ascii')).hexdigest() == SELECTION,
            'Selection or order differs from HIFI355.md.')
    return ids


def read_public(method, params):
    require(method in {'eth_getTransactionReceipt', 'eth_getBlockByNumber'}, 'Read only.')
    body = json.dumps(dict(jsonrpc='2.0', id=1, method=method, params=params)).encode()
    for attempt in range(5):
        if attempt:
            time.sleep(2 ** (attempt - 1))
        req = Request(URL, data=body, headers={'Content-Type': 'application/json'})
        try:
            with urlopen(req, timeout=15) as response:
                obj = json.load(response)
        except (URLError, TimeoutError, json.JSONDecodeError):
            continue
        if obj.get('id') == 1 and isinstance(obj.get('result'), dict):
            return obj['result']
    raise RuntimeError('No complete public result. Do not treat this as a negative observation.')


def receipt(key):
    record = read_public('eth_getTransactionReceipt', [key])
    require(record['transactionHash'] == key and record['status'] == '0x1',
            'Receipt mismatch or unsuccessful execution.')
    block = read_public('eth_getBlockByNumber', [record['blockNumber'], False])
    require(block['hash'] == record['blockHash'] and block['number'] == record['blockNumber']
            and block['transactions'][int(record['transactionIndex'], 16)] == key,
            'Block does not corroborate receipt.')
    events = []
    for log in record['logs']:
        if log['address'] == record['to'] and log.get('topics'):
            require(log['transactionHash'] == key and log['blockHash'] == block['hash']
                    and not log.get('removed', False), 'Unconfirmed event.')
            # First word only, used for grouping references to the same decision.
            if len(log['data']) >= 66:
                events.append((log['topics'][0], log['data'][2:66]))
    return record['to'], int(block['timestamp'], 16), events


def summarize(rows):
    require(len(rows) == 6 and len({r[0] for r in rows}) == 1, 'Expected one service.')
    times = [r[1] for r in rows]
    require(all(a < b for a, b in zip(times, times[1:])), 'Unexpected order.')
    # Fit the linkage pattern to event identifiers, without using the exact
    # numbers of the proposals as a predictor or publishing those numbers.
    matches = []
    for candidate in product(*(row[2] for row in rows)):
        topics, groups = zip(*candidate)
        if all((topics[i] == topics[j]) == (EVENTS[i] == EVENTS[j])
               and (groups[i] == groups[j]) == (GROUP[i] == GROUP[j])
               for i in range(6) for j in range(i)):
            matches.append(candidate)
    require(len(matches) == 1, 'Ambiguous event grouping.')
    submits = [i for i, stage in enumerate(EVENTS) if stage == 'submitted']
    ends = [i for i, stage in enumerate(EVENTS) if stage == 'executed']
    delays = [times[b] - times[a] for a, b in zip(submits, ends)]
    cross = sum(rows[i][0] == rows[j][0] and matches[0][i][0] == matches[0][j][0]
                and OUTCOME[GROUP[i]] != OUTCOME[GROUP[j]]
                for i, j in combinations(ends, 2))
    return {
        'verified_receipts': len(rows),
        'different_decisions': len(set(GROUP)),
        'stages_in_selection': dict(Counter(EVENTS)),
        'execution_event_types': len({matches[0][i][0] for i in ends}),
        'execution_service_count': len({rows[i][0] for i in ends}),
        'submission_to_execution_s_in_report_order': delays,
        'queue_to_execution_s_for_documented_pair': times[2] - times[1],
        'cross_label_pairs_at_same_service_and_event_type': cross,
    }


if __name__ == '__main__':
    chosen = selection(sys.stdin.read())
    print(json.dumps(summarize([receipt(key) for key in chosen]), sort_keys=True))
