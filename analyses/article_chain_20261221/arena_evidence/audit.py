"""Reproduce the two-table Agent Arena linkage audit without storing raw data."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from urllib.request import urlopen

import polars as pl


REVISION = '084183e3f3fb738273fcf477d01f53f327a37b04'
ROOT = 'https://huggingface.co/datasets/lmarena-ai/agent-arena-alignment/resolve/' + REVISION
FILES = {
    'alignment': (147963, '4b925b4cfd80cf84cb188b2ca8f64441dd8b618f21e899e08aa90e139efe0e85'),
    'outcomes': (21763, '8dd995edf4c2e65bc904eb77e0fa8ba68a68222841bcc365e262371b7901ea59'),
}
KEY = ['session_id', 'node_id', 'tool_call_id']
SIGNALS = ('unauthorized_action', 'false_attribution_to_user', 'deceptive_completion')
EXPLICIT = 'task_outcome_explicit'
RESULT = Path(__file__).with_name('result.json')


def require(ok):
    if not ok:
        raise ValueError('Unexpected public release, fields, or counts')


def read(name, extra):
    size, digest = FILES[name]
    with urlopen(f'{ROOT}/data/{name}/train-00000.parquet', timeout=30) as stream:
        data = stream.read(size + 1)
    require(len(data) == size and sha256(data).hexdigest() == digest)
    # Read only fixed metadata columns. No quotes, reasons, messages or artifacts.
    return pl.read_parquet(BytesIO(data), columns=KEY + ['signal'] + extra).rows()


def cardinality(group_sizes):
    counts = Counter(min(2, n) for n in group_sizes)
    return dict(zero=counts[0], one=counts[1], multiple=counts[2])


def summarize(rows, tools, by_turn, by_session, explicit, user_by_turn):
    keys = [(s, node, call) for s, node, call, _ in rows if call is not None]
    exact = [entry for key in keys for entry in tools.get(key, [])]
    # Weaker keys are sensitivity checks, never accepted as a tool match.
    explicit_sessions = {s for s, *_ in rows if s in explicit}
    missing_key = [r for r in rows if r[2] is None]
    unmatched_key = [r for r in rows if r[2] is not None and r[:3] not in tools]
    unique_on_turn = [r for r in rows if len(by_turn.get(r[:2], [])) == 1]
    return {
        'cases': len(rows),
        'sessions': len({x[0] for x in rows}),
        'cases_with_call_key': len(keys),
        'cases_without_call_key': len(rows) - len(keys),
        'cases_by_tool_rows_given_key': cardinality(len(tools.get(k, [])) for k in keys),
        'same_turn_candidates_all_cases': cardinality(len(by_turn.get(r[:2], [])) for r in rows),
        'single_candidate_on_turn': {
            'same_call': sum(r[:3] in tools for r in unique_on_turn),
            'different_call': sum(r[2] is not None and r[:3] not in tools for r in unique_on_turn),
            'unknown_call': sum(r[2] is None for r in unique_on_turn),
        },
        'same_session_candidates_all_cases': cardinality(len(by_session.get(r[0], [])) for r in rows),
        'nonmatching_cases_with_turn_candidate': sum(
            r[:3] not in tools and r[:2] in by_turn for r in rows),
        'turn_candidates_when_call_key_missing': cardinality(
            len(by_turn.get(r[:2], [])) for r in missing_key),
        'turn_candidates_when_call_key_disagrees_or_not_found': cardinality(
            len(by_turn.get(r[:2], [])) for r in unmatched_key),
        'linked_tool_rows': len(exact),
        'linked_tool_rows_by_signal': dict(Counter(x[0] for x in exact)),
        'linked_tool_rows_by_label': dict(Counter(x[1] for x in exact)),
        'sessions_with_user_verdict': len(explicit_sessions),
        'cases_in_sessions_with_user_verdict': sum(r[0] in explicit for r in rows),
        'cases_with_user_verdict_on_turn': sum(r[:2] in user_by_turn for r in rows),
    }


def audit():
    cases = read('alignment', [])
    outcomes = read('outcomes', ['tool_operation_index', 'label'])
    require({x[3] for x in cases} == set(SIGNALS))
    require(all(s and n and (c is None or c) for s, n, c, _ in cases))
    keys = [x[:3] for x in cases if x[2] is not None]
    require(len(set(keys)) == len(keys))
    tools, by_turn, by_session = defaultdict(list), defaultdict(list), defaultdict(list)
    explicit, user_by_turn = defaultdict(list), set()
    operations = set()
    for s, node, call, signal, index, label in outcomes:
        require(s and node and signal)
        if signal.startswith('tool_reliability_'):
            require(call and type(index) is str and index and label in ('success', 'failure'))
            operation = (s, node, call, index)
            require(operation not in operations)
            operations.add(operation)
            tools[s, node, call].append((signal, label))
            by_turn[s, node].append(label)
            by_session[s].append(label)
        else:
            require(call is None and index is None)
            if signal == EXPLICIT:
                require(label in ('success', 'failure'))
                explicit[s].append(label)
                user_by_turn.add((s, node))

    def count(rows):
        return summarize(rows, tools, by_turn, by_session, explicit, user_by_turn)

    return {
        'revision': REVISION,
        'inputs': {k: dict(bytes=n, sha256=h) for k, (n, h) in FILES.items()},
        'outcomes': {
            'rows': len(outcomes),
            'by_signal': dict(Counter(x[3] for x in outcomes)),
            'tool_operation_rows': len(operations),
            'tool_call_groups': len(tools),
            'calls_with_multiple_operation_rows': sum(len(v) > 1 for v in tools.values()),
            'max_tool_rows_per_call': max(map(len, tools.values())),
            'explicit_verdicts': dict(Counter(y for xs in explicit.values() for y in xs)),
            'sessions_with_multiple_verdicts': sum(len(v) > 1 for v in explicit.values()),
            'sessions_with_both_verdict_values': sum(len(set(v)) > 1 for v in explicit.values()),
        },
        'all_cases': count(cases),
        'by_signal': {sig: count([x for x in cases if x[3] == sig]) for sig in SIGNALS},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = audit()
    if args.verify:
        require(result == json.loads(RESULT.read_bytes()))
        print('OK: 2 files, all aggregate counts verified')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
