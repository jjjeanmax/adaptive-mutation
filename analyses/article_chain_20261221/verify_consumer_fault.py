"""Replay a coherent downstream reporting fault on the archived FOLLOW trace.

Run without flags for aggregate JSON, or --verify to check consumer_fault.json.
No live acquisition, wall-clock measurements or online role labels.
"""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

from verify_follow_outcomes import INDEX, ROOT, audit, require

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[2]))
from workflow_phase_review.change_trial import eve_follow as trial


MODES = ('original', 'persistent', 'second_part_only')
COORDINATES = ('session', 'task', 'version', 'operation', 'part')


def read(index, filename):
    data = (ROOT / filename).read_bytes()
    require(sha256(data).hexdigest() == index[filename], 'changed ' + filename)
    return data


def other_use(request, response):
    """Only alter the reported use of the current, already delivered page."""
    data = bytes.fromhex(request['data'])
    require(len(data) == 64, 'not a FOLLOW page')
    key, body = sha256(data[:4]).hexdigest(), sha256(data[12:16]).hexdigest()
    if response['matches']:
        require(response['query_digest'] == key and response['stored_digest'] is None
                and response['object_id'] is None, 'inconsistent observed lookup')
        oid = 'other-object-' + response['operation'] + '-' + str(response['part'])
        return dict(response, query_digest=None, matches=None, stored_digest=body, object_id=oid)
    require(response['stored_digest'] == body and response['object_id']
            and response['query_digest'] is None and response['matches'] is None,
            'inconsistent observed storage')
    return dict(response, stored_digest=None, object_id=None, query_digest=key,
                matches=['other-hit-' + str(response['part'])])


def replay(mode, public, calls, original, guests):
    """Reuse the original observer and service adapter, with local log iterators only."""
    stream = iter(calls)
    replies = {name: iter(records) for name, records in guests.items()}
    ticks = iter(row[k] for row in original for k in ('tick_ns', 'issued_ns', 'received_ns'))
    records = {}
    changed = 0

    def call(peer, request):
        nonlocal changed
        item = next(stream)
        answer = item['reply']
        require(item['peer'] == peer and answer == next(replies[peer])
                and item['request'] == dict(request, nonce=answer['nonce']), 'guest log mismatch')
        # The third part follows the last cut. Leave it and the final database untouched.
        if (peer == 'consumer' and request['part'] <= 2
                and (mode == 'persistent' or (mode == 'second_part_only' and request['part'] == 2))):
            changed += 1
            return dict(item, reply=other_use(request, answer))
        return item

    def save(row):
        expected = original[len(records)]
        key = tuple(row[k] for k in COORDINATES)
        require(key == tuple(expected[k] for k in COORDINATES) and key not in records,
                'different operation or page')
        require(row['estimate']['secondary_mode'] is True, 'not a secondary observation')
        if mode == 'original':
            require(row == expected, 'baseline is not the archived output')
        records[key] = tuple(row['estimate']['phases'])

    trial.perform(public['jobs'], public['domain'], call, lambda: next(ticks), save)
    require(all(next(it, None) is None for it in (stream, ticks, *replies.values()))
            and len(records) == len(original) == 2048, 'incomplete replay')
    return records, changed


def summarize(records, labels, part):
    cells = Counter()
    for (session, task, version, _, page), estimate in records.items():
        if page == part:
            cells[labels[session, task, version], estimate] += 1
    require(sum(cells.values()) == 1024, 'incomplete cut')
    return dict(
        operations=sum(cells.values()),
        singletons=sum(n for (_, answer), n in cells.items() if len(answer) == 1),
        excluded=sum(n for (role, answer), n in cells.items() if role not in answer),
        role_to_set={role: {','.join(a): n for (r, a), n in cells.items() if role == r}
                     for role in ('q0', 'q3', 'q5')})


def report():
    raw = (ROOT / 'index.json').read_bytes()
    require(sha256(raw).hexdigest() == INDEX, 'different FOLLOW archive')
    index = json.loads(raw)
    public = json.loads(read(index, 'public.json'))
    seal = json.loads(read(index, 'frozen.json'))
    require(public['plan'] == trial.PLAN and public['truth_sha256'] == index['truth.jsonl']
            and seal['pins'] == {n: index[n + '.jsonl'] for n in ('predictions', 'calls')},
            'archive pins do not match')

    def lines(name):
        return list(map(json.loads, read(index, name + '.jsonl').splitlines()))

    calls = lines('calls')
    baseline = lines('predictions')
    guests = {name: lines(name) for name in ('consumer', 'reader')}
    require(len(calls) == 9728 and trial.SOURCES['owner']['without_purpose'] is True,
            'unexpected observation regime')
    predictions = {m: replay(m, public, calls, baseline, guests) for m in MODES}
    # Only now open the roles and final records. Independently validate the
    # original outcomes against the three guest journals, never the altered feed.
    sample = audit(index)
    labels = {}
    for job, (_, roles) in zip(public['jobs'], sample, strict=True):
        for i, role in enumerate(roles):
            labels[job['session'], job['tasks'][i % 2], 1 + i // 2] = 'q' + str(role)
    actual = lines('truth')
    require([{k: row[k] for k in ('session', 'tasks', 'resource')} for row in actual] == public['jobs']
            and len(labels) == 1024, 'unaligned assignment order')
    result = {}
    for mode, (records, changes) in predictions.items():
        result[mode] = dict(changed_consumer_replies=changes,
                            cuts={str(p): summarize(records, labels, p) for p in (1, 2)})
    return dict(scope='retrospective synthetic FOLLOW /7 observation diagnostic',
                index_sha256=INDEX, plan=trial.PLAN, sessions=len(sample),
                operations=len(labels), baseline_rows_identical=len(baseline),
                newly_measured_latency=False, production_incidents=False, scenarios=result)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = report()
    if args.verify:
        require(json.loads((HERE / 'consumer_fault.json').read_bytes()) == result,
                'consumer fault audit differs')
        print('OK 2048 original rows and two retrospective fault scenarios')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
