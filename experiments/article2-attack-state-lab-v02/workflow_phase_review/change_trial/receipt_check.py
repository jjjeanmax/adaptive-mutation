"""Recount both frozen trials directly from the executor and the two ends of each pipe."""
from collections import Counter
import hashlib
import json
from pathlib import Path


HERE = Path(__file__).parent
PINS = {'measured': '8f5d8a9383b7340117ed09f4849e6e87d31a306991f4be1af5de2eb06da54bd8',
        'dual_measured': 'f1fda65863554be366fee550b384a5911bc8729defd4659eb7d8a67a63e74a74'}


def check(ok):
    if not ok:
        raise ValueError('inconsistent task, receipt, reference interval or aggregate')


def recount(trial):
    raw = (HERE / trial / 'raw.jsonl').read_bytes()
    check(hashlib.sha256(raw).hexdigest() == PINS[trial])
    expected = json.loads((HERE / trial / 'results.json').read_bytes())
    counts, latencies, pairs = {}, {}, {}
    for line in raw.splitlines():
        record = json.loads(line)
        name = record['condition'] + '_' + record['assignment']
        exercise = record['assignment'] == 'exercise'
        reference = ['q0', 'q3', 'q5'] if exercise else ['q0'] * 3
        ledger = record['ledger']
        valid = {}
        for method, archive in record.get('captures', {'queue': record}).items():
            key = name, method
            c, delays = counts.setdefault(key, Counter()), latencies.setdefault(key, [])
            data = archive['files']
            cfg = json.loads(data['config.json'])
            sent = [json.loads(v) for v in data['output/predictions.jsonl'].splitlines()]
            received = json.loads(data['output/receiver.json'])['receipts']
            check(len(sent) == len(received) == cfg['tick_count'] == 18)
            first = [None] * 3
            for i, (row, ack) in enumerate(zip(sent, received, strict=True), 1):
                check(all(row[k] == ack[k] == cfg[k] for k in ('binding', 'task_id')))
                t = cfg['origin_ns'] + i * 50_000_000
                stamp = ack['received_ns']
                check(ack['receiver_clock_domain'] == cfg['binding'][4])
                check(t == row['tick_ns'] == ack['tick_ns'] and t <= row['issued_ns'] <= stamp)
                phases = ack['observed_phase_sets']['combined']
                check(phases == row['phases'])
                ix, = [j for j, op in enumerate(ledger) if op['start_ns'] <= t < op['end_ns']]
                correct = phases == [reference[ix]]
                c['ticks'] += 1
                c['wrong_singleton'] += len(phases) == 1 and not correct
                c['excluded'] += reference[ix] not in phases
                c['ambiguous'] += len(phases) > 1
                if (correct and stamp <= t + 40_000_000 and stamp < row['valid_until_ns']
                        and 'input_error' not in row and row['task_applicability'] == 'unverified'
                        and stamp < (ledger[ix] if exercise else ledger[-1])['end_ns']):
                    c['current_correct'] += 1
                    if first[ix] is None:
                        first[ix] = stamp
            if exercise:
                valid[method] = []
                for i in (1, 2):
                    check(ledger[i-1]['end_ns'] == ledger[i]['start_ns'])
                    both = first[i-1] is not None and first[i] is not None
                    c['both_current'] += both
                    valid[method].append(both)
                    if first[i] is not None:
                        delays.append(first[i] - ledger[i]['start_ns'])
        if exercise and 'dual' in valid:
            p = pairs.setdefault(name, Counter())
            for a, b in zip(valid['queue'], valid['dual'], strict=True):
                p['both' if a and b else 'dual_only' if b else 'queue_only' if a else 'neither'] += 1
    for (name, method), c in counts.items():
        result = expected['groups'][name]
        if name in pairs:
            check(Counter(result['paired_changes']) == pairs[name])
        endpoint = result.get(method, result)
        r = endpoint['task_changes']['all']
        check(c['ticks'] == r['ticks'] == 54)
        check(c['excluded'] == endpoint['all']['combined']['truth_exclusion_count_bounds'][0])
        check(all(c[k] == r['combined'][k] for k in ('both_current','wrong_singleton','ambiguous','current_correct')))
        check(sorted(latencies[name, method]) == r['combined']['first_observed_new_delays_ns'])
    check(len(counts) == (6 if trial == 'measured' else 16))
    return sum(counts.values(), Counter())


if __name__ == '__main__':
    for path in PINS:
        print(path, dict(recount(path)))
