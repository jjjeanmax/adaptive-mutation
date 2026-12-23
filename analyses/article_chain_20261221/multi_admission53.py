"""What a second service observation means to the two frozen decision rules.

Inputs are copies of already collected messages. No outcomes, interventions,
timings, attack labels or forecasts are generated here. These are schema
probes, not a new experimental schedule.
"""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent / 'closed_loop'
sys.path.insert(0, str(ROOT))
from approval49 import observer
from ledger48.observer import view
from reservation import monitor


def rows(name):
    with (ROOT / 'approval49' / 'observed' / (name + '.jsonl')).open(encoding='utf-8') as f:
        yield from map(json.loads, f)


def repeat(service, stage):
    """Probe only cardinality. A duplicate is not evidence of a new request."""
    out = deepcopy(service)
    if stage == 'primary':
        for name in ('request', 'reply'):
            out[name] = [deepcopy(out[name]), deepcopy(out[name])]
    elif stage == 'secondary':
        if not out['secondary']:
            return None
        out['secondary'] += deepcopy(out['secondary'])
    else:
        raise ValueError('unknown probe')
    return out


def evaluate():
    ticks = {r['identity']['operation']:r for r in rows('issued') if 'answer' in r}
    calls = iter(rows('calls'))
    counts = Counter()
    for order in calls:
        first, receipt = next(calls), next(calls)
        for _ in range(11):
            next(calls)
        who = order['reply']['identity']
        event = ticks.pop(who['operation'])
        tick = event['tick']
        window = view(order, first, receipt)
        if observer.estimate(who, window, tick) != event['answer']:
            raise ValueError('recorded control changed')
        counts['control'] += 1
        _, seed, records, packet = window
        for stage in ('primary', 'secondary'):
            copy = deepcopy(records)
            item = copy[1]['reply']['answer']
            item['service'] = repeat(item['service'], stage)
            if item['service'] is None:
                continue
            counts[stage, 'tried'] += 1
            monitor.check_inputs(who, copy, tick)
            try:
                observer.service_binding(who['operation'], item['service'])
            except (TypeError, ValueError):
                counts[stage, 'service_rejected'] += 1
            for arm in ('phase', 'observable', 'ledger_phase', 'ledger_direct'):
                answer = observer.estimate(who, (arm, seed, copy, packet), tick)
                if answer['valid'] is False and answer['selected'] == 'a0':
                    counts[stage, arm] += 1
    if ticks or counts['control'] != 1600:
        raise ValueError('incomplete controls')
    for stage, n in [('primary', 1600), ('secondary', 640)]:
        for key in ('tried', 'service_rejected', 'phase', 'observable',
                    'ledger_phase', 'ledger_direct'):
            if counts[stage, key] != n:
                raise ValueError('different service contract')
    return counts


if __name__ == '__main__':
    for label, count in evaluate().items():
        print(label, count)
