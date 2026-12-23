"""Input-domain diagnostic for Claude's proposed one-fact comparison.

Do not modify the frozen rules or impute missing history. Use each recorded
prefix as a control, then mask either fact in a local copy. No service is run.
"""
from collections import Counter
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent/'closed_loop'
sys.path.insert(0, str(ROOT))
from approval49 import observer
from ledger48.observer import view
from reservation import monitor
import operation_control


def rows(name):
    with (ROOT/'approval49'/'observed'/(name+'.jsonl')).open(encoding='utf-8') as f:
        yield from map(json.loads,f)


def evaluate():
    ticks = {r['identity']['operation']:r for r in rows('issued') if 'answer' in r}
    calls = iter(rows('calls'))
    counts = Counter()
    for order in calls:
        first, receipt = next(calls), next(calls)
        for _ in range(11):
            next(calls)
        person = order['reply']['identity']
        event = ticks.pop(person['operation'])
        tick = event['tick']
        policy, seed, records, packet = view(order, first, receipt)
        answer = observer.estimate(person, (policy,seed,records,packet), tick)
        if answer != event['answer']:
            raise ValueError('replay changed')
        monitor.check_inputs(person, records, tick)
        counts['recorded'] += 1
        item = records[1]['reply']['answer']
        saved = item['history']
        for fact in saved:
            item['history'] = [fact]
            name = fact[0]
            try:
                monitor.check_inputs(person, records, tick)
            except ValueError:
                counts[name, 'gate_rejected'] += 1
            for arm in ('phase','observable','ledger_phase','ledger_direct'):
                masked = observer.estimate(person,(arm,seed,records,packet),tick)
                if masked['valid'] is False:
                    counts[name, arm, 'invalid'] += 1
            # This diagnostic bypasses the common check in memory only.
            # It is never executed in the observed series or scored as a choice.
            try:
                operation_control.direct(records, tick)
            except ValueError as exc:
                if 'not enough values to unpack' not in str(exc):
                    raise
                counts[name, 'unpack_error_in_isolation'] += 1
        item['history'] = saved
    if ticks or counts['recorded'] != 1600:
        raise ValueError('incomplete controls')
    for event_type in ('use', 'advertise'):
        if counts[event_type,'gate_rejected'] != 1600:
            raise ValueError('input contract changed')
        for arm in ('phase','observable','ledger_phase','ledger_direct'):
            if counts[event_type,arm,'invalid'] != 1600:
                raise ValueError('arm now accepts a single fact')
        if counts[event_type,'unpack_error_in_isolation'] != 400:
            raise ValueError('direct rule or recorded grants changed')
    return counts


if __name__ == '__main__':
    for label, count in evaluate().items():
        print(label, count)
