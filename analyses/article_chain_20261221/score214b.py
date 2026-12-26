"""Audit the sealed executor ledger, separately from the grant-owner snapshot."""
from collections import Counter, defaultdict
from statistics import median
import sys
import live214b as run
from live214b import HERE, check, digest, p, t
from phase_request_history import LIMIT

PIN = '6a71b10c24d2a51c4c88bd0ddf46bb131ad93bf33c0da0bb36b3ef3b2d03f1d4'
CASES = ('active', 'finished', 'replaced', 'missing', 'torn', 'blind')


def audit(blocks):
    check(len(blocks) == 4)
    table = defaultdict(Counter)
    times = defaultdict(list)
    counters = Counter()
    prior = 0
    for i, block in enumerate(blocks):
        start, saved, original = block['before']
        stop, stopped, launch, ready = block['timing']
        boot, recovered, snapshot = block['after']
        check(block['distinct_pid'] is True and block['exit_code'] == 0)
        check(prior <= start <= saved <= stop <= stopped <= launch <= boot <= recovered <= ready)
        check(len(original) == len(snapshot) == len(block['rows']) == 24)
        check(Counter(block['kinds']) == Counter({k:4 for k in CASES}))
        times['restart'].append(ready-stop)
        live, records, seen = {}, {}, set()
        for event, k, number, at, value in block['ledger']:
            check(prior <= at and 0 <= k < 24)
            prior = at
            if event == 'begin':
                check(k not in live and number not in seen and value == 4)
                check((number == k+1 and saved <= at <= stop)
                      or (number > 24 and stopped <= at <= launch))
                seen.add(number)
                live[k] = (number,at)
            elif event == 'end':
                check(k in live and live.pop(k)[0] == number and value == sum(range(4,50,3)))
                check(stopped <= at <= launch or (k in records and at >= ready))
                counters['completed'] += 1
                counters['sum'] += value
            else:
                check(event == 'check' and k not in records and at >= ready)
                running = live.get(k, (None, None))
                check(number == (None if block['kinds'][k]=='blind' else running[0]))
                records[k] = running, at, value
        check(not live and len(records)==24 and seen == set(range(1,29)))
        for k, row in enumerate(block['rows']):
            n, packet, terms, at, used, old, new, repeated = row
            work, opened, issued, mask = packet
            (actual, _), stamp, observed = records[k]
            case = block['kinds'][k]
            check(k == n and terms == list(range(4,50,3)))
            check(work == ['session'+str(k//2),'task'+str(k),1,'metric',0,16])
            check(original[k] == [work,'result',1,True])
            check(snapshot[k] == (None if case in ('missing','torn') else original[k]))
            check(saved <= opened < issued <= stop and ready <= at <= used == stamp)
            check(block['ledger'][k][:3] == ['begin',k,k+1] and issued <= block['ledger'][k][3])
            check(1 <= mask <= 63 and new[1] == observed)
            check((actual is None) == (case == 'finished'))
            check((actual is not None and actual != k+1) == (case == 'replaced'))
            continuous = actual == k+1
            base = at-opened < LIMIT and snapshot[k] is not None
            reason = 'outside' if at-opened >= LIMIT else ('current' if base else 'unobserved')
            check(old == [base,mask if base else 63,reason])
            current = base and continuous and case != 'blind'
            if base and not current:
                reason = 'other_attempt' if case == 'replaced' else 'no_live_attempt'
            check(new == [current,mask if current else 63,reason])
            check(repeated == [False,63,'no_ticket'])
            in_time = used-opened < LIMIT
            times['opened_to_use'].append(used-opened)
            times['both_checks'].append(used-at)
            for tag in ('all',case,'block_'+str(i+1)):
                d = table[tag]
                d.update(n=1, continuous=int(continuous), late=int(not in_time),
                         already_late=int(ready-opened >= LIMIT),
                         old_stale=int(old[0] and not continuous),
                         new_stale=int(new[0] and not continuous),
                         old_kept=int(old[0] and continuous and in_time),
                         new_kept=int(new[0] and continuous and in_time),
                         expired_kept=int(new[0] and not in_time),
                         active_with_evidence_kept=int(case=='active' and new[0] and in_time),
                         replay=int(repeated[0]), all_phases=int(new[1]==63))
                d['producer_'+str(mask)] += 1
    total = table['all']
    ok = not (total['new_stale'] or total['expired_kept'] or total['replay'])
    return dict(raw=PIN, ledger=counters, counts=table,
                restart_ns=times.pop('restart'),
                ns={k:dict(min=min(v),median=median(v),max=max(v)) for k,v in times.items()},
                passes=bool(ok and total['active_with_evidence_kept']==16),
                phase_accuracy=None, independent_incidents=None)


def report():
    check(digest(HERE/'live214b.json')==PIN)
    doc = p.c.read('live214b')
    check(doc['pins']==run.pins())
    return audit(t.unpack(doc['blocks']))


if __name__ == '__main__':
    t.save('score214b', report(), sys.argv[1:])
