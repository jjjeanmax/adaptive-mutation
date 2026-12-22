"""Paired repeat of the registered omission rule. Only new predictions have observed timing."""
from collections import Counter
import argparse
import json

if __package__:
    from . import metrics as m, verify as v, observer as o, sensitivity as s
else:
    import metrics as m, verify as v, observer as o, sensitivity as s

PIN = 'eb93304c277ab0759c033690c02a74b02bbb4363bb1471657e43433acf10f1e8'
PLAN = '75f02d88dea01ff12fdb656dae99560b3d5bceef'


def report():
    logs, frozen = v.read(v.ROOT/'repeat',pin=PIN,plan=PLAN,extra=('sensitivity.py','repeat.py'))
    pairs = v.validate(logs,frozen,recovery=True)
    stats = m.report(pairs)
    old,changes = Counter(),Counter()
    late_receipts = []
    prior,_ = v.read(v.ROOT/'measured')
    for key in ('session','tasks','ops'):
        def identifiers(rows):
            return {x for r in rows['predictions'] for x in ([r[key]] if key=='session' else r[key])}
        v.check(identifiers(logs).isdisjoint(identifiers(prior)))
    for i,p in enumerate(logs['predictions']):
        inputs = ({k:p[k] for k in ('session','tasks','ops','version')},
                  *logs['calls'][i*5:i*5+3],p['tick_ns'])
        v.same(s.recover(*inputs),p['answer'])
        baseline = o.estimate(*inputs)
        pair = pairs[i]
        if pair['receipt_ns']>m.LIMIT:
            calls = logs['calls'][i*5:i*5+5]
            start = calls[0]['sent_ns']
            late_receipts.append(dict(pair_number=i+1, condition=pair['condition'],
                received_ns_from_start=pair['elapsed_ns'],receipt_ns_from_start=pair['receipt_ns'],
                exchanges=[dict(peer=x['peer'],sent=x['sent_ns']-start,arrived=x['arrived_ns']-start)
                           for x in calls]))
        for lane,b in zip(pair['lanes'],baseline,strict=True):
            before, after = b['phases']['joint'],lane['phases']['joint']
            y = m.truth(lane)
            old['correct'] += before==[y]
            old['excluded'] += y not in before
            old['ambiguous'] += len(before)>1
            if after!=before:
                changes[str(pair['condition'])] += 1
                old['new_correct_on_changed'] += after==[y]
                old['new_excluded_on_changed'] += y not in after
                old['lost_correct'] += before==[y]
    # New archive only, same post-hoc grouping as in sensitivity.py. Under
    # conditions 2 and 4 the observed directions already match the exact debit.
    rows = list(m.observations(m.index(pairs)))
    v.check(all(w['directions']==[w['actual']] for p in pairs
                if p['condition'] in (2,4) for w in p['lanes']))
    check = {q:s.conditional(rows,q) for q in m.PHASES[1:]}
    return dict(sha256=PIN,plan=PLAN,late_receipts=late_receipts,paired_replay=dict(old_untimed=dict(old),
                changes_by_condition=dict(changes)),first_by_phase=check,**stats)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify',action='store_true')
    args = parser.parse_args()
    result = report()
    if args.verify:
        v.same(result,json.loads((v.ROOT/'repeat_result.json').read_bytes()))
        print('OK 1200 new pairs, 2400 paired replays and 9600 delivery records')
    else:
        print(json.dumps(result,sort_keys=True,indent=2))
