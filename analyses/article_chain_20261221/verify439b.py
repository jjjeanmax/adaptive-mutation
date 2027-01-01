"""Verify released sums and logical consequences of the four schedules.

Individual trigger clocks, IPC messages and raw outcomes are not recoverable
from the totals. Verification of those was performed in the capture process.
"""
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent
KINDS = ('write', 'handoff', 'twice', 'cancel')
METHODS = ('sender', 'handler', 'first', 'group', 'direct', 'snapshot', 'lost', 'unknown')


def check(condition, *details):
    if not condition:
        raise ValueError(details)


def verify(doc, seal):
    check(doc['seal']==seal and seal['blocks']==96 and seal['executions']==192, 'seal')
    check(len(bytes.fromhex(seal['observations']))==32, 'fingerprint')
    check(doc['writes']==168 and doc['cancels']==24, 'actions')
    check(doc['percentiles']==[0,50,95,100], 'percentiles')
    check(len(doc['gap_ns'])==4 and doc['gap_ns']==sorted(doc['gap_ns'])
          and doc['gap_ns'][0]>0, 'order')
    totals = doc['counters']
    check(set(totals)==set(KINDS) | {'all'}, 'schedules')
    for group, methods in totals.items():
        check(set(methods)==set(METHODS), group)
        n = 96 if group=='all' else 24
        for mode, c in methods.items():
            label = (group,mode)
            check(all(type(x) is int and x>=0 for x in c.values()), label)
            check(c['pairs']==n and c['replay_accepted']==0, label)
            check(c['absent']+c['issued']==2*n, label)
            check(c['late']+c['timely']+c['early']==c['issued'], label)
            check(c['early_side']+c['late_side']==c['timely'], label)
            check(c['early_side']<=n and c['late_side']<=n, label)
            check(max(0,c['timely']-n)<=c['both_timely']<=min(c['early_side'],c['late_side']),label)
            check(c['separated_in_time']<=min(c['both_timely'],c['close_pair'],
                                               c['received_before_second'])<=n, label)
            check(c['received_before_second']<=n, label)
            check(c['close_pair']==(n if mode in ('direct','snapshot','first') else 0), label)
            check(c['close_early']==(n if mode in ('sender','handler') else 0), label)
            check(c['absent']==(2*n if mode in ('lost','unknown') else 0), label)
            if mode not in ('sender','handler','first') or (mode=='first' and group in ('write','cancel')):
                check(c['early']==0, label)
            if mode=='group':
                check(c['received_before_second']==0, label)
            if mode=='first':
                check(c['early']<=min(48,n), label)
            if group=='all':
                for key, amount in c.items():
                    check(amount==sum(totals[k][mode][key] for k in KINDS), label, key)
                delay = doc['received_minus_reference_ns'][mode]
                check(delay==sorted(delay) and len(delay)==(4 if c['issued'] else 0), label)
                if delay:
                    check((delay[0]<0)==bool(c['early']), label)
                    check((delay[-1]>=250_000_000)==bool(c['late']), label)
    for mode in ('direct','snapshot'):
        results = [methods[mode] for methods in totals.values()]
        passed = all(5*c['timely']>=8*c['pairs'] and 5*c['separated_in_time']>=4*c['pairs']
                     for c in results)
        print(mode, 'all conditions pass' if passed else 'criterion missed')


if __name__ == '__main__':
    verify(json.loads((HERE/'results439b.json').read_bytes()),
           json.loads((HERE/'seal439b.json').read_bytes()))
