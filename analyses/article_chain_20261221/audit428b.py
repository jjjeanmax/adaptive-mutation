"""Independent arithmetic checks of each paired control and block count in 428B."""
from collections import Counter
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent


def check(ok):
    if not ok:
        raise ValueError('inconsistent 428B summary')


def load():
    seal=json.loads((HERE/'seal428b.json').read_bytes())
    doc=json.loads((HERE/'results428b.json').read_bytes())
    check(doc['seal']==seal and seal['blocks']==288 and doc['repeats']==24)
    check(doc['identical']==doc['changed_controls']==48 and doc['dual_controls']==24)
    a=doc['counts']
    methods=('direct','local','bound')
    cases=('base','repeat','neighbour','cancel','changed','continuation',
           'split','contested','dual','current','late_transfer','incomplete')
    check(len(doc['by_block'])==24)
    for m in methods:
        total=a[m+'/all']
        for field in total:
            check(sum(a[m+'/'+case][field] for case in cases)==total[field])
            check(sum(a[m+'/'+who][field] for who in ('primary','neighbour_worker'))==total[field])
        check(sum(block[m] for block in doc['by_block'])==total['strict'])
        for case in (*cases,'all','primary','neighbour_worker'):
            t=a[m+'/'+case]
            ref=a['direct/'+case]
            n=t['n']
            check(n==(576 if case=='all' else 48 if case in cases else 288))
            check(all(type(x) is int and 0<=x<=n for x in t.values()))
            check(t['correct']+t['error']+t['unknown']==n)
            check(t['before_start']<=t['before_read'] and t['window']<=t['before_read'])
            check(t['strict']<=t['timely']<=t['correct'])
            check(t['strict_error']<=t['timely_error']<=t['error'])
            check(t['strict']+t['strict_error']<=t['window'])
            check(t['strict']-ref['strict']==t['gained']-t['lost'])
            for k in ('window','before_read','before_start','applied','secondary','dual'):
                check(t[k]==ref[k])
            if m=='bound':
                check(t['strict']-a['local/'+case]['strict']==t['gain_local']-t['loss_local'])
    for case in cases:
        b=a['bound/'+case]
        check(b['unknown']==(48 if case in ('contested','incomplete') else 0))
        check(b['error']==(48 if case=='late_transfer' else 0))
        check(b['dual']==(24 if case=='dual' else 0))
        check(b['secondary']==(24 if case in ('dual','cancel') else 0))
    check(doc['improved']==(a['bound/all']['strict']>a['direct/all']['strict']
                             and a['bound/all']['error']<=a['direct/all']['error']))
    return a,doc['by_block']


if __name__=='__main__':
    data,blocks=load()
    for arm in ('direct','bound','local'):
        print(arm,data[arm+'/all'])
    for arm in ('direct','local'):
        print('bound vs',arm,sorted(Counter(x['bound']-x[arm] for x in blocks).items()))
