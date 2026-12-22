"""Necessary timing conditions on the measured schedule. No artificial affiliations."""
from collections import Counter
import json
from pathlib import Path
import sys

from verify_store_observations import load, require, ROOT, INDEX


def ceiling(values, n, num=4, den=5):
    """Latest nonnegative constant delay fitting at least ceil(n*num/den) opportunities."""
    require(0 < num <= den and n > 0 and len(values) <= n, 'invalid group')
    target = (n*num + den-1)//den
    if len(values)<target:
        return None
    limit = sorted(values,reverse=True)[target-1]
    require(sum(v>=limit for v in values)>=target and sum(v>limit for v in values)<target,
            'incorrect integer boundary')
    return limit


def report():
    public, rows = load(ROOT,INDEX)
    labels = {}
    for roster,row in zip(public['jobs'],rows('truth'),strict=True):
        require(row['tasks']==roster['tasks'] and row['session']==roster['session'],'bad enrollment')
        for i,r in enumerate(row['bits']):
            labels[row['session'],row['tasks'][i%2],1+i//2] = 'q'+str(r)
    events = {}
    for item in rows('calls'):
        e = item['reply']
        name = e['op'] if item['peer']=='reader' else item['peer']
        if name=='close':
            continue
        key = (e['session'],e['task'],e['version'],e['operation'],name,e.get('part',e.get('parts')))
        require(key not in events and item['sent_ns']<=item['arrived_ns'],'invalid timing record')
        events[key] = item['sent_ns'],item['arrived_ns']
    records = {1:{},2:{}}
    for r in rows('predictions'):
        k = r['session'],r['task'],r['version'],r['operation']
        p = r['part']
        start,registered = events[k+('begin',0)]
        audit = events[k+('audit',p)][1]
        cut = events[k+('current',p)][1]
        next_send = events[k+('deliver',p+1)][0]
        require(k not in records[p] and r['start_ns']==start and r['current_ns']==cut and
                start<=registered<=audit<=cut<r['tick_ns']<=r['issued_ns']<=r['received_ns'],
                'wrong operation or cut')
        # A new item in a complete frame must already be confirmed at the
        # service cut. Delivery must strictly precede the decision tick.
        records[p][k] = dict(role=labels[k[:3]], timely=(r['received_ns']-start<=250_000_000 and
                             r['received_ns']<next_send), from_registration_ns=cut-registered,
                             from_audit_ns=cut-audit,transport_after_cut_ns=r['tick_ns']-1-cut)
    require(records[1].keys()==records[2].keys() and len(records[2])==1024,'missing operation')
    result = {}
    for cut,entries in records.items():
        require(Counter(x['role'] for x in entries.values())=={'q0':512,'q3':256,'q5':256},'bad strata')
        summary = {}
        for role in ('q0','q3','q5'):
            subset = [r for r in entries.values() if r['role']==role]
            on_time = [r for r in subset if r['timely']]
            n = len(subset)
            summary[role] = dict(n=n,required=(4*n+4)//5,timely=len(on_time))
            for k in ('from_registration_ns','from_audit_ns','transport_after_cut_ns'):
                values = [r[k] for r in on_time]
                summary[role][k] = dict(limit=ceiling(values,n),
                                         counts={str(ms):sum(v>=ms*10**6 for v in values)
                                                 for ms in (0,1,2,5,10,20,50,100)})
        limits = {k:min(summary[r][k]['limit'] for r in summary)
                  for k in ('from_registration_ns','from_audit_ns','transport_after_cut_ns')}
        result[str(cut)] = dict(per_role=summary,common_limit_ns=limits)
    return dict(index_sha256=INDEX, by_cut=result,
                scope='Marginal necessities for 4/5 availability per role without rescheduling. No detection claims.')


if __name__=='__main__':
    data = report()
    if sys.argv[1:]==['--verify']:
        require(data==json.loads(Path(__file__).with_name('store_windows.json').read_bytes()),'changed windows')
        print('Checked 2048 timing windows against calls and receipt boundaries.')
    else:
        print(json.dumps(data,indent=2,sort_keys=True))
