"""Independent transition reconstruction on Decimal archive times and 297 clocks."""
from collections import Counter, defaultdict
from decimal import Decimal as D
from pathlib import Path
import json
import sys
import verify297 as v

LOCK = '63bbe397f91ffce509f987edd4a68d1afe7b4bf32d562a5b92e18d311fe216ff'
NS = D('0.000000001')


def check(root):
    truth = v.reference_views(root)
    limits = v.historic_limits(truth)
    reference = json.loads(v.read('forecasts274d.json'))['records']
    old = v.paired_archive('records277d.zb64',v.LOCK277D)[1]
    history = [v.runs('records276d.zb64',v.BASE),v.runs('records277c.zb64',v.LOCK277C),
               old['old'],old['new']]
    actual,current = v.paired_archive('records297.zb64',LOCK)
    v.require(actual == LOCK)
    totals,by_mode,detail = (defaultdict(Counter) for _ in range(3))
    for i,rec in enumerate(v.order.p.m.source(root)):
        if i not in v.FULL:
            continue
        clients = {c['actual_response_binding']['request_id']:c for c in rec['clients']}
        end = D(str(rec['observation_end_s']))
        agent = {}
        pos = 0
        for e in rec['events']:
            if e['source']!='http' or e['target']=='peer':
                continue
            c = clients[e['request_id']]
            stamp = D(str(e['received_s']))
            if stamp >= end:
                continue
            if c['actor']=='agent':
                agent[pos] = stamp,D(str(c['time_s']))
            pos += 1
        v.require(pos==len(truth[i]))
        examples,common = v.group_data(i,truth[i],reference,limits[i],history,current)
        boundaries = [(D(str(row['time_s'])),row['state']) for row in rec['truth']
                      if D(str(row['time_s']))<end]
        for k,(start,q) in enumerate(boundaries[1:],1):
            finish = boundaries[k+1][0] if k+1<len(boundaries) else end
            deadline = min(finish,start+D('0.250'))
            eligible = [j for j,(at,_) in agent.items() if start < at < finish]
            for m,(left,right,cut) in examples.items():
                for path,clock in zip(v.PATHS,(left,right),strict=True):
                    for tag,positions in (('first',eligible[:1]),('any',eligible)):
                        row = dict(n=1,observed=int(bool(positions)))
                        hits = set()
                        for j in positions:
                            v.require(truth[i][j][0]==q)
                            val = v.assess(clock[j],q,cut[j],common[j])
                            at,back = agent[j]
                            done = at+D(clock[j][8])*NS
                            if val['correct']:
                                hits.add('before_clock')
                            if at < deadline:
                                hits.add('available')
                                if back>at:
                                    hits.add('positive')
                                if val['correct']:
                                    hits.add('correct_available')
                            if val['strict']:
                                hits.add('local')
                                if done < deadline:
                                    hits.add('from_transition')
                                    if done < back:
                                        hits.add('by_return')
                        for key in ('available','positive','before_clock','correct_available',
                                    'local','from_transition','by_return'):
                            row[key] = int(key in hits)
                        name = f'{path}/{tag}'
                        totals[name].update(row)
                        totals[f'{name}/{q}'].update(row)
                        by_mode[f'{name}/{m}'].update(row)
                        detail[f'{name}/{i}/{k}/{q}'].update(row)
    result = json.loads(v.read('bounds297c.json'))
    for key,table in (('totals',totals),('by_mode',by_mode),('detail',detail)):
        v.require(result[key]==table)
        print(key,len(table),'matched')


if __name__=='__main__':
    check(Path(sys.argv[1]))
