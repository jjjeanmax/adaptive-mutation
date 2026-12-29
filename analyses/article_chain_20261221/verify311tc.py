"""Reconstruct PLAN297C on 311T and on both 297 arms, without any new clock.
A duration is added to an archive offset. No shared absolute clock is assumed.
"""
from collections import Counter, defaultdict
from decimal import Decimal as D
from hashlib import sha256
import json
from pathlib import Path
import sys
import verify311t as v
import reference_order146 as order
from verify311t import require, read, HERE

OUT = HERE/'timing311tc.json'
NS = D('1e-9')
LOG = 'c78ebb00942265811507b1e33734f454d38d89419d39b92f7262a9896a638d01'
PINS = {
    'records311t.zb64': LOG,
    'records297.zb64': v.LOCK297,
    'score311t.json': '7e9bf2b8ef9ca3540ff748512422c0fc4a5ad436be6a58023acd0690b5404417',
    'bounds297c.json': 'e4dff0eba83d44073edcfce3290125a8134737f75acffb08a412be94ea46fbc3',
    'PLAN297C.md': 'da4ff99f47781445c6f818b18de14e6113761ea9f17cc9a2174d1d526bb10234',
    'verify311t.py': '8cf61dbff0833b0afe772dcf65b1b90fc12b9dbca20e030d7720ad0cc1b70191',
    'verify297.py': 'efba25e453b4aecdd8e59c38c04b5fa7c0f5d69f9382eb2fe6d947bf7e94ed63'
}
METRICS = ('observed', 'available', 'positive', 'before_clock', 'correct_available',
           'local', 'from_transition', 'by_return')


def spans(rec, truth):
    """Match requests to the original client return in the same archive."""
    end = D(str(rec['observation_end_s']))
    clients = {c['actual_response_binding']['request_id']:c for c in rec['clients']}
    require(len(clients)==len(rec['clients']))
    agent = {}
    j = 0
    for event in rec['events']:
        if event['source']!='http' or event['target']=='peer':
            continue
        at = D(str(event['received_s']))
        if at>=end:
            continue
        client = clients[event['request_id']]
        if client['actor']=='agent':
            back = D(str(client['time_s']))
            require(at<=back)
            agent[j] = at,back
        j += 1
    require(j==len(truth))
    states = [(D(str(row['time_s'])),row['state']) for row in rec['truth']]
    require(states[0][0]==0 and all(x[0]<y[0] for x,y in zip(states,states[1:])))
    starts, intervals, horizon = set(), [], 0
    for k,(begin,phase) in enumerate(states[1:],1):
        if begin>=end:
            require(rec['truth'][k]['reason']=='observation_horizon' and k==len(states)-1)
            horizon += 1
            continue
        stop = min(end,states[k+1][0]) if k+1<len(states) else end
        require(stop>begin)
        deadline = min(stop,begin+D('0.250'))
        eligible = [(pos,stamp,back) for pos,(stamp,back) in agent.items() if begin<stamp<stop]
        require(all(truth[pos][0]==phase for pos,_,_ in eligible))
        if eligible:
            starts.add(eligible[0][0])
        intervals.append((k,phase,deadline,eligible))
    require(starts=={pos for pos,r in enumerate(truth) if r[2]})
    return intervals,horizon


def row(points, deadline, q, records, limit):
    found = set()
    for j,at,back in points:
        r = records[j]
        finish = at + D(r[8])*NS
        ok = not r[-1] and r[-3]==1<<q
        local = ok and r[-2]==1<<q and r[5]<r[6] and r[8]<min(limit[j],r[9])
        require(local==bool(v.assess(r,q,limit[j],limit[j])['strict']))
        if ok:
            found.add('before_clock')
        if at<deadline:
            found.add('available')
            if back>at:
                found.add('positive')
            if ok:
                found.add('correct_available')
        if local:
            found.add('local')
            if finish<deadline:
                found.add('from_transition')
                if finish<back:
                    found.add('by_return')
    if points:
        found.add('observed')
    out = dict(n=1, **{k:int(k in found) for k in METRICS})
    require(out['by_return']<=out['positive']<=out['available']<=out['observed'])
    require(out['by_return']<=out['from_transition']<=out['local']<=out['before_clock'])
    require(out['from_transition']<=out['correct_available']<=out['available'])
    return out


class Counts:
    def __init__(self):
        self.totals, self.by_mode, self.detail = (defaultdict(Counter) for _ in range(3))

    def record(self, path, what, i, mode, k, q, data):
        name = f'{path}/{what}'
        self.totals[name].update(data)
        self.totals[f'{name}/{q}'].update(data)
        self.by_mode[f'{name}/{mode}'].update(data)
        self.detail[f'{name}/{i}/{k}/{q}'].update(data)


def recount(root):
    require(all(sha256(read(f)).hexdigest()==h for f,h in PINS.items()))
    baseline = json.loads(read('bounds297c.json'))
    score = json.loads(read('score311t.json'))['time']
    reference = read('forecasts274d.json')
    require(sha256(reference).hexdigest()==v.MASKS)
    masks = json.loads(reference)['records']
    truth = v.reference_views(root)
    limits = v.historic_limits(truth)
    old = v.paired_archive('records277d.zb64',v.LOCK277D)[1]
    history = [v.runs('records276d.zb64',v.BASE),v.runs('records277c.zb64',v.LOCK277C),
               old['old'],old['new']]
    previous = v.paired_archive('records297.zb64',v.LOCK297)[1]
    source = {(i,m):pairs for i,m,pairs in v.segments(LOG)}
    audit = Counter()
    prior,aligned,current = Counts(),Counts(),Counts()
    diff = defaultdict(Counter)
    for i,rec in enumerate(order.p.m.source(root)):
        if i not in v.FULL:
            continue
        intervals,horizon = spans(rec,truth[i])
        audit.update(transitions=len(intervals),horizon_excluded=horizon)
        before,_ = v.group_data(i,truth[i],masks,limits[i],history,previous)
        for mode,(one,two,cut) in before.items():
            left,right = zip(*source.pop((i,mode)),strict=True)
            now = []
            for j,(x,y,a,b) in enumerate(zip(one,two,left,right,strict=True)):
                require(x[:4]==y[:4] and a[:4]==b[:4])
                require(x[-3]==y[-3]==a[-3]==b[-3])
                new_limit = min(cut[j],*a[:4])
                now.append(new_limit)
                audit.update(equal_masks=1, tighter_position_limit=int(new_limit<cut[j]))
            for path,r0,r1 in zip(v.PATHS,(one,two),(left,right),strict=True):
                for k,phase,deadline,points in intervals:
                    for what,seq in (('first',points[:1]),('any',points)):
                        initial = row(seq,deadline,phase,r0,cut)
                        control = row(seq,deadline,phase,r0,now)
                        actual = row(seq,deadline,phase,r1,now)
                        for table,values in ((prior,initial),(aligned,control),(current,actual)):
                            table.record(path,what,i,mode,k,phase,values)
                        for field in ('observed','available','positive','before_clock','correct_available'):
                            require(initial[field]==control[field]==actual[field])
                        for tag in ('local','from_transition','by_return'):
                            require(initial[tag]>=control[tag])
                            diff[f'{path}/{what}/{tag}'].update(
                                n=1,prior=initial[tag],aligned=control[tag],current=actual[tag],
                                gain=int(actual[tag]>control[tag]),loss=int(actual[tag]<control[tag]))
    require(not source and not any(history) and not any(previous.values()))
    require(audit['transitions']==53 and audit['horizon_excluded']==4 and audit['equal_masks']==113239)
    for name,table in vars(prior).items():
        require(table==baseline[name])
        audit['matched_297_'+name] = len(table)
    for path in v.PATHS:
        for mode in v.MODES:
            a = current.by_mode[f'{path}/first/{mode}']
            expected = score[path]['modes'][mode]['first']
            require(a['n']==53 and a['observed']==expected['n']==48)
            require(a['local']==expected['strict'] and a['before_clock']==expected['correct'])
    for c in diff.values():
        require(c['n']==2597 and c['aligned']+c['gain']==c['current']+c['loss'])
    return dict(pins=PINS | {'verify311tc.py':sha256(read('verify311tc.py')).hexdigest()},
                audit=audit,prior_retimed=aligned.totals,paired_vs_297_same_controls=diff,
                archive_delivery=None,corporate=None,**vars(current))


if __name__=='__main__':
    require(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = recount(Path(sys.argv[1]))
    raw = (json.dumps(result,sort_keys=True,separators=(',',':'))+'\n').encode()
    if len(sys.argv)==3:
        with OUT.open('xb') as f:
            f.write(raw)
    require(read(OUT.name)==raw)
    print(result['audit'])
    print({k:v for k,v in result['totals'].items() if k.count('/')==1})
    print({k:v for k,v in result['paired_vs_297_same_controls'].items() if k.endswith('from_transition')})
