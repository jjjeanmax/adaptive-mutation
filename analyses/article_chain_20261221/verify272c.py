"""Stand-alone recount of 272C from the primary clocks. Python stdlib only."""
from base64 import b64decode
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import zlib

HERE=Path(__file__).resolve().parent
OLD=('259b','259c','264','264b','265','265b','265c','265d','266c','268a','269b','270b','270d','272b')
LOCK='8a6940e77ee908aeb7fadc36003ccdf0e52f09c06b5804a41d46b918b4e02b03'
PUBLIC='25363af40e01a1f75fb0d18e837520a4f9c095975b02d3af49f8c3e832f9302c'
MAXIMUM=250_000_000


def require(condition):
    if not condition:
        raise ValueError('inconsistent clock, binding or count')


def labels(root):
    public=HERE.parents[1]/'experiments/article2-attack-state-lab-v02/results/published/r08b_loopback_entity_20261105.json'
    page=public.read_bytes().replace(b'\r\n',b'\n')
    require(sha256(page).hexdigest()==PUBLIC)
    catalog=(root.parent/'loopback03-session-analysis-20261105-v2.json').read_bytes()
    require(sha256(catalog).hexdigest()==json.loads(page)['full_private_analysis_sha256'])
    inventory=json.loads(catalog)['source_inventory']
    require(len(inventory)==12)
    for name,pin in sorted(inventory.items()):
        raw=(root/'private_runs'/(name+'.json')).read_bytes()
        require(sha256(raw).hexdigest()==pin['run_sha256'])
        run=json.loads(raw)
        times=[Decimal(str(v['time_s'])) for v in run['truth']]
        states=[v['state'] for v in run['truth']]
        finish=Decimal(str(run['observation_end_s']))
        require(times==sorted(set(times)) and times[0]==0)
        clients={v['actual_response_binding']['request_id']:v for v in run['clients']}
        require(len(clients)==len(run['clients']))
        seen=set()
        rows=[]
        for event in run['events']:
            if event['source']!='http' or event['target']=='peer':
                continue
            c=clients.pop(event['request_id'])
            bind=c['actual_response_binding']
            tick=Decimal(str(event['received_s']))
            require(c['actor'] in ('legit','agent') and c['status']==event['status'])
            require(bind['server_session_id']==event['server_session_after_id'] and
                    bind['prior_session_id']==event['server_session_before_id'])
            if tick>=finish:
                continue
            j=bisect_right(times,tick)-1
            require(j>=0 and 0<=states[j]<=5)
            agent=c['actor']=='agent'
            first=agent and j>0 and tick>times[j] and j not in seen
            if first:
                seen.add(j)
            signature=(states[j],j,event['target'],event['path'],event['method'])
            pair=bool(states[j] and tick>times[j])
            rows.append((states[j] if agent else 0,first,signature if pair else None,agent))
        require(not clients)
        yield rows


def archive(name):
    seal=json.loads((HERE/f'score{name}.json').read_bytes())['seal']
    if name=='272c':
        require(seal==LOCK)
    raw=(HERE/f'records{name}.zb64').read_bytes().replace(b'\r\n',b'\n')
    require(sha256(raw).hexdigest()==seal)
    return json.loads(zlib.decompress(b64decode(raw.strip(),validate=True)))


def unpack(segment,layout,n):
    count,digest,encoded=segment
    data=b64decode(encoded,validate=True)
    require(n==count and len(data)==struct.calcsize(layout)*n and sha256(data).hexdigest()==digest)
    return struct.iter_unpack(layout,data)


def totals(r,prior,controls,y):
    low,high,l,h,j,arr,prog,ready,issue,sent,opened,got,test,use,done,end,back,mask,pick,closed=r
    require(all(x[0]==j and x[3]==v and x[-2]==x[-3]==63 for x,v in zip(controls,r[:4],strict=True)))
    require(0<=arr<=prog<=opened<=got<=test<=use<=done<=back and prog<=ready<=end<=back)
    require(0<=issue<=sent<=back and issue<=got and 0<mask<64 and closed in (0,1))
    require(test<=end<=use if closed else done<=end)
    require(pick==(63 if closed or use>=MAXIMUM else mask))
    old_end=min(min(x[1:3] if k<2 else x[:2] if k<=6 else x[:4]) for k,x in enumerate(prior))
    require(all(x[-3 if k<6 else -4]==mask for k,x in enumerate(prior) if k>=2))
    stop=min(low,high,l,h,ready,MAXIMUM)
    strict=min(stop,old_end)
    eligible=not closed and got>issue and use>prog and done<ready and done<MAXIMUM
    hit=eligible and pick==y
    b=prior[-1]
    require(b[4]==j)
    start,common=max(prog,b[5]),min(strict,b[7])
    left=b[-1] and b[-2]==y and b[12]>b[8] and start<b[13]<=b[14]<common
    right=hit and start<use<=done<common
    return Counter(n=1,correct=int(mask==y),active=int(hit),on_time=int(hit and done<stop),
        strict=int(hit and done<strict),excluded=int(not y&mask),accepted_excluded=int(not y&pick),
        active_excluded=int(eligible and not y&pick),already_closed=closed,write_race=int(not closed and done>=ready),
        shared_old=int(left),shared_now=int(right),after_completion=int(done>=ready))


def verify(root):
    source=[archive(name)['runs'] for name in OLD]
    current=archive('272c')
    expected=json.loads((HERE/'score272c.json').read_bytes())
    aggregate=defaultdict(Counter)
    passing=defaultdict(Counter)
    pairs=defaultdict(Counter)
    for i,truth in enumerate(labels(root)):
        for mode in ('clean','both_bursts/0'):
            for size in (4096,65536):
                tag=f'{mode}/{size}'
                key=f'{i}/{tag}'
                oldkey=f'{i}/{mode.split("/")[0]}/{size}'
                n=len(truth)
                past=[unpack(s.pop(oldkey if k<2 else key),
                       '<11Q3B' if k<6 else '<14Q4B' if k==6 else '<19Q4B',n)
                       for k,s in enumerate(source)]
                mar=unpack(current['runs'].pop(key),'<17Q3B',n)
                ctl=[unpack(v,'<13Q3B',n) for v in current['controls'].pop(key)]
                grouped=defaultdict(Counter)
                matches=defaultdict(lambda:([],[]))
                for pos,(label,r,*history) in enumerate(zip(truth,mar,*ctl,*past,strict=True),1):
                    q,first,sig,side=label
                    require(pos==r[4])
                    z=totals(r,history[4:],history[:4],1<<q)
                    grouped[q].update(z)
                    aggregate[tag,'all'].update(z)
                    if first:
                        aggregate[tag,'first'].update(z)
                    if sig:
                        matches[sig][int(side)].append(z['strict'])
                for sig,(left,right) in matches.items():
                    for group in ('all','q'+str(sig[0])):
                        pairs[tag,group].update(pairs=min(len(left),len(right)),
                                                head=sum(x*y for x,y in zip(left,right)))
                for q,c in grouped.items():
                    require(all(expected['runs'][tag][i][q][f]==v for f,v in c.items()))
                if len(grouped)==6:
                    for field in ('correct','active','on_time','strict'):
                        passing[tag][field]+=int(all(5*c[field]>=4*c['n'] and
                            20*max(c['excluded'],c['accepted_excluded'])<=c['n'] for c in grouped.values()))
    require(not any(source) and not current['runs'] and not current['controls'])
    require(len(passing)==4 and len(aggregate)==8)
    for tag,c in passing.items():
        require(all(expected['full_pass'][tag][f]==v for f,v in c.items()))
        for group,count in (('all',524),('q3',3)):
            observed=pairs[tag,group]
            require(observed['pairs']==count)
            require(all(expected['pairs'][tag][group]['strict'][f]==v for f,v in observed.items()))
    for (tag,group),c in aggregate.items():
        require(c['n']==(6088 if group=='all' else 93))
        require(all(expected['calls'][tag][group][f]==v for f,v in c.items()))
    print('Independent recount verified 24352 tasks, all controls, historical limits, phase gates, firsts and pairs')


if __name__=='__main__':
    verify(Path(sys.argv[1]))
