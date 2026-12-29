"""Read the fixed register. Never launch, count as an incident or infer a new phase."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys
import live298 as live
from live298 import MS, require

DEST = live.HERE/'score298.json'


def measures(data):
    require(data['pins']==live.pins())
    counts = defaultdict(Counter)
    delays = defaultdict(list)
    for idx,(plans,record) in enumerate(zip(live.schedule(),data['rows'],strict=True)):
        require(record['plan']==[list(t) for t in plans])
        reply = {(m[0],m[1]):m[2:] for m in record['rx']}
        require(len(reply)==len(record['rx'])==4 and len(record['base'])==2)
        for k,((kind,lag,code),w) in enumerate(zip(plans,record['workers'],strict=True)):
            expected = (1,2,3,2)[kind]
            n = 65536
            require(w['exit']==code==w['declared'] and w['root_exit']==(0 if kind else code))
            require(w['value']==n*(n+1)*(2*n+1)//6+12*255*256//2)
            payload = w['payload']
            require(len(payload)==3 and all(0<=e['occurred_ns']<=e['received_ns']<250*MS
                    and e['bytes']==1024 for e in payload))
            last = payload[-1]['received_ns']
            mask,label,seen = record['base'][k]
            require(1<=mask<=63 and (label is None or label==('quiet' if mask==1 else 'active')
                    and not mask & (mask-1) and seen < 450*MS))
            require(250*MS <= record['release'] <= seen)
            done,join = w['done'],w['join']
            require(record['release'] <= w['begin'] <= w['compute'] < done <= join)
            require((w['dropped']>0)==(kind==3))
            prior = (0,1,1)
            for tm,total,active in w['census']:
                require(prior[0]<=tm and prior[1]<=total<=expected and 0<=active<=total
                        and prior[1]-prior[2]<=total-active)
                prior = tm,total,active
            require(prior==(w['empty'],expected,0))
            tags = ['all',f'kind_{kind}',f'pause_{lag}',f'code_{code}',f'side_{k}',
                    'delegated' if kind else 'direct']
            for method in live.METHODS:
                source,issue,at,check,end,status = reply.pop((k,method))
                require(record['release']<=source<=issue<=at<=check<=end
                        and status==('coincident' if at==check else 'retired'))
                if method=='group':
                    require(source >= w['empty'] + int(kind==3)*50*MS)
                else:
                    require(source == w['root'])
                strict = done<source<issue<at<check<end<done+250*MS
                before_expiry = label is not None and seen<done and end<450*MS
                for tag in tags:
                    counts[tag+'/'+method].update(n=1,early=int(end<done),
                        before_compute=int(end<w['compute']),strict=int(strict),
                        issued_before_done=int(issue<done),joined_before=int(join<end),
                        overlap=int(done<=end<=join),retired_in_lifetime=int(strict and before_expiry),
                        late=int(end>=done+250*MS),expired=int(end>=450*MS),
                        seen_before_done=int(seen<done),label=int(label is not None),
                        quiet=int(label=='quiet'),unresolved=int(not strict and done<=end<done+250*MS))
                for key,diff in [('registration_from_work',end-done),('registration_from_issue',end-issue),
                                 ('exit_upper_from_work',join-done),('first_empty_from_work',w['empty']-done)]:
                    delays[method+'/'+key].append(diff)
            timer = last+250*MS
            for tag in tags:
                counts[tag+'/timer'].update(n=1,early=int(timer<done),strict=int(done<timer<done+250*MS),
                    late=int(timer>=done+250*MS),equal=int(timer==done))
        require(not reply)
    require(counts['all/group']['n']==64)
    quant = {k:dict(min=min(v),median=median(v),p95=sorted(v)[(len(v)*95-1)//100],max=max(v))
             for k,v in delays.items()}
    return dict(counts=counts,ns=quant,corporate=None,phase_gain=None,
                pin=sha256(live.OUT.read_bytes().replace(b'\r\n',b'\n')).hexdigest())


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--write']))
    doc = measures(json.loads(live.OUT.read_bytes()))
    text = json.dumps(doc,sort_keys=True,indent=2)+'\n'
    if sys.argv[1:]:
        with DEST.open('x',encoding='utf8',newline='\n') as f:
            f.write(text)
    require(DEST.read_text('utf8')==text)
    for k in ('all/group','all/root','all/timer'):
        print(k,dict(doc['counts'][k]))
