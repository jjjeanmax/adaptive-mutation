"""Event, external read, return and service consumption. No data re-timing."""
from bisect import bisect_right
from collections import Counter,defaultdict
from score369b import check, BOUND, inside
from score370 import compare
from check367 import percentiles
from capture486c import require, symbol
from capture487a import NAMES, LIMIT
from phase_delivery486 import Observer
from phase_between487 import Between

BASE = ('service','post','remote','back','read_back','primary','simple','merged')
ARMS = BASE + NAMES + ('return_use','read_use','preserve','back_safe')
CLOCKS = ('no_message','wrong','set','no_request','late','prefix','both','origin','relative','strict')


def exchange(record,seen,clocks,kind):
    packet,reply,upper = record
    index,start,at,lower = reply
    require(packet[-1]<=start<=at<=lower<=upper and index not in seen)
    seen[index] = (start,at)
    for k,t in [('to_observer',at-start), ('round_trip',upper-start)]:
        clocks[kind+'/'+k].append(t)
    return start,at,upper


def sample(record,snapshot,e):
    before,local,t,reply = snapshot
    require(e.ready<=before<=t<=e.process)
    packet,answer,upper = record
    require(local is None or local==packet and packet[-1]<=t)
    require(reply is None or (local is not None and reply==answer and reply[-1]<=t))
    if upper<before:
        require(reply is not None)
    if reply is not None:
        require(answer[1]<=answer[2]<=answer[3]<=t)
    if packet[-1]>t:
        require(local is None)
    return t if local else None,t if reply else None


def replay(row, histories, models, durations):
    ids, queries, waits = {}, [[],[]], [[],[]]
    for side,jobs in enumerate(row['jobs']):
        j = 0
        for job in jobs:
            machine = Observer(*models)
            extra = Between(LIMIT)
            calls = job['calls']
            require(len(job['dispatch'])==len(calls)==len(job['facts']))
            pending = []
            cursor = 0
            pairs = list(zip(job['pauses'],job['interim'],strict=True))
            for i in range(len(calls)+1):
                while cursor<len(pairs) and pairs[cursor][0][0]==i:
                    (r,entered,_,ended),(rank,frame,wake) = pairs[cursor]
                    require(rank==r==i and entered<=ended<=frame[0][-1]<=wake<=job['closed'])
                    if i < len(calls):
                        require(wake<=calls[i][2])
                    choices = extra.pause(entered)
                    extra.resume(wake)
                    require(frame[0][3]==choices+(0,)*5)
                    times = exchange(frame,ids,durations,'pause')
                    pending.append(len(waits[side]))
                    waits[side].append(dict(rank=j,entered=entered,times=times,
                                       masks=choices,frame=frame,read=None))
                    cursor+=1
                if i==len(calls):
                    break
                event = histories[side][j]
                op = symbol(event.route)
                visible = (j+13)%32 >= 4
                a,m,s = machine.issue(i,op if visible else None,op)
                status = event.status if visible else None
                machine.finish(status)
                value,used = job['facts'][i]
                extra.complete(i,op,status,value,event.status!=0,event.sent,event.returned)
                if used:
                    require(event.returned<=used<=job['closed'] and extra.used(i))
                    if i+1<len(calls):
                        require(used<=calls[i+1][2])
                    if cursor<len(pairs):
                        require(used<=pairs[cursor][0][1])
                expected = a+m+s+(s[1] if visible else s[1] | s[2],)
                require(m[0]==event.estimates[3] and s==(a if visible else m))
                saved,(snap,early) = row['arrival'][calls[i][0]]
                t,u,start,masks,lower = saved[0]
                require(masks==expected and event.sent<=job['dispatch'][i]<=u<=start<=lower)
                require((u<=t<=start) if visible else t==0)
                post,at,back = exchange(saved,ids,durations,'call')
                read,confirmed = sample(saved,snap,event)
                for k,v in [('post',post),('remote',at),('back',back),('read',snap[2])]:
                    durations['call/from_start_'+k].append(v-event.sent)
                for w,shot in zip(pending,early,strict=True):
                    entry = waits[side][w]
                    entry['read'] = sample(entry['frame'],shot,event)[1]
                pending.clear()
                queries[side].append((event,visible,{
                    'service':(read,s[1]),'post':(post,s[1]),'remote':(at,s[1]),
                    'back':(back,s[1]),'read_back':(confirmed,s[1]),
                    'primary':(at,a[1]),'simple':(at,s[2]),'merged':(at,m[1])}))
                j+=1
            require(cursor==len(pairs))
        require(j==len(histories[side]))
    require(set(ids)==set(range(1,len(ids)+1)))
    order = [ids[k] for k in sorted(ids)]
    require(all(x<=y and a<=b for (x,a),(y,b) in zip(order,order[1:])))
    return queries,waits


def metrics(first,q,stop,event,twin,origin,ref):
    at,v,early = first
    valid = at is not None and bool(v)
    good = valid and v==1<<q
    bad = valid and not v & (1<<q)
    own = valid and at<stop and (event is None or at<event.process)
    paired = twin is not None
    absolute = valid and paired and at-origin<twin.process-ref
    relative = valid and paired and at-event.sent<twin.process-twin.sent
    possible = own and absolute and relative
    reason = ('no_message' if not valid else 'wrong' if bad else 'set' if not good
              else 'no_request' if event is None else 'late' if not own
              else 'prefix' if not paired else 'both' if not absolute and not relative
              else 'origin' if not absolute else 'relative' if not relative else 'strict')
    out = Counter(n=1,h=int(good),e=int(bad),own=int(own and good),
                  possible=int(possible),common=int(paired),early=int(early),
                  pre_call=int(early and event is not None and at<event.sent),
                  timed=int(own and good and paired),abs_ok=int(own and good and absolute),
                  rel_ok=int(own and good and relative))
    out[reason] += 1
    return out


def earliest(previous, current):
    if previous is None:
        return current
    if current[0] is None or previous[0] <= current[0]:
        return previous
    return current


def evaluate(events,signals,q,stop,row,ref):
    if events is None:
        e=twin=None
        inputs = {k:(None,0) for k in BASE}
    else:
        (e,_,inputs),twin = events
    decisions = {k:(t,v,False) for k,(t,v) in inputs.items()}
    for rule in ARMS[len(BASE):]:
        base = dict(return_use='back',read_use='read_back',back_safe='back').get(rule,'remote')
        decisions[rule] = earliest(signals.get(rule),decisions[base])
    values = {}
    for rule,first in decisions.items():
        values[rule]=metrics(first,q,stop,e,twin,row['origin'],ref['origin'])
    for k,z in values.items():
        for base in ('service','remote','back','body','simple','read_back'):
            for t in ('strict','e','h'):
                delta=z[t]-values[base][t]
                if delta:
                    z[base+'_'+t+('_gain' if delta>0 else '_loss')]+=1
    return values


def score(rows,params):
    totals,periods,blocks = defaultdict(Counter),defaultdict(list),[]
    for b,level,pair in rows:
        mode = ('fast','slow')[b]
        row,ctrl = pair['1'],pair['0']
        actual, baseline = check(row,params[0]),check(ctrl,None)
        require(not any(ctrl['arrival'].values()))
        calls, pauses = replay(row,actual,params,periods)
        previous = compare(b,level,pair,*params[0],defaultdict(Counter))['counts']
        local=defaultdict(Counter)
        for k,r in previous.items():
            rule,scope,tag = k.split('/')
            if scope=='first' and rule in ('guarded_loss','placed_loss') and tag=='all':
                local['monitor/'+rule+'/all'].update(r)
        starts=[t for t,_,_ in row['truth']]
        for side,seq in enumerate(calls):
            control=[e for e in baseline[side] if e.sent<ctrl['stop']]
            first={}
            prefix=True
            for i,unit in enumerate(seq):
                e,visible,_=unit
                if e.sent>=row['stop']:
                    continue
                twin = control[i] if prefix and i<len(control) and e.route==control[i].route else None
                prefix = twin is not None and e.status==twin.status
                q = row['truth'][e.idx][1] if side else 0
                kind='routine' if not side else 'preparation' if not q else 'incident'
                stop=min(e.sent+BOUND,inside(row,e.idx) if side else row['stop'])
                values=evaluate((unit,twin),{},q,stop,row,ctrl)
                for k in BASE:
                    for tag in ('all','q'+str(q),kind,'visible' if visible else 'hidden'):
                        local['op/'+k+'/'+tag].update(values[k])
                first.setdefault(e.idx,(i,(unit,twin)))
            signals=defaultdict(dict)
            for w in pauses[side]:
                entered=w['entered']
                if not row['origin']<=entered<row['stop']:
                    continue
                idx=bisect_right(starts,entered)-1
                q=row['truth'][idx][1] if side else 0
                end=inside(row,idx) if side else row['stop']
                rank,events=first.get(idx,(None,None))
                call=events[0][0] if events else None
                for rule,mask in zip(NAMES,w['masks'],strict=True):
                    at=w['times'][1]
                    for tag in ('all','q'+str(q),'target' if side else 'routine'):
                        local['wait/'+rule+'/'+tag].update(n=1,issued=int(bool(mask)),
                             h=int(mask==1<<q),e=int(bool(mask and not mask & (1<<q))),
                             stale=int(bool(mask) and at>=end))
                    if not (side and idx and mask):
                        continue
                    if call and (entered>=call.sent or w['rank']!=rank):
                        continue
                    def add(name,t,value=mask):
                        if t is not None and t<end and (call is None or t<call.process):
                            signals[idx][name] = earliest(signals[idx].get(name),(t,value,True))
                    add(rule,at)
                    if rule=='use':
                        add('preserve',at,mask|1)
                        add('back_safe',w['times'][2],mask|1)
                        add('return_use',w['times'][2])
                        add('read_use',w['read'])
            if side:
                for i,(start,q,_) in enumerate(row['truth']):
                    if not i or start>=row['stop']:
                        continue
                    events = first.get(i,(None,None))[1]
                    result=evaluate(events, signals[i], q, min(start+BOUND,inside(row,i)),row,ctrl)
                    tag='absent' if not events else 'visible' if events[0][1] else 'hidden'
                    for k,x in result.items():
                        for t in ('all','q'+str(q),tag):
                            local['first/'+k+'/'+t].update(x)
        for k,v in local.items():
            totals[mode+'/'+k].update(v)
        blocks.append(dict(mode=mode,level=level,counts={k:v for k,v in local.items()
                                                          if k.endswith('/all')}))
    return dict(groups=totals, blocks=blocks, ns={k:percentiles(v) for k,v in periods.items()})


def audit(doc,n):
    require(len(doc['blocks'])==n)
    if n==12:
        require(sorted((r['mode'],r['level']) for r in doc['blocks'])==
                [(s,i) for s in ('fast','slow') for i in range(6)])
    groups=doc['groups']
    for path,r in groups.items():
        s,scope,k,tag = path.split('/')
        z=Counter(r)
        require(all(type(x) is int and x>=0 for x in r.values()))
        if tag=='all':
            name='/'.join((scope,k,tag))
            require(z==sum((Counter(b['counts'].get(name,{})) for b in doc['blocks']
                            if b['mode']==s),Counter()))
        if scope=='monitor':
            continue
        def get(rule,section=tag):
            return Counter(groups.get('/'.join((s,scope,rule,section)),{}))
        if tag=='all':
            require(z==sum((get(k,'q'+str(q)) for q in range(6)),Counter()))
            partition = ('target','routine') if scope=='wait' else ('visible','hidden','absent')
            require(z==sum((get(k,q) for q in partition),Counter()))
        if scope=='wait':
            require(z['h']+z['e']==z['issued']<=z['n'])
            continue
        require(z['n']==sum(z[t] for t in CLOCKS))
        require(z['e']==z['wrong'] and z['strict']<=z['possible']<=z['common']<=z['n'])
        require(z['h']==z['n']-z['e']-z['set']-z['no_message'])
        require(z['timed']==z['strict']+z['origin']+z['relative']+z['both'])
        require(z['abs_ok']==z['strict']+z['relative'] and z['rel_ok']==z['strict']+z['origin'])
        require(z['timed']<=z['own']<=z['h'])
        for base in ('service','remote','back','body','simple','read_back'):
            if scope=='op' and base=='body':
                continue
            control=get(base)
            require(control['n']==z['n'])
            for col in ('strict','e','h'):
                name=base+'_'+col
                require(z[col]==control[col]+z[name+'_gain']-z[name+'_loss'])
        if k=='remote':
            require(z['strict']<=get('post')['strict'] and z['strict']>=get('back')['strict'])
            require(z['strict']>=get('read_back')['strict'])
            require(z['h']==get('post')['h']==get('back')['h'])
            require(z['e']==get('post')['e']==get('back')['e'])
        if k=='read_back':
            require(z['strict']<=get('service')['strict'])
