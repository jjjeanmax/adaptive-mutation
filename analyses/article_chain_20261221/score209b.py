"""Audit the order and actual effect of the two database connections from the trigger log."""
from collections import Counter,defaultdict
from statistics import median
import sys
import live209b as b
from live209b import p,t,check,HERE,digest
from phase_request_history import LIMIT

PIN = 'a27547e568fb6d6fb230b89d69d1b9f4190d4e0a8340020a4d27efe90ad9c600'


def summary(rows):
    x = sorted(rows)
    return dict(n=len(x),median=median(x),p95=x[(95*len(x)+99)//100-1],maximum=x[-1])


def classify(changes):
    # Independent of the owner's STEPS table and the observer code.
    if changes==[[1,1,1],[1,1,1]]:
        return 'same'
    if changes==[[2,0,1],[2,0,1]]:
        return 'revoke'
    if changes==[[2,1,2],[2,1,2]]:
        return 'move'
    if changes==[[2,0,1],[3,1,1]]:
        return 'restore'
    raise ValueError('unrecognized ledger')


def verify(observed,journal,totals):
    check(len(observed)==960 and len(journal)==3840)
    check([x[0] for x in journal]==list(range(1,3841)))
    times = [x[1] for x in journal]
    check(times==sorted(times) and all(type(x) is int and x>=0 for x in times))
    tab = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(list)
    masks = Counter()
    held = defaultdict(Counter)
    timing = Counter()
    for i,(a,b1,fault,repeat) in enumerate(b.design()):
        block = journal[i*8:i*8+8]
        front = 2*i+repeat%2
        keys = [front,front^1]
        check([x[2] for x in block]==['open','open','edit','edit','use','edit','edit','use'])
        check([x[3] for x in block]==keys+[front]*3+[front^1]*3)
        check(all(x[4:]==[1,1,1] for x in block[:2]))
        active = {k:[1,1,1] for k in keys}
        samples = observed[i*2:i*2+2]
        check(block[1][1]<=samples[0][1]<samples[0][2]<=samples[1][1]<samples[1][2]<=block[2][1])
        for pos,k in enumerate(keys):
            edits = block[2+3*pos:4+3*pos]
            steps = [x[4:] for x in edits]
            kind = classify(steps)
            check(kind==(a,b1)[k%2])
            active[k] = steps[-1]
            task,opened,issued,mask,start,query,sampled,selected,done,notice,ordered,present,why,notes = samples[pos]
            _,at,_,task2,bucket,val,used_mask = block[4+3*pos]
            check(task==task2==k and val==10 and type(mask) is int and 1<=mask<=63)
            check(issued<=edits[0][1]<=edits[1][1]<=start<=query<=sampled<=selected<=at<=done)
            if pos==0:
                check(done<=block[5][1])
            masks[mask] += 1
            timing.update(issued_before_use=int(issued<at),strict=int(selected<at),
                          within=int(at-opened<LIMIT),
                          selected_within=int(selected-opened<LIMIT),
                          same_ms=int(at//1_000_000==edits[1][1]//1_000_000),
                          same_10ms=int(at//10_000_000==edits[1][1]//10_000_000))
            ref = all(x==[1,1,1] for x in steps)
            valid_time = opened<issued<sampled<opened+LIMIT
            fresh = [k,*active[k]]
            first = [k,1,1,1]
            expected = {'none':[fresh],'lost':[],'replay':[fresh,first],
                        'neighbor':[[k^1,*active[k^1]]],'unavailable':[fresh]}[fault]
            check(notes==expected and notice==((notes or [first])[-1]==first and valid_time))
            check(ordered==(valid_time and not any(x[0]==k and x[1]>1 for x in notes)))
            check(present==(fault!='unavailable' and active[k][1:]==[1,1]))
            reason = ('outside' if not valid_time else 'unobserved' if fault=='unavailable' else
                      {'same':'current','revoke':'revoked','move':'different','restore':'changed'}[kind])
            check(why==reason and bucket==int(reason=='current') and used_mask==(mask if bucket else 63))
            held[bucket].update(n=1,total=val)
            for tag in ('all',fault,kind,'side'+str(k%2),'slot'+str(pos),
                        'blind' if fault=='unavailable' else 'observed',fault+'/'+kind):
                for name,retained in (('initial',True),('notification',notice),
                                      ('ordered',ordered),('present',present),('owner',bucket)):
                    tab[tag][name].update(n=1,valid=int(ref),kept=int(retained and ref),
                                          lost=int(ref and not retained),
                                          stale=int(retained and not ref),
                                          out_of_time=int(retained and at-opened>=LIMIT))
            for key,ns in [('issue',issued-opened),('check',selected-query),('transaction',done-start),
                           ('at_use',at-opened),('read',sampled-query)]:
                delays[key].append(ns)
                if fault!='unavailable':
                    delays['available/'+key].append(ns)
    check(totals==[[k,v['n'],v['total']] for k,v in sorted(held.items())])
    d = tab['observed']['owner']
    return dict(capture=PIN,counts=tab,timing=timing,delays_ns={k:summary(v) for k,v in delays.items()},
                masks={str(k):v for k,v in masks.items()},totals=totals,
                continuity_pass=not (d['lost'] or d['stale'] or d['out_of_time']),
                phase_validation=None)


def run():
    check(digest(HERE/'live209b.json')==PIN)
    doc = p.c.read('live209b')
    check(b.pins()==doc['pins'])
    return verify(t.unpack(doc['observed']),t.unpack(doc['journal']),doc['totals'])


if __name__=='__main__':
    t.save('score209b',run(),sys.argv[1:])
