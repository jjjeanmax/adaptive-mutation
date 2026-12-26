"""Join the two physical sums to the sequence of committed owner revisions."""
from collections import Counter,defaultdict
import sys
import live209c as x
from live209c import b,p,t,check,HERE,digest
from score209b import LIMIT,summary,classify

PIN = '6a79baa62fa7f1633b3ac557363d97527d163b09acc9691c22545283e1b7b5f9'


def audit(rows,journal,committed):
    check(len(rows)==len(committed)==960 and len(journal)==3840)
    check([x[0] for x in journal]==list(range(1,3841)))
    times = [x[1] for x in journal]
    check(times==sorted(times) and all(type(x) is int and x>0 for x in times))
    totals = defaultdict(Counter)
    elapsed = defaultdict(list)
    masks = defaultdict(Counter)
    for i,(a,z,fault,repeat) in enumerate(b.design()):
        first = 2*i+repeat%2
        keys = [first,first^1]
        block = journal[i*8:i*8+8]
        check([x[2] for x in block]==['open','open','edit','edit','use','edit','edit','use'])
        check([x[3] for x in block]==keys+[first]*3+[first^1]*3)
        check(all(x[4:]==[1,1,1] for x in block[:2]))
        registered = {k:[1,1,1] for k in keys}
        samples = rows[2*i:2*i+2]
        check(block[1][1]<=samples[0][1]<samples[0][2]<=samples[1][1]<samples[1][2]<=block[2][1])
        for pos,k in enumerate(keys):
            edits = block[2+3*pos:4+3*pos]
            steps = [x[4:] for x in edits]
            kind = classify(steps)
            check(kind==(a,z)[k%2])
            registered[k] = steps[-1]
            task,opened,issued,mask,start,query,sampled,selected,done,raw,guarded,why,notes,vals = samples[pos]
            _,at,_,task2,left,right,value = block[4+3*pos]
            check(task==task2==k and type(mask) is int and 1<=mask<=63)
            check(issued<=edits[0][1]<=edits[1][1]<=start<=query<=sampled<=selected<=at<=done)
            if pos==0:
                check(done<=block[5][1])
            check(vals==list(range(4,50,3)) and sum(vals)==value==424)
            check(committed[k]==[k,value,left,value,right,value])
            fresh = [k,*registered[k]]
            expected = {'none':[fresh],'lost':[],'replay':[fresh,[k,1,1,1]],
                        'neighbor':[[k^1,*registered[k^1]]],'unavailable':[fresh]}[fault]
            check(notes==expected)
            reason = ('outside' if not opened<issued<sampled<opened+LIMIT
                      else 'unobserved' if fault=='unavailable' else
                      {'same':'current','revoke':'revoked','move':'different','restore':'changed'}[kind])
            keep = why=='current'
            check(why==reason and left==raw and right==guarded)
            check(left==(mask if keep else 63) and right==left|1)
            ref = all(v==[1,1,1] for v in steps)
            for tag in ('all',fault,kind,'side'+str(k%2),'slot'+str(pos),
                        'blind' if fault=='unavailable' else 'observed',fault+'/'+kind):
                d = totals[tag]
                d.update(n=1,valid=int(ref),kept=int(keep and ref),lost=int(ref and not keep),
                         stale=int(keep and not ref),strict=int(selected<at),total=value,
                         in_time=int(at-opened<LIMIT),out_of_time=int(keep and at-opened>=LIMIT))
                for label,result in (('issued',mask),('version',left),('holder',right)):
                    d[label+'_excludes_q0'] += int(not result&1)
                    d[label+'_q0'] += int(result==1)
                    d[label+'_ambiguous'] += int(result.bit_count()>1)
            for label,result in (('issued',mask),('version',left),('holder',right)):
                masks[label][str(result)] += 1
            for key,ns in [('issue',issued-opened),('check',selected-query),('transaction',done-start),
                           ('at_use',at-opened)]:
                elapsed[key].append(ns)
    d = totals['observed']
    return dict(capture=PIN,counts=totals,delays_ns={k:summary(v) for k,v in elapsed.items()},
                masks=masks,continuity_pass=not (d['lost'] or d['stale'] or d['out_of_time']),
                external_incident=None)


def run():
    check(digest(HERE/'live209c.json')==PIN)
    doc = p.c.read('live209c')
    check(x.pins()==doc['pins'])
    return audit(*(t.unpack(doc[k]) for k in ('observed','journal','committed')))


if __name__=='__main__':
    t.save('score209c',run(),sys.argv[1:])
