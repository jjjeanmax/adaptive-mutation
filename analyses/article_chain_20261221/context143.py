"""Audit masks against a separate prefix implementation and count exact collisions."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score143 as scored
from score143 import p, read, save, digest, check, HERE, trial, ref

WINDOWS = (16,48)


def previous(rows,change):
    """Number of preceding same-service GETs up to the last service boundary."""
    k = 0
    for service,obj,method,*_ in reversed(rows):
        if service!=change:
            return k
        if method!='GET':
            break
        k += 1
        if k>=4:
            break
    return None


def canonical(rows,call):
    """Local equality patterns, no raw names, timestamps or current outcomes."""
    services,objects = {},{}
    def obs(service,obj,method,*details):
        return (services.setdefault(service,len(services)),objects.setdefault(obj,len(objects)),
                method,*details)
    history = tuple(obs(*row) for row in rows)
    return history,obs(*call)


def widen(history,service,method,mask):
    return mask|3 if (method=='GET' and mask in (8,32)
                      and previous(history,service) is not None) else mask


def prefixes(rows,extras):
    log = defaultdict(list)
    for _,block in p.groupby(rows,lambda r:r[0]):
        group = list(block)
        for _,(req,sid,(srv,obj),verb),_ in group:
            yield log.get(sid,()),(srv,obj,verb)
        for _,(req,sid,(srv,obj),verb),(new,status) in group:
            src,bit = extras.get((req,sid,new,srv),(None,None))
            log[sid].append((srv,obj,verb,status,src,bit))
            if sid!=new:
                check(new not in log)
                log[new] = log.pop(sid)


def compare(c,q,a,b):
    c['n'] += 1
    c['original_right'] += int(a==1<<q)
    c['right'] += int(b==1<<q)
    c['original_excluded'] += int(not a & (1<<q))
    c['excluded'] += int(not b & (1<<q))
    c['ambiguous'] += int(b.bit_count()>1)
    c['changed'] += int(a!=b)
    c['lost'] += int(a==1<<q and a!=b)
    c['saved'] += int(not a&(1<<q) and bool(b&(1<<q)))


def archives(folder):
    model = p.models()
    results = defaultdict(Counter)
    for split in ('train','validation','test','r06'):
        for i,r in enumerate(p.m.p.p.partition(folder,split)):
            rows,labels,miss = p.assigned(r)
            answers = [p.predict_pair(*model,x)[1] for x in p.streams(rows,'clean',i)]
            results[split+'/all']['unassigned'] += miss
            for (history,(s,_,verb)),q,mask in zip(prefixes(rows,{}),labels,answers,strict=True):
                value = widen(history,s,verb,mask)
                for tag in ('all',f'q{q}'):
                    compare(results[split+'/'+tag],q,mask,value)
    return results


def audit(folder,root):
    p.provenance(root)
    check(digest(HERE/'times143.json')==scored.inline.TRACE)
    trace = read('times143')['batches']
    groups = defaultdict(Counter)
    collisions = {w:defaultdict(Counter) for w in WINDOWS}
    for i,run in enumerate(p.m.source(root)):
        rows,labels = p.m.incoming(run),ref.reference(run)
        extras = {k:(src,bit) for k,src,bit in trial.v.s.a.support(run['events'])}
        for mode in trial.MODES:
            answers = p.unpack(trace[f'1/{mode}/{i}'][1])
            for (hist,call),x,(a,b,c) in zip(prefixes(rows,extras),labels,answers,strict=True):
                service,obj,method = call
                q = x[3]
                check(a==b and c==widen(hist,service,method,a))
                for kind,other in (('observed',c),('merged',a),
                                   ('distinct',a|3 if hist and method=='GET' and a in (8,32) else a)):
                    for tag in ('all',f'q{q}'):
                        compare(groups[f'{mode}/{kind}/{tag}'],q,a,other)
                if mode=='clean' and a==16 and method=='POST':
                    for w in WINDOWS:
                        collisions[w][canonical(hist[-w:],call)][q]+=1
    overlap = {}
    for w,cells in collisions.items():
        mixed = sorted((c[4],c[5]) for c in cells.values() if c[4] and c[5])
        overlap[str(w)] = dict(mixed=mixed,q4=sum(c[4] for c in cells.values()),
                               q5=sum(c[5] for c in cells.values()),
                               q4_in_mixed=sum(a for a,b in mixed),q5_in_mixed=sum(b for a,b in mixed))
    return dict(first=scored.inline.TRACE,collisions=overlap,archives=archives(folder),groups=groups)


if __name__=='__main__':
    save('context143',audit(*map(Path,sys.argv[1:3])),sys.argv[3:])
