"""Adjudicate frozen one-step projections with all missing attempts retained."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture176 as plan
from capture176 import NAMES, ALL, c, check, HERE, digest, save, singleton
from score168 import matching, chronology, reference, timing, external
from score169 import account, paired
from crossscore175 import transitions

PIN = 'a126d4dfb5763db5ce78e2e236d987e8b67376546d5a41386e48b3c7ee6483c8'


def forecasts():
    check(digest(HERE/'sealed176.json')==PIN)
    doc = c.read('sealed176')
    check(doc['parent']==plan.PIN and doc['pins']==plan.pins() and tuple(doc['names'])==NAMES)
    return doc


def views(trace, lost):
    values = c.recover(trace,len(NAMES))
    for j,row in enumerate(zip(*values,strict=True)):
        if j in lost:
            check(row[0]==ALL)
            plan.validate(row[1:-1],row[-1])
        else:
            check(len(set(row))==1)
    for name,seq in zip(NAMES,values,strict=True):
        if name not in ('base','observed'):
            yield 'union_'+name,seq
            yield name,tuple(singleton(z) if j in lost else z for j,z in enumerate(seq))
        else:
            yield name,seq


def criteria(scores,pairs):
    result = {}
    for mode in ('single','bursts'):
        for method in ('empty','verb','service','both'):
            tag = mode+'/'+method
            table = scores['r08b/'+tag]
            check(table['all']['total']==6088 and pairs[tag]['all']['n']==328)
            by_phase = [5*x['right']>=4*x['total'] and 20*x['excluded']<=x['total']
                        for x in (table[f'q{q}'] for q in range(6))]
            ok = all(not scores[p+'/'+tag]['all'][key] for p in ('r08b','test','r06')
                     for key in ('introduced','new_false_quiet','loss'))
            gains = [table[f'q{q}']['gain'] for q in range(6)]
            gain = pairs[tag]['all']['right']-pairs[mode+'/base']['all']['right']
            result[tag]=dict(phase_gains=gains,pair_gain=gain,by_phase_before_time=by_phase,
                             no_new_error=ok,relative=ok and min(gains)>0 and gain>0)
    return result


def score(folder,root):
    doc,earlier = forecasts(),plan.forecasts()
    chronology.provenance(root)
    scores,pairs,gaps,edges,onset,runs = (defaultdict(lambda:defaultdict(Counter)) for _ in range(6))
    counts,unbound = Counter(),Counter()
    for part in ('r08b','test','r06'):
        data = c.model.b.m.source(root) if part=='r08b' else c.model.partition(folder,part)
        for i,rec in enumerate(data):
            name = part+'/'+str(i)
            no,entries = doc['entries'].pop(name)
            n,prior = earlier['entries'].pop(name)
            check(n==no and set(entries)==set(c.MODES))
            unbound[part] += n
            if part=='r08b':
                refs = reference(rec)
                labels = [r[3] for r in refs]
                matched = list(matching(refs,False))
                segments = list(timing.segments(rec,refs,Counter()))
            else:
                _,labels,unknown = c.model.b.conditional(rec)
                check(no==unknown)
            for mode in c.MODES:
                count,*trace = entries[mode]
                base = c.recover(prior[mode][1:],3)[2]
                lost = {j for j,v in enumerate(c.r.losses(len(labels),mode,i)) if v}
                check(len(lost)==count==prior[mode][0])
                counts[part+'/'+mode] += count
                for method,seq in views(trace,lost):
                    tag = mode+'/'+method
                    key = part+'/'+tag
                    if method=='base':
                        check(seq==base)
                    for j,(val,q,old) in enumerate(zip(seq,labels,base,strict=True)):
                        account(scores[key],val,q,old)
                        if j in lost:
                            account(gaps[key],val,q,old)
                        if part=='r08b':
                            account(runs[str(i)+'/'+tag],val,q,old)
                            if refs[j][5]:
                                account(edges[tag],val,q,old)
                    if part=='r08b':
                        paired(pairs[tag],matched,labels,seq)
                        transitions(onset[tag],segments,refs,lost,seq)
        print(part,i+1,flush=True)
    check(not doc['entries'] and not earlier['entries'])
    controls = {}
    for mode in c.MODES:
        raw = {}
        for part,tasks in doc['external'].items():
            data = []
            for i,task in enumerate(tasks):
                n,*trace = task[mode]
                length = len(c.recover(trace,len(NAMES))[0])
                lost = {j for j,v in enumerate(c.r.losses(length,mode,i)) if v}
                check(len(lost)==n)
                rows = dict(views(trace,lost))
                check(rows['base']==c.recover(earlier['external'][part][i][mode][1:],3)[2])
                data.append(c.model.stored(list(zip(*rows.values(),strict=True))))
            raw[part]=data
        controls[mode]=external(raw,tuple(rows))
    return dict(pins=doc['pins'],seal=PIN,unbound=unbound,missing=counts,scores=scores,
                gaps=gaps,runs=runs,pairs=pairs,edges=edges,onset=onset,controls=controls,
                checks=criteria(scores,pairs),corporate_validation=None,receipt_times=None)


if __name__=='__main__':
    save('score176',score(*map(Path,sys.argv[1:3])),sys.argv[3:])
