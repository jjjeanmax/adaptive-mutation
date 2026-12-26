"""Evaluate the frozen change in q1 evidence. No clock borrowing or actuation."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import crosscapture175 as k
from crosscapture175 import read,save,digest,HERE,c,check
from score168 import tally,chronology,reference,timing,matching,external

SEAL = 'd2426eeff908a443afbab00dc169a8b0c31e81d6da4d6ef295c7650a574ede47'


def outcome(labels,values,base,stats):
    for q,val,old in zip(labels,values,base,strict=True):
        check(val==old or val==2 and old&2 and old.bit_count()>1)
        for group in ('all',f'q{q}'):
            cell = stats[group]
            tally(cell,val,q,old)
            if val!=old:
                cell.update(changed=1,already_wrong=int(not old & (1<<q)))


def transitions(table,chunks,refs,lost,values):
    for change in chunks:
        q = change.phase
        flag = 1<<q
        visible = [j for j in change.calls if refs[j][0]>change.start and j not in lost]
        later = [j for j in change.calls if refs[j][0]>change.start]
        for group in ('all',f'q{q}'):
            cell = table[group]
            cell['total'] += 1
            cell['within'] += int(any(refs[j][0]-change.start<timing.WINDOW and
                                      values[j]==flag for j in later))
            for name,ids in (('first',later),('visible',visible)):
                if not ids:
                    continue
                cell[name] += 1
                same = [values[j] for j in ids if refs[j][0]==refs[ids[0]][0]]
                cell[name+'_right'] += int(all(v==flag for v in same))
                cell[name+'_excluded'] += int(any(not v&flag for v in same))
                cell[name+'_disagree'] += int(len(set(same))>1)


def report(folder,root,*,runner=k,stem='crosssealed175',seal=SEAL,parent=k.fit.PIN,on_run=None):
    methods = runner.NAMES
    check(digest(HERE/(stem+'.json'))==seal)
    doc = read(stem)
    check(doc['pins']==runner.pins() and tuple(doc['names'])==methods and doc['parent']==parent)
    chronology.provenance(root)
    scores,pairs,onset = (defaultdict(lambda:defaultdict(Counter)) for _ in range(3))
    runs,missing,unbound = {},Counter(),Counter()
    for part in ('r08b','test','r06'):
        source = c.model.b.m.source(root) if part=='r08b' else c.model.partition(folder,part)
        for i,rec in enumerate(source):
            name = part+'/'+str(i)
            no,entries = doc['entries'].pop(name)
            unbound[part] += no
            if part=='r08b':
                refs = reference(rec)
                labels = [r[3] for r in refs]
                matched = list(matching(refs,False))
                chunks = list(timing.segments(rec,refs,Counter()))
                groups = c.r.batches(c.model.b.m.incoming(rec))
            else:
                _,labels,unknown = c.model.b.conditional(rec)
                check(no==unknown)
            for mode in c.MODES:
                n,*trace = entries[mode]
                lost = {j for j,v in enumerate(c.r.losses(len(labels),mode,i)) if v}
                check(len(lost)==n)
                missing[part+'/'+mode] += n
                variants = dict(zip(methods,c.recover(trace,len(methods)),strict=True))
                base = variants['base']
                for method,values in variants.items():
                    tag = mode+'/'+method
                    check(all(values[j]==63 for j in lost))
                    outcome(labels,values,base,scores[part+'/'+tag])
                    if part!='r08b':
                        continue
                    cell = Counter()
                    for j,(value,old,q) in enumerate(zip(values,base,labels,strict=True)):
                        tally(cell,value,q,old)
                        tally(scores[('ties' if refs[j][5] else 'interior')+'/'+tag]['all'],value,q,old)
                    runs[name+'/'+tag] = cell
                    transitions(onset[tag],chunks,refs,lost,values)
                    for q,l,r in matched:
                        check(labels[l]==0 and labels[r]==q)
                        prev = base[l]==1 and base[r]==1<<q
                        hit = values[l]==1 and values[r]==1<<q
                        for scope in ('all',f'q{q}'):
                            pairs[tag][scope].update(n=1,right=int(hit),gain=int(hit and not prev),
                                                       loss=int(prev and not hit))
                if part=='r08b':
                    for factor,den,key in ((1,2,'half'),(2,1,'double')):
                        altered = [(t*factor//den,block) for t,block in groups]
                        values = list(runner.stream(altered,lost,runner.configured()))
                        old = [v.base for v in values]
                        for method in methods:
                            if method=='structural':
                                continue
                            outcome(labels,[getattr(v,method) for v in values],old,
                                    scores[key+'/'+mode+'/'+method])
            if on_run and part=='r08b':
                on_run(doc['shifts'],i,labels,matched)
        print(part,i+1,flush=True)
    check(not doc['entries'] and not doc.get('shifts'))
    controls = {mode:external({name:[entry[mode][1:] for entry in tasks]
                                 for name,tasks in doc['external'].items()},methods)
                for mode in c.MODES}
    passed = {}
    for mode in c.MODES:
        for method in methods:
            key = mode+'/'+method
            stats = scores['r08b/'+key]
            check(stats['all']['total']==6088 and pairs[key]['all']['n']==328)
            check(onset[key]['all']['total']==108)
            limits = [5*x['right']>=4*x['total'] and 20*x['excluded']<=x['total']
                      for x in (stats[f'q{q}'] for q in range(6))]
            ok = (stats['q1']['gain']>0 and pairs[key]['all']['gain']>0 and
                  all(not scores[part+'/'+key]['all']['introduced'] and
                      not scores[part+'/'+key]['all']['loss'] for part in ('r08b','test','r06')))
            passed[key] = dict(by_phase_before_time=limits,relative=ok)
    return dict(seal=seal,cutoff=runner.configured(),scores=scores,pairs=pairs,first=onset,
                controls=controls,runs=runs,missing=missing,unbound=unbound,
                passed=passed,corporate_validation=None,receipt_times=None)


if __name__=='__main__':
    save('crossscore175',report(*map(Path,sys.argv[1:3])),sys.argv[3:])
