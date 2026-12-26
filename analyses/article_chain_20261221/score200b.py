"""Audit 200B as sparse paired changes from the frozen 200 estimates."""
from pathlib import Path
from collections import Counter, defaultdict
import sys
import predict200b as b
from score200 import HERE, check, c, digest, save, reference, groups, both, gates, archives
from score200 import firsts, MODES, add, revised, verify, WINDOW
from phase_request_prior_prefix import combine, Votes

SEAL = '5643251559de16f168f2600344d91995ca30b3190c82507d3d76299aec2927d7'
MODEL = 'f60f68696768273fb922b12f21cef2318c136af45c7b1a8c4fcf9d32acf9eb54'
PREV = '15f4050cf06e3f9b5eb8d67828a56a4d6c153b85e2924becbd162012b295bddb'
NAMES = ('base','prefix','methods','agreed','union')


def variant(rows,old,m,prefix,name):
    if name=='base':
        return old
    if name=='prefix':
        return prefix
    pred = list(prefix)
    last = -1
    for j,w,v,u,*lost in rows:
        check(last<j<len(old) and w.bit_count()==2 and v.bit_count()==1
              and v&w and u in (w,v))
        last = j
        x,y = old[j]
        if x==y==63:
            check(prefix[j]==(w,w))
        proposal = Votes(w,v,v if name=='methods' else u)
        if name=='loss':
            check(lost[m] in (w,u,63))
            proposal = Votes(w,v,lost[m])
        pred[j] = tuple(combine(proposal,a,fixed=x==y,union=name=='union') for a in old[j])
        check(x==y or pred[j]==old[j])
    return tuple(pred)


def evaluate(folder,root):
    for stem,d in (('sealed200b',SEAL),('model200b',MODEL),('score200',PREV)):
        check(digest(HERE/(stem+'.json'))==d)
    prior = c.read('score200')
    initial = c.read('sealed200')['records']
    doc = c.read('sealed200b')
    check(doc['model']==MODEL and doc['pins']==b.pins())
    baseline = b.p.baseline()
    def grid():
        return defaultdict(lambda:defaultdict(Counter))
    counts,pairs,alone = grid(),grid(),grid()
    changed = defaultdict(list)
    for part in b.PARTS:
        for i,rec in enumerate(archives.series(folder,root,part)):
            refs,matched,first = (),(),{}
            if part=='r08b':
                refs = reference(rec)
                labels = [r[3] for r in refs]
                matched,_ = groups(refs)
                first = firsts(rec,refs)
            else:
                raw,labels,_ = archives.frozen.c.model.w.p.assigned(rec)
                check(raw==archives.historical_inputs(rec))
            k = f'{part}/{i}'
            previous,rows = initial.pop(k),doc['records'].pop(k)
            for j,w,v,u,*_ in rows:
                for name,val in (('methods',v),('agreed',u)):
                    if val!=w:
                        for key in ('all',f'q{labels[j]}'):
                            add(alone[f'{part}/{name}'][key],labels[j],val,val)
            for m,mode in enumerate(MODES):
                old = baseline.pop(f'{part}/{mode}/{i}')
                prefix = revised(old,previous,m,1)
                for name in NAMES+(('loss',) if refs else ()):
                    tag = f'{part}/{mode}/{name}'
                    cell = counts[tag]
                    pred = variant(rows,old,m,prefix,name)
                    run = Counter()
                    for j,(q,(a,d)) in enumerate(zip(labels,pred,strict=True)):
                        add(cell['all'],q,a,d)
                        add(cell[f'q{q}'],q,a,d)
                        if j in first:
                            for key in ('first',f'first_q{q}'):
                                v = cell[key]
                                add(v,q,a,d)
                                v.update(in_window=int(refs[j][0]-first[j]<WINDOW),
                                         positive_slack=int(refs[j][0]<refs[j][1]),
                                         usable=int(a==1<<q and refs[j][0]<refs[j][1]),
                                         size=a.bit_count())
                        if (a,d)!=prefix[j] and name!='base':
                            truth = 1<<q
                            left,right = prefix[j]
                            fixed = int(not left&right&truth and bool(a&d&truth))
                            lost = int(left==truth and a!=truth)
                            added = int(left!=truth and a==truth)
                            new = int(bool(left&right&truth) and not a&d&truth)
                            run.update(fixed=fixed,lost=lost,added=added,excluded=new)
                            for key in ('delta',f'delta_q{q}'):
                                cell[key].update(n=1,fixed=fixed,lost=lost,added=added,excluded=new)
                            if new:
                                cell['new'].update(excluded=new)
                    changed[tag].append([run[k] for k in ('added','fixed','lost','excluded')])
                    for phase,l,r,method in matched:
                        for key in ('all',f'q{phase}/{method}'):
                            pairs[tag][key].update(n=1,correct=both(pred,l,r,phase,False),
                                  worst=both(pred,l,r,phase,True),
                                  excluded=int(not pred[l][0]&pred[l][1]&1
                                               or not pred[r][0]&pred[r][1]&(1<<phase)))
        print(part,i+1,flush=True)
    check(not doc['records'] and not initial and not baseline)
    for tag,cell in counts.items():
        if tag.split('/')[-1] in ('base','prefix'):
            for k,v in cell.items():
                check(v==prior['counts'][tag][k])
            if tag.startswith('r08b/'):
                check(pairs[tag]==prior['pairs'][tag])
    ok = {name:verify(counts,pairs,name) and all(
           not v.get('delta',{}).get('lost') for k,v in counts.items() if k.endswith('/'+name))
          for name in ('methods','agreed','union')}
    for mode in MODES:
        key = f'r08b/{mode}/'
        ok['union'] &= (counts[key+'union']['first_q1']['excluded']
                        <counts[key+'agreed']['first_q1']['excluded'])
    return dict(seal=SEAL,model=MODEL,counts=counts,alone=alone,pairs=pairs,
                transitions=prior['transitions'],changes=changed,
                phase_only={k:gates(v) for k,v in counts.items()},passes=ok,
                external_incidents=None,received_before_use=None)


if __name__ == '__main__':
    save('score200b',evaluate(*map(Path,sys.argv[1:3])),sys.argv[3:])
