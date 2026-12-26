"""Paired risk accounting, including unintended new routine assignments."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import predict199b as p
import score199 as s
import reference_order146 as order
from score199 import check, digest, c, HERE, archives, save, groups, reference, both

SEAL = '7b646aede90f5285dacc6f645ec47d82c376ce8ef7cd42a196131e8076cc3fb3'
NAMES = p.Options._fields


def evaluate(folder,root):
    check(digest(HERE/'sealed199b.json')==SEAL)
    doc = c.read('sealed199b')
    check(doc['pins']==p.pins() and tuple(doc['names'])==NAMES)
    baseline = p.p.baseline()
    prev = c.read('sealed199')['records']
    counts = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(list)
    paired = defaultdict(lambda:defaultdict(Counter))
    errors = defaultdict(Counter)
    unbound = Counter()
    order.provenance(root)
    for part in s.PARTS:
        for i,rec in enumerate(archives.series(folder,root,part)):
            refs,matched,first,window,ordering = [],[],set(),set(),()
            if part=='r08b':
                refs = reference(rec)
                labels = [r[3] for r in refs]
                matched,first = groups(refs)
                ordering = order.ordering(rec)
                # A q0 gap between episodes can contain the next episode's
                # initial call. Measure nonzero phases separately, too.
                window = {j for j in first if refs[j][3]!=0}
            else:
                raw,labels,no = archives.frozen.c.model.w.p.assigned(rec)
                check(raw==archives.historical_inputs(rec))
                unbound[part] += no
            for mode in ('single','bursts'):
                prefix = f'{part}/{mode}'
                path = f'{prefix}/{i}'
                old = baseline.pop(path)
                joint = s.apply(old,prev.pop(path),2)
                rows = [(j,a,b,v,63,0) for j,a,b,v in doc['records'].pop(path)]
                for idx,name in enumerate((*NAMES,'joint','base')):
                    pred = old if name=='base' else joint if name=='joint' else s.apply(old,rows,idx)
                    tag = prefix+'/'+name
                    cell = counts[tag]
                    run = s.record(cell,labels,pred,refs,first,set(),old)
                    changes[tag].append([run[k] for k in ('added','correct','wrong')])
                    for j,(q,(x,y)) in enumerate(zip(labels,pred,strict=True)):
                        new = (x,y)!=old[j]
                        if new:
                            check(joint[j]==(x,y))
                        if new and x!=1<<q:
                            errors[tag][f'q{q}_to_q{x.bit_length()-1}'] += 1
                            cell['incorrect'].update(n=1,new_q0=int(x==1),
                                edge=int(bool(refs and refs[j][5])),
                                before=int(bool(refs and ordering[j]=='before')))
                        if j in window:
                            cell['within_episode'].update(n=1,correct=int(x==1<<q),
                                worst=int(x==y==1<<q),excluded=int(not x&y&(1<<q)))
                        if refs and ordering[j]=='before':
                            truth = 1<<refs[j][4]
                            cell['prior_at_tie'].update(n=1,correct=int(x==truth),
                                excluded=int(not x&truth),added_correct=int(new and x==truth))
                    for phase,l,r,method in matched:
                        for k in ('all',f'q{phase}/{method}'):
                            paired[tag][k].update(n=1,correct=both(pred,l,r,phase,False),
                                 worst=both(pred,l,r,phase,True),
                                 excluded=int(not pred[l][0]&pred[l][1]&1
                                              or not pred[r][0]&pred[r][1]&(1<<phase)))
        print(part,i+1,flush=True)
    check(not doc['records'] and not prev and not baseline)
    check(digest(HERE/'score199.json')=='4658f5f542afa976163f0a7c1de21c9ef028f9447f6db11bc68d00906a2d0a91')
    original = c.read('score199')
    for tag,cell in counts.items():
        part,mode,name = tag.split('/')
        if name in ('joint','base'):
            for key,v in original['counts'][tag].items():
                check(cell[key]==v)
            if part=='r08b':
                check(original['pairs'][tag]==paired[tag])
        if part=='r08b':
            check(cell['within_episode']['n']==90 and cell['prior_at_tie']['n']==98)
    gates = {k:s.gates(v) for k,v in counts.items()}
    passes = {}
    for name in NAMES:
        pass_all = all(all(gates[f'{part}/{mode}/{name}'])
                       for part in s.PARTS for mode in ('single','bursts'))
        for mode in ('single','bursts'):
            tag = f'r08b/{mode}/'
            before = paired[tag+'base']['q4/POST']
            after = paired[tag+name]['q4/POST']
            pass_all &= (after['correct']>before['correct'] and after['worst']>before['worst']
                         and not counts[tag+name].get('added',Counter())['excluded'])
        passes[name] = pass_all
    return dict(seal=SEAL,counts=counts,changes_by_run=changes,errors=errors,unbound=unbound,
                pairs=paired,phase_only=gates,passes=passes,received_before_use=None,
                external_incidents=None)


if __name__ == '__main__':
    save('score199b',evaluate(*map(Path,sys.argv[1:3])),sys.argv[3:])
