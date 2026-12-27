"""Retrospective r08b sensitivity. No scoring output feeds back into the estimates."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import reference_order146 as order
import score222c as w
from score222c import HERE, SEAL, METHODS, MODES, check, verify_or_write


def count_at_risk(margin, losses):
    """Minimum number of timestamp groups whose changed cut can make margin negative."""
    if margin < 0:
        return 0
    for i, size in enumerate(sorted(losses, reverse=True), 1):
        check(size >= 0)
        margin -= size
        if margin < 0:
            return i
    return None


def margins(rows, cut):
    """Signed integer slack for the two criteria. All rows at one changing instant."""
    out = [0]*12
    for i,(before,after,mask) in enumerate(rows):
        q = before if i<cut else after
        out[2*q] += 5*int(mask==1<<q)-4
        out[2*q+1] += 1-20*int(not mask&(1<<q))
    return out


def losses_at_cut(rows, tags):
    cut = tags.count('before')
    check(len(set((a,b) for a,b,_ in rows))==1)
    check(list(tags)==['before']*cut+['after']*(len(rows)-cut))
    current = margins(rows, cut)
    bounds = [margins(rows,k) for k in range(len(rows)+1)]
    return [t-min(v[i] for v in bounds) for i,t in enumerate(current)]


def measure(refs, tags, masks, stats, risks):
    groups = defaultdict(list)
    for ref,tag,mask in zip(refs,tags,masks,strict=True):
        at,end,actor,y,prior,edge,_,_,_,returned = ref
        check((tag!='apart')==(actor=='agent' and edge))
        q = prior if tag=='before' else y
        ok = mask==1<<q
        stats[q].update(n=1,correct=int(ok),excluded=int(not mask&(1<<q)),
                        positive_margin=int(ok and at<end and tag!='before'),
                        ties=int(edge),eligible=int(at<end and tag!='before'))
        if tag!='apart':
            check(at==returned)
            groups[at].append(((prior,y,mask),tag))
    for group in groups.values():
        rows,labels = zip(*group)
        for risk,drop in zip(risks,losses_at_cut(rows,labels),strict=True):
            risk.append(drop)


def assess(stats, risks):
    output = {}
    for q in range(6):
        cell = dict(stats[q])
        n = cell['n']
        check(n>0)
        for col,margin in enumerate((5*cell['correct']-4*n,n-20*cell['excluded'])):
            drops = risks[2*q+col]
            cell[('accuracy','retention')[col]] = dict(
                margin=margin,worst=margin-sum(drops),groups_to_fail=count_at_risk(margin,drops))
        output[f'q{q}'] = cell
    return output


def audit(root):
    order.provenance(root)
    doc = json.loads(SEAL.read_bytes())
    check(verify_or_write(SEAL,doc,False)==w.LOCK and doc['pins']==w.f.pins())
    check(doc['methods']==list(METHODS))
    counts = Counter()
    cells = defaultdict(lambda: defaultdict(Counter))
    risks = defaultdict(lambda: [[] for _ in range(12)])
    for i,rec in enumerate(w.f.m.source(root)):
        refs = w.reference(rec)
        tags = order.ordering(rec,stats=counts)
        for mode in MODES:
            answers = w.decode(doc['jobs'].pop(f'{i}/{mode}'))
            for j,name in enumerate(METHODS):
                k = mode+'/'+name
                measure(refs,tags,(ans[j] for ans in answers),cells[k],risks[k])
    check(not doc['jobs'])
    size, = {len(x) for parts in risks.values() for x in parts}
    check(all(sum(c['n'] for c in bins.values())==6088 for bins in cells.values()))
    return dict(order=counts,changing_instants=size,predictions=w.LOCK,
                rows={k:assess(cells[k],risks[k]) for k in cells},
                diagnostic=w.a.c.digest(Path(__file__)),order_code=w.a.c.digest(Path(order.__file__)),
                live=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = audit(Path(sys.argv[1]))
    print(verify_or_write(HERE/'order222c.json',result,len(sys.argv)==3))
