"""Paired logical accuracy and coverage after loss of completion statuses."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import partial140 as b
import score139 as old
import score140 as controls
from partial140 import check, digest, p, read, save, HERE

PIN = '2ae0c6d847cfe52a3698e75276d50c8d74892381d29806e9b29f88c79427440f'
METHODS = ('drop','union','guarded')


def tape():
    check(digest(HERE/'trace140b.json')==PIN)
    x = read('trace140b')
    check(b.inputs()==x['pins'])
    out = p.unpack(x['tape'])
    check(p.sha256(p.pack(out)).hexdigest()==x['sha256'])
    return out


def add(cell,mask,q):
    check(0 < mask <= 63)
    truth = 1<<q
    cell['n'] += 1
    cell['right'] += int(mask==truth)
    cell['excluded'] += int(not mask & truth)
    cell['wrong_single'] += int(mask!=truth and mask.bit_count()==1)
    cell['ambiguous'] += int(mask.bit_count()>1)
    cell['full'] += int(mask==63)
    cell['wrong_q0'] += int(q!=0 and mask==1)


def paired(groups,counts,name,mode,original,now,baseline,qs):
    checks = counts[name+'/'+mode]
    for full,r,drop,q in zip(original,now,baseline,qs,strict=True):
        union,guard,reason = r
        checks['n'] += 1
        checks[reason] += 1
        check(union & full == full and guard & union == union)
        checks['changed'] += int(union!=full)
        for tag in ('all',f'q{q}'):
            for method,mask in zip(METHODS,(drop,union,guard),strict=True):
                add(groups[f'{name}/{mode}/{tag}/{method}'],mask,q)


def analyse(root):
    t = tape()
    full = old.tape()
    external = controls.tape()
    p.provenance(root)
    groups = defaultdict(Counter)
    counts = defaultdict(Counter)
    model = p.models()
    for i,run in enumerate(p.m.source(root)):
        key = f'r08b/{i}'
        rows = p.m.incoming(run)
        qs = [x[3] for x in old.reference(run)]
        pred = t.pop(key)
        check(set(pred)==set(b.ARCHIVE))
        orig = [x[1] for x in old.decode(full[f'r08b/clean/{i}'],0,len(rows))]
        check(orig==[x[0] for x in pred['clean']])
        for mode,values in pred.items():
            if mode=='empty':
                # With no completed results the old rule always has empty history.
                h = p.RunHistory('lineage')
                drop = [p.predict_pair(*model,h.snapshot(1,p.Query('r','s',0,r[1][-1])))[1]
                        for r in rows]
            else:
                drop = [x[1] for x in old.decode(full[f'r08b/{mode}/{i}'],0,len(rows))]
            paired(groups,counts,'r08b',mode,orig,values,drop,qs)
    check(set(t)=={k for k in external if not k.startswith('ties/')})
    for key,pred in t.items():
        name = 'agent' if key.startswith('agent/') else 'azure'
        orig = [r[0] for r in pred['clean']]
        if name=='azure':
            check(orig==[x[1] for x in external[key]['clean']])
        for mode,values in pred.items():
            drop = [r[1] for r in external[key][mode]]
            paired(groups,counts,name,mode,orig,values,drop,[0]*len(orig))
    return dict(trace=PIN,results=groups,coverage=counts)


if __name__ == '__main__':
    save('result140b',analyse(Path(sys.argv[1])),sys.argv[2:])
