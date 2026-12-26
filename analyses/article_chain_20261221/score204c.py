"""Audit line-local deadlines. References enter only in this stage."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import predict204c as trial
from score204b import HERE, save, digest, check, c, p, b, decode, variant, MODES

SEAL = '45853e83bc36f5c5a2d51a200a46dc434b9126558eac9a65cfb69b792e23404b'


def audit(root):
    check(digest(HERE/'sealed204c.json')==SEAL)
    doc = c.read('sealed204c')
    check(doc['pins']==trial.pins())
    prior = c.read('sealed204b')['answers']
    cells = defaultdict(lambda:defaultdict(Counter))
    counts = defaultdict(Counter)
    n_prefix = 0
    for i,rec in enumerate(p.archives.m.source(root)):
        groups = c.r.batches(p.archives.m.incoming(rec))
        n_prefix += sum(len(v) for _,v in groups[:len(groups)//2])
        refs = b.reference(rec)
        first = b.firsts(rec,refs)
        pairs,_ = b.groups(refs)
        n = len(refs)
        for mode in MODES:
            for fault in trial.CASES:
                label = mode+'/'+fault
                key = f'{mode}/{i}/{fault}'
                raw,meta = doc['jobs'].pop(key)
                counts[label].update(meta)
                rows = decode(raw,n)
                previous = decode(prior[key][0],n)
                for k,method in enumerate(p.NAMES):
                    table = cells[f'{label}/{method}']
                    preds = variant(rows,k)
                    for j,(x,prior_x) in enumerate(zip(preds,variant(previous,k),strict=True)):
                        q = refs[j][3]
                        truth = 1<<q
                        for metric in ('all',f'q{q}',*([f'first_q{q}'] if j in first else [])):
                            table[metric].update(n=1,correct=int(x==truth),excluded=int(not x&truth),
                                changed=int(x!=prior_x),extra=int(bool(prior_x&truth) and not x&truth),
                                restored=int(not prior_x&truth and bool(x&truth)))
                    for phase,left,right,_ in pairs:
                        for metric in ('pairs',f'pair_q{phase}'):
                            table[metric].update(n=1,correct=int(preds[left]==1 and preds[right]==1<<phase))
    check(not doc['jobs'] and doc['prefixes']==dict(trials=96,forecasts=n_prefix*8))
    for table in cells.values():
        table['gates'] = [int(5*s['correct']>=4*s['n']>0 and 20*s['excluded']<=s['n'])
                          for s in (table[f'q{k}'] for k in range(6))]
    unchanged = c.read('score204b')
    for fault in ('none','base','wrong'):
        for mode in MODES:
            for name in p.NAMES:
                tag = f'{mode}/{fault}/{name}'
                cells[tag] = unchanged['counts'][tag]
    return dict(seal=SEAL,channels=counts,counts=cells,prefixes=doc['prefixes'],
                unchanged_from_204b=['none','base','wrong'],live_delivery=None,external_incidents=None)


if __name__=='__main__':
    save('score204c',audit(Path(sys.argv[1])),sys.argv[2:])
