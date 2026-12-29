"""Evaluate the sealed delayed-link estimators against archived labels."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture321 as src
from capture321 import cap, check, c, digest, on, r, d
from score320d import previous, add, p

DEST = HERE/'scores321.json'
SEAL = '0d3e24bea278d485c61ab9a182493ea9c8a4421500e884900b7f467fa11db78e'


def run(root):
    check(digest(src.DEST)==SEAL)
    doc = json.loads(src.DEST.read_bytes())
    check(doc['pins']==src.pins() and tuple(doc['variants'])==src.VARIANTS)
    baseline = json.loads(on.e.e.DEST.read_bytes())['results']
    benchmark = json.loads((HERE/'scores320f.json').read_bytes())['scores']
    scores, by_record, pairs = (defaultdict(Counter) for _ in range(3))
    refs = previous.old.old.metadata(root)
    for i, (rec, labels, pred, orig) in enumerate(zip(cap.a.ARCH.m.source(root), refs,
                                        doc['results'], baseline, strict=True)):
        windows, edges, _, views = labels
        calls = [e for e in rec['events'] if p.direct(e)]
        positions = {x['request_id']:j for j,x in enumerate(calls)}
        check(len(positions)==len(windows)==len(calls))
        seen = set()
        first = set()
        ix = []
        for x in d.masked(rec)['events']:
            if not p.direct(x):
                continue
            j = positions[x['request_id']]
            ix.append(j)
            lane = x['server_session_before_id']
            if lane not in seen:
                first.add(j)
            seen.add(lane)
        for variant in src.VARIANTS:
            outputs = list(src.decode(pred[variant]))
            left,right = [c.prev.unpack(orig[f'{order}/{variant}']['unknown'])
                          for order in ('strict','ties')]
            check(len(outputs)==len(left)==len(right)==len(ix))
            for k,row in enumerate(outputs):
                check(row[:2]==(left[k][1],right[k][1]))
            masks = dict(zip(ix,map(src.union,outputs),strict=True))
            for view, phases in views.items():
                for j,answers in masks.items():
                    label = phases[j]
                    positive = windows[j][0]<windows[j][1]
                    for col,name in enumerate(src.NAMES):
                        response = answers[col]
                        before = answers[3] if name=='O' else answers[0]
                        prefix = f'{view}/{variant}/{name}/'
                        args = (label,response,before,answers[0],positive)
                        add(scores[prefix+'all'],*args)
                        add(scores[prefix+str(label)],*args)
                        add(scores[prefix+('first' if j in first else 'later')],*args)
                        add(by_record[prefix+str(i)+'/'+str(label)],*args)
                        if name=='O':
                            add(scores[prefix+'vs_U'],label,response,answers[0],answers[0],positive)
                for q,x,y,_ in edges:
                    if x not in masks or y not in masks:
                        continue
                    check((phases[x],phases[y])==(0,q))
                    for col,name in enumerate(src.NAMES):
                        ok = masks[x][col]==1 and masks[y][col]==1<<q
                        pos = all(windows[j][0]<windows[j][1] for j in (x,y))
                        pairs[f'{view}/{variant}/{name}'].update(n=1, correct=int(ok),
                             n3=int(q==3), both3=int(q==3 and ok),
                             positive3=int(q==3 and pos), good_pos3=int(q==3 and ok and pos))
    failures = defaultdict(list)
    for key,t in by_record.items():
        view,variant,name,i,q = key.split('/')
        if 5*t['correct']<4*t['n'] or 20*t['excluded']>t['n']:
            failures[f'{view}/{variant}/{name}'].append([int(i),int(q)])
    for key,t in scores.items():
        view,variant,name,part = key.split('/')
        check(t['n']==t['correct']+t['uncertain']+t['excluded'])
        if part=='all':
            check(t['n']==4938)
        if part in ('first','later','vs_U'):
            continue
        if name=='U':
            ref = benchmark[f'unknown/{view}/{variant}/{part}']
            check(all(ref[k]==t[k] for k in ('n','correct','excluded','correct_pos','excl_pos','n_pos')))
        else:
            ref = scores[f'{view}/{variant}/'+('O0' if name=='O' else 'U')+'/'+part]
            check(ref['correct']+t['gained']-t['lost']==t['correct'])
            check(ref['excluded']+t['new_errors']-t['repaired']==t['excluded'])
    return dict(capture=SEAL,code=digest(Path(__file__)),reference=digest(Path(previous.old.old.__file__)),
                scores=scores,by_record=by_record,pairs=pairs,failed=failures,links=doc['counts'])


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.verify_or_write(DEST, run(Path(sys.argv[1])), len(sys.argv)==3))
