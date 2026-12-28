"""Score immutable sets only after prediction. Counts are repeated projections."""
from base64 import b64decode
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

import capture297b as cap
from capture297b import l, t, check, a, HERE, MODES
import score267b as protocol

LOCK = '654e0d17f50d334d56a675fda598a9f600ca519078819f5a8e209b0d3e29f372'
OUT = HERE/'score297b.json'


def count(row, val, baseline, target):
    row['n'] += 1
    row['correct'] += val == target
    row['excluded'] += not val & target
    row['new_exclusion'] += bool(baseline & target and not val & target)
    row['lost'] += baseline == target and val != target
    row['gained'] += baseline != target and val == target
    row['ambiguous'] += val.bit_count() > 1


def score(root):
    protocol.order.provenance(root)
    check(a.c.digest(cap.DEST) == LOCK)
    doc = json.loads(cap.DEST.read_bytes())
    check(doc['pins'] == cap.pins() and tuple(doc['arms']) == cap.r.ARMS)
    out = {}
    groups = []
    hits = defaultdict(Counter)
    labels = {}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = protocol.reference(rec)
        tags = protocol.order.ordering(rec)
        pairs,first = protocol.groups(refs)
        targets = {v:protocol.phases(refs,tags,v) for v in protocol.VIEWS}
        for mode in MODES:
            raw = zlib.decompress(b64decode(doc['rows'].pop(f'{i}/{mode}'),validate=True))
            check(len(raw)==6*len(refs))
            columns = [raw[k::6] for k in range(6)]
            groups.append((i,mode,refs,pairs,first,targets,columns))
            for j,flag in enumerate(columns[0]):
                if not flag:
                    continue
                loc = f'{i}/{j}'
                hits[loc][str(flag)] += 1
                labels[loc] = dict(first=j in first,phase=[targets[v][j] for v in protocol.VIEWS],
                                   routine=refs[j][2]=='legit',positive_window=refs[j][1]>refs[j][0])
                if mode=='clean':
                    hits[loc]['clean_flag'] = flag
    check(not doc['rows'])
    for loc,f in hits.items():
        labels[loc]['clean_flag'] = f.pop('clean_flag',0)
    for view in protocol.VIEWS:
        out[view] = {}
        for arm,k in zip(doc['arms'],range(1,6),strict=True):
            table = defaultdict(Counter)
            passes = Counter()
            for i,mode,refs,pairs,first,targets,cols in groups:
                cells = [Counter() for q in range(6)]
                masks = cols[k]
                for j,q in enumerate(targets[view]):
                    base,mask = cols[1][j],masks[j]
                    target = 1<<q
                    count(table['all'],mask,base,target)
                    if mode=='clean':
                        count(table['clean'],mask,base,target)
                    if refs[j][2]=='legit':
                        count(table['routine'],mask,base,target)
                        table['routine']['signals'] += bool(cols[0][j])
                    if q==0:
                        count(table['q0'],mask,base,target)
                    if j in first:
                        count(table['first'],mask,base,target)
                    if i in l.FULL:
                        count(cells[q],mask,base,target)
                        count(table['full'],mask,base,target)
                        if j in first:
                            count(table['first_full'],mask,base,target)
                            count(table[f'first_full_{q}'],mask,base,target)
                            if mode=='clean':
                                count(table['first_full_clean'],mask,base,target)
                            if refs[j][1] > refs[j][0]:
                                count(table['first_full_positive_window'],mask,base,target)
                if i in l.FULL:
                    check(all(c['n']>0 for c in cells))
                    passes[mode] += all(5*c['correct'] >= 4*c['n'] and
                                        20*c['excluded'] <= c['n'] for c in cells)
                for q,x,y,method in pairs:
                    check(targets[view][x]==0 and targets[view][y]==q)
                    table['matched'].update(n=1,correct=int(masks[x]==1 and masks[y]==1<<q))
                    if method != 'GET' or q!=3:
                        continue
                    key = 'pairs03_clean' if mode=='clean' else 'pairs03_loss'
                    table[key].update(n=1,correct=int(masks[x]==1 and masks[y]==8))
                    if i in l.FULL:
                        table[key+'_full'].update(n=1,correct=int(masks[x]==1 and masks[y]==8))
            check(table['all']['n']==298312 and table['first_full']['n']==2352)
            out[view][arm] = dict(counts=table,passes=sum(passes.values()),
                                  modes=sum(n==4 for n in passes.values()))
    return dict(lock=LOCK,scorer=a.c.digest(Path(__file__)),views=out,signals=hits,
                locations=labels,delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(OUT,score(Path(sys.argv[1])),len(sys.argv)==3))
