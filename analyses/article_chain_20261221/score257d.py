"""Audit predeclared grids and post-opening pairs. Never pool repeated observations."""
from collections import defaultdict, Counter
import json
from pathlib import Path
import sys

import capture257d as d
import score257c as prior
from capture257d import a, check, HERE, MODES, ARMS, GRIDS, verify_or_write

LOCK = 'e2a7eb920336011e3e44a09a6f6b869c825dc748ac3dfb59bb17aaf0e663bc83'
DEST = HERE/'score257d.json'


def pairs(blocks):
    group = defaultdict(lambda:([],[]))
    for i,(refs,flags) in enumerate(blocks):
        for j,(r,row) in enumerate(zip(refs,flags,strict=True)):
            if r[5] or not row[6] or row[7]!=2 or r[3] not in (0,3):
                continue
            group[r[8][:3],row[8]][int(r[3]==3)].append((i,j))
    return [(x,y) for left,right in group.values() for x,y in zip(left,right)]


def score(root):
    check(a.c.digest(d.DEST)==LOCK and a.c.digest(d.p.DEST)==prior.LOCK)
    data = json.loads(d.DEST.read_bytes())
    check(data['pins']==d.pins() and data['arms']==list(ARMS))
    initial = json.loads(d.p.DEST.read_bytes())['records']
    references = [prior.s.s.reference(rec) for rec in a.ARCH.m.source(root)]
    results = {}
    for mode in MODES:
        blocks = [(r,d.p.unpack(initial[f'{i}/{mode}'])) for i,r in enumerate(references)]
        cross = pairs(blocks)
        groups = [prior.s.s.groups(refs)[0] for refs,_ in blocks]
        strict = [list(prior.matching(refs,flags)) for refs,flags in blocks]
        for width,offset in GRIDS:
            tag = f'{mode}/{width}/{offset}'
            forecasts = [d.unpack(data['records'].pop(f'{i}/{tag}')) for i in range(len(blocks))]
            for k,arm in enumerate(ARMS):
                cells = defaultdict(Counter)
                runs = []
                for i,(refs,flags) in enumerate(blocks):
                    summary = [[0,0,0] for _ in range(6)]
                    for row,flag,r in zip(forecasts[i],flags,refs,strict=True):
                        q = r[3]
                        bit = 1<<q
                        old,mask = row[0], row[k]
                        summary[q][0] += 1
                        summary[q][1] += int(mask==bit)
                        summary[q][2] += int(not mask&bit)
                        slots = ['all',f'q{q}']
                        if row[3]:
                            slots += ['proof', f'proof_q{q}']
                        if flag[6] and flag[7]==2 and not r[5]:
                            slots += [f'read_q{q}']
                            if row[3]:
                                slots += [f'read_proof_q{q}']
                        for slot in slots:
                            prior.s.b.tally(cells[slot],mask,q,old)
                            cells[slot].update(constant=int(q==0),changed=int(old!=mask))
                    for q,l,h,_ in groups[i]:
                        left, right = forecasts[i][l], forecasts[i][h]
                        for slot in ('pairs',f'pairs_q{q}'):
                            cells[slot].update(n=1, correct=int(left[k]==1 and right[k]==1<<q),
                                               both_have_receipt=int(left[3] and right[3]))
                    runs.append(summary)
                hits, linked = 0,0
                for (i,j),(l,m) in cross:
                    left,right = forecasts[i][j],forecasts[l][m]
                    linked += bool(left[3] and right[3])
                    hits += left[k]==1 and right[k]==8
                full = [v for v in runs if all(n for n,_,_ in v)]
                passed = sum(all(5*h>=4*n and n>=20*e for n,h,e in v) for v in full)
                check(cells['all']['n']==6088 and len(full)==4 and cells['all']['loss']==0)
                check(cells['read_q3']['n']==22)
                results[f'{tag}/{arm}'] = dict(cells=cells,passed=passed,complete=len(full),
                        runs_n_h_e=runs,strict_post_opening_n=sum(map(len,strict)),
                        cross=dict(n=len(cross),correct=hits,both_have_receipt=linked))
    check(not data['records'])
    return dict(results=results,seal=LOCK,script=a.c.digest(Path(__file__)),
                delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
