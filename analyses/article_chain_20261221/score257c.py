"""Paired archive controls, including the identical-operation stratum after a new alias."""
from collections import defaultdict, Counter
import json
from pathlib import Path
import sys

import capture257c as p
from capture257c import HERE, a, MODES, ARMS, check, verify_or_write

LOCK = 'a4b4f67ece346b076c80c7eec584482c0269eb00d31897e956d6e01c2ca264f8'
DEST = HERE/'score257c.json'
s = p.prev.s


def matching(refs,rows):
    strata = defaultdict(lambda:([],[]))
    for j,(r,row) in enumerate(zip(refs,rows,strict=True)):
        if not row[6] or r[5] or not r[6]:
            continue
        key = r[7],r[6],r[8][:3],row[8]
        strata[key][int(r[2]=='agent')].append(j)
    for (_,q,_,_),(left,right) in strata.items():
        for l,h in zip(left,right):
            check(refs[l][3]==0 and refs[h][3]==q)
            yield q,l,h


def tally(cells,summary,rows,refs,pairs,first,arm):
    strict = list(matching(refs,rows))
    per_phase = [[0,0,0] for _ in range(6)]
    for j,(r,row) in enumerate(zip(refs,rows,strict=True)):
        q = r[3]
        mask = row[arm]
        old = row[0]
        per_phase[q][0] += 1
        per_phase[q][1] += int(mask==1<<q)
        per_phase[q][2] += int(not mask & (1<<q))
        slots = ['all',f'q{q}']
        if j in first:
            slots.append('first')
        if row[6]:
            which = 'equal' if row[6]==1 else 'earlier'
            where = 'boundary' if r[5] else 'inside'
            slots += [which,f'{which}/q{q}',f'{which}/{where}',f'{which}/{where}/q{q}',
                      f'{which}/kind{row[7]}/q{q}',f'{which}/kind{row[7]}/{where}/q{q}']
        for field in slots:
            cell = cells[field]
            s.b.tally(cell,mask,q,old)
            cell.update(changed=int(mask!=old), positive=int(r[1]>r[0]),
                        potential=int(mask==1<<q and r[1]>r[0]))
    for key,group in [('pairs',pairs),('strict',strict)]:
        for q,left,right in group:
            hit = rows[left][arm]==1 and rows[right][arm]==1<<q
            old = rows[left][0]==1 and rows[right][0]==1<<q
            slots = [key,f'{key}_q{q}']
            if key=='strict':
                slots.append(f'strict_{rows[left][6]}_{rows[right][6]}_q{q}')
            for field in slots:
                cells[field].update(n=1,correct=int(hit),gain=int(hit and not old),
                                    loss=int(old and not hit))
    summary.append(per_phase)


def score(root):
    check(a.c.digest(p.DEST)==LOCK)
    data = json.loads(p.DEST.read_bytes())
    check(data['pins']==p.pins() and data['arms']==list(ARMS))
    controls = json.loads(p.prefix.DEST.read_bytes())['summary']
    counts = defaultdict(lambda:defaultdict(Counter))
    summary = defaultdict(list)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = s.s.reference(rec)
        matched,first = s.s.groups(refs)
        pairs = [(q,l,h) for q,l,h,_ in matched]
        for mode in MODES:
            rows = p.unpack(data['records'].pop(f'{i}/{mode}'))
            for arm,name in enumerate(ARMS):
                key = mode+'/'+name
                tally(counts[key],summary[key],rows,refs,pairs,first,arm)
    check(not data['records'])
    results = {}
    for key,runs in summary.items():
        cells = counts[key]
        full = [rows for rows in runs if all(n for n,_,_ in rows)]
        passed = sum(all(5*h>=4*n and n>=20*e for n,h,e in rows) for rows in full)
        if key.endswith('/previous238'):
            expected = controls[key.split('/')[0]+'/trusted_previous_key']
            check(expected['full_pass']==passed and expected['pair']==cells['pairs']['correct'])
            check(expected['totals']['first']==cells['first']['correct'])
            for q in range(6):
                for field in ('n','excluded','correct'):
                    check(expected['phases'][q][field]==cells[f'q{q}'][field])
        check(cells['all']['n']==6088 and len(full)==4 and cells['equal']['n']==128
              and cells['earlier']['n']==1021 and cells['pairs']['n']==524)
        results[key] = dict(cells=cells,passed=passed,complete=len(full),per_run_n_h_e=runs)
    return dict(results=results,seal=LOCK,script=a.c.digest(Path(__file__)),
                delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
