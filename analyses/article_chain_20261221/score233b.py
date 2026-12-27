"""Audit task-preserving handoff against the complete previous worker traces."""
from base64 import b64decode
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

import live233b as live
import score233 as old
from score233 import (t, f, a, HERE, check, verify_or_write, passed, timely, GAP,
                      percentile2)

LOCK = '9a8adbc1709bc703a9bfd28fb452a2039b0db92a979c46c0bd8e81d05c58e93e'
DEST = HERE/'score233b.json'


def load():
    check(a.c.digest(live.DATA)==LOCK)
    doc = json.loads(zlib.decompress(b64decode(live.DATA.read_bytes().strip(),validate=True)))
    check(doc['pins']==live.pins() and tuple(doc['columns'])==live.COLUMNS)
    check(doc['original_delivery'] is doc['corporate'] is None)
    check(len(doc['records'])==576)
    return doc['records']


def validate(record, control, expected, length):
    log,bins = record
    totals,flat = Counter(),[]
    for (dispatch,entries),(_,prev),(_,prior) in zip(log,control,expected,strict=True):
        check(type(dispatch) is int and dispatch>=0)
        for row,dest,ref in zip(entries,prev,prior,strict=True):
            lane,worker,confirmed,main,fixed,entered,selected,use,end,size,claim = row
            check(all(type(x) is int for x in row))
            check(lane==dest[0]==ref[0] and worker==claim==dest[1])
            check(row[2:5]==ref[2:5])
            check(dispatch<=entered<=selected<=use<=end and size==length)
            totals[worker,main,fixed] += size
            flat.append(row)
    check(bins==sorted([*key,v] for key,v in totals.items()))
    return flat


def grade(rows,ctl,refs,first,pairs,pos,cell,base,stats):
    run = [Counter() for q in range(6)]
    good = []
    for j,(row,b,ref,original) in enumerate(zip(rows,ctl,refs,base,strict=True)):
        q = ref[3]
        bit = 1<<q
        x = row[pos]
        right = x==bit
        error = not x&bit
        ok = timely(row,b)
        good.append(right and ok)
        sample = dict(n=1,correct=int(right),timely=int(good[-1]),
                      excluded=int(error),ambiguous=int(x.bit_count()>1),
                      late_choice=int(row[6]>=b[7]),own_missed=int(row[6]>=row[7]),
                      over_limit=int(row[8]>=GAP),edge_excluded=int(error and ref[5]))
        run[q].update(sample)
        tags = ['all',f'q{q}']
        if j in first:
            tags.extend(('first',f'first_q{q}'))
        if row[0]!=row[1]:
            tags.append('shifted')
        for tag in tags:
            cell[tag].update(sample)
        stats.update(changed=int(x!=original[pos]),lost=int(original[pos]==bit and not right),
                     new_excluded=int(bool(original[pos]&bit) and error))
    for q,left,right,_ in pairs:
        for tag in ('pair',f'pair_q{q}'):
            cell[tag].update(n=1, timely=int(good[left] and good[right]),
                correct=int(rows[left][pos]==1 and rows[right][pos]==1<<q))
    return [[r['n'],r['timely'],r['excluded']] for r in run]


def audit(root):
    records,prev = load(),old.load()
    summary = json.loads(old.DEST.read_bytes())
    check(summary['records']==old.LOCK and summary['script']==a.c.digest(HERE/'score233.py'))
    stats = defaultdict(lambda:defaultdict(Counter))
    changes,repeat_flip = defaultdict(Counter),defaultdict(Counter)
    runs = defaultdict(list)
    times = defaultdict(lambda:defaultdict(list))
    for i,rec in enumerate(f.m.source(root)):
        refs = t.prior.reference(rec)
        pairs,first = t.prior.groups(refs)
        for mode in live.MODES:
            key = f'{i}/{mode}'
            first_pass = {}
            for repeat in range(2):
                for size in live.SIZES:
                    length = len(zlib.compress(live.BODY[:size]))
                    prefix = f'{mode}/{repeat}/{size}'
                    normal = {}
                    for corrupt in (0,1):
                        stem = f'{prefix}/{corrupt}'
                        for arm in live.ARMS:
                            k = f'{stem}/{arm}'
                            block = f'{i}/{k}'
                            observed = prev[f'{i}/{stem}/control'][0]
                            match = f'{i}/{prefix}/0/checked' if arm=='portable' else block
                            rows = validate(records.pop(block),observed,prev[match][0],length)
                            if arm=='control':
                                ctl = rows
                                continue
                            if not corrupt:
                                normal[arm] = rows
                            check(sum(x[0]!=x[1] for x in rows)==sum(x[0]!=x[1] for x in ctl))
                            for r,b in zip(rows,ctl,strict=True):
                                for name,dt in zip(('entered','selected','use','end','control_use'),
                                                   (*r[5:9],b[7])):
                                    times[k][name].append(dt)
                            for pos,cut in ((3,'main'),(4,'fixed')):
                                group = stats[k+'/'+cut]
                                run = grade(rows,ctl,refs,first,pairs,pos,group,normal[arm],
                                            changes[k+'/'+cut])
                                runs[k+'/'+cut].append(run)
                            for label,rr,cc in (('233b',rows,ctl),('233',
                                [r for _,g in prev[f'{i}/{stem}/checked'][0] for r in g],
                                [r for _,g in observed for r in g])):
                                if label=='233' and arm!='checked':
                                    continue
                                col = f'{label}/{mode}/{size}/{corrupt}/{arm}'
                                seq = [(r[3:5],timely(r,b)) for r,b in zip(rr,cc,strict=True)]
                                if repeat==0:
                                    first_pass[col] = seq
                                else:
                                    for (m1,t1),(m2,t2) in zip(first_pass[col],seq,strict=True):
                                        check(m1==m2)
                                        repeat_flip[col].update(n=1,changed=int(t1!=t2))
    check(not records)
    for k,g in stats.items():
        check((g['all']['n'],g['first']['n'],g['pair']['n'])==(6088,93,524))
        if k.split('/')[3]=='1':
            check(g['shifted']['n']==406)
        g['passed'] = [q for q in range(6) if passed(*(g[f'q{q}'][u] for u in ('n','timely','excluded')))]
        full = [run for run in runs[k] if all(n for n,_,_ in run)]
        check(len(full)==4)
        g['full_pass'] = sum(all(passed(*r) for r in run) for run in full)
        if '/portable/' in k:
            check(not changes[k]['changed'])
    latency = {k:{name:[percentile2(values,50),percentile2(values,95)] for name,values in v.items()}
               for k,v in times.items()}
    return dict(records=LOCK,previous=old.LOCK,script=a.c.digest(Path(__file__)),stats=stats,runs=runs,
                doubled_median_p95_ns=latency,repeat_flip=repeat_flip,changes=changes,
                original_delivery=None, corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,audit(Path(sys.argv[1])),len(sys.argv)==3))
