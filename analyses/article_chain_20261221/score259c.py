"""Cross-check early receipt against both old and new duration controls."""
from base64 import b64decode
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

import live259c as run
import score259b as prev
from score259b import a, check, HERE, LIMIT, MODES, SIZES, groups, reference, verify_or_write

LOCK = 'ed134378be4eb9781774d1c86287e305d0be398a204ecc044a6c3b263ae4f85b'
DEST = HERE/'score259c.json'
FIELDS = prev.FIELDS+('both_routes','before_ready','before_ready_paired','correct_written_early')
METRICS = ('issued','local','paired')+FIELDS[6:]


def evidence():
    check(a.c.digest(run.DEST)==LOCK)
    archive = json.loads(zlib.decompress(b64decode(run.DEST.read_bytes().strip(),validate=True)))
    check(archive['pins']==run.pins())
    check(archive['corporate'] is None and archive['original_delivery'] is None)
    for i,mode,size,prior in prev.evidence():
        rows = list(run.unpack(archive['runs'].pop(f'{i}/{mode}/{size}')))
        check([(r[0],r[-3]) for r in rows]==[(x[0],x[-3]) for x in prior])
        yield i,mode,size,rows,prior
    check(not archive['runs'])


def evaluate(row,q,old):
    cell = prev.evaluate(row,q)
    cell['both_routes'] = int(cell['paired'] and row[7]<min(old[1],old[2]))
    cell['before_ready'] = int(cell['local'] and row[7]<row[4])
    cell['before_ready_paired'] = int(cell['paired'] and row[7]<row[4])
    cell['verified_before_ready'] = int(cell['verified'] and row[7]<row[4])
    earlier = prev.evaluate(old,q)
    cell['previous'] = earlier['paired']
    cell['gain'] = int(cell['both_routes'] and not earlier['paired'])
    cell['loss'] = int(earlier['paired'] and not cell['both_routes'])
    return cell


def passed(runs):
    full = [rows for rows in runs if all(r[0] for r in rows)]
    check(len(runs)==12 and len(full)==4)
    return {f:sum(all(5*r[FIELDS.index(f)]>=4*r[0] and 20*r[2]<=r[0] and
                      20*r[5]<=r[0] for r in rows) for rows in full)
            for f in METRICS}


def score(root):
    calls = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(lambda:defaultdict(list))
    per_run = defaultdict(list)
    batches = iter(evidence())
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        pairs,first = groups(refs)
        for mode in MODES:
            for size in SIZES:
                ii,mm,ss,rows,prior = next(batches)
                check((ii,mm,ss)==(i,mode,size))
                key = f'{mode}/{size}'
                part = defaultdict(Counter)
                observations = []
                for j,(row,r) in enumerate(zip(rows,refs,strict=True)):
                    q = r[3]
                    cell = evaluate(row,q,prior[j])
                    observations.append(cell)
                    for tag in ('all',f'q{q}'):
                        part[tag].update(cell)
                    if j in first:
                        part['first'].update(cell)
                    for name,delay in zip(prev.TIMES,row[1:11],strict=True):
                        delays[key][name].append(delay)
                    delays[key]['ready_to_use'].append(row[8]-row[4])
                    if cell['offered']:
                        delays[key]['ready_to_valid'].append(row[7]-row[4])
                        delays[key]['valid_when_offered'].append(row[7])
                for q,x,y,_ in pairs:
                    check(refs[x][3]==0 and refs[y][3]==q)
                    for tag in ('pairs',f'pair_q{q}'):
                        part[tag].update({k:observations[x][k]*observations[y][k]
                                          for k in ('n','used')+METRICS})
                for k,v in part.items():
                    calls[key][k].update(v)
                per_run[key].append([[part[f'q{q}'][field] for field in FIELDS] for q in range(6)])
    check(next(batches,None) is None)
    for k,c in calls.items():
        check((c['all']['n'],c['first']['n'],c['pairs']['n'])==(6088,93,524))
        check(c['all']['paired']<=c['all']['local']<=c['all']['used']<=c['all']['issued'])
        check(c['all']['both_routes']==c['all']['previous']+c['all']['gain']-c['all']['loss'])
    return dict(calls=calls,full_pass={k:passed(v) for k,v in per_run.items()},
                delays={k:{n:prev.describe(seq) for n,seq in v.items()} for k,v in delays.items()},
                per_run=per_run,fields=FIELDS,seal=LOCK,script=a.c.digest(Path(__file__)),
                primary_delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
