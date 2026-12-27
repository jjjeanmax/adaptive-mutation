"""Audit local application, including prior close, against the control clock."""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

import live227d as live
import score227 as prev
from score227 import check, HERE, a, t, f, c, order, summary, LIMIT, UNKNOWN

LOCK = '94c7e681f263828fb80386240f20a5c76ee6c3db538a42d710d1bcf6c6ebc717'


def load():
    raw = (HERE/'records227d.zb64').read_bytes()
    check(sha256(raw).hexdigest()==LOCK)
    doc = json.loads(zlib.decompress(b64decode(raw.strip(),validate=True)))
    check(doc['pins']==live.pins())
    check(doc['compressed']=={str(n):len(zlib.compress(live.PAYLOAD[:n])) for n in live.SIZES})
    return doc


def timing(ts,ctrl):
    check(len(ts)==len(ctrl)==7)
    for row in (ts,ctrl):
        check(all(type(x) is int and x>=0 for x in row) and sorted(row)==list(row))
        check(row[1]<row[2])
    sent,_,_,_,choice,use,end = ts
    ok = choice<use and end<LIMIT
    return (ok,ok and choice<ctrl[5],ok and choice-sent<ctrl[5]-ctrl[0],
            ok and use<ctrl[5])


def validate(root,doc):
    last = prev.load()
    _,jobs = c.s.verified()
    rows = {}
    costs = defaultdict(lambda:defaultdict(list))
    for i,rec in enumerate(f.m.source(root)):
        for mode in t.frozen.MODES:
            key = f'{i}/{mode}'
            groups = list(live.original.batches(rec,i,mode,jobs['jobs'][key]))
            for r in range(2):
                block = f'{key}/{r}'
                forecasts = last['records'][block+'/queues'][0]
                for size in live.SIZES:
                    part = f'{block}/{size}'
                    ctl = doc['records'][part+'/control'][0]
                    for arm in live.ARMS:
                        log,bins,setup,tail = doc['records'][part+'/'+arm]
                        totals = Counter()
                        out = []
                        timing_key = f'{mode}/{r}/{size}/{arm}'
                        costs[timing_key]['init'].append(setup)
                        costs[timing_key]['tail'].append(tail)
                        for row,control,prior,group in zip(log,ctl,forecasts,groups,strict=True):
                            sizes,masks,used,ts = row
                            check(sizes==prior[0] and sizes==[group[3].count(x) for x in (0,1)])
                            check(masks==prior[2] if arm!='control'
                                  else masks==[list(UNKNOWN)]*sum(sizes))
                            check(used==masks)
                            valid = timing(ts,control[3])
                            for mask,lane in zip(masks,group[3],strict=True):
                                totals[lane,tuple(mask)] += doc['compressed'][str(size)]
                                out.append((mask,valid,ts,ts[6]-control[3][6]))
                        check(bins==sorted([lane,*mask,m] for (lane,mask),m in totals.items()))
                        rows[part+'/'+arm] = out
    check(set(rows)==set(doc['records']) and len(rows)==288)
    return rows,{k:{field:summary(xs) for field,xs in cols.items()} for k,cols in costs.items()}


def grade(root,rows,costs):
    order.provenance(root)
    table = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(lambda:defaultdict(list))
    for i,rec in enumerate(f.m.source(root)):
        refs = t.prior.reference(rec)
        tags = order.ordering(rec)
        pairs,first = t.prior.groups(refs)
        for mode in t.frozen.MODES:
            for r in range(2):
                for size in live.SIZES:
                    for arm in live.ARMS:
                        k = f'{mode}/{r}/{size}/{arm}'
                        outputs = rows[f'{i}/'+k]
                        for pos,(row,ref,tag) in enumerate(zip(outputs,refs,tags,strict=True)):
                            masks,valid,ts,delay = row
                            for field,index in [('close',0),('issued',3),('choice',4),('use',5),('end',6)]:
                                delays[k][field].append(ts[index])
                            delays[k]['added_end'].append(delay)
                            delays[k]['after_admit'].append(ts[4]-ts[0])
                            if arm=='control':
                                continue
                            for j,cut in enumerate(t.frozen.CUTS):
                                cell = table[k+'/'+cut]
                                for prefix,y in (('',ref[3]),('ordered_',ref[4] if tag=='before' else ref[3])):
                                    correct = masks[j]==1<<y
                                    counts = prev.tally(y,masks[j],True,valid[0],valid[1],ref[5])
                                    counts.update(write_first=int(correct and valid[3]),
                                                  current=int(correct and valid[2]))
                                    for group in ('all',f'q{y}',*(['first'] if pos in first else [])):
                                        cell[prefix+group].update(counts)
                        if arm=='control':
                            continue
                        for y,l,h,_ in pairs:
                            check(refs[l][3]==0 and refs[h][3]==y)
                            for j,cut in enumerate(t.frozen.CUTS):
                                both = outputs[l][0][j]==1 and outputs[h][0][j]==1<<y
                                good = [int(both and x and z) for x,z in zip(outputs[l][1],outputs[h][1],
                                                                            strict=True)]
                                table[k+'/'+cut]['pairs'].update(n=1,correct=int(both),
                                    timely=good[0],common=good[1],current=good[2],write_first=good[3])
    for cell in table.values():
        check(cell['all']['n']==cell['ordered_all']['n']==6088)
        check(cell['pairs']['n']==524 and cell['first']['n']==93)
        for prefix in ('','ordered_'):
            for criterion in ('timely','common','current','write_first'):
                cell[prefix+criterion+'_pass'] = [y for y in range(6)
                    if prev.passed(cell[prefix+f'q{y}'],criterion)]
    return dict(records=LOCK,previous=prev.LOCK,script=a.c.digest(Path(__file__)),
        corporate=None,original_delivery=None,stats=table,per_run_ns=costs,
        request_weighted_ns={k:{field:summary(xs) for field,xs in cols.items()}
                             for k,cols in delays.items()})


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    root = Path(sys.argv[1])
    output = grade(root,*validate(root,load()))
    print(c.verify_or_write(HERE/'score227d.json',output,len(sys.argv)==3))
