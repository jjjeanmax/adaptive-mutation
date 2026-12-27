"""Paired counter selection, verification against stored masks and actual bins."""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

import live227c as live
import score227 as prev
from score227 import check, HERE, a, t, f, c, order, summary, LIMIT, UNKNOWN

LOCK = 'de1ff9d908598773343b59d49371ab4fd886a4dcb880f4ced6ae3e874a0d29df'


def load():
    raw = (HERE/'records227c.zb64').read_bytes()
    check(sha256(raw).hexdigest()==LOCK)
    doc = json.loads(zlib.decompress(b64decode(raw.strip(),validate=True)))
    check(doc['pins']==live.pins() and doc['payload']==sha256(live.PAYLOAD).hexdigest())
    check(doc['compressed']=={str(n):len(zlib.compress(live.PAYLOAD[:n])) for n in live.SIZES})
    return doc


def timing(ts,got,early,control):
    check(type(got) is bool and all(type(x) is int for x in ts))
    sampled,entry,worker,issued,ready,pickup,use,end,read,pub,selected = ts
    check(0<=sampled<=entry<=ready<=pickup<=selected<=use<=end)
    check(sampled<worker<=issued<=read<=pub)
    check(read<=pickup if got else pub>=ready)
    choice = pub if early else selected
    valid = got and pub<pickup and choice<use and end<LIMIT
    return valid,valid and choice<control,valid and use<control


def validate(root,doc):
    last = prev.load()
    _,jobs = c.s.verified()
    rows = {}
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
                        log,bins = doc['records'][part+'/'+arm]
                        totals = Counter()
                        out = []
                        for row,control,prior,group in zip(log,ctl,forecasts,groups,strict=True):
                            sizes,got,masks,used,ts = row
                            check(sizes==prior[0] and sizes==[group[3].count(x) for x in (0,1)])
                            check(masks==prior[2] if arm!='control'
                                  else masks==[list(UNKNOWN)]*sum(sizes))
                            check(used==(masks if got else [list(UNKNOWN)]*sum(sizes)))
                            valid = timing(ts,got,arm=='early',control[4][6])
                            for mask,actual,lane in zip(masks,used,group[3],strict=True):
                                totals[lane,tuple(actual)] += doc['compressed'][str(size)]
                                out.append((mask,got,valid,ts))
                        check(bins==sorted([lane,*mask,m] for (lane,mask),m in totals.items()))
                        rows[part+'/'+arm] = out
    check(set(rows)==set(doc['records']) and len(rows)==288)
    return rows


def grade(root,rows):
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
                            masks,got,valid,ts = row
                            for field,index in [('issued',3),('use',6),('end',7),('ready',4),('pickup',5)]:
                                delays[k][field].append(ts[index])
                            if got:
                                delays[k]['choice'].append(ts[9 if arm=='early' else 10])
                            if arm=='control':
                                continue
                            for j,cut in enumerate(t.frozen.CUTS):
                                cell = table[k+'/'+cut]
                                for prefix,y in (('',ref[3]),('ordered_',ref[4] if tag=='before' else ref[3])):
                                    correct = masks[j]==1<<y
                                    counts = prev.tally(y,masks[j],got,valid[0],valid[1],ref[5])
                                    counts.update(write_first=int(correct and valid[2]),
                                        applied_excluded=int(got and not masks[j] & (1<<y)),
                                        issued_too_late=int(ts[3]>=ts[5]),
                                        publication_unconfirmed=int(got and ts[9]>=ts[5]))
                                    for group in ('all',f'q{y}',*(['first'] if pos in first else [])):
                                        cell[prefix+group].update(counts)
                        if arm=='control':
                            continue
                        for y,l,h,_ in pairs:
                            check(refs[l][3]==0 and refs[h][3]==y)
                            for j,cut in enumerate(t.frozen.CUTS):
                                both = outputs[l][0][j]==1 and outputs[h][0][j]==1<<y
                                good = [int(both and x and z) for x,z in zip(outputs[l][2],outputs[h][2],
                                                                            strict=True)]
                                table[k+'/'+cut]['pairs'].update(n=1,correct=int(both),
                                    timely=good[0],common=good[1],write_first=good[2])
    for cell in table.values():
        check(cell['all']['n']==cell['ordered_all']['n']==6088)
        check(cell['pairs']['n']==524 and cell['first']['n']==93)
        for prefix in ('','ordered_'):
            for criterion in ('timely','common','write_first'):
                cell[prefix+criterion+'_pass'] = [y for y in range(6)
                    if prev.passed(cell[prefix+f'q{y}'],criterion)]
    return dict(records=LOCK,previous=prev.LOCK,script=a.c.digest(Path(__file__)),
        corporate=None,original_delivery=None,stats=table,
        request_weighted_ns={k:{field:summary(xs) for field,xs in cols.items()}
                             for k,cols in delays.items()})


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    root = Path(sys.argv[1])
    output = grade(root,validate(root,load()))
    print(c.verify_or_write(HERE/'score227c.json',output,len(sys.argv)==3))
