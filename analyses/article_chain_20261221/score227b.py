"""Paired delivery, independent accounting of publication and use."""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

import live227b as live
import score227 as prev
from score227 import check, HERE, a, t, f, c, order, summary, LIMIT, UNKNOWN

LOCK = '4660035bbe6114dc2a55c486cee242d8ef4b8d1bc7db967908fe055e4fe635bf'


def load():
    raw = (HERE/'records227b.zb64').read_bytes()
    check(sha256(raw).hexdigest()==LOCK)
    doc = json.loads(zlib.decompress(b64decode(raw.strip(),validate=True)))
    check(doc['pins']==live.pins() and doc['raw']==len(live.PAYLOAD)
          and doc['payload']==sha256(live.PAYLOAD).hexdigest()
          and doc['compressed']==len(zlib.compress(live.PAYLOAD)))
    return doc


def timing(ts,got,thread,control):
    check(type(got) is bool and all(type(x) is int for x in ts))
    sampled,entry,worker,issued,ready,choice,use,end,read,pub = ts
    check(0<=sampled<=entry<=ready<=choice<=use<=end)
    check(sampled<worker<=issued<=read<=pub)
    if thread:
        check(read<=choice if got else pub>=ready)
    else:
        check(read==pub and (read==choice if got else read>=end))
    valid = got and choice<use and end<LIMIT and (not thread or pub<choice)
    return valid,valid and pub<control,valid and choice<control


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
                ctl = doc['records'][block+'/control'][0]
                forecasts = last['records'][block+'/queues'][0]
                for arm in live.ARMS:
                    log,bins = doc['records'][block+'/'+arm]
                    totals = Counter()
                    out = []
                    for row,control,prior,group in zip(log,ctl,forecasts,groups,strict=True):
                        sizes,got,masks,ts = row
                        check(sizes==prior[0] and sizes==[group[3].count(x) for x in (0,1)])
                        check(masks==prior[2] if arm!='control'
                              else masks==[list(UNKNOWN)]*sum(sizes))
                        valid = timing(ts,got,arm=='thread',control[3][6])
                        for mask,lane in zip(masks,group[3],strict=True):
                            totals[lane,tuple(mask) if got else UNKNOWN] += doc['compressed']
                            out.append((mask,got,valid,ts))
                    check(bins==sorted([lane,*mask,m] for (lane,mask),m in totals.items()))
                    rows[block+'/'+arm] = out
    check(set(rows)==set(doc['records']) and len(rows)==144)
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
                for arm in live.ARMS:
                    k = f'{mode}/{r}/{arm}'
                    outputs = rows[f'{i}/'+k]
                    for pos,(row,ref,tag) in enumerate(zip(outputs,refs,tags,strict=True)):
                        masks,got,valid,ts = row
                        for field,index in [('issued',3),('choice',5),('use',6),('end',7),
                                            ('read',8),('published',9)]:
                            delays[k][field].append(ts[index])
                        if arm=='control':
                            continue
                        for j,cut in enumerate(t.frozen.CUTS):
                            cell = table[k+'/'+cut]
                            for prefix,y in (('',ref[3]),('ordered_',ref[4] if tag=='before' else ref[3])):
                                correct = masks[j]==1<<y
                                counts = prev.tally(y,masks[j],got,valid[0],valid[2],ref[5])
                                counts.update(available=int(correct and valid[1]),
                                              late_publication=int(got and arm=='thread' and ts[9]>=ts[5]))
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
                                timely=good[0],available=good[1],common=good[2])
    for cell in table.values():
        check(cell['all']['n']==cell['ordered_all']['n']==6088)
        check(cell['pairs']['n']==524 and cell['first']['n']==93)
        for prefix in ('','ordered_'):
            for criterion in ('timely','available','common'):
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
    print(c.verify_or_write(HERE/'score227b.json',output,len(sys.argv)==3))
