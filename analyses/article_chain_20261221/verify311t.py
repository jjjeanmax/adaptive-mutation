"""Independent 311T replay using sealed rows, Decimal references and 297 controls.
Does not import the 311T measurement or scoring implementation.
"""
from argparse import ArgumentParser
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
from struct import Struct
import zlib

from verify297 import (read,require,reference_views,historic_limits,MASKS,paired_archive,
                       LOCK277D,LOCK277C,runs,BASE,FULL,MODES,PATHS,VIEWS,Summary,group_data,
                       assess,present,HERE)
LOCK297 = '63bbe397f91ffce509f987edd4a68d1afe7b4bf32d562a5b92e18d311fe216ff'


def segments(seal):
    raw = read('records311t.zb64')
    require(sha256(raw).hexdigest()==seal)
    head, buf = zlib.decompress(b64decode(raw.strip(),validate=True)).split(b'\n',1)
    meta = json.loads(head)
    require(meta['format']=='311t-columns-1' and meta['clock_unit_ns']==100)
    require(meta['corporate'] is meta['original_delivery'] is None)
    for n in ('live311t.py','score311t.py','verify311t.py','PLAN311T.md'):
        require(sha256(read(n)).hexdigest()==meta['pins'][n])
    for name,fields in (('records297.zb64',('binary','dense')),('records277d.zb64',('receiver',))):
        saved = json.loads(zlib.decompress(b64decode(read(name))))
        require(all(meta[t]==saved[t] for t in (*fields,'clock','python')))
    # Column-major bytes back to pairs, in the alternating order used at storage.
    fmt = Struct('<4Q7Q7Q3B3B')
    n = 113239
    require(len(buf)==fmt.size*n)
    columns = [buf[j:j+n] for j in range(0,len(buf),n)]
    sequence = iter(zip(*columns,strict=True))
    for i in FULL:
        for mode in sorted(MODES,key=lambda m:(-1 if m=='clean' else int(m.split('/')[1]),
                                                 m.startswith('both_bursts/'))):
            size,pin = meta['index'].pop(f'{i}/{mode}')
            frame = b''.join(bytes(next(sequence)) for _ in range(size))
            require(sha256(frame).hexdigest()==pin)
            out = []
            for r in fmt.iter_unpack(frame):
                both = []
                for off,tail in ((4,18),(11,21)):
                    x = tuple(t*100 for t in r[:4]+r[off:off+7])
                    mask,used,fault = r[tail:tail+3]
                    require(min(x)>0 and tuple(sorted(x[4:]))==x[4:])
                    require(1<=mask<=63 and fault in (0,1) and (not fault or mask==63))
                    require(used==(mask if x[7]<250000000 else 63))
                    both.append((*x,mask,used,fault))
                out.append(tuple(both))
            yield i,mode,out
    require(not meta['index'] and next(sequence,None) is None)


def recount(root,seal):
    truth = reference_views(root)
    limits = historic_limits(truth)
    raw = read('forecasts274d.json')
    require(sha256(raw).hexdigest()==MASKS)
    reference = json.loads(raw)['records']
    old = paired_archive('records277d.zb64',LOCK277D)[1]
    history = [runs('records276d.zb64',BASE),runs('records277c.zb64',LOCK277C),
               old['old'],old['new']]
    current = paired_archive('records297.zb64',LOCK297)[1]
    source = {(i,m):pairs for i,m,pairs in segments(seal)}
    scores = {(v,p):Summary() for v in VIEWS for p in PATHS}
    changes = {v:defaultdict(Counter) for v in VIEWS}
    ticks = defaultdict(list)
    for i in FULL:
        prior,common = group_data(i, truth[i], reference, limits[i], history, current)
        examples = {}
        for m,(one,two,cut) in prior.items():
            left,right = zip(*source.pop((i,m)),strict=True)
            for k,(a,b,x,y) in enumerate(zip(left,right,one,two,strict=True)):
                require(a[:4]==b[:4] and a[-3]==b[-3]==x[-3]==y[-3])
                cut[k] = min(cut[k],*a[:4])
                common[k] = min(common[k],cut[k])
            examples[m] = left,right,cut
        for m,(left,right,cut) in examples.items():
            cells = {key:[Counter() for q in range(6)] for key in scores}
            for pos,(labels,x,y,due,cap) in enumerate(zip(truth[i],left,right,cut,common,strict=True),1):
                for idx,tag in ((4,'block'),(5,'issued'),(6,'received'),(8,'registered'),(9,'ready')):
                    for key,v in (('old',x[idx]),('new',y[idx]),('difference',y[idx]-x[idx])):
                        ticks[key+'/'+tag].append(v)
                rank = 'new_first' if (i+pos+int(m.startswith('both_single/'))) % 2 else 'old_first'
                for v,phase in zip(VIEWS,labels[:2],strict=True):
                    outcomes = []
                    for path,clock in zip(PATHS,(x,y),strict=True):
                        key = v,path
                        c = assess(clock,phase,due,cap)
                        outcomes.append(c)
                        cells[key][phase].update(c)
                        scores[key].delays(clock,c,due,cap,rank)
                        if labels[2]:
                            scores[key].first.update(c)
                            scores[key].first_by_mode[m].update(c)
                    for stage in ('strict','common'):
                        before,after = (row[stage] for row in outcomes)
                        for tag in ('all','first' if labels[2] else 'later',f'q{phase}',rank):
                            changes[v][stage+'/'+tag].update(n=1,old=before,new=after,
                                                              gain=int(before<after),loss=int(before>after))
            for key,table in cells.items():
                scores[key].record(i,m,table)
    require(not source and not any(history) and not any(current.values()))
    timing = {k:dict(median=median(v),p95=sorted(v)[(95*len(v)-1)//100]) for k,v in ticks.items()}
    for item in scores.values():
        item.totals()
    return scores,changes,timing


if __name__ == '__main__':
    parser = ArgumentParser()
    parser.add_argument('root',type=Path)
    parser.add_argument('seal')
    args = parser.parse_args()
    scores,changes,timing = recount(args.root,args.seal)
    summary = json.loads(read('score311t.json'))
    passed = True
    for v in VIEWS:
        require(changes[v]==summary[v]['paired'] and timing==summary[v]['clocks_ns'])
        for path in PATHS:
            require(summary[v][path]['seal']==args.seal)
            scores[v,path].verify(summary[v][path])
        new,old = scores[v,'new'],scores[v,'old']
        passed &= not new.failures and all(new.first[s]>=old.first[s] for s in ('strict','common'))
    require(summary['accepted']==passed)
    present(scores,changes,timing)
    print('Matched both views in score311t.json. Accepted:',passed)
