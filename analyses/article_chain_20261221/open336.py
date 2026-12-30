"""Audit of the rule on all observed OPEN positions, including the lone control.

Read-only, post hoc. Decode the stored phase masks independently of the
wrapper and group raw requests using the legacy trusted-lane convention.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture336b as c
from capture336b import check,cap,z


def summary():
    seal = json.loads(c.SEAL.read_bytes())
    check(c.pins()==seal['code'] and c.digest(c.F)==seal['forecasts'])
    forecasts = json.loads(c.F.read_bytes())
    counts = defaultdict(Counter)
    examples = []
    histories = defaultdict(Counter)
    for path in z.c.ZIPS:
        records = json.loads(zlib.decompress((c.OLD/path).read_bytes()))
        name = Path(path).stem
        for i,rec in enumerate(records):
            masks = {k:cap.unpack(a) for k,a in forecasts[name][str(i)].items()}
            streams = defaultdict(list)
            for j,x in enumerate(rec['rows']):
                service,verb,_,url,code,lane,q = x[:7]
                block = streams[lane]
                kind = z.c.handler(verb,url)
                raw = masks[c.BASE][j]
                if kind==3:
                    sig = tuple((int(s==service),op,status) for s,op,status,_ in block)
                    denied = sum(s==service and status==401 for s,_,status,_ in block)
                    local = any(s==service and m==2 for s,_,_,m in block)
                    remote = any(m==2 for _,_,_,m in block)
                    variants = dict(base=raw,denials=4 if denied>=2 else raw,
                        any_service=4 if denied>=2 and remote else raw,
                        local_service=4 if denied>=2 and local and raw!=63 else raw,
                        chain=masks['chain'][j])
                    check(variants['local_service']==masks['evidence'][j])
                    if denied>=2:
                        histories[sig][q]+=1
                        if q==0:
                            examples.append(dict(archive=name,record=i,position=j,
                                split=rec['split'],block=[[*r,m[3]] for r,m in zip(sig,block)],
                                answers=variants))
                    for k,v in variants.items():
                        bit = 1<<q
                        counts[f'{k}/q{q}'].update(n=1,prior_denials=int(denied>=2),
                            local=int(denied>=2 and local),correct=int(v==bit),
                            excluded=int(not v&bit),changed=int(v!=raw),
                            gained=int(v==bit and raw!=bit),lost=int(v!=bit and raw==bit))
                if kind in (1,2,6) and verb=='GET':
                    block.append((service,kind,code,raw))
                else:
                    block.clear()
    return dict(counts=counts,controls=examples,distinct=len(histories),
                mixed=sum(len(v)>1 for v in histories.values()))


if __name__=='__main__':
    data = summary()
    path = HERE/'open336.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(data,sort_keys=True,indent=2)+'\n')
    check(json.loads(path.read_bytes())==data)
    for k,v in data['counts'].items():
        print(k,*v.values())
    print('histories',data['distinct'],data['mixed'])
