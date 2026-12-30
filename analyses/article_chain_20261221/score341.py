"""Only after a separate forecast seal. No measurement of timing."""
from collections import Counter,defaultdict
from pathlib import Path
import json
import sys
import zlib
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture341 as c
from capture341 import check,cap,digest
import score327 as s

DEST = c.HERE/'scores341.json'


def audit(root,pin):
    check(len(pin)==64 and digest(c.DEST)==pin)
    forecast = json.loads(zlib.decompress(c.DEST.read_bytes()))
    check(forecast['pins']==c.pins() and forecast['binary']==c.setup()[-1])
    truth,_ = s.controls(root)
    batches = forecast['results']
    output = {}
    for step in c.STEPS:
        for lag in c.LAGS:
            by = defaultdict(Counter)
            totals = defaultdict(Counter)
            meta = defaultdict(Counter)
            worst = defaultdict(list)
            for i in cap.FULL:
                for m in range(49):
                    for side in range(2):
                        sub = batches.pop(f'{i}/{m}/{side}/{step}/{lag}')
                        data = c.b64decode(sub,validate=True)
                        n = len(truth[i])
                        check(len(data)==4*n and all(1<=x<=63 for x in data))
                        for view,col in (('primary',0),('ordered',1)):
                            for j,row in enumerate(truth[i]):
                                q = row[col]
                                bit = 1<<q
                                for arm,val in zip(c.ARMS,data[4*j:4*j+4],strict=True):
                                    x = data[4*j]
                                    if val != x:
                                        pair = meta[f'{view}/{arm}']
                                        pair.update(changed=1, new_exact=int(val==bit and x!=bit),
                                            lost_exact=int(x==bit and val!=bit),
                                            new_exclusion=int(x&bit!=0 and val&bit==0),
                                            recovered=int(x&bit==0 and val&bit!=0))
                                    group = by[view,arm,m,i,side,q]
                                    group['n']+=1
                                    group['correct']+=int(val==bit)
                                    group['excluded']+=int(not val&bit)
                                    group['all']+=int(val==63)
                                    group['uncertain']+=int(val.bit_count()>1)
            check(len(by)==392*6*8)
            modes = {}
            for view in ('primary','ordered'):
                for arm in c.ARMS:
                    bad,bad_e = set(),set()
                    missed = Counter()
                    key = f'{view}/{arm}'
                    for (v,a,m,i,side,q),g in by.items():
                        if v!=view or a!=arm:
                            continue
                        totals[key].update(g)
                        totals[key+'/'+str(q)].update(g)
                        if 20*g['excluded']>g['n']:
                            bad_e.add(m)
                        if 5*g['correct']<4*g['n'] or 20*g['excluded']>g['n']:
                            bad.add((m,i,side))
                            missed[q]+=1
                            worst[key].append((i,side,m,q,g["correct"],g["n"],g["excluded"]))
                    modes[key]=dict(modes=49-len({m for m,i,side in bad}),
                        trials=392-len(bad),exclusion_fail_modes=len(bad_e),missed=missed)
            output[f'{step}/{lag}']=dict(conditions=meta,modes=modes,totals=totals,
                failures={k:Counter(f"{i}/{side}/{q}/{x}/{n}/{e}" for i,side,m,q,x,n,e in values)
                          for k,values in worst.items()})
    check(not batches and digest(c.DEST)==pin)
    return dict(pin=pin,groups=output)


if __name__=="__main__":
    check(len(sys.argv) in (3,4) and sys.argv[3:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,audit(Path(sys.argv[1]),sys.argv[2]),len(sys.argv)==4))
