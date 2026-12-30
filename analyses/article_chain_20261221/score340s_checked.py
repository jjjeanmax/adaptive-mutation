"""Correct cross-arm validation of the sealed record. See REPORT340."""
from collections import Counter,defaultdict
from pathlib import Path
import json
import sys
import zlib
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture340s as c
from capture340s import check,cap,digest
import score327 as s

DEST = c.HERE/'scores340s.json'


def audit(root,pin):
    check(len(pin)==64 and digest(c.DEST)==pin)
    forecast = json.loads(zlib.decompress(c.DEST.read_bytes()))
    check(forecast['pins']==c.pins() and forecast['binary']==c.v.setup()[-1])
    # capture340s stores positions for Adjacent and totals for Four.
    prior = c.c.DEST.read_bytes()
    from hashlib import sha256
    check(sha256(prior).hexdigest()==c.PRIOR)
    history = json.loads(zlib.decompress(prior))['results']
    for name,row in forecast['results'].items():
        other = history.pop(name)
        check(all(row[f]==other[f] for f in ('joined','held','stop','gaps')))
        check((row['joined'][-1][1] if row['joined'] else 0)==other['restored'])
        check(row['restored']==row['losses_seen']==len(row['gaps'])==4 and not row['reason'])
        check(row['peak']==3**row['branches'] and row['peak']<=81)
        check(row['restored']==other['restored'] if not row['stop'] else
              other['reason']=='branches' and row['peak']>9 and other['restored']<4)
        check(c.b64decode(row['data'])[::4]==c.b64decode(other['data'])[::4])
    check(not history)
    truth,_ = s.controls(root)
    batches = forecast['results']
    output = {}
    for step in c.STEPS:
        for lag in c.LAGS:
            by = defaultdict(Counter)
            totals = defaultdict(Counter)
            meta,peaks,reasons,held = Counter(),Counter(),Counter(),Counter()
            for i in cap.FULL:
                for m in range(49):
                    for side in range(2):
                        sub = batches.pop(f'{i}/{m}/{side}/{step}/{lag}')
                        data = c.b64decode(sub['data'],validate=True)
                        n = len(truth[i])
                        check(len(data)==4*n and len(sub['gaps'])==4)
                        check(all(1<=x<=63 for x in data))
                        peaks[sub['peak']] += 1
                        held[len(sub['held'])] += 1
                        reasons[sub['reason'] or 'not_stopped'] += 1
                        meta.update(n=n, trials=1, prescribed=4, seen=sub['losses_seen'],
                            restored=sub['restored'], all_four=int(sub['restored']==4 and not sub['reason']),
                            held=len(sub['held']),branches=sub['branches'],
                            prior_includes_four=sum((x&y)==y for x,y in zip(data[::4],data[2::4])),
                            neighbor=sum(x!=y for x,y in zip(data[::4],data[1::4])),
                            more=sum(x!=y for x,y in zip(data[1::4],data[2::4])))
                        for view,col in (('primary',0),('ordered',1)):
                            for j,row in enumerate(truth[i]):
                                q = row[col]
                                bit = 1<<q
                                for arm,val in zip(c.ARMS,data[4*j:4*j+4],strict=True):
                                    group = by[view,arm,m,i,side,q]
                                    group['n']+=1
                                    group['correct']+=int(val==bit)
                                    group['excluded']+=int(not val&bit)
                                    group['all']+=int(val==63)
                                    group['uncertain']+=int(val.bit_count()>1)
            check(len(by)==392*6*8 and meta['prior_includes_four']==meta['n']==226478)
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
                    modes[key]=dict(modes=49-len({m for m,i,side in bad}),
                        trials=392-len(bad),exclusion_fail_modes=len(bad_e),missed=missed)
            output[f'{step}/{lag}']=dict(conditions=meta,peaks=peaks,reasons=reasons,
                                       held=held,modes=modes,totals=totals)
    check(not batches and digest(c.DEST)==pin)
    return dict(pin=pin,groups=output)


if __name__=="__main__":
    check(len(sys.argv) in (3,4) and sys.argv[3:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,audit(Path(sys.argv[1]),sys.argv[2]),len(sys.argv)==4))
