"""Join the one-time 321T stream with reference phases and historical limits."""
from base64 import b64decode
from collections import Counter, defaultdict
from decimal import Decimal as D
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live321t as live
from live321t import d, check, cap, digest
import verify311tc as tc
from verify311tc import v
from verify297 import MAXIMUM, assess

DEST = HERE/'scores321t.json'
SEAL = '07e62910a980e3f7a3a10fddfa9d8be65a046a51e002bafb4ddfd888cc797c67'


def load():
    raw = live.DEST.read_bytes().replace(b'\r\n',b'\n')
    check(sha256(raw).hexdigest()==SEAL)
    header,buf = zlib.decompress(b64decode(raw.strip(), validate=True)).split(b'\n',1)
    meta = json.loads(header)
    check(meta['pins']==live.pins() and meta['ns']==1)
    cursor = 0
    out = {}
    for i,mode,n,pin in meta['index']:
        check((i,mode) not in out)
        end = cursor+n*live.ROW.size
        rows = live.unpack(n,pin,buf[cursor:end])
        out[i,mode] = []
        for raw in rows:
            *values,mask,applied,delayed,drop = raw
            check(min(values)>0 and values[4:]==sorted(values[4:]))
            check(1<=mask<=63 and applied==(mask if values[7]<MAXIMUM else 63))
            check(delayed in (0,1) and drop in (0,1))
            out[i,mode].append(((*values,mask,applied,0),delayed,drop))
        cursor = end
    check(cursor==len(buf) and len(out)==196)
    return out


def controls(root):
    check(all(sha256(tc.read(f)).hexdigest()==h for f,h in tc.PINS.items()))
    reference = tc.read('forecasts274d.json')
    check(sha256(reference).hexdigest()==v.MASKS)
    masks = json.loads(reference)['records']
    truth = v.reference_views(root)
    limits = v.historic_limits(truth)
    old = v.paired_archive('records277d.zb64',v.LOCK277D)[1]
    history = [v.runs('records276d.zb64',v.BASE),v.runs('records277c.zb64',v.LOCK277C),
               old['old'],old['new']]
    previous = v.paired_archive('records297.zb64',v.LOCK297)[1]
    source = {(i,m):pairs for i,m,pairs in v.segments(tc.LOG)}
    cuts = {}
    for i in v.FULL:
        before,_ = v.group_data(i,truth[i],masks,limits[i],history,previous)
        for mode,(one,two,cut) in before.items():
            local = []
            for x,y,z,(a,b) in zip(one,two,cut,source.pop((i,mode)),strict=True):
                check(x[-3]==y[-3]==a[-3]==b[-3] and a[:4]==b[:4])
                local.append(min(z,*a[:4]))
            cuts[i,mode] = local
    check(not source and len(cuts)==196)
    return truth,cuts


def stats(samples):
    x = sorted(samples)
    return dict(n=len(x),median=median(x),p95=x[(len(x)*95-1)//100],maximum=max(x))


def timing(points,deadline,q,rows,local,shared):
    labels = set()
    for j,at,back in points:
        if j not in rows:
            continue
        labels.add('observed')
        r = rows[j]
        if at<deadline:
            labels.add('inside')
        if at<deadline and at<back:
            labels.add('window')
        correct = r[-3]==1<<q
        end = at+D(r[8])*tc.NS
        if at<deadline and correct:
            labels.add('correct_before_time')
        if correct and r[5]<r[6] and r[-2]==1<<q and end<deadline:
            labels.add('clock_only')
            if end<back:
                labels.add('clock_return')
            if r[8]<min(local[j],r[9]):
                labels.add('strict')
                if end<back:
                    labels.add('strict_return')
                if r[8]<shared[j]:
                    labels.add('common')
                    if end<back:
                        labels.add('common_return')
    scored = tc.row([p for p in points if p[0] in rows],deadline,q,rows,local)
    check(all(scored[a]==int(b in labels) for a,b in (
        ('from_transition','strict'),('by_return','strict_return'),('available','inside'),
        ('correct_available','correct_before_time'),('observed','observed'),('positive','window'))))
    return dict(n=1, **{k:int(k in labels) for k in ('observed','inside','window',
                 'correct_before_time','clock_only','clock_return','strict','strict_return',
                 'common','common_return')})

def run(root):
    records = load()
    truth,cuts = controls(root)
    check(set(records)==set(cuts))
    groups,totals,transitions = (defaultdict(Counter) for _ in range(3))
    clocks = defaultdict(list)
    forecasts = json.loads(live.src.DEST.read_bytes())['results']
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in v.FULL:
            continue
        direct = [e for e in rec['events'] if d.p.direct(e)]
        visible = {x['request_id'] for x in d.masked(rec)['events'] if d.p.direct(x)}
        indexes = [j for j,x in enumerate(direct) if x['request_id'] in visible]
        check(len(direct)==len(truth[i]) and len(indexes)==len(visible))
        spans,_ = tc.spans(rec,truth[i])
        check(all(not seq or seq[0][0] in indexes for _,_,_,seq in spans))
        common,by_mode = {},{}
        for mode in live.MODES:
            rows,local = {},{}
            kind,_,offset = mode.partition('/')
            lost = list(d.p.f.m.losses(len(direct),kind.removeprefix('both_'),i+int(offset or 0)))
            for j,(r,late,drop) in zip(indexes,records.pop((i,mode)),strict=True):
                check(drop==lost[j])
                rows[j] = r
                local[j] = min(cuts[i,mode][j],*r[:4])
                common[j] = min(common.get(j,MAXIMUM),local[j])
                for name,val in [('end',r[8]), ('issue',r[5]), ('historical',cuts[i,mode][j]),
                                 ('individual',local[j]),('late_end' if late else 'plain_end',r[8])]:
                    clocks[name].append(val)
            if mode=='clean':
                check([x[-3] for x in rows.values()]==[x[-1] for x in
                    live.src.decode(forecasts[i]['both'])])
            by_mode[mode]=(rows,local)
        for mode,(rows,local) in by_mode.items():
            for j, (phase,ordered,first) in enumerate(truth[i]):
                for view,q in (('primary',phase),('ordered',ordered)):
                    g = groups[f'{view}/{i}/{q}/{mode}']
                    t = totals[f'{view}/{q}']
                    u = totals[view]
                    if j not in rows:
                        for v0 in (g,t,u):
                            v0['missing'] += 1
                        continue
                    r = rows[j]
                    if view=='primary':
                        clocks['common'].append(common[j])
                    metrics = assess(r,q,local[j],common[j])
                    metrics.update(used_excluded=int(not r[-2]&(1<<q)),
                        same_tick=int(r[5]==r[6]), over250=int(r[8]>=MAXIMUM),
                        uncertain=int(r[-3]!=(1<<q) and bool(r[-3] & (1<<q))),
                        correct_in_250=int(r[5]<r[6] and r[8]<MAXIMUM and r[-3]==r[-2]==1<<q))
                    for v0 in (g,t,u):
                        v0.update(metrics)
                    if first:
                        totals[view+'/first'].update(metrics)
            for k,q,deadline,points in spans:
                for what,seq in (('first',points[:1]),('any',points)):
                    result = timing(seq,deadline,q,rows,local,common)
                    for key in (what,f'{what}/{q}',f'{what}/record/{i}/{k}/{q}'):
                        transitions[key].update(result)
    check(not records and len(groups)==2352 and totals['primary']['n']==94325)
    check(transitions['first']['n']==2597 and totals['primary/first']['n']==2352)
    passes = {}
    for view in ('primary','ordered'):
        for method in ('correct','correct_in_250','strict','common'):
            for extra in (False,True):
                passed = Counter()
                pairs = Counter()
                failures = Counter()
                for i in v.FULL:
                    for m in live.MODES:
                        ok = True
                        for q in range(6):
                            g = groups[f'{view}/{i}/{q}/{m}']
                            n = g['n']+(g['missing'] if extra else 0)
                            if g[method]*5<4*n or max(g['excluded'],g['used_excluded'])*20>n:
                                ok = False
                                failures[f'{i}/{q}']+=1
                        passed[m]+=int(ok)
                        pairs[i]+=int(ok)
                passes[f'{view}/{method}/'+('all' if extra else 'visible')]=dict(
                    modes=sum(v0==4 for v0 in passed.values()),cells=sum(pairs.values()),
                    per_record=pairs,failed=failures)
    return dict(capture=SEAL,code=digest(Path(__file__)),totals=totals,passes=passes,
                transitions=transitions,clocks_ns={k:stats(x)for k,x in clocks.items()})


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.verify_or_write(DEST, run(Path(sys.argv[1])), len(sys.argv)==3))
