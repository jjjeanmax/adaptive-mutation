"""Join the two sealed captures with references. Run with ROOT [--write]."""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live322 as live
from live322 import cap, check, digest, FULL, MODES
from score299 import metadata
from score321t import controls, stats, timing, load as previous, tc
from verify297 import MAXIMUM, assess

SEAL = 'de20ac770d83be73179e5fc9aa1b7e2e81bda3ff6faa077d97cffcd455060fef'
DEST = HERE/'scores322.json'


def sealed():
    check(digest(live.DEST)==SEAL and digest(cap.DEST)==live.SEALED)
    forecasts = json.loads(cap.DEST.read_bytes())
    header,buf = zlib.decompress(b64decode(live.DEST.read_bytes().strip(),validate=True)).split(b'\n',1)
    doc = json.loads(header)
    check(doc['pins']==live.pins() and forecasts['pins']==cap.pins())
    check(doc['binary']==forecasts['binary'] and doc['ns']==1)
    stream = {}
    pos = 0
    for i,mode,n,code in doc['index']:
        check((i,mode) not in stream)
        end = pos+n*live.prior.ROW.size
        stream[i,mode] = live.prior.unpack(n,code,buf[pos:end])
        pos = end
    check(pos==len(buf) and len(stream)==196)
    return forecasts['records'],stream


def archive(root,forecasts):
    groups,pairs = defaultdict(Counter),defaultdict(Counter)
    for i,(windows,edges,_,views) in enumerate(metadata(root)):
        for mode in MODES:
            raw = cap.unpack(forecasts[f'{i}/{mode}'])
            check(len(raw)==2*len(windows))
            for view,phases in views.items():
                for offset,name in enumerate(('intake','absent')):
                    masks = raw[offset::2]
                    prefix = f'{view}/{name}/'
                    for j,(q,k) in enumerate(zip(phases,masks,strict=True)):
                        hit = int(1<<q==k)
                        error = int(not k & (1<<q))
                        g = groups[prefix+str(q)]
                        g['n']+=1
                        g['correct']+=hit
                        g['excluded']+=error
                        if mode=='clean':
                            g['clean_n']+=1
                            g['clean_correct']+=hit
                            g['clean_excluded']+=error
                    whole = pairs[prefix+'all']
                    for q,x,y,_ in edges:
                        check(phases[x]==0 and phases[y]==q)
                        yes = masks[x]==1 and masks[y]==1<<q
                        pos = all(windows[j][0]<windows[j][1] for j in (x,y))
                        for g in (whole,pairs[prefix+str(q)]):
                            g.update(n=1,correct=yes,positive=pos,both=pos and yes,
                                clean_n=int(mode=='clean'),clean_correct=int(mode=='clean' and yes))
    check(sum(v['n'] for k,v in groups.items() if k.startswith('primary/intake/'))==298312)
    return dict(by_phase=groups,pairs=pairs)


def passes(groups):
    result = {}
    for view in ('primary','ordered'):
        for method in ('correct','correct_in_250','upper','strict','common'):
            failed,details = [],[]
            for i in FULL:
                for mode in MODES:
                    for q in range(6):
                        g = groups[view,i,mode,q]
                        if (5*g[method]<4*g['n'] or
                                20*max(g['excluded'],g['used_excluded'])>g['n']):
                            failed.append((i,mode))
                            details.append([i,mode,q,g[method],g['n'],g['excluded']])
            result[view+'/'+method]=dict(modes=49-len(set(m for _,m in failed)),
                cells=196-len(set(failed)),n=len(details),violations=details)
    return result


def run(root):
    forecasts,logs = sealed()
    truth,cuts = controls(root)
    prior = previous()
    reference = {(i,m):[b for a,b in rows] for i,m,rows in tc.v.segments(tc.LOG)}
    clocks = defaultdict(list)
    totals,groups,transitions = (defaultdict(Counter) for _ in range(3))
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in FULL:
            continue
        direct = [e for e in rec['events'] if cap.p.direct(e)]
        attempts = [e['method']=='POST' and e['path']=='/session' for e in direct]
        visible = [j for j,e in enumerate(direct) if not (attempts[j] and e['status']==200)]
        spans,_ = tc.spans(rec,truth[i])
        tables,shared = {},{}
        for mode in MODES:
            kind,_,offset = mode.partition('/')
            lost = cap.p.f.m.losses(len(direct),kind.removeprefix('both_'),i+int(offset or 0))
            past = dict(zip(visible,prior.pop((i,mode)),strict=True))
            masks = cap.unpack(forecasts[f'{i}/{mode}'])[::2]
            rows,local = {},{}
            for j,(r,answer,before,dropped) in enumerate(zip(logs.pop((i,mode)),masks,
                                  reference.pop((i,mode)),lost,strict=True)):
                check(min(r[:11])>0 and tuple(sorted(r[4:11]))==r[4:11])
                check(1<=r[11]==answer<=63 and r[12]==(answer if r[7]<MAXIMUM else 63))
                check(r[13]==attempts[j] and r[14]==dropped)
                limit = min(cuts[i,mode][j],*r[:4])
                if j in past:
                    limit = min(limit,*past[j][0][:4])
                local[j] = limit
                shared[j] = min(shared.get(j,MAXIMUM),limit)
                rows[j] = (*r[:13],0)
                for k,v in (('end',r[8]),('issue',r[5]),('decision',r[5]-r[4]),
                            ('receiver',r[8]-r[5]),('current',min(r[:4])),('individual',limit)):
                    clocks[k].append(v)
                totals['compare'].update(n=1,same=answer==before[11],changed=answer!=before[11])
            check(len(rows)==len(truth[i]))
            tables[mode]=rows,local
        for mode,(rows,local) in tables.items():
            for j,(phase,ordered,first) in enumerate(truth[i]):
                r = rows[j]
                clocks['common'].append(shared[j])
                for view,q in (('primary',phase),('ordered',ordered)):
                    bit = 1<<q
                    m = assess(r,q,local[j],shared[j])
                    accepted = r[5]<r[6] and r[11]==r[12]==bit and r[8]<MAXIMUM
                    m.update(used_excluded=int(not r[12]&bit),correct_in_250=int(accepted),
                             upper=int(accepted and r[8]<min(*r[:4],r[9])),
                             same_tick=int(r[5]==r[6]),over250=int(r[8]>=MAXIMUM))
                    groups[view,i,mode,q].update(m)
                    for key in (view,f'{view}/{q}'):
                        totals[key].update(m)
                    if first:
                        totals[view+'/first'].update(m)
                    if attempts[j]:
                        totals[view+'/opening'].update(m)
                        result = str(direct[j]['status'])
                        totals[view+'/opening/'+result].update(m)
                        totals[view+'/opening/'+result+'/'+str(q)].update(m)
            for k,q,deadline,points in spans:
                for what,seq in (('first',points[:1]),('any',points)):
                    metrics = timing(seq,deadline,q,rows,local,shared)
                    for key in (what,f'{what}/{q}',f'{what}/record/{i}/{k}/{q}'):
                        transitions[key].update(metrics)
    check(not logs and not prior and not reference)
    check(totals['primary']['n']==113239 and transitions['first']['n']==2597)
    return dict(capture=SEAL,code=digest(Path(__file__)),archive=archive(root,forecasts),
                totals=totals,transitions=transitions,passes=passes(groups),
                clocks_ns={k:stats(x) for k,x in clocks.items()})


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,run(Path(sys.argv[1])),len(sys.argv)==3))
