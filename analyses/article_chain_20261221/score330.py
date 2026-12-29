"""Compare sealed phase envelopes, prior isolation, and the intact trace."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture330 as run
import score329d as old
from capture330 import cap, check, digest

DEST = HERE/'scores330.json'
PIN = '1a1d7a6bd605bf90e277d1633094c736a5855b6dff68873b896d17bf9c94020a'


def score(root):
    check(digest(run.DEST)==PIN)
    forecast = json.loads(run.DEST.read_bytes())
    check(forecast['pins']==run.pins() and forecast['base']==run.PRIOR)
    check(forecast['lags']==list(run.LAGS))
    previous = old.sealed(run.PRIOR)
    records = old.reference(root)
    pairs = {i:edges for i,(_,edges,_,_) in enumerate(old.metadata(root)) if i in records}
    observed = {}
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in records:
            continue
        for m,mode in enumerate(cap.MODES):
            stream = cap.stream(rec,i,mode)
            for j,ev in enumerate(stream):
                grant,_,_ = next(stream)
                if grant is not None:
                    check(ev[1].kind in (0,cap.OPEN))
                    observed[i,m,j] = ev[1].kind
    stats,actions,modes,phase,failed,agreement = (defaultdict(Counter) for _ in range(6))
    for i,m,j,known,side,normal,iso,data,recovery in previous:
        refs,views,arrival,evidence = records[i]
        status,available = evidence[j]
        own = refs[j][2]
        ambiguous = status==401 and not observed[i,m,j]
        cols = forecast['runs'].pop(f'{i}/{m}/{j}')
        groups = []
        if m==0:
            groups.append('all_openings')
        if side>=0:
            groups.append('first_each')
            if ambiguous:
                groups.append('ambiguous')
        check(groups and len(cols)==3)
        for k,(delay,(packet,start,fork)) in enumerate(zip(run.LAGS,cols,strict=True)):
            buf = cap.unpack(packet)
            check(len(buf)==4*len(refs) and min(buf)>0 and max(buf)<=63)
            u,a,b,c = (buf[w::4] for w in range(4))
            before = data[2*k+1::6]
            earliest = next((p for p in range(j+1,min(len(u),j+5))
                             if available+delay*1_000_000 < arrival[p]),-1)
            check(start==-1 or start==earliest)
            if ambiguous:
                check(fork==start)
            else:
                check(fork==-1 and start==recovery[2*k+1] and u==before)
            until = len(u) if fork<0 else fork
            check(u[:until]==before[:until]==a[:until]==b[:until]==c[:until])
            check(u[:start if start>=0 else len(u)]==iso[:start if start>=0 else len(u)])
            tally = Counter(n=1,available=int(earliest>=0),resumed=int(start>=0),
                            fork=int(fork>=0),neighbour=0,neighbour_diff=0,
                            own_after=0,disagree=0,equal_single=0,wider=0)
            for pos in range(j+1,len(u)):
                if known or (0<=start<=pos):
                    check(u[pos]&normal[pos]==normal[pos])
                if refs[pos][2]!=own:
                    tally['neighbour'] += 1
                    tally['neighbour_diff'] += u[pos]!=normal[pos]
                    if known:
                        check(u[pos]==normal[pos])
                if fork<0 or pos<fork:
                    continue
                check(u[pos]==a[pos]|b[pos]|c[pos] and a[pos]==normal[pos])
                if refs[pos][2]==own:
                    tally['own_after']+=1
                    tally['disagree']+=not a[pos]==b[pos]==c[pos]
                    tally['equal_single']+=u[pos].bit_count()==1
                    tally['wider']+=u[pos]!=normal[pos]
                    agreement[str(delay)][f'{a[pos]}/{b[pos]}/{c[pos]}']+=1
            for group in groups:
                actions[f'{group}/{delay}'].update(tally)
            for view in old.VIEWS:
                labels = views[view]
                cells,res = old.evaluate(labels,normal,iso,u)
                _,diff = old.evaluate(labels,normal,before,u)
                res.update({'vs_329d_'+field:diff['vs_isolate_'+field]
                            for field in ('gained','lost','new_exclusions','saved')})
                for q,x,y,_ in pairs[i]:
                    if q==3:
                        res['pairs']+=1
                        res['correct_pairs']+=u[x]==1 and u[y]==8
                        res['prior_pairs']+=before[x]==1 and before[y]==8
                        res['intact_pairs']+=normal[x]==1 and normal[y]==8
                for group in groups:
                    key = f'{group}/{delay}/{view}'
                    stats[key].update(res)
                    if group=='first_each':
                        for q,row in enumerate(cells):
                            phase[key+'/'+str(q)].update(row)
                        modes[delay,view,m].update(n=1,passed=res['passed'])
                        if not res['passed']:
                            failed[f'{delay}/{view}'][str(m)] += 1
    complete = Counter()
    check(not forecast['runs'] and len(modes)==3*2*49)
    for (delay,view,m),row in modes.items():
        check(row['n']==8)
        complete[f'{delay}/{view}'] += row['passed']==8
    for lag in run.LAGS:
        check(actions[f'first_each/{lag}']['n']==392 and actions[f'all_openings/{lag}']['n']==554)
    check(digest(run.DEST)==PIN and forecast['pins']==run.pins())
    return dict(records=PIN,baseline=run.PRIOR,coverage=actions,stats=stats,
                by_phase=phase,complete_modes=complete,failed=failed,
                agreements=agreement,code=digest(Path(__file__)),measured_time=None)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
