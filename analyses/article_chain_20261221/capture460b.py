"""When can different passive policies make a different first choice?"""
from bisect import bisect_right
from collections import Counter, defaultdict
from math import floor, inf, isfinite
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture459c import fit,pairs,observe,grid,truth,policy,Cycles,require,c,commit,load,seal_digest
from capture459 import receipt
from phase_period459c import period

STEP = .05
SHIFTS = (0,10,20,30,40)
EPS = 1e-10


def sources():
    paths = [*(c.a.BASE/p for p in c.a.PINS), *(c.ROOT/v[0] for v in c.PINS.values())]
    for path in paths:
        require(path.drive.upper() in ('C:','F:') and c.safe(path).is_file())
    # fit() and pairs() call capture402.inputs(), which verifies all content pins.


def bounds(events):
    """Extrema for first registered R/200 and first matching receipt on lane 1."""
    clear = (None,None)
    paths = {clear:(inf,inf,inf,inf)}
    for t,lane,op,code in events:
        after = {}
        for key,ext in paths.items():
            for j in (0,1) if lane is None else (lane,):
                slot = key[j]
                fresh = ext
                if lane is None:
                    if slot is not None:
                        continue
                    new = (op,code,t)
                else:
                    if not slot or slot[1]!=code:
                        continue
                    new = None
                    if j==1 and slot[:2]==('R',200):
                        fresh = tuple(min(v,stamp) for v,stamp in
                                      zip(ext,(slot[2],slot[2],t,t),strict=True))
                k = (key[0],new) if j else (new,key[1])
                if k in after:
                    fresh = tuple(f(a,b) for a,b,f in
                                  zip(after[k],fresh,(min,max,min,max),strict=True))
                after[k] = fresh
        paths = after
        require(paths)
    require(paths.keys()=={clear})
    a,b,u,v = paths[clear]
    require(a<=b<=v and a<=u<=v)
    return a,b,u,v


def decision(model,state,t):
    flags = [policy(model.predict(view)[-1]) for view in state.view(t)]
    return int(any(f for f,d in flags)) + 2*int(any(d for f,d in flags))


def at_ticks(events,times,model):
    data = iter(events)
    e = next(data,None)
    state = Cycles()
    for t in times:
        while e and e[0]<t:
            state.feed(*e)
            e = next(data,None)
        yield decision(model,state,t)


def intervals(events,end,model):
    data = iter(events)
    state = Cycles()
    cuts = {0.,end}
    for e in events:
        if e[0]>=end:
            break
        state.feed(*e)
        if e[1] is None:
            continue
        cuts.add(e[0])
        a = state.lanes[e[1]]
        if len(a.gaps)>=3:
            scale = period(a.gaps)
            for r in (.5,1,1.5,2,3,5):
                t = a.stamp+r*scale
                if t<end:
                    cuts.add(t)
    cuts = sorted(cuts)
    e = next(data,None)
    state = Cycles()
    segments = []
    for start,stop in zip(cuts,cuts[1:]):
        mid = (start+stop)/2
        while e and e[0]<mid:
            state.feed(*e)
            e = next(data,None)
        flag = decision(model,state,mid)
        if segments and flag==segments[-1][2]:
            segments[-1] = (segments[-1][0],stop,flag)
        else:
            segments.append((start,stop,flag))
    return segments,cuts


def project(a,b):
    if b-a>=STEP:
        return [(0.,STEP)]
    start = a-floor(a/STEP)*STEP
    end = start+(b-a)
    return [(start,end)] if end<=STEP else [(start,STEP),(0.,end-STEP)]


def extend(covered,new):
    merged = []
    for a,b in sorted(covered+new):
        if merged and a<=merged[-1][1]:
            a0,b0 = merged.pop()
            merged.append((a0,max(b,b0)))
        else:
            merged.append((a,b))
    length = lambda x:sum(b-a for a,b in x)
    return merged,length(merged)-length(covered)


def sensitivity(segments,limit):
    seen,diffs = [],[]
    first = duration = longest = 0.
    for a,b,flag in segments:
        if a>=limit:
            break
        if not flag:
            continue
        b = min(b,limit)
        pieces = project(a,b)
        seen,increment = extend(seen,pieces)
        if flag!=3:
            diffs,_ = extend(diffs,pieces)
            first += increment
            duration += b-a
            longest = max(longest,b-a)
    total = sum(b-a for a,b in diffs)
    require(-EPS<=first<=total+EPS and total<=STEP+EPS)
    return tuple(round(t*1e9) for t in (duration,longest,total,first))


def analyse(events,end,planned,model):
    n = round(end/STEP)
    require(abs(n*STEP-end)<EPS)
    times = [k/100 for k in range(1,5*n+1)]
    flags = list(at_ticks(events,times,model))
    plan = next(at_ticks(events,[planned],model))
    segments,cuts = intervals(events,end,model)
    left = 0
    boundaries = 0
    for t,flag in zip(times,flags,strict=True):
        while t>segments[left][1]:
            left += 1
        k = bisect_right(cuts,t)
        if t-cuts[k-1]<=EPS or k<len(cuts) and cuts[k]-t<=EPS:
            boundaries += 1
        else:
            require(segments[left][2]==flag)
    return flags,segments,plan,boundaries


def capture():
    sources()
    models,audit = fit()
    require(audit==load('seal459c.json')['audit'])
    records,pins = [],[]
    for key,stamp,pair in pairs():
        rows = [analyse(tuple(observe(r)),r['observation_end_s'],stamp,models[1]) for r in pair]
        pins.append(seal_digest((key,stamp,rows)))
        records.append((key,zlib.compress(json.dumps(rows).encode(),1)))
    require(len(records)==138)
    return records,pins


def first_event(stats,t,stamp,events,ext,ts,labels,end):
    a,b,u,v = ext
    stats.update(n=1,before_any_request=int(t<a),before_some_request=int(t<b),
                 before_any_receipt=int(t<u),before_some_receipt=int(t<v),
                 already_received=int(v<=t),none_by_end=int(u>=end),
                 in_flight=int(b<=t<u),no_request_by_plan=int(a>=stamp),
                 goal_before_plan=int(t<a<stamp),request_after_plan=int(stamp<=a<end),
                 received_by_end=int(v<end),possible_by_end=int(u<end))
    stats['q'+str(labels[bisect_right(ts,t)-1])] += 1
    for name,d in (('250ms',.25),('2s',2.),('plan',inf)):
        limit = min(stamp,t+d)
        stats.update({name+'_short':int(isfinite(d) and stamp<t+d),
                      name+'_new_R_certain':int(t<u and v<limit),
                      name+'_new_R_possible_upper':int(t<v and u<limit),
                      name+'_routine200':int(any(t<=s<limit and lane==0 and code==200
                                                  for s,lane,_,code in events)),
                      name+'_routine409':int(any(t<=s<limit and lane==0 and code==409
                                                  for s,lane,_,code in events))})
    for code in (200,409):
        stats['earlier_routine'+str(code)] += sum(s<t and lane==0 and z==code
                                                 for s,lane,_,z in events)


def aggregate(out,bins,events,stamp,flags,segments,shift,ext,ts,labels,end):
    i = (shift//10-1)%5
    values = flags[i::5]
    times = [(j+1)/100 for j in range(i,len(flags),5)]
    require(len(values)==len(times))
    cut = sum(t<stamp for t in times)
    disagree = [n for n,v in enumerate(values) if v in (1,2)]
    prior = [n for n in disagree if n<cut]
    actions = [n for n,v in enumerate(values[:cut]) if v]
    unspent = bool(prior and prior[0]==actions[0])
    s = out['ticks']
    s.update(records=1,n=len(values),before=cut,diff=len(disagree),before_diff=len(prior),
             phase_only=values.count(1),direct_only=values.count(2),
             phase=values.count(1)+values.count(3),binary=values.count(2)+values.count(3),
             clusters=sum(n==0 or values[n-1] not in (1,2) for n in disagree),
             any_diff=int(bool(disagree)),none=int(not disagree),pre=int(bool(prior)),
             post_only=int(bool(disagree and not prior)),unspent=int(unspent),
             spent=int(bool(prior and not unspent)),same_first=int(bool(actions and not unspent)),
             silent=int(not actions))
    primary = early = False
    if prior:
        t = times[prior[0]]
        primary = t<ext[0]
        early = primary and unspent
        first_event(out['first'],t,stamp,events,ext,ts,labels,end)
        if primary:
            first_event(out['pre_R'],t,stamp,events,ext,ts,labels,end)
        if unspent:
            first_event(out['unspent'],t,stamp,events,ext,ts,labels,end)
        if early:
            first_event(out['eligible'],t,stamp,events,ext,ts,labels,end)
    bins.append((bool(disagree),bool(prior),primary,early))


def score(records):
    groups = defaultdict(lambda:defaultdict(Counter))
    sensitivity_counts = defaultdict(Counter)
    agenda = Counter()
    for (key,stamp,rows),(stored,blob) in zip(pairs(),records,strict=True):
        require(key==stored and rows[0]['scenario']==rows[1]['scenario'])
        labels_group = ('all','goal' if rows[0]['scenario']==5 else 'other')
        by = defaultdict(list)
        for r,(flags,segments,plan,boundaries) in zip(rows,json.loads(zlib.decompress(blob)),strict=True):
            events = tuple(observe(r))
            ext = bounds(events)
            end = r['observation_end_s']
            ts,labels = truth(r)
            agenda.update(n=1,scheduled_diff=int(plan in (1,2)),boundaries=boundaries)
            require(grid(r,'full')==[(j+1)/100 for j in range(4,len(flags),5)])
            for limit in (stamp,end):
                require(receipt(events,limit)==(int(ext[3]<limit),int(ext[2]<limit)))
            for cohort in labels_group:
                for tag,limit in (('plan',stamp),('strict',min(stamp,ext[0]))):
                    d,longest,any_ns,first = sensitivity(segments,limit)
                    bucket = sensitivity_counts[cohort+'/'+tag]
                    bucket.update(records=1,duration_ns=d,possible=int(any_ns>0),
                                  every=int(any_ns==50_000_000),offset_ns=any_ns,
                                  first_ns=first,first_possible=int(first>0),
                                  first_every=int(first==50_000_000))
                    bucket['longest_ns'] = max(longest,bucket['longest_ns'])
                for shift in SHIFTS:
                    name = f'{cohort}/{shift}'
                    aggregate(groups[name],by[name],events,stamp,flags,segments,shift,ext,ts,labels,end)
        for name,results in by.items():
            for tag,bits in zip(('any','before','pre_R','eligible'),zip(*results),strict=True):
                groups[name]['families'][tag+'_'+str(sum(bits))] += 1
    ref = load('results459c.json')['actions']['full/both']
    require(agenda['n']==276 and agenda['scheduled_diff']==ref['scheduled_diff']==0)
    actual = groups['all/0']['ticks']
    require(all(actual[k]==ref[k] for k in ('n','before','diff','before_diff','phase','binary')))
    for name,group in groups.items():
        t = group['ticks']
        require(t['none']+t['post_only']+t['pre']==t['records'])
        require(t['spent']+t['unspent']==t['pre'])
        require(t['unspent']+t['same_first']+t['silent']==t['records'])
        require(2*sum(group['families']['before_'+str(j)] for j in range(3))==t['records'])
    return dict(scheduled=agenda,groups={k:dict(v) for k,v in groups.items()},
                continuous=dict(sensitivity_counts))


def smoke():
    class Model:
        @staticmethod
        def predict(view):
            q = view[1]
            return ((8,(3,0,0,4,0,2)) if q==1 else (1,(1,0,0,0,0,0)),)
    data = [(t,lane,op,200) for t,lane,op in
            ((.01,None,'R'),(.02,None,'D'),(.03,0,None),(.04,1,None))]
    require(bounds(data)==(.01,inf,.04,inf))
    fixed = [(j*.1+.01+z*.01,lane,'R' if lane is None else None,200)
             for j in range(6) for z,lane in enumerate((None,1))]
    require(bounds(fixed)==(.01,.01,.02,.02))
    analyse(fixed,.7,.328,Model())
    require(sensitivity([(0.,.01,3),(.05,.07,2)],.11)==(20000000,20000000,20000000,10000000))
    require(sensitivity([(.04,.06,2)],.07)==(20000000,20000000,20000000,20000000))
    require(sensitivity([(0.,.051,3),(.06,.13,1)],.14)[-1]==0)
    print('Synthetic checks passed')


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    if sys.argv[1]=='--smoke':
        return smoke()
    path = HERE/'results460b.json'
    create = sys.argv[1]=='--collect'
    if create:
        require(not path.exists() and not (HERE/'seal460b.json').exists())
    records,pins = capture()
    seal = (commit(pins,dict(shifts=list(SHIFTS)),'seal460b.json') if create else load('seal460b.json'))
    require(seal['blocks']==len(records) and seal['observations']==seal_digest(pins)
            and seal['shifts']==list(SHIFTS))
    data = dict(seal=seal,**score(records))
    if create:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(path.name)==data)
    print(data['groups']['all/0'])
    print(data['continuous'])


if __name__=='__main__':
    main()
