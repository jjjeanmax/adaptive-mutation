"""Online warning from completed callbacks. No future route assignments or role inputs."""
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture459 import observe,truth,c,require,seal_digest,commit,load
from capture461c import archive
from phase_continuation451 import Pending
from phase_projection462 import Prior,SIGNALS
from phase_retained462b import learn

MODES = ('full','loss')


def replay(events,retained,drop):
    wait = Pending()
    states = [Prior(retained),Prior(retained)]
    table = [[],[]]
    for t,i,op,code in events:
        if i is None:
            wait.append(op,code)
            continue
        ambiguous,types = wait.finish(i,code)
        saved = table[i]
        ignored = drop and len(saved)%5==4
        if len(types)!=1:
            require(ambiguous)
            states[i] = Prior(retained)
            q = None
        else:
            q = states[i].begin(types[0])
            states[i].finish(None if ignored else code)
        flags = states[i].prepare()
        prev = saved[-1][2] if saved else (None,)*3
        since = tuple((old if old is not None else t) if on else None
                      for old,on in zip(prev,flags,strict=True))
        saved.append((t,q,since))
    require(wait.states=={(None,None)})
    return table


def capture(smoke):
    train = [line for _,line in archive(True,True)]
    require(sum(map(len,train))==37936)
    retained = learn(train)[-1]
    records,pins = [],[]
    for src,_,r,_ in c.inputs(smoke):
        key = (src,r['run_id'])
        events = list(observe(r))
        pred = [replay(events,retained,m=='loss') for m in MODES]
        pins.append(seal_digest((key,events,pred)))
        records.append((key,zlib.compress(json.dumps(pred,separators=(',',':')).encode(),1)))
    require(len(pins)==(72 if smoke else 276))
    return records,pins


def measure(ts,labels,end,lanes,segment,early):
    regular = [e for e in lanes[0] if e[0]<end]
    agent = [e for e in lanes[1] if e[0]<end]
    times = [e[0] for e in agent]
    for j,s in enumerate(early):
        s.update(sessions=1,alarm=int(any(states[j] is not None for t,q,states in regular)))
    for i,t in enumerate(ts[1:],1):
        q = labels[i]
        stop = ts[i+1] if i+1<len(ts) else end
        a = bisect_right(times,t)
        b = bisect_left(times,min(t+.25,stop))
        bit = 1<<q
        window = [mask for _,mask,_ in agent[a:b] if mask is not None]
        bad = any(not x&bit for x in window)
        segment[q].update(n=1,hit=int(bit in window),empty=int(not window),
                          clean=int(bit in window and not bad),e=int(bad))
        if q==5:
            k = bisect_left(times,t)
            for j,s in enumerate(early):
                u = agent[k-1][2][j] if k else None
                fresh = u is not None and labels[i-1]==4 and ts[i-1]<u<t
                s.update(q5=1,active=int(u is not None),fresh=int(fresh),
                         lead=int(fresh and u+.25<t),second=int(fresh and u+1<t))
        if q==4:
            z = bisect_left(times,stop)
            for j,s in enumerate(early):
                flag = agent[z-1][2][j] if z else None
                fresh = flag is not None and flag>t
                closed = i+1<len(ts)
                s.update(q4=1,ready=int(fresh),censored=int(fresh and not closed),
                         no_next=int(fresh and closed and labels[i+1]!=5))
        if q==0 and t+.25<stop:
            k = bisect_right(times,t+.25)
            for j,s in enumerate(early):
                s.update(stops=1,stale=int(bool(k) and agent[k-1][2][j] is not None))


def score(records,pins,smoke):
    stages,signals,counts = defaultdict(Counter),defaultdict(Counter),defaultdict(Counter)
    for (key,blob),pin,(src,_,r,_) in zip(records,pins,c.inputs(smoke),strict=True):
        pred = json.loads(zlib.decompress(blob))
        require(key==(src,r['run_id']) and seal_digest((key,list(observe(r)),pred))==pin)
        ts,labels = truth(r)
        end = r['observation_end_s']
        for m,lanes in zip(MODES,pred,strict=True):
            for j,lane in enumerate(lanes):
                require([t for t,q,s in lane]==[e['time_s'] for e in r['clients']
                                                if e['actor']==c.ref.ACTORS[j]])
                for t,q,s in lane:
                    if t<end:
                        counts[m].update(n=1,reset=int(q is None))
            for source in (src,'all'):
                measure(ts,labels,end,lanes,[stages[f'{source}/{m}/q{i}'] for i in range(6)],
                        [signals[f'{source}/{m}/{name}'] for name in SIGNALS])
    return dict(stages=stages,signals=signals,counts=counts)


def audit(d,smoke):
    require(d['counts']['full']==d['counts']['loss'])
    for section in ('stages','signals'):
        for k,r in d[section].items():
            if k.startswith('all/'):
                require(all(n==sum(d[section].get(src+k[3:],{}).get(f,0)
                                   for src in ('r04','r05','r06')) for f,n in r.items()))
    for m in MODES:
        stages = [Counter(d['stages'][f'all/{m}/q{q}']) for q in range(6)]
        if not smoke:
            require([v['n'] for v in stages]==[809,1049,628,358,191,81])
        for v in stages:
            require(v['clean']<=v['hit']<=v['n']-v['empty'])
            require(v['clean']+v['e']+v['empty']<=v['n'])
        for name in SIGNALS:
            a = Counter(d['signals'][f'all/{m}/{name}'])
            require(a['sessions']==(72 if smoke else 276))
            require(a['stale']<=a['stops']<=stages[0]['n'])
            require(a['second']<=a['lead']<=a['fresh']<=a['active']<=a['q5']==stages[5]['n'])
            require(a['fresh']+a['no_next']+a['censored']==a['ready']<=a['q4']==stages[4]['n'])


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    mode = sys.argv[1]
    smoke = mode=='--smoke'
    result = HERE/'results462d.json'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal462d.json'))
        audit(saved,False)
        return
    if mode=='--collect':
        require(not result.exists() and not (HERE/'seal462d.json').exists())
    records,pins = capture(smoke)
    if smoke:
        audit(score(records,pins,True),True)
        print('training checks passed')
        return
    seal = commit(pins,dict(rules=list(SIGNALS)),'seal462d.json') if mode=='--collect' else load('seal462d.json')
    require(seal['blocks']==len(records) and seal['observations']==seal_digest(pins))
    doc = dict(seal=seal,**score(records,pins,False))
    audit(doc,False)
    if mode=='--collect':
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print(doc['signals']['all/full/chain'])


if __name__=='__main__':
    main()
