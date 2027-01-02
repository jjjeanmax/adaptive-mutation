"""Passive prefix replay, never inspecting the true association or phase in prediction."""
from bisect import bisect_right
from collections import Counter, defaultdict
from itertools import islice
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture463d import (c, learn, stepper, archive, forecast, observe, truth, target,
                         load, commit, seal_digest, require)
from capture440 import sequence
from side440 import ns, elapsed
from capture471 import sources, build, Machine, refine
from phase_echo475 import Echo

MODES = ('full','loss','hidden','none')
RULES = ('chain','plain','timed','service','recover','direct')


def project(row):
    for t,i,e in sequence(row):
        if i is None:
            yield t,c.ref.ACTORS.index(e['actor']),elapsed(e),None,e['status']
        else:
            yield t,None,ns(e['occurred_s'])-elapsed(e),refine(c.operation(e),e['path']),e['status']


def predict(events,table,control,mode,baseline):
    # chain exists only for full and loss. Use no score for other modes.
    machines = (Echo(table,timed=False), Echo(table), Echo(table,recover=True),
                Echo(control,recover=True))
    lanes = [[],[]]
    for t,i,d,op,k in events:
        if i is None:
            for x in machines:
                x.notice(ns(t),d,op,k)
            continue
        j = len(lanes[i])
        missing = mode=='none' or mode!='full' and j%5==4
        status = None if missing and mode!='loss' else k
        a,b,h,g = (x.receipt(ns(t),i,d,status,erase_history=missing) for x in machines)
        require(0 < b[2] == h[2] == g[2] <= a[2] <= 2 and b[0]&b[1]==b[0])
        require(b[0]&a[0]==b[0])
        previous = None
        if baseline:
            time,answers = baseline[i][j]
            require(t==time)
            previous = answers[1]
        lanes[i].append((t,[previous,a[0],b[0],b[1],h[0],g[0]],a[2],b[2]))
    for x in machines:
        x.finish()
    return lanes


def capture(smoke):
    rows = list(archive(True,True))
    lines = [line for _,line in sources()]
    require(len(rows)==len(lines)==144 and sum(map(len,lines))==37936)
    step = stepper(learn([line for _,line in rows])[-1])
    table,control = (Machine(build(lines,direct=f)[0]) for f in (False,True))
    records,pins = [],[]
    for src,_,r,_ in islice(c.inputs(smoke),3 if smoke else None):
        key = [src,r['run_id']]
        events = list(project(r))
        pred = {}
        for m in MODES:
            base = forecast(list(observe(r)),step,5 if m=='loss' else 0) if m in MODES[:2] else None
            pred[m] = predict(events,table,control,m,base)
        pins.append(seal_digest((key,events,pred)))
        records.append((key,zlib.compress(json.dumps(pred,separators=(',',':')).encode(),1)))
    require(len(records)==(3 if smoke else 276))
    return records,pins,dict(states=[len(table.rows),len(control.rows)])


def score(records,pins,smoke):
    stats,windows,links,session = [defaultdict(Counter) for _ in range(4)]
    for (key,blob),pin,(src,_,r,_) in zip(records,pins,islice(c.inputs(smoke),len(records)),strict=True):
        pred = json.loads(zlib.decompress(blob))
        require(key==[src,r['run_id']] and pin==seal_digest((key,list(project(r)),pred)))
        ts,labels = truth(r)
        end = r['observation_end_s']
        for m,lanes in pred.items():
            first = int(m in MODES[2:])
            for i,lane in enumerate(lanes):
                require([v[0] for v in lane]==[e['time_s'] for e in r['clients'] if e['actor']==c.ref.ACTORS[i]])
                bad = [False]*len(RULES)
                for t,answers,a,b in lane:
                    if t>=end:
                        continue
                    q = target(ts,labels,i,t)
                    bit = 1<<q
                    links[m].update(n=1,plain=a-1,timed=b-1,changed=int(answers[1]!=answers[2]),
                                    restored=int(answers[2]!=answers[4]),direct=int(answers[4]!=answers[5]))
                    for j in range(first,len(RULES)):
                        mask = answers[j]
                        require(0<mask<=63)
                        hit = mask==bit
                        error = not mask&bit
                        bad[j] |= error
                        for s in (src,'all'):
                            stats[f'{s}/{m}/{RULES[j]}/q{q}'].update(n=1,h=int(hit),e=int(error))
                if i==0:
                    for j in range(first,len(RULES)):
                        session[m+'/'+RULES[j]].update(n=1,false=int(bad[j]))
            times = [v for v in lanes[1] if v[0]<end]
            clock = [v[0] for v in times]
            for i,t in enumerate(ts[1:],1):
                q = labels[i]
                bit = 1<<q
                stop = min(end,t+.25,ts[i+1] if i+1<len(ts) else end)
                a = bisect_right(clock,t)
                w = []
                while a<len(times) and clock[a]<stop:
                    w.append(times[a][1])
                    a += 1
                for j in range(first,len(RULES)):
                    masks = [z[j] for z in w]
                    error = any(not mask&bit for mask in masks)
                    for s in (src,'all'):
                        windows[f'{s}/{m}/{RULES[j]}/q{q}'].update(n=1,first=int(bool(w) and masks[0]==bit),
                              hit=int(bit in masks),empty=int(not w),clean=int(bit in masks and not error),e=int(error))
    return dict(returns=stats,windows=windows,links=links,sessions=session)


def audit(doc,smoke=False):
    ref = load('results463d.json')
    for section in ('windows','returns'):
        rows = doc[section]
        for k,r in rows.items():
            s,m,rule,q = k.split('/')
            require(r['n']==rows[f'{s}/full/timed/{q}']['n'])
            if s=='all':
                require(all(count==sum(rows.get(f'{a}/{m}/{rule}/{q}',{}).get(i,0)
                                      for a in ('r04','r05','r06')) for i,count in r.items()))
            if rule=='chain' and not smoke:
                require(all(ref[section][k][i]==v for i,v in r.items()))
            if m=='full' and rule=='recover':
                require(r==rows[f'{s}/full/timed/{q}'])
    for m in MODES:
        r = doc['links'][m]
        require(0<=r['timed']<=r['plain']<=r['n'])
        if not smoke:
            require(r['n']==204783)

def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results475.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal475.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal475.json').exists())
    records,pins,meta = capture(smoke)
    seal = {}
    if not smoke:
        seal = commit(pins, meta, 'seal475.json') if create else load('seal475.json')
        require(seal['blocks']==len(pins)==276 and seal['observations']==seal_digest(pins))
        require(all(seal[k]==v for k,v in meta.items()))
    doc = dict(seal=seal,**score(records,pins,smoke))
    audit(doc,smoke)
    if smoke:
        print('technical traces passed')
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(doc==load(result.name))
    print('All logical estimates match.')


if __name__ == '__main__':
    main()
