"""Passive paired replay only. Score received outcomes after pinning predictions."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture458 import fit, require, commit, seal_digest, load, sequence, c, NAMES
from phase_occupancy459 import Occupancy, Stream, RULES, STATES, act

RUNS = ('static','mutated')
MODES = ('full','loss','slow')
TIMES = ('prior','two','five','end')


def observe(r):
    # The association of the completed response with a serial slot is
    # available only at client receipt. Opaque lanes are exchangeable.
    for t,i,e in sequence(r):
        if i is None:
            yield t,c.ref.ACTORS.index(e['actor']),None,e['status']
        else:
            yield t,None,c.operation(e),e['status']


def grid(r,mode):
    stretch = 2 if mode=='slow' else 1
    end = int(round(20*r['observation_end_s']*stretch))
    require(abs(end-20*r['observation_end_s']*stretch)<1e-6)
    return [i/(20*stretch) for i in range(1,end+1)]


def trace(r,mode,times):
    data = iter(observe(r))
    s = Stream(drop=mode=='loss')
    e = next(data,None)
    for t in times:
        while e and e[0] < t:
            s.feed(*e)
            e = next(data,None)
        yield s.view(t)


def truth(r):
    marks = [d for d in r['truth'] if d['time_s']<r['observation_end_s']]
    ts = [x['time_s'] for x in marks]
    labels = [x['state'] for x in marks]
    require(ts==sorted(set(ts)) and labels[0]==0)
    return ts,labels


def learn():
    model = fit()
    idx = NAMES.index('anchored')
    new = Occupancy(lambda h,k:model.issue(h,k)[idx])
    n = m = 0
    for src,_,r,_ in c.inputs(True):
        ts,labels = truth(r)
        times = grid(r,'full')
        for t,(x,y) in zip(times,trace(r,'full',times),strict=True):
            new.observe(x,0)
            new.observe(y,labels[max(0,bisect_right(ts,t)-1)])
            m += 2
        n += 1
    require(n==72)
    return new,dict(training=n,positions=m,features=len(new.counts))


def pairs():
    bag = {}
    for src,_,r,_ in c.inputs(False):
        j = (src,r['family'])
        if j not in bag:
            bag[j] = r
            continue
        a = bag.pop(j)
        if a['mode']!='static':
            a,r = r,a
        require((a['mode'],r['mode'])==RUNS)
        require(not a['mutations'] and len(r['mutations'])==1)
        require(all(a[k]==r[k] for k in ('seed','timing_plan','initial_target',
                                         'duration_requested_s','observation_end_s')))
        t = r['planned_mutation_s']
        require(0<t<r['observation_end_s'] and t==r['mutations'][0]['planned_s'])
        require(t<=r['mutations'][0]['started_s'])
        yield j,t,(a,r)
    require(not bag)


def predict(model,r,t,mode):
    ticks = grid(r,mode)
    points = sorted(set(ticks+[t]))
    states = []
    check = None
    for clock,x in zip(points,trace(r,mode,points),strict=True):
        f = tuple(model.issue(h) for h in x)
        if clock==t:
            check = (x,act(x,f))
        if clock!=t or clock in ticks:
            states.append(tuple(p[0] for p in f))
    require(check is not None and len(states)==len(ticks))
    return check,states


def capture(smoke):
    model,meta = learn()
    records,pins = [],[]
    for key,t,pair in pairs():
        v = {m:[predict(model,r,t,m) for r in pair] for m in MODES}
        pins.append(seal_digest((key,t,v)))
        records.append((key,zlib.compress(json.dumps(v).encode(),1)))
        if smoke and len(records)==2:
            break
    require(smoke or len(records)==138)
    return records,pins,dict(**meta,modes=list(MODES),rules=list(RULES),states=list(STATES))


def phases(r,mode,pred):
    ticks = grid(r,mode)
    stamps,qs = truth(r)
    count = {name:[Counter(n=0,h=0,e=0,w=0,first=0,early=0,excluded=0,empty=0)
                  for _ in range(6)] for name in STATES}
    positions = [max(0,bisect_right(stamps,t)-1) for t in ticks]
    for index,name in enumerate(STATES):
        v = count[name]
        for j,(both,k) in enumerate(zip(pred,positions,strict=True)):
            for lane,q in enumerate((0,qs[k])):
                m = both[lane][index]
                bit = 1<<q
                v[q]['n'] += 1
                v[q]['h'] += int(bit==m)
                v[q]['e'] += int(not m&bit)
        for k,t in enumerate(stamps[1:],1):
            q = qs[k]
            bit = 1<<q
            duration = .125 if mode=='slow' else .25
            masks = []
            j = bisect_right(ticks,t)
            while j<len(ticks) and positions[j]==k and ticks[j]<t+duration:
                masks.append(pred[j][1][index])
                j += 1
            v[q].update(w=1,first=int(bool(masks) and masks[0]==bit),
                        early=int(bit in masks),empty=int(not masks),
                        excluded=int(any(not m&bit for m in masks)))
    return count


def receipt(records,limit):
    # Each lane has capacity one. A matching return consumes one slot.
    # Combine paths at identical pending states, retaining extrema for
    # occurrence of at least one successful target return up to the cut.
    paths = {(None,None):(0,0)}
    for t,lane,op,status in records:
        out = {}
        for pending,(lo,hi) in paths.items():
            for i in (0,1) if lane is None else (lane,):
                slot = pending[i]
                if lane is None:
                    if slot is not None:
                        continue
                    mark = (op,status)
                    hit = 0
                else:
                    if not slot or slot[1]!=status:
                        continue
                    hit = int(i==1 and t<limit and slot==('R',200))
                    mark = None
                new = (mark,pending[1]) if i==0 else (pending[0],mark)
                left,right = out.get(new,(1,0))
                out[new] = (min(left,lo|hit),max(right,hi|hit))
        paths = out
        require(bool(paths))
    require(set(paths)=={(None,None)})
    return paths[None,None]


def outcomes(r,t,stretch=1):
    obs = tuple(observe(r))
    end = r['observation_end_s']
    out = {k:receipt(obs,min(end,u)) for k,u in zip(TIMES,(t,t+2/stretch,t+5/stretch,end),strict=True)}
    replies = Counter(e['status'] for e in r['clients']
                      if e['actor']==c.ref.ACTORS[0] and t<=e['time_s']<end)
    for k,n in [('affected',int(replies[409]>0)),('rejects',replies[409]),('routine',replies[200])]:
        out[k] = (n,n)
    require(all(x<=y for a,b in zip(TIMES,TIMES[1:]) for x,y in zip(out[a],out[b],strict=True)))
    return out


def bounds(values):
    return min(a for a,b in values),max(b for a,b in values)


def diff(y,x):
    return y[0]-x[1],y[1]-x[0]


def delta(a,b,y):
    # Same source of the decision in each direction and same outcome
    # when policies select the same action, even if attribution is unknown.
    return bounds([(0,0) if i==j else diff(y[i],y[j]) for i,j in zip(a,b,strict=True)])


def count_pair(acc,checks,obs):
    x,y = checks
    acc['audit'].update(pairs=1,same_input=int(x[0]==y[0]),
                        same_history=int(all(a[0]==b[0] for a,b in zip(x[0],y[0],strict=True))))
    choices = dict(zip(RULES,zip(x[1],y[1],strict=True),strict=True))
    for k in obs[0]:
        vals = [o[k] for o in obs]
        for rule,a in choices.items():
            lo,hi = bounds([vals[i] for i in a])
            rec = acc[rule]
            rec[k+'_lo'] += lo
            rec[k+'_hi'] += hi
            if k=='end':
                rec.update(switch_lo=int(min(a)),switch_hi=int(max(a)),disagree=int(a[0]!=a[1]))
        for base in ('direct','repeat','always','never','no_age'):
            a,b = choices['phase'],choices[base]
            lo,hi = delta(a,b,vals)
            rec = acc['vs_'+base]
            rec[k+'_lo'] += lo
            rec[k+'_hi'] += hi
            if k=='end':
                rec.update(changes_lo=int(all(i!=j for i,j in zip(a,b))),
                           changes_hi=int(any(i!=j for i,j in zip(a,b))))


def score(records):
    stages = defaultdict(Counter)
    tables = defaultdict(lambda:defaultdict(Counter))
    counts = Counter()
    for (key,stamp,pair),(saved,raw) in zip(pairs(),records,strict=True):
        require(key==saved and pair[0]['scenario']==pair[1]['scenario'])
        cohort = 'goal' if pair[0]['scenario']==5 else 'other'
        obs = [outcomes(r,stamp) for r in pair]
        a,b = obs
        prefixes = [tuple((lane,op,status) for t,lane,op,status in observe(r) if t<stamp)
                    for r in pair]
        counts.update(pairs=1,goal=int(cohort=='goal'),
                      identical_stream=int(prefixes[0]==prefixes[1]),
                      different_size=int(len(prefixes[0])!=len(prefixes[1])),
                      pre_both=int(a['prior'][0] and b['prior'][0]),
                      pre_any=int(a['prior'][1] or b['prior'][1]),
                      pre_diff=int(a['prior']!=b['prior']),
                      end_diff=int(a['end']!=b['end']),
                      end_prevent=int(a['end'][0]>b['end'][1]),
                      end_reverse=int(a['end'][1]<b['end'][0]),
                      uncertain=sum(int(x[k][0]!=x[k][1]) for x in obs for k in TIMES))
        for mode,outputs in json.loads(zlib.decompress(raw)).items():
            for r,(_,states) in zip(pair,outputs,strict=True):
                for name,rows in phases(r,mode,states).items():
                    for q,cell in enumerate(rows):
                        for src in ('all',key[0]):
                            stages[f'{mode}/{src}/{name}/q{q}'].update(cell)
            checks = [v[0] for v in outputs]
            # Decision deadline and later reporting horizons use the same
            # stretched clock. The end of the record moves with its events.
            timed = [outcomes(r,stamp,2) for r in pair] if mode=='slow' else obs
            strata = ['all',cohort,key[0]]
            if checks[0][0]==checks[1][0]:
                strata.append('equal')
            if prefixes[0]==prefixes[1]:
                strata.append('identical')
            if cohort=='goal' and not a['prior'][1] and not b['prior'][1]:
                strata.append('remaining')
            for label in strata:
                count_pair(tables[f'{mode}/{label}'],checks,timed)
    require(counts['pairs']==138 and counts['goal']==23)
    return dict(counts=counts,tables=tables,stages=stages)


def main():
    require(sys.argv[1:] in (['--collect'],['--smoke'],['--verify'],['--correct-horizons']))
    action = sys.argv[1]
    result = HERE/'results459.json'
    if action=='--collect':
        require(not result.exists() and not (HERE/'seal459.json').exists())
    records,pins,meta = capture(action=='--smoke')
    if action=='--smoke':
        print(len(pins),meta)
        return
    seal = commit(pins,meta,'seal459.json') if action=='--collect' else load('seal459.json')
    require(seal['blocks']==len(records) and seal['observations']==seal_digest(pins)
            and all(seal[k]==v for k,v in meta.items()))
    doc = dict(seal=seal,**score(records))
    if action=='--correct-horizons':
        old = load(result.name)
        require(old['seal']==seal and old['counts']==doc['counts'] and old['stages']==doc['stages'])
        require(old['tables'].keys()==doc['tables'].keys())
        for name,rows in old['tables'].items():
            for policy,stats in rows.items():
                for field,value in stats.items():
                    if name.startswith('slow/') and field.startswith(('two_','five_')):
                        continue
                    require(doc['tables'][name][policy][field]==value)
        require(doc['tables']['slow/goal']['never']['two_lo']==15)
        require(doc['tables']['slow/goal']['never']['five_lo']==18)
        result.write_text(json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n',
                          encoding='utf8',newline='\n')
    if action=='--collect':
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print(doc['counts'])
    print(doc['tables']['full/all']['vs_direct'])


if __name__=='__main__':
    main()
