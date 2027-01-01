"""433C. Three-return history with causal, unlabelled prior adaptation.

Only the train partitions of R04 and R05 fit the base probabilities.
No events, line IDs or reference phases are written out.
"""
from collections import Counter, defaultdict, deque
import json
from math import isclose, isfinite
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from channel368 import commit, digest
from global429 import SHIFTS, inputs, archive, safe, a, require, PIN
from verify424c import train, views, read_set
from phase_short_memory424 import ShortMemory
from phase_prior_stream433 import Mixture

VERSIONS = ('fixed','stream','reset16')
RULES = ('424',) + tuple(x+'_'+y for x in VERSIONS for y in ('max','95'))
PHASES = range(6)
TAGS = ('all','routine','switch','pairs','diff')


def check_p(p):
    require(len(p)==6 and all(0<=v<=1 and isfinite(v) for v in p)
            and isclose(sum(p),1,rel_tol=0,abs_tol=1e-10))


def fit():
    require(a.BASE.drive.upper()=='F:')
    for name in a.PINS:
        safe(a.BASE/name)
    mode, trained = train()
    doc = json.loads((HERE/'results424c.json').read_bytes())
    require(doc['seal']==json.loads((HERE/'seal424c.json').read_bytes()))
    require(all(v==doc['training']['3'][k] for k,v in trained.items()))
    # Keep exactly the integer counts behind the original modal table.
    counts = defaultdict(Counter)
    for name,*_,lines in read_set('train'):
        require(name in ('r04','r05'))
        for line in lines:
            history = ()
            for op,code,label in line:
                for key,positions in views(op,history):
                    counts[key][label] += len(positions) + int(0 in positions)
                history = (*history,(op,code))[-3:]
    totals = tuple(sum(row[q] for row in counts.values()) for q in PHASES)
    require(list(totals)==trained['n'][:6] and min(totals)>0)
    prior = tuple(n/sum(totals) for n in totals)
    check_p(prior)
    require({k:max(PHASES,key=lambda q:row[q]) for k,row in counts.items()}==mode)
    model = ShortMemory(3,{(past,op):1<<q for (op,past),q in mode.items()})
    probs = {(history,op):tuple((c[q]+prior[q])/(sum(c.values())+1) for q in PHASES)
             for (op,history),c in counts.items()}
    for p in probs.values():
        check_p(p)
    return prior,model,probs


class Online:
    """The issue interface accepts no current completion, role or time."""
    def __init__(self,prior,model,table):
        self.cursor = model.cursor()
        self.prior,self.table = prior,table
        self.mix = Mixture(prior,mass=32)

    def issue(self,op):
        i = self.cursor.next
        first = self.cursor.issue(i,op)
        p = self.table.get((self.cursor.history,op),self.prior)
        if i%16==0:
            self.short = Mixture(self.prior,mass=32)
        if first==63:
            stream = self.mix.estimate(p)
            reset = self.short.estimate(p)
        else:
            stream = self.mix.observe((p,))[0]
            reset = self.short.observe((p,))[0]
        check_p(stream)
        check_p(reset)
        if i%16==0:
            require(all(abs(x-y)<1e-12 for x,y in zip(p,reset,strict=True)))
        if i==0:
            require(stream==reset)
        return first,(p,stream,reset)

    def finish(self,code):
        self.cursor.finish(code)


def predict(params,line,shift):
    online = Online(*params)
    rows = []
    for i,item in enumerate(line):
        rows.append(online.issue(item[1]))
        online.finish(item[2] if shift is None or (i+shift)%32>=4 else None)
    return rows


def freeze(params):
    # The per-record hashes cover every non-label input and every full-precision
    # prediction. Keeping only hashes avoids a second in-memory archive.
    receipts = []
    for key,lines in inputs():
        data = [[predict(params,line,shift) for line in lines] for shift in SHIFTS]
        receipts.append(digest((key,lines,data)))
    require(len(receipts)==216)
    prior,model,table = params
    base = json.loads((HERE/'global429.json').read_bytes())['seal']
    require(base['forecasts']==PIN and base['inputs']==a.PINS)
    require(base['short']==digest(sorted((repr(k),v) for k,v in model.table.items())))
    return receipts,dict(inputs=a.PINS,prior=list(prior),mass=32,reset=16,
                         table=digest(sorted((repr(k),v) for k,v in table.items())),
                         python=sys.version.split()[0])


def decision(forecast,q):
    original,vectors = forecast
    masks = [original]
    scores = []
    for p in vectors:
        top = max(PHASES,key=p.__getitem__)
        hit = 63 if original==63 else 1<<top
        masks.extend((hit,hit if p[top]>=0.95 else 63))
        scores.append(sum((v-int(k==q))**2 for k,v in enumerate(p)))
    return tuple((mask==1<<q, not (mask & (1<<q))) for mask in masks),scores


def merged(x,y):
    # Mean of the two proper scores, not a probability of joint correctness.
    a1,p1 = x
    a2,p2 = y
    states = tuple((h and j,e or f) for (h,e),(j,f) in zip(a1,a2,strict=True))
    return states,[(a+b)/2 for a,b in zip(p1,p2,strict=True)]


class Group:
    def __init__(self):
        self.n = 0
        self.loss = [0.0]*len(VERSIONS)
        self.good = [0]*len(RULES)
        self.bad = [0]*len(RULES)

    def add(self,point):
        pairs,losses = point
        self.n += 1
        for i,s in enumerate(losses):
            self.loss[i] += s
        for i,(h,e) in enumerate(pairs):
            self.good[i] += h
            self.bad[i] += e

    def summary(self):
        require(self.n>0)
        return dict(n=self.n,brier={k:round(s/self.n,12) for k,s in zip(VERSIONS,self.loss)},
                    answers={k:dict(correct=h,excluded=e) for k,h,e in zip(RULES,self.good,self.bad)})


def by_record(dest,g):
    # Only records with at least one observation in the group contribute.
    for i,name in enumerate(VERSIONS[1:],1):
        diff = (g.loss[0]-g.loss[i])/g.n
        dest[name+'_brier']['better' if diff>1e-12 else 'worse' if diff< -1e-12 else 'equal'] += 1
    for i,name in enumerate(RULES[3:],3):
        for what,vals,direction in (('correct',g.good,1),('excluded',g.bad,-1)):
            diff = (vals[i]-vals[1+(i-1)%2])*direction
            dest[name+'_'+what]['better' if diff>0 else 'worse' if diff<0 else 'equal'] += 1


def score(params,receipts):
    truth,_ = archive(True)
    totals = defaultdict(Group)
    records = defaultdict(lambda:defaultdict(Counter))
    for signature,(key,lines) in zip(receipts,inputs(),strict=True):
        forecasts = [[predict(params,line,shift) for line in lines] for shift in SHIFTS]
        require(signature==digest((key,lines,forecasts)))
        for tag,outputs in zip(('full','loss'),forecasts,strict=True):
            groups = defaultdict(Group)
            waiting = defaultdict(deque)

            def add(names,point):
                for name in names:
                    totals[tag+'/'+name].add(point)
                    if name in TAGS:
                        groups[name].add(point)

            for side,(line,labels,output) in enumerate(zip(lines,truth[key],outputs,strict=True)):
                last = None
                for (route,op,code),(op2,code2,q),row in zip(line,labels,output,strict=True):
                    require((op,code)==(op2,code2))
                    point = decision(row,q)
                    names = ['all',f'q{q}']
                    if not side:
                        names.append('routine')
                    elif q==0:
                        names.append('preparation')
                    if last is not None and last!=q:
                        names.extend(('switch',f'to_q{q}'))
                    last = q
                    add(names,point)
                    if not side:
                        waiting[route].append((op,point))
                    elif waiting[route]:
                        earlier,mate = waiting[route].popleft()
                        require(op==earlier)
                        add(['pairs']+(['diff',f'pair_q{q}'] if q else ['same']),merged(mate,point))
            for name,g in groups.items():
                by_record(records[tag+'/'+name],g)
    doc = dict(groups={k:v.summary() for k,v in totals.items()},by_record=records)
    validate(doc)
    return doc


def validate(doc):
    reference = json.loads((HERE/'global429.json').read_bytes())['summary']
    groups = doc['groups']
    for name,g in groups.items():
        prev = reference[name]['424']
        require(prev['n']==g['n'] and all(prev[k]==v for k,v in g['answers']['424'].items()))
        require(all(0<=s<=2 for s in g['brier'].values()))
        for arm,c in g['answers'].items():
            require(0<=c['correct']<=g['n']-c['excluded']<=g['n'])
            if arm.endswith('_95'):
                ref = g['answers'][arm[:-2]+'max']
                require(all(c[k]<=ref[k] for k in c))
    for tag in ('full','loss'):
        def row(name):
            return groups[tag+'/'+name]
        for group,parts in [('all',[f'q{q}' for q in PHASES]),
                            ('switch',[f'to_q{q}' for q in PHASES]),
                            ('diff',[f'pair_q{q}' for q in range(1,6)]),
                            ('pairs',['same','diff'])]:
            g = row(group)
            require(sum(row(n)['n'] for n in parts)==g['n'])
            for arm,c in g['answers'].items():
                require(all(sum(row(n)['answers'][arm][k] for n in parts)==v for k,v in c.items()))
            for arm,s in g['brier'].items():
                avg = sum(row(n)['n']*row(n)['brier'][arm] for n in parts)/g['n']
                require(abs(avg-s)<2e-11)
        for group in TAGS:
            by = doc['by_record'][tag+'/'+group]
            n = sum(by['stream_brier'].values())
            require(0<n<=216 and all(sum(v.values())==n for v in by.values()))


if __name__=='__main__':
    require(sys.argv[1:] in (['--collect'],['--verify']))
    collect = sys.argv[1]=='--collect'
    target = HERE/'results433c.json'
    path = HERE/'seal433c.json'
    if collect:
        require(not path.exists() and not target.exists())
    params = fit()
    signatures,meta = freeze(params)
    if collect:
        seal = commit(signatures,meta,'seal433c.json')
    else:
        seal = json.loads(path.read_bytes())
        require(seal['blocks']==len(signatures) and seal['observations']==digest(signatures))
        require(all(seal[k]==v for k,v in meta.items() if k!='python'))
    data = dict(seal=seal,**score(params,signatures))
    if collect:
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=1)
            f.write('\n')
    require(json.loads(target.read_bytes())==data)
    for k in ('full/all','loss/all','full/switch','loss/switch','full/diff','loss/diff'):
        print(k,data['groups'][k]['brier'])
