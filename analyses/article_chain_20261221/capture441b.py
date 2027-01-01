"""441B. Balance the contribution of training records to three-return keys.

Only the train partitions of R04 and R05 fit the base probabilities.
No events, line IDs or reference phases are written out.
"""
from collections import Counter, defaultdict, deque
import json
from math import inf
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from channel368 import commit, digest
from global429 import SHIFTS, inputs, archive, require, a
from verify424c import views, read_set
from capture433c import check_p, fit as fixed_fit, decision, merged, PHASES, TAGS
from phase_group_balance441 import Groups

VERSIONS = ('fixed','k0','k4','kinf')
RULES = ('424',) + tuple(x+'_'+y for x in VERSIONS for y in ('max','95'))


def fit():
    prior,model,fixed = fixed_fit()
    old = json.loads((HERE/'seal433c.json').read_bytes())
    require(old['inputs']==a.PINS and old['prior']==list(prior))
    require(old['table']==digest(sorted((repr(k),v) for k,v in fixed.items())))
    require(SHIFTS==(None,13))
    groups = Groups(6)
    train_units = Counter()
    seen = set()
    for name,j,*_,lines in read_set('train'):
        unit = (name,j)
        require(name in ('r04','r05') and unit not in seen)
        seen.add(unit)
        for line in lines:
            history = ()
            for op,code,label in line:
                mass = 0
                for (cur,past),positions in views(op,history):
                    weight = len(positions) + int(0 in positions)
                    key = (past,cur)
                    require(key in fixed)
                    groups.add(unit,(key,),label,weight=weight/33.0)
                    mass += weight
                require(mass==33)
                train_units[unit] += 1
                history = (*history,(op,code))[-3:]
    require(sum(train_units.values())==37936 and set(train_units)==seen)
    fitted = tuple(groups.freeze(k,1.0) for k in (0.0,4.0,inf))
    priors = (prior,)+tuple(m.predict(()) for m in fitted)
    table = {k:(p,)+tuple(m.predict((k,)) for m in fitted) for k,p in fixed.items()}
    for row in (priors,*table.values()):
        require(len(row)==len(VERSIONS))
        for p in row:
            check_p(p)
    train_counts = dict(Counter(name for name,_ in seen))
    return model,table,priors,train_counts


def predict(params,line,shift):
    model,table,priors,_ = params
    cursor = model.cursor()
    rows = []
    for i,item in enumerate(line):
        op = item[1]
        key = (cursor.history,op)
        first = cursor.issue(i,op)
        require((first==63)==(key not in table))
        rows.append((first,table.get(key,priors)))
        cursor.finish(item[2] if shift is None or (i+shift)%32>=4 else None)
    return rows


def freeze(params):
    _,table,priors,train_counts = params
    pins = []
    for key,lines in inputs():
        data = [[predict(params,line,shift) for line in lines] for shift in SHIFTS]
        pins.append(digest((key,lines,data)))
    require(len(pins)==216)
    return pins,dict(inputs=a.PINS,versions=list(VERSIONS),train=train_counts,
                     priors=[list(p) for p in priors],
                     table=digest(sorted((repr(k),v) for k,v in table.items())),
                     python=sys.version.split()[0])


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
    for what,vals,direction in (('brier',g.loss,-1),('correct',g.good,1),('excluded',g.bad,-1)):
        for branch in (('',) if what=='brier' else ('_max','_95')):
            scale = g.n if not branch else 1
            epsilon = 0 if branch else 1e-12
            src = VERSIONS if not branch else RULES
            diff = (vals[src.index('k4'+branch)]-vals[src.index('kinf'+branch)])*direction/scale
            dest['k4'+branch+'_vs_kinf_'+what][
                'better' if diff>epsilon else 'worse' if diff< -epsilon else 'equal'] += 1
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
    reference = json.loads((HERE/'results433c.json').read_bytes())['groups']
    groups = doc['groups']
    require(set(reference)==set(groups))
    for name,g in groups.items():
        prev = reference[name]
        require(prev['n']==g['n'] and prev['brier']['fixed']==g['brier']['fixed'])
        for arm in ('424','fixed_max','fixed_95'):
            require(prev['answers'][arm]==g['answers'][arm])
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
            n = sum(by['k4_brier'].values())
            require(0<n<=216 and all(sum(v.values())==n for v in by.values()))


if __name__=='__main__':
    require(sys.argv[1:] in (['--collect'],['--verify']))
    collect = sys.argv[1]=='--collect'
    target = HERE/'results441b.json'
    path = HERE/'seal441b.json'
    if collect:
        require(not path.exists() and not target.exists())
    params = fit()
    pins,meta = freeze(params)
    if collect:
        seal = commit(pins,meta,'seal441b.json')
    else:
        seal = json.loads(path.read_bytes())
        require(seal['blocks']==len(pins) and seal['observations']==digest(pins))
        require(all(seal[k]==v for k,v in meta.items() if k!='python'))
    data = dict(seal=seal,**score(params,pins))
    if collect:
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=1)
            f.write('\n')
    require(json.loads(target.read_bytes())==data)
    for k in ('full/all','loss/all','full/switch','loss/switch','full/diff','loss/diff'):
        print(k,data['groups'][k]['brier'])
