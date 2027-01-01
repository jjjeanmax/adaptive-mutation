"""441C. Predict with partial status histories under four visibility schedules."""
from collections import Counter, defaultdict, deque
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from channel368 import commit, digest
from global429 import inputs, archive, require, a
from verify424c import read_set
from capture433c import check_p, merged, PHASES, TAGS
from capture441b import fit as old_fit
from phase_status_marginal441 import Marginal

VERSIONS = ('fixed','kinf','marginal','extend','coarse')
RULES = ('424',) + tuple(x+'_'+y for x in VERSIONS for y in ('max','95'))
TYPES = ('full','loss','gaps','alternate')


def fit():
    model,table,priors,train_counts = old_fit()
    m = Marginal(line for *_,lines in read_set('train') for line in lines)
    require(m.size==37936 and m.prior==priors[0])
    require(table.keys()<=m.table.keys())
    policy = m.policy()
    newtable = {}
    for key,p in m.table.items():
        check_p(p)
        if key in table:
            orig,kinf = table[key][0],table[key][-1]
            require(max(PHASES,key=p.__getitem__)==max(PHASES,key=orig.__getitem__))
            newtable[key] = (orig,kinf,p,orig,orig)
        else:
            h,op = key
            coarse = (tuple((o,None) for o,_ in h),op)
            require(coarse in table)
            newtable[key] = (priors[0],priors[-1],p,p,table[coarse][0])
    unseen = (priors[0],priors[-1],priors[0],priors[0],priors[0])
    return model,policy,newtable,unseen,train_counts


def hidden(i,tag):
    t = i+13
    return ((tag=='loss' and t%32<4) or (tag=='gaps' and t%16 in (0,2))
            or (tag=='alternate' and t%2==0))


def predict(params,line,tag):
    model,policy,table,priors,_ = params
    cursor = model.cursor()
    extra = policy.cursor()
    rows = []
    for i,(_,op,code) in enumerate(line):
        key = (cursor.history,op)
        first = cursor.issue(i,op)
        single = extra.issue(i,op)
        require((single==63)==(key not in table))
        require(first==63 or single!=63)
        rows.append((first,single,table.get(key,priors)))
        status = None if hidden(i,tag) else code
        cursor.finish(status)
        extra.finish(status)
    return rows


def decision(row,q):
    original,single,vectors = row
    masks = [original]
    scores = []
    for i,p in enumerate(vectors):
        top = max(PHASES,key=p.__getitem__)
        known = original!=63 if i<2 else single!=63
        hit = 1<<top if known else 63
        if i==2:
            require(hit==single)
        masks.extend((hit,hit if p[top]>=0.95 else 63))
        scores.append(sum((v-int(k==q))**2 for k,v in enumerate(p)))
    return tuple((mask==1<<q, not (mask & (1<<q))) for mask in masks),scores


def freeze(params):
    model,_,table,priors,train_counts = params
    pins = []
    for key,lines in inputs():
        data = [[predict(params,line,tag) for line in lines] for tag in TYPES]
        pins.append(digest((key,lines,data)))
    require(len(pins)==216)
    return pins,dict(inputs=a.PINS,versions=list(VERSIONS),train=train_counts,
                     priors=[list(p) for p in priors],modes=list(TYPES),
                     old_keys=len(model.table),new_keys=len(table)-len(model.table),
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
            diff = (vals[src.index('extend'+branch)]-vals[src.index('coarse'+branch)])*direction/scale
            dest['extend'+branch+'_vs_coarse_'+what][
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
        forecasts = [[predict(params,line,shift) for line in lines] for shift in TYPES]
        require(signature==digest((key,lines,forecasts)))
        for tag,outputs in zip(TYPES,forecasts,strict=True):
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
                    bucket = 'known' if row[0]!=63 else 'new' if row[1]!=63 else 'unseen'
                    names = ['all',f'q{q}',bucket]
                    if not side:
                        names.append('routine')
                    elif q==0:
                        names.append('preparation')
                    if last is not None and last!=q:
                        names.extend(('switch',f'to_q{q}',bucket+'_switch'))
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
    reference = json.loads((HERE/'results441b.json').read_bytes())['groups']
    groups = doc['groups']
    for name,prev in reference.items():
        g = groups[name]
        require(prev['n']==g['n'])
        for arm in ('fixed','kinf'):
            require(prev['brier'][arm]==g['brier'][arm])
        for arm in ('424','fixed_max','fixed_95','kinf_max','kinf_95'):
            require(prev['answers'][arm]==g['answers'][arm])
    for name,g in groups.items():
        require(all(0<=s<=2 for s in g['brier'].values()))
        for arm,c in g['answers'].items():
            require(0<=c['correct']<=g['n']-c['excluded']<=g['n'])
            if arm.endswith('_95'):
                ref = g['answers'][arm[:-2]+'max']
                require(all(c[k]<=ref[k] for k in c))
    for tag in TYPES:
        def row(name):
            return groups[tag+'/'+name]
        for overall,suffix in (('all',''),('switch','_switch')):
            require(row(overall)['n']==sum(groups.get(tag+'/'+k+suffix,{}).get('n',0)
                                          for k in ('known','new','unseen')))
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
            n = sum(by['extend_brier'].values())
            require(0<n<=216 and all(sum(v.values())==n for v in by.values()))


if __name__=='__main__':
    require(sys.argv[1:] in (['--collect'],['--verify']))
    collect = sys.argv[1]=='--collect'
    target = HERE/'results441c.json'
    path = HERE/'seal441c.json'
    if collect:
        require(not path.exists() and not target.exists())
    params = fit()
    pins,meta = freeze(params)
    if collect:
        seal = commit(pins,meta,'seal441c.json')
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
