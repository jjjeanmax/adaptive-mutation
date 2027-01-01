"""Pre-transfer state, cross-check with a direct detector and actual paired release."""
from collections import Counter, defaultdict
from contextlib import closing
from itertools import product
from pathlib import Path
from random import Random
from hashlib import sha256
import sqlite3
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture461 import (items,fit,NAMES,examples,require,commit,load,seal_digest,
                        LocalTable,fixture,one,received,strict,check_run)
from capture458 import c
from phase_transfer461c import Memory, Prefixes
from phase_release461 import decide

MODES = ('stable','loss','after','backup')
ARMS = ('open','phase','short','prep','binary','preserve')
GROUPS = {'task':54,'regular':324,'r1':64,'r2':64,'r3':64,'audit':64,
          'twin0':64,'twin5':64,'split0':64,'split5':64}


def archive(train,truth):
    for file,pin in c.a.PINS.items():
        name = Path(file).stem
        if train and name=='r06':
            continue
        data = c.safe(c.a.BASE/file).read_bytes()
        require(sha256(data).hexdigest()==pin)
        for rec in json.loads(zlib.decompress(data)):
            if (rec['split']=='train')!=train:
                continue
            for actor in c.ref.ACTORS:
                key = name,rec['split'],rec['id'],actor
                yield key, [(c.a.operation(x),x[4],x[6] if truth else None) for x in rec['rows'] if x[5]==actor]


def extra(smoke,truth):
    rng = Random(458093)
    def pair(code,q):
        return tuple((op,200) for op in code), q if truth else None
    for repeat in (1,2,3):
        for i in range(2 if smoke else 64):
            base = rng.choice(('GOC','GOCGOC','GDGOC'))
            yield ('routine',str(repeat),str(i),'report'), pair(base+'HJ'*repeat,0)
    for i in range(2 if smoke else 64):
        yield ('audit',i),pair('GOCCC'+'HJ'*(1+i%4),0)
        for q in (0,5):
            yield ('twin'+str(q),i),pair('GOCCCHJHJHJ',q)
            yield ('split'+str(q),i),pair(('GOC' if q==0 else 'GOCCC')+'HJHJHJ',q)


def prepare():
    rows,base = [],[]
    for _,line in archive(True,True):
        m = Memory()
        for op,code,q in line:
            rows.append((m.context(op),op,q))
            base.append((m.recent,op,q))
            m.finish(op,code)
    require(len(rows)==37936)
    require(Counter(q for h,o,q in rows if o=='R')=={0:1367,5:307})
    require(sum(o=='R' and h==(('C',200),)*3 and q==5 for h,o,q in rows)==307)
    previous = LocalTable(fit().issue,{h for h,op,q in examples()})
    return previous,Prefixes(base),Prefixes(rows)


def forecasts(model,smoke):
    _,short,prep = model
    pins,records = [],[]
    jobs = []
    if not smoke:
        for key,line in archive(False,False):
            saved = []
            for lost in (False,True):
                m,pred = Memory(),[]
                for i,(op,code,_) in enumerate(line):
                    pred.append((short.issue(m.recent,op)[0],prep.issue(m.context(op),op)[0]))
                    if not lost or i%5!=4:
                        m.finish(op,code)
                saved.append(pred)
            pins.append(seal_digest((key,line,saved)))
            records.append((key,zlib.compress(json.dumps(saved).encode(),1)))
            for i,(op,code,_) in enumerate(line):
                if op=='R':
                    require(code==200)
                    jobs.append((key,tuple(x[:2] for x in line[:i])))
                    break
    jobs.extend((k,h) for k,(h,_) in extra(smoke,False))
    legacy = dict(items(False,smoke))
    for k,h in jobs:
        if k in legacy:
            require(legacy.pop(k)==(h[-6:],200))
    require(not legacy)
    return pins,records,jobs


class Filter:
    def __init__(self,models):
        self.previous,self.short,self.prep = models
        self.index = NAMES.index('anchored')

    def issue(self,m,first,snapshot,name):
        if name=='phase':
            mask = self.previous.issue(m.recent,'R')[self.index]
        elif name=='short':
            mask = self.short.issue(m.recent,'R')[0]
        elif name=='prep':
            mask = self.prep.issue(m.prep,'R')[0]
        else:
            yes = self.prep.issue(m.prep,'R')[1]
            action,_ = decide(first,snapshot,yes,63,'binary')
            return (0 if name=='preserve' and action==first else action),None
        return decide(first,snapshot,False,mask,'phase')


def capture(smoke):
    rng = Random(461031)
    models = prepare()
    gate = Filter(models)
    pins,records,jobs = forecasts(models,smoke)
    rng.shuffle(jobs)
    held,clocks = [],[]
    with closing(sqlite3.connect(':memory:')) as source,closing(sqlite3.connect(':memory:')) as sink:
        fixture(source,sink)
        for key,h in jobs:
            lose = rng.randrange(max(0,len(h)-6),len(h)) if h else None
            plan = list(product(MODES,(1,2),(1,2),(False,True)))
            rng.shuffle(plan)
            vals = rng.sample(range(100,999999),2)
            states = {}
            for lost in (False,True):
                m = states[lost] = Memory()
                for j,(op,code) in enumerate(h):
                    if lost and j==lose:
                        continue
                    m.finish(op,code)
            data,ns = [],[]
            for scene,first,old,whole in plan:
                m = states[scene=='loss']
                want = 3 if whole else 3-old
                order = list(ARMS)
                rng.shuffle(order)
                results,tm = {},{}
                by_action = {}
                for rule in order:
                    row,time = one(source,sink,gate,m,rule,scene,first,old,want,vals)
                    check_run(row,first,old,want,scene,vals)
                    require(row[2:]==by_action.setdefault(row[0],row[2:]))
                    results[rule] = row
                    tm[rule] = time
                require(results['open'][0]==0)
                data.append((scene,first,old,want,m.recent,m.prep,order,results))
                ns.append(tm)
            pins.append(seal_digest((key,h,lose,vals,data)))
            held.append((key,zlib.compress(json.dumps((h,lose,vals,data)).encode(),1)))
            clocks.append(ns)
    return pins,records,held,clocks


def score(pins,records,held,clocks,smoke):
    table,totals=defaultdict(Counter),defaultdict(Counter)
    truth,twins={},{}
    if not smoke:
        for (k,blob),(key,line),pin in zip(records,archive(False,True),pins[:len(records)],strict=True):
            saved = json.loads(zlib.decompress(blob))
            require(key==k and seal_digest((key,[(o,s,None) for o,s,q in line],saved))==pin)
            for cond,rows in zip(('full','loss'),saved,strict=True):
                prev = None
                for (o,s,q),masks in zip(line,rows,strict=True):
                    for name,v in zip(('short','prep'),masks,strict=True):
                        for src in (key[0],'all'):
                            r = table[f'{src}/{cond}/{name}/q{q}']
                            hit,bad = int(v==1<<q),int(not v & (1<<q))
                            r.update(n=1,h=hit,e=bad,w=int(q!=prev),
                                     first=hit*(q!=prev),excluded=bad*(q!=prev))
                    prev = q
                    if o=='R':
                        truth.setdefault(k,q)
    for k,(h,q) in extra(smoke,True):
        truth[k] = q
    def tally(counter,**kw):
        counter.update({k:int(v) for k,v in kw.items()})
    for (k,blob),pin,times in zip(held,pins[len(records):],clocks,strict=True):
        h,lose,vals,data = json.loads(zlib.decompress(blob))
        require(seal_digest((k,h,lose,vals,data))==pin)
        true = truth.pop(k)
        require(true in (0,5))
        group = ('r'+k[1] if k[0]=='routine' else k[0] if k[0] in GROUPS
                 else 'regular' if true==0 else 'task')
        snap = {}
        for (scene,first,old,want,recent,prep,order,rows),tm in zip(data,times,strict=True):
            require(rows['binary'][0]==rows['prep'][0])
            control = tm['open']
            for name in order:
                row,time = rows[name],tm[name]
                check_run(row,first,old,want,scene,vals)
                initial = received(row,0)
                final = received(row,1)
                eligible = received(rows['open'],0)[1]
                changed = row[0]!=rows['phase'][0]
                must = strict(time,control)
                u = totals[f'{scene}/{group}/{name}']
                tally(u,n=1,available=eligible,held=eligible and not initial[1],
                      late=time[4]>=250000000,miss1=not initial[0],miss2=not initial[3],
                      missed=not initial[2],end_held=eligible and not final[1],
                      end_missed=not final[2],diff=changed,
                      saved=initial[2] and not received(rows['phase'],0)[2],
                      damaged=not initial[2] and received(rows['phase'],0)[2],
                      timely_held=eligible and not initial[1] and must and control[4]<250000000)
                if row[1] is not None:
                    hit = row[1]==1<<true
                    tally(u,h=hit,e=not row[1] & (1<<true),timely=hit and must)
                if scene=='stable' and name=='prep':
                    snap[first,old,want] = recent,prep,row[1]
        if group[:4]=='twin' or group[:5]=='split':
            twins[k]=snap
    require(not truth)
    pairs = {}
    for name in ('twin','split'):
        matches = Counter()
        for i in range(2 if smoke else 64):
            for x,a in twins[name+'0',i].items():
                b = twins[name+'5',i][x]
                require(a[0]==b[0])
                tally(matches,n=1,same=a[1]==b[1],h=a[2]==1 and b[2]==32,
                      e=not a[2]&1 or not b[2]&32)
        pairs[name] = matches
    return dict(archive=table,local=totals,pairs=pairs)


def audit(doc,smoke):
    if not smoke:
        for cond,name in product(('full','loss'),('short','prep')):
            z = []
            for q in range(6):
                key = f'{cond}/{name}/q{q}'
                row = doc['archive']['all/'+key]
                require(all(sum(doc['archive'][f'{src}/{key}'].get(f,0)
                                for src in ('r04','r05','r06'))==n for f,n in row.items()))
                require(row['first']+row['excluded']<=row['w']<=row['n'])
                require(row['h']+row['e']<=row['n'])
                z.append(row['n'])
            require(sum(z)==231656)
    for key,v in doc['local'].items():
        mode,group,name = key.split('/')
        n = v['n']
        require(n==(2 if smoke else GROUPS[group])*8 and v['available']==n//2)
        require(0<=v['timely_held']<=v['held']<=n//2 and 0<=v['late']<=n)
        require(v['end_held']==(0 if mode=='backup' else v['held']))
        require(max(v['miss1'],v['miss2'])<=v['missed']<=v['miss1']+v['miss2'])
        require(v['end_missed']==(v['miss1'] if mode=='backup' else v['missed']))
        if name in ('phase','short','prep'):
            require(0<=v['timely']<=v['h']<=n-v['e'])
        if name=='preserve':
            require(v['miss1']==0)
        if name=='binary':
            ref = doc['local'][mode+'/'+group+'/prep']
            require(all(v[t]==ref[t] for t in v if t not in ('late','timely_held')))
        ref = doc['local'][mode+'/'+group+'/phase']
        require(v['saved']+v['damaged']<=v['diff'])
        require(v['saved']-v['damaged']==ref['missed']-v['missed'])
    require(len(doc['local'])==(len(GROUPS)-(2 if smoke else 0))*len(ARMS)*len(MODES))
    twins = doc['pairs']['twin']
    require(twins['n']==twins['same'] and not twins['h'])


def main():
    require(sys.argv[1:] in (['--collect'],['--smoke'],['--audit'],['--verify']))
    mode = sys.argv[1]
    create = mode=='--collect'
    smoke = mode=='--smoke'
    result = HERE/'results461c.json'
    if mode=='--audit':
        audit(load(result.name),False)
        return
    if create:
        require(not result.exists() and not (HERE/'seal461c.json').exists())
    pins,records,held,clocks = capture(smoke)
    if smoke:
        audit(score(pins,records,held,clocks,True),True)
        print('Additional controls checked')
        return
    meta = dict(lines=len(records),jobs=len(held),clock=seal_digest(clocks))
    seal = commit(pins,meta,'seal461c.json') if create else load('seal461c.json')
    require(seal['observations']==seal_digest(pins) and seal['blocks']==len(pins))
    require(seal['lines']==len(records)==648 and seal['jobs']==len(held)==890)
    require(not create or seal['clock']==meta['clock'])
    doc = dict(seal=seal,**score(pins,records,held,clocks,False))
    audit(doc,False)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    old = load(result.name)
    audit(old,False)
    for key in ('archive','pairs','seal'):
        require(doc[key]==old[key])
    for key,v in doc['local'].items():
        require(all(old['local'][key][k]==n for k,n in v.items()
                    if k not in ('timely','late','timely_held')))
    print(old['pairs'])


if __name__=='__main__':
    main()
