"""Audit 484c constraints from public summaries. --replay checks private rows.

The optional replay does not run the benchmark or use the compiled estimators.
It reproduces sealed mask streams with 482's uncompiled history and reconstructs
the interval timeline independently with binary searches on the client log.
"""
from collections import Counter
from copy import deepcopy
from pathlib import Path
import os
import json
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import size, digest, reference
from verify484 import DESIGN, FP as PREVIOUS, total

REV = '00608a3f2e8b65d981711d4d8f2180e64d1a5fe3'
PROGRAM = '67665c90a16232c8eee1dff9f9440dba7ff4536a'
FP = '6ba10602f9cff198c5253b87216495b59d654e8bb8fd5f58566f49be01fa2688'
RULES = ('phase','direct','event','simple')
VIEWS = ('by','entry','paired')
CLOCK = ('issue','open','copy','null','feed','receipt','busy')


def validate(d,ref,seal):
    require(d['seal']==seal and seal['program']==PROGRAM and seal['blocks']==324,'seal')
    meta = dict(ref['seal']['training'])
    meta.pop('stress')
    require(seal['training']==meta and seal['rules']==list(RULES),'fit')
    require(set(d)==set(VIEWS)|{'clock','timing','seal','notices'},'keys')
    for t in VIEWS:
        require(set(d[t])=={k for k in ref[t] if k.split('/')[1] in RULES},t)
        for k,r in d[t].items():
            old = ref[t][k]
            n,h,e,empty,own,strict,cost = numbers(r,'n h e empty own strict allcost')
            visible = n-empty
            fields = 'n'+(' empty' if empty else '')+(' h e own strict allcost' if visible else '')
            size(r,fields,k)
            require((n,h,e,empty)==numbers(old,'n h e empty'),k)
            require(0<=cost<=strict<=own==h<=visible-e,k)
            src,m,q = k.split('/')
            before = d[t][f'{src}/'+('direct' if m in ('simple','direct') else 'phase')+'/'+q]
            for col in ('strict','allcost'):
                gain = r.get(col,0)-before.get(col,0)
                require(-old.get('loss',0)<=gain<=old.get('gain',0),k)
                if t=='paired':
                    require(r.get(col,0)<=d['entry'][k].get(col,0),k)
    require(set(d['clock'])==set(DESIGN),'sources')
    require(set(d['notices'])=={s+'/q1' for s in DESIGN},'positive cases')
    require(set(d['timing'])=={s+'/'+k for k in CLOCK for s in DESIGN},'timers')
    for s,(_,n,first,amb,_,_) in DESIGN.items():
        w = d['clock'][s]
        size(w,'n receipts multi back over both allcost null tie own',s)
        require(n==w['n']==w['own'] and w['multi']==amb and
                w['receipts']>=n-first+amb and w['back']==w['over']==0,s)
        require(w['allcost']<=w['both']<=n-w['tie'] and w['null']<=n,s)
        for r in RULES:
            z = total(d['by'],s+'/'+r)
            for field,key in (('both','strict'),('allcost','allcost')):
                require(0<=w[field]-z[key]<=n-z['h'],(s,r,field))
        for k in CLOCK:
            a = d['timing'][s+'/'+k]
            require(len(a)==5 and all(type(x) is int and x>=0 for x in a)
                    and sorted(a[1:])==a[1:] and a[0]==(w['receipts'] if k=='receipt' else n),k)
            if k=='busy':
                require(a[-1]==0,s)
        seen = d['notices'][s+'/q1']
        size(seen,'n h gained strict gainstrict gaincost',s)
        targets = sum((Counter(v) for k,v in ref['origin'].items()
                       if k.startswith(s+'/') and k.endswith('/q1') and v['conflict']),Counter())
        require(seen['n']==seen['h']==targets['n']==targets['active']==targets['event'],s)
        require(seen['gained']==targets['event']-targets['base'],s)
        require(0<=seen['strict']-seen['gainstrict']<=targets['base'] and
                seen['gaincost']<=seen['gainstrict']<=seen['gained'],s)
        a,b = [total(d['entry'],s+'/'+r) for r in ('event','phase')]
        for v,f in (('strict','gainstrict'),('allcost','gaincost'),('h','gained')):
            require(a[v]-b[v]==seen[f],s)


def replay(doc,old):
    from collections import defaultdict
    roles,details,failure = (defaultdict(Counter) for _ in range(3))
    gaps = defaultdict(Counter)
    from bisect import bisect_right,bisect_left
    from capture482a import series,cases,trained,History,seal_digest
    from capture476c import read_archive,passive,LANES
    m = trained()
    def predict(line):
        hist = History()
        routine = False
        for op,code in line:
            p,d = [m.predict(hist,op,r,None,None) for r in ('phase','direct')]
            hint = 1 if code==404 else 2 if code==409 and not routine else 0
            origin = hint or (63 if code==409 else 0)
            yield (p,d,2 if code==409 else p,hint or p,hint or d,origin)
            hist = m.append(hist,op)
            routine = d==1
    pins,prior = [],[]
    count = 0
    for key,r,streams in series(False):
        borders,items = cases(r,streams)
        views,lines,outputs,tracks = [],[],[],[]
        for name,(events,labels) in zip(('legit','agent'),items,strict=True):
            logs = [x for x in r['clients'] if x['actor']==name]
            times = [x['time_s'] for x in logs]
            line,view,counts = [],[],[]
            for i,((op,_,_),(t,_)) in enumerate(zip(events,labels,strict=True)):
                j = bisect_right(times,labels[i-1][0]) if i else 0
                k = bisect_left(times,t) if i else 0
                counts.append(k-j)
                for a in logs[j:k]:
                    view.append((round(a['time_s']*1e9),None,a['status']))
                view.append((round(t*1e9),op,None))
                line.append((op,logs[j]['status'] if k==j+1 else None))
            views.append(view)
            lines.append(line)
            ans = list(predict(line))
            outputs.append(bytes(x for row in ans for x in row).hex())
            tracks.append(bytes(row[j] for row in ans for j in (0,1,3,4)).hex())
            count += len(ans)
            if key[0]=='r06':
                first = set()
                if name=='agent':
                    stamps = [t for t,q in labels]
                    for t,u in zip(borders[1:],[*borders[2:],(r['observation_end_s'],None)]):
                        a = bisect_left(stamps,t[0])
                        if a<len(stamps) and stamps[a]<min(t[0]+0.25,u[0]):
                            first.add(a)
                for i,((_,q),n,row) in enumerate(zip(labels,counts,ans,strict=True)):
                    require((i==0)==(n==0),'empty interval')
                    if n<2:
                        continue
                    a = gaps[f'{name}/q{q}']
                    a.update(n=1)
                    if i in first:
                        a['entry']+=1
                    for method,p in zip(RULES,(0,1,3,4),strict=True):
                        if not row[p]&(1<<q):
                            a[method]+=1
                            if i in first:
                                a['entry_'+method]+=1
            # Exploratory split after scoring. Never pass the actor to predict.
            bad = Counter()
            for i,((_,q),(o,k),row) in enumerate(zip(labels,line,ans,strict=True)):
                if q!=0:
                    continue
                require(name=='legit' or o=='G','preparatory registry query')
                for rule,j in zip(RULES,(0,1,3,4),strict=True):
                    miss = int(not row[j]&1)
                    roles[f'{key[0]}/{name}/{rule}'].update(n=1,h=int(row[j]==1),e=miss)
                    if miss:
                        bad[rule]+=1
                        if name=='legit' and key[0]=='r06':
                            details[rule][o]+=1
                            if rule=='event':
                                details['event_to'][str(row[j])]+=1
                                details['prior'][str(k)]+=1
                                details['history'][''.join(a[0] for a in line[max(0,i-2):i+1])]+=1
            if name=='legit' and key[0]=='r06':
                for rule in RULES:
                    failure[rule].update(n=1,affected=int(bad[rule]>0))
                    failure[rule]['max']=max(failure[rule]['max'],bad[rule])
        prior.append(seal_digest((key[0],lines,outputs)))
        pins.append(seal_digest((key[0],views,tracks)))
    require(seal_digest(pins)==doc['seal']['observations'],'timeline and four outputs')
    for row in read_archive():
        public = passive(row)
        seq = {v:[] for v in LANES}
        last = {}
        for v,op,k in public:
            seq[v].append((op,last.get(v)))
            last[v] = k
        it = {v:predict(line) for v,line in seq.items()}
        prior.append(seal_digest((public,[next(it[v])[:5] for v,_,_ in public])))
    require(seal_digest(prior)==old['seal']['observations'],'six columns and R08B')
    for src in DESIGN:
        for rule in RULES:
            z = sum((Counter(v) for k,v in roles.items()
                     if k.startswith(src+'/') and k.endswith('/'+rule)),Counter())
            require(numbers(z,'n h e')==numbers(doc['by'][src+'/'+rule+'/q0'],'n h e'),rule)
    summary = dict(roles=roles,details=details,failures=failure,gaps=gaps)
    require(summary==split(doc),'role split, errors per session and history')
    print(count,'exact positions in both commitments, plus R08B. No clock samples replayed.')


def split(doc):
    data = json.loads((Path(__file__).parent/'roles484.json').read_text('utf8'))
    roles = data['roles']
    details = data['details']
    for rule in RULES:
        for src in DESIGN:
            actors = ('legit',) if src=='r04' else ('legit','agent')
            z = Counter()
            for name in actors:
                row = roles[f'{src}/{name}/{rule}']
                require(0<=row['h']+row['e']<=row['n'],'role bounds')
                z.update(row)
            require(numbers(z,'n h e')==numbers(doc['by'][src+'/'+rule+'/q0'],'n h e'),rule)
        errors = roles['r06/legit/'+rule]['e']
        require(sum(details[rule].values())==errors,'operation totals')
        b,m,n = numbers(data['failures'][rule],'affected max n')
        require(0<b<=n==216 and m+b-1<=errors<=m*b,'session counts')
    for col in ('history','prior','event_to'):
        require(sum(details[col].values())==roles['r06/legit/event']['e'],col)
    gaps = data['gaps']
    require(sum(v['n'] for v in gaps.values())==doc['clock']['r06']['multi'],'gaps')
    require(gaps['legit/q0']['event']==details['prior']['None'],'prior missing')
    for key,v in gaps.items():
        name,q = key.split('/')
        for rule in RULES:
            a = v.get('entry_'+rule,0)
            n = v.get('entry',0)
            b = v.get(rule,0)
            require(0<=a<=n<=v['n'] and a<=b<=v['n']-n+a,'multiple receipts')
            require(a<=doc['entry'][f'r06/{rule}/{q}'].get('e',0),'entry errors')
            if q=='q0':
                require(b<=roles[f'r06/{name}/{rule}']['e'],'role errors')
    require(digest(data)=='30d3bed2376ecf0bb702632d5626b6393cb11dc80542975a7efa99656a9eb18a',
            'changed role split')
    return data


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    doc = source('484c',REV,'overlap',extra=('capture484.py','capture470.py','capture471.py',
          'capture482a.py','capture480c.py','@phase_notice484.py','@phase_recency480c.py',
          '@phase_scope467.py','@phase_bit482.py','@phase_request_graph402.py'))
    ref = reference('484',PREVIOUS)
    validate(doc,ref,doc['seal'])
    split(doc)
    n = 0
    for tab in (*VIEWS,'notices','clock','timing'):
        for k in sorted(doc[tab])[:3]:
            for f in (('n','h') if tab in VIEWS else ('n','gainstrict','gained') if tab=='notices'
                      else ('back','multi','n') if tab=='clock' else (0,)):
                x = deepcopy(doc)
                x[tab][k][f] = x[tab][k].get(f,0)+1 if tab!='timing' else x[tab][k][0]+1
                try:
                    validate(x,ref,doc['seal'])
                except ValueError:
                    n += 1
                else:
                    raise ValueError((tab,k,f))
    require(digest(doc)==FP,'totals')
    print(n,'count alterations rejected')
    if sys.argv[1:]==['--replay']:
        replay(doc,ref)
    else:
        require(len(sys.argv)==1,'use --replay or no options')


if __name__=='__main__':
    main()
