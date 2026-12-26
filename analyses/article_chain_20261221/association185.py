"""First-alert associations in pseudonymous GUIDE v2. Export aggregates only."""
from collections import Counter, defaultdict
from hashlib import file_digest,sha256
import csv
import json
from pathlib import Path
import sys

import holdout171 as h
from holdout171 import HERE,base,old,check,TP,BP,FP
from guide import stamp_of

SIDES=('control','test')
CUTOFFS=(('previous',0),('day',base.DAY))
LOCK=HERE/'guided185.json'
SCORE=HERE/'association185.json'
VIEWS=('address','association')
SOURCE='5fdb6ce1c313378ffc83da22dc379aedd47e92a194fd9402b1d64d1b1264612a'
FIELDS=old.FIELDS | {'Ip':'IpAddress'}


def pin(path):
    with path.open('rb') as f:
        check(file_digest(f,'sha256').hexdigest()==base.SHA,'different CSV')


def observation_rows(path):
    """Neither select nor branch on analyst labels or actions."""
    pin(path)
    first,rows,elsewhere,skip={},{},{},set()
    tokens,times={},{}
    with path.open(encoding='utf-8-sig',newline='') as f:
        reader=csv.reader(f,strict=True)
        header=next(reader)
        indexes={kind:header.index(name) for kind,name in FIELDS.items()}
        columns=[header.index(k) for k in ('OrgId','IncidentId','AlertId','Timestamp','Category',
                   'DetectorId','AlertTitle','MitreTechniques','EntityType','EvidenceRole')]
        for count,row in enumerate(reader,1):
            check(len(row)==len(header),'row width')
            org,case,alert,at,*signature=(row[i] for i in columns)
            org=int(org)
            kind=signature[4]
            if base.sample(org)=='fit':
                for typ,j in indexes.items():
                    if typ==kind or not row[j]:
                        continue
                    v=(typ,row[j])
                    if v not in skip and elsewhere.setdefault(v,org)!=org:
                        skip.add(v)
                continue
            key=(org,int(case))
            if at not in times:
                if len(times)>250000:
                    times.clear()
                times[at]=stamp_of(at)
            t=times[at]
            if key not in first or t<first[key]:
                first[key],rows[key]=t,set()
            if t==first[key]:
                sig=tuple(signature)
                obj=(kind,row[indexes[kind]]) if kind in indexes and row[indexes[kind]].strip() else None
                rows[key].add((int(alert),tokens.setdefault(sig,sig),obj))
    check(count==4147992,'truncated archive')
    pin(path)
    return first,rows,skip


def describe(rows,skip):
    objects,ips=defaultdict(set),defaultdict(set)
    signals=set()
    for alert,sig,obj in rows:
        signals.add(sig)
        if obj is not None and obj not in skip:
            (ips if obj[0]=='Ip' else objects)[alert].add(obj)
    links=frozenset((v,ip) for alert,group in objects.items()
                    for v in group for ip in ips.get(alert,()))
    return (tuple(sorted(signals)),frozenset().union(*objects.values()),
            frozenset().union(*ips.values()),links)


class FirstTwo:
    """At most one prior case per query is excluded. Its alternate must survive."""
    def __init__(self):
        self.items=defaultdict(list)

    def add(self,v,t,key):
        row=self.items[v]
        if len(row)<2:
            check(not row or row[-1][0]<=t,'out of order')
            if not row or row[-1][1]!=key:
                row.append((t,key))

    def seen(self,v,cut,other):
        return any(t<cut and key!=other for t,key in self.items.get(v,()))


def vote(links,history,cut,other):
    if not links:
        return (0,0,0)
    status=[]
    for obj,ip in links:
        known,address,pair=(history.seen(k,cut,other) for k in (obj,ip,(obj,ip)))
        check(not pair or (known and address),'disconnected history')
        status.append((known,address,pair))
    support=int(all(x[0] for x in status))
    def decide(k):
        count=sum(x[k] for x in status)
        if not support:
            return 0
        return -1 if count==len(status) else 1 if not count else 0
    return support,decide(1),decide(2)


def predict(first,desc,pairs):
    other={x:y for a,b in pairs for x,y in ((a,b),(b,a))}
    check(len(other)==2*len(pairs),'reused pair')
    orgs=defaultdict(list)
    for k in first:
        orgs[k[0]].append((first[k],k))
    forecasts={}
    for records in orgs.values():
        history=FirstTwo()
        for t,k in sorted(records):
            links=desc[k][3]
            if k in other:
                forecasts[k]=tuple(vote(links,history,t-lag,other[k]) for _,lag in CUTOFFS)
            for obj,ip in links:
                for v in (obj,ip,(obj,ip)):
                    history.add(v,t,k)
    check(forecasts.keys()==other.keys(),'incomplete forecasts')
    return forecasts


def freeze(path):
    first,rows,skip=observation_rows(path)
    desc={k:describe(v,skip) for k,v in rows.items()}
    del rows
    saved=h.OUTPUT.read_bytes().replace(b'\r\n',b'\n')
    check(sha256(saved).hexdigest()==SOURCE,'171 changed')
    expected=json.loads(saved)['lock']['groups']
    groups={}
    locks={}
    for side in SIDES:
        cells=defaultdict(list)
        for k,t in first.items():
            sig,objects=desc[k][:2]
            if base.sample(k[0])==side and objects:
                cells[k[0],sig,objects].append((t,k))
        pairs,ties,unpaired=h.disjoint(cells)
        prior=expected[side]
        check((len(pairs),ties,unpaired)==(prior['pairs'],prior['ties'],prior['unpaired']),
              'original counts changed')
        groups[side]=pairs
    forecasts=predict(first,desc,groups['control']+groups['test'])
    for side,pairs in groups.items():
        lock=sha256()
        for a,b in pairs:
            check(first[a]<first[b] and desc[a][:2]==desc[b][:2],'invalid matched signal')
            for k in (a,b):
                sig,obj,addr,links=desc[k]
                row=(k,first[k],sig,sorted(obj),sorted(addr),sorted(links),forecasts[k])
                lock.update((json.dumps(row,separators=(',',':'))+'\n').encode())
        locks[side]=dict(pairs=len(pairs),commitment=lock.hexdigest())
    sources=(Path(__file__),HERE/'GUIDE_PLAN185.md',HERE/'holdout171.py',
             Path(old.__file__),Path(base.__file__))
    pins={p.name:sha256(p.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for p in sources}
    return dict(pins=pins,data=base.SHA,groups=locks),groups,desc,forecasts


def grades(path):
    pin(path)
    labels={}
    with path.open(encoding='utf-8-sig',newline='') as f:
        reader=csv.reader(f,strict=True)
        header=next(reader)
        oi,ci,gi=(header.index(k) for k in ('OrgId','IncidentId','IncidentGrade'))
        for row in reader:
            k=(int(row[oi]),int(row[ci]))
            grade=row[gi]
            check(grade in (TP,BP,FP) and labels.setdefault(k,grade)==grade,'label mismatch')
    check(len(labels)==303220,'missing labels')
    pin(path)
    return labels


def comparison(pairs,desc,forecasts,labels,idx,expected):
    mixed=[(a,b) if labels[a]==TP else (b,a) for a,b in pairs if {labels[a],labels[b]}=={TP,BP}]
    digest=sha256(json.dumps(mixed,separators=(',',':')).encode()).hexdigest()
    check(digest==expected,'mixed pairs differ')
    links=Counter()
    for a,b in mixed:
        xa,xb=desc[a],desc[b]
        links.update(n=1,same_ips=int(xa[2]==xb[2]),same_links=int(xa[3]==xb[3]),
                     neither=int(not xa[3] and not xb[3]),both=int(bool(xa[3] and xb[3])),
                     support_both=int(all(forecasts[x][idx][0] for x in (a,b))),
                     same_votes=int(forecasts[a][idx]==forecasts[b][idx]))
    summaries={}
    orgs=defaultdict(Counter)
    for j,name in enumerate(VIEWS,1):
        def answer(k):
            return forecasts[k][idx][j]
        tally={kind:Counter() for kind in (TP,BP,FP)}
        for p in pairs:
            for k in p:
                tally[labels[k]].update(n=1,threat=int(answer(k)==1),
                                        benign=int(answer(k)==-1),unknown=int(not answer(k)))
        outcomes=Counter()
        for a,b in mixed:
            x,y=answer(a),answer(b)
            ok,bad=int(x==1 and y==-1),int(x==-1 and y==1)
            outcomes.update(n=1,correct=ok,reversed=bad,unknown=int(not x or not y),
                            same=int(x==y!=0),tp_correct=int(x==1),tp_wrong=int(x==-1),
                            bp_correct=int(y==-1),bp_wrong=int(y==1))
            orgs[a[0]][name]+=ok-bad
        check(sum(outcomes[k] for k in ('correct','reversed','unknown','same'))==len(mixed),
              'lost mixed pair')
        summaries[name]=dict(cases=tally,mixed=outcomes)
    org=Counter()
    for v in orgs.values():
        d=v['association']-v['address']
        org['better' if d>0 else 'worse' if d<0 else 'equal']+=1
    control,candidate=(summaries[x] for x in VIEWS)
    def net(d):
        return d['mixed']['correct']-d['mixed']['reversed']
    def improve(stat,good,bad):
        return stat[1][good]>stat[0][good] and stat[1][bad]<=stat[0][bad]
    x,y=control['cases'],candidate['cases']
    passed=(net(candidate)>max(0,net(control))
            and improve((control['mixed'],candidate['mixed']),'tp_correct','bp_wrong')
            and y[TP]['threat']>x[TP]['threat'] and y[BP]['threat']<=x[BP]['threat'])
    return dict(mixed_sha256=digest,links=links,summaries=summaries,organizations=org,passed=passed)


def save(path,data,write):
    body=json.dumps(data,indent=2,sort_keys=True)+'\n'
    if write:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            f.write(body)
    check(path.read_text(encoding='utf-8')==body,'calculation drift')
    print(path.name,sha256(body.encode()).hexdigest(),flush=True)


def main(path,args):
    check(args in ([],['--freeze'],['--score']),'bad arguments')
    lock,pairs,desc,forecasts=freeze(path)
    save(LOCK,lock,args==['--freeze'])
    if args==['--freeze']:
        return
    labels=grades(path)
    fixed=json.loads((HERE/'prefix171.json').read_bytes())['groups']
    results={side:{tag:comparison(group,desc,forecasts,labels,j,fixed[side]['mixed'])
                   for j,(tag,_) in enumerate(CUTOFFS)} for side,group in pairs.items()}
    save(SCORE,dict(groups=results,passed=all(g['passed'] for group in results.values()
                       for g in group.values()),task_validation=None,phase_validation=None,
                    time_of_receipt=None),args==['--score'])


if __name__=='__main__':
    main(Path(sys.argv[1]),sys.argv[2:])
