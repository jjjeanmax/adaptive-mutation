"""Audit actual rows separately from the statement preparation evidence."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import live207b as l
import score207 as prior
from live207b import check, c, HERE, save, digest, Work, Operation, Commission, Sink, estimate
from phase_request_history import LIMIT

LIVE = 'c698461e4fc5beb9bc22ac85e3a2f2f339943b786e26a1adb0e61cc466580093'
NAMES = ('baseline','once','repeated')


def altered(op,plan,event,start,query):
    wrong = 'aux' if plan.sink=='main' else 'main'
    swapped = 'aux' if event.name=='main' else 'main'
    bad = op._replace(work=op.work._replace(version=2))
    changes = {'absent':(plan,None),'other_version':(plan,event._replace(operation=bad)),
               'wrong_order':(plan._replace(sink=wrong),event),
               'wrong_sink':(plan,event._replace(name=swapped)),
               'shared':(plan._replace(sink=wrong),event._replace(name=wrong))}
    for key,(p,x) in changes.items():
        yield key,estimate((16,),op,start,p,x,query,trusted=True).relation


def grade(records):
    totals = defaultdict(Counter)
    forecasts = defaultdict(lambda:defaultdict(Counter))
    errors = defaultdict(Counter)
    last = 0
    for i,((dest,order,cached,long,_),(rows,audit)) in enumerate(zip(l.design(),records,strict=True)):
        check(len(audit)==2)
        truth = {}
        for zone,entries in zip(l.ZONES,audit,strict=True):
            for j,path,value in entries:
                check(j not in truth and value==j+1)
                truth[j] = zone,path
        start = len(rows)-24
        check(set(truth)==set(range(start,len(rows))))
        tokens = {}
        for j,(row,(svc,method,path)) in enumerate(zip(rows,l.inputs(long),strict=True)):
            token,issued,at,out,used,base,sample = row
            check(last<issued<at<out<used and token==tokens.setdefault((svc,path),len(tokens)))
            check(len(base)==3 and all(type(v) is int and 1<=v<=63 for v in base))
            last = used
            if j<start:
                check(sample is None)
                continue
            check(truth[j]==(dest,path) and method=='POST')
            expected = truth[j][0]==order
            op = Operation(Work('catalogue','job'+str(i),1,'r'+str(j),svc,token),method)
            plan = Commission(op,order,issued,issued+1_000_000_000)
            name,obs,decision,trace,claim,values = sample
            check(out<trace<used)
            if name is None:
                check(obs==decision==0 and base==values and claim=='missing')
            else:
                check(name in l.ZONES and out<obs<decision<trace and decision<at+LIMIT)
                fact = Sink(op,name,obs)
                calc = estimate(tuple(base),op,at,plan,fact,decision,trusted=True)
                check((claim,tuple(values))==(calc.relation,calc.masks))
                for label,result in altered(op,plan,fact,at,decision):
                    errors[label].update(n=1,match=int(result=='match'),unbound=int(result=='unbound'),
                                         false_match=int(result=='match' and not expected),
                                         false_conflict=int(result=='conflict' and expected))
            for tag in ('all','cached' if cached else 'uncached',
                        ('cached' if cached else 'uncached')+('/long' if long else '/short')+
                        ('/match' if expected else '/conflict')):
                t = totals[tag]
                t.update(n=1,known=int(name is not None),correct=int(name==truth[j][0]),
                         absent=int(name is None),consistent=int(expected),
                         exact=int(claim==('match' if expected else 'conflict')),
                         ready=int(0<decision<trace),eligible=int(base[0]==49))
                for key,raw,final in zip(NAMES,base,values,strict=True):
                    check((raw&final)==raw)
                    forecasts[tag][key].update(n=1,excluded=int(not raw&1),after=int(not final&1),
                          added=int(raw==16 and base[0]!=16),direct=int(raw==1),final_direct=int(final==1),
                          unconditional_excluded=int(not (raw|1)&1))
    check(totals['all']['n']==1152)
    return dict(observed=totals,methods=forecasts,interference=errors)


def audit():
    check(digest(HERE/'live207b.json')==LIVE)
    doc = c.read('live207b')
    check(doc['pins']==l.pins())
    earlier = prior.verified()[0]
    comparison = {}
    counts = c.read('score207')
    check(counts['seal']==prior.SEAL and len(earlier)==648)
    for mode in l.v.MODES:
        for i in range(6):
            key = f'r08b/{mode}/pair/q{i}'
            row = counts['counts'][key]['baseline']
            comparison[key] = dict(n=row['n'],prior=row['correct'],
                                   with_q0=row['correct'] if i==0 else 0,
                                   excluded=row['excluded'] if i else 0)
    return dict(live=LIVE,previous=prior.SEAL,controls=grade(doc['rows']),
                unconditional=comparison,corporate=None)


if __name__=='__main__':
    save('score207b',audit(),sys.argv[1:])
