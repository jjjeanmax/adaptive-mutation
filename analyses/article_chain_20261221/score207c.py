"""Audit row registration against physical tables before and after commit."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import live207c as p
from live207c import (RowKey, Work, Operation, Commission, observe, digest, save,
                      c, HERE, check, l)
from phase_request_history import LIMIT

LIVE = '8f10bbef46df50a16509c0d96ce69c784321beaee851ff9824bc6e5d49c397a9'


def trials(base,expected,at,plan,grant,received,sink,stamp,now):
    bad = grant._replace(operation=grant.operation._replace(
        work=grant.operation.work._replace(request='another')))
    for name,g,row in (
            ('missing',grant,None),('neighbor',bad,received),
            ('expired',grant._replace(expires=now),received),
            ('other_row',grant,received._replace(sequence=received.sequence+1)),
            ('disagree',grant._replace(sink=l.ZONES[1-l.ZONES.index(sink)]),received),
            ('ok',grant,received)):
        yield name,observe(base,expected,at,plan,g,row,sink,stamp,now,trusted=True)


def inspect(values,j,path):
    check(len(values)==2)
    found = []
    for zone,row in zip(l.ZONES,values,strict=True):
        if row is not None:
            check(row==[path,j+1])
            found.append(zone)
    check(len(found)<=1)
    return found[0] if found else None


def grade(records):
    out = defaultdict(Counter)
    stress = defaultdict(Counter)
    delays = []
    tasks = Counter()
    end = 0
    for i,((initial,change,long,_),rows) in enumerate(zip(p.design(),records,strict=True)):
        start = len(rows)-24
        tokens = {}
        fail = Counter()
        for j,(row,(service,verb,path)) in enumerate(zip(rows,l.inputs(long),strict=True)):
            token,issued,at,released,used,base,sample = row
            check(0<=end<issued<at<released<used)
            end = used
            check(token==tokens.setdefault((service,path),len(tokens)))
            check(len(base)==3 and all(type(m) is int and 1<=m<=63 for m in base))
            if j<start:
                check(sample is None)
                continue
            registered,allowed,(comp,pre,post),returned,written,final = sample
            code,obs,pub,trace,claim,est = comp
            seq,label,name,stamp,decision,answer = pre
            seq2,label2,name2,applied = post
            check(0<registered<issued and verb=='POST')
            check(released<trace<stamp<decision<applied<returned<used)
            check(decision<at+LIMIT and decision-stamp>1)
            check((seq,label)==(seq2,label2)==(j,path) and name==name2)
            physical = inspect(written,j,path)
            saved = inspect(final,j,path)
            swapped = change and j-start>=12
            rollback = j-start in (7,19)
            check(physical==(p.other(initial) if swapped else initial) and
                  saved==(None if rollback else physical))
            if code is None:
                check(obs==pub==0 and claim=='missing' and est==[base[0]])
            else:
                check(released<obs<pub<trace and code in l.ZONES)
            op = Operation(Work('catalogue','job'+str(i),1,'r'+str(j),service,token),verb)
            plan = Commission(op,initial,issued,issued+1_000_000_000)
            grant = Commission(op,allowed,registered,registered+1_000_000_000)
            expected = RowKey(op,j,path)
            actual = RowKey(op,seq,label)
            for key,trial in trials(base[0],expected,at,plan,grant,actual,name,stamp,decision):
                if key=='ok':
                    check(list(trial)==answer)
                stress[key].update(n=1,match=int(trial.holder=='match'),
                        conflict=int(trial.holder=='conflict'),unbound=int(trial.holder=='unbound'),
                        late=int(trial.holder=='late'),added=int(trial.by_holder!=base[0]),
                        exclusions=int(not trial.by_holder&1))
            _,_,by_plan,by_grant,protected = answer
            check(all(m&base[0]==base[0] for m in (by_plan,by_grant,protected)))
            errors = {k:int(not mask&1) for k,mask in zip(
                ('baseline','prepared','dispatcher','holder','protected'),
                (base[0],est[0],by_plan,by_grant,protected),strict=True)}
            fail.update(errors)
            delays.append(decision-at)
            for tag in ('all','switched' if swapped else 'unchanged',
                        'cancelled' if rollback else 'committed','long' if long else 'short'):
                out[tag].update(n=1,observed=int(name==physical),
                    precompile=int(code==physical),before_trace=int(decision<trace),
                    before_row=int(decision<applied),stored=int(saved==name),
                    correct_grant=int(allowed==physical),stale=int(initial!=physical),
                    holder_definite=int(by_grant==1),ambiguous=int(by_grant.bit_count()>1),
                    **errors)
        for key,n in fail.items():
            tasks[key]+=int(n>0)
    check(out['all']['n']==1152 and out['switched']['n']==288)
    return dict(rows=out,tasks_affected=tasks,faults=stress,local_ns_max=max(delays))


def audit():
    check(digest(HERE/'live207c.json')==LIVE)
    doc = c.read('live207c')
    check(doc['pins']==p.pins())
    return dict(live=LIVE,controls=grade(doc['rows']),independent_delivery=None,
                incident_intervals=None)


if __name__=='__main__':
    save('score207c',audit(),sys.argv[1:])
