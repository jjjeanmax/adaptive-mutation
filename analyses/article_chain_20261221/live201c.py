"""Run the same useful work with actual starts as the only model events."""
from pathlib import Path
import sys
import live201b as trial
from live201b import check, clock, sleep, m, p, HERE, Work, digest, save
from phase_request_execution import Execution
from phase_request_history import LIMIT


def pins():
    paths = (Path(__file__),HERE/'PLAN201C.md',p.LAB/'phase_request_execution.py')
    return dict(previous=trial.pins(),**{x.name:digest(x) for x in paths})


def invoke(db,w,n,slots,expected,target,engine,hidden,pause):
    prepared = clock()
    if engine:
        check(engine.reserve(w,prepared,expected,slots))
    parameters = (w.resource,n)
    cursor = db.cursor()
    if pause:
        sleep(0.280)
    start = clock()
    actual = slots[target]
    if engine:
        q = engine.start(w,start,actual,hidden=hidden)
        evidence = p.Answer(q,w.resource in q.members,clock()) if q else None
        issued = clock()
        decision = engine.issue(w,issued,reply=evidence)
        mask = decision.phases if clock()-start<LIMIT else 63
        diagnostic = decision.relation,mask
        accounted = clock()
    else:
        issued = accounted = start
    sql = clock()
    cursor.execute(m.SQL,parameters)
    row = cursor.fetchone()
    use = clock()
    count,value = row
    actual[0]+=value+count
    end = clock()
    trace = (prepared,start,issued,accounted,sql,use,end)
    if not engine:
        return (trace,count)
    retired = clock()
    check(engine.finish(w,retired,status=200))
    return trace,count,retired,decision.raw,diagnostic


def execute():
    stamp = pins()
    models = m.engine()
    db = tuple(m.database(k) for k in range(2))
    groups = []
    try:
        for i,(route,hidden,n,rep,order) in enumerate(trial.design()):
            for member in range(2):
                run_id = 2*i+member
                records = []
                first = rep%2
                scope = 's'+str(run_id),'batch'+str(run_id),1
                for role in (first,1-first):
                    slots = {'left':[0],'right':[0]}
                    seq = []
                    engine = Execution(scope,m.live.TaskObserver(
                        scope,models[0],models[1],*models[2],p.LIMITS)) if role else None
                    for j,host in enumerate(m.ROUTES[route]):
                        w = Work(*scope,str(run_id*4+j),host,j)
                        expected = ('left','right')[(i+j)%2]
                        target = (('right' if expected=='left' else 'left')
                                  if order==member and j==3 else expected)
                        outcome = invoke(db[host],w,n,slots,expected,target,engine,bool(hidden),j==2)
                        seq.append([w,expected,outcome,slots['left'][0],slots['right'][0]])
                    records.append((role,seq))
                groups.append(records)
            if (i+1)%8==0:
                print(i+1,flush=True)
    finally:
        for d in db:
            d.close()
    check(stamp==pins() and len(groups)==64)
    return dict(pins=stamp,groups=groups)


if __name__ == '__main__':
    check(sys.argv[1:]==['--write'] and not (HERE/'live201c.json').exists())
    save('live201c',execute(),sys.argv[1:])
