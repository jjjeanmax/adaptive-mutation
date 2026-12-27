"""Local paired comparison 248B. No artificial waits, no system actions."""
import json
from pathlib import Path
import random
import sys
import live248 as x
from live248 import check,model as m,tick,HERE
import phase_request_prepared_information as pre

LOCK = HERE/'pins248b_run.json'
OUT = HERE/'records248b.zb64'
MODES = ('control','direct','prepared')


def pins():
    paths = [HERE/name for name in ('PLAN248B.md','live248b.py','score248b.py',
                                     'live248.py','score248.py','reference248.py')]
    paths += [Path(pre.__file__),Path(m.__file__),x.RECORDS,x.OWNER]
    return {p.name:x.digest(p) for p in paths}


def build(db,record):
    # Reuse the operational observations without opening the reference file.
    totals,inputs,owner = record['contract']
    key = tuple(owner[0])
    rows = tuple(tuple(a) for a in totals[-1])
    coefficients = tuple(inputs[-1])
    owner = x.note(key,tick(),tuple(owner[-1]))
    a = tick()
    values = x.post(db,rows)
    totals = x.note(key,a,rows)
    x.register(db,x.PLANS.index(coefficients))
    inputs = x.note(key,tick(),x.snapshot(db))
    check(list(values)==record['posted'])
    return (totals,inputs,owner),values


def run(db,entry,mode):
    docs,values = build(db,entry)
    key = docs[0].key
    n = entry['n']
    reply = None
    prepared = mode=='prepared'
    t = tick()
    if prepared:
        ready = pre.prepare(db,key,*docs,t,teaching=True)
        check(ready is not None)
    start = tick()
    if mode!='control':
        cut = tick()
        if prepared:
            prediction = ready.issue(db,key,*docs,start,cut)
        else:
            prediction = m.estimate(key,start,cut,*docs,teaching=True)
        issued = tick()
        # Local hand-off to the consumer of the same immutable object.
        reply = (prediction,issued)
        received = tick()
    read = tick()
    total = db.execute(x.SQL,(n,)).fetchone()[0]
    computed = tick()
    if reply is not None:
        if prepared:
            at = tick()
            decision = ready.consume(db,key,*docs,reply[0],start,cut,issued,received,at)
        else:
            present = docs[0],docs[1]._replace(data=x.snapshot(db)),docs[2]
            at = tick()
            decision = m.at_use(reply[0],key,start,cut,issued,received,at,
                                docs,present,teaching=True)
        done = tick()
    use = tick()
    valid = bool(reply and at<done<use<decision.until and decision.agreement)
    output = x.consume(db,values,total)
    finish = tick()
    payload = (cut,prediction,issued,received,at,decision,done) if reply else None
    return dict(pre=t,start=start,read=read,computed=computed,use=use,finish=finish,
                output=[total,output],valid=valid,reply=payload,
                stamps=[d[1:4] for d in docs],generation=db.total_changes)


def generations(db,entry):
    # Invoke real SQLite updates after issuing a local immutable prediction.
    docs,posted = build(db,entry)
    key = docs[0].key
    coeff = docs[1].data
    other = x.PLANS[1-x.PLANS.index(coeff)]
    out = []
    for mode in ('intact','replace','restore','elsewhere'):
        x.register(db,x.PLANS.index(coeff))
        ready = pre.prepare(db,key,*docs,tick(),teaching=True)
        check(ready is not None)
        start = tick()
        cut = tick()
        value = ready.issue(db,key,*docs,start,cut)
        issued = tick()
        slot = (value,issued)
        received = tick()
        if mode in ('replace','restore'):
            x.register(db,x.PLANS.index(other))
        if mode=='restore':
            x.register(db,x.PLANS.index(coeff))
        if mode=='elsewhere':
            db.execute('UPDATE noise SET v=v+1')
        actual = x.snapshot(db)
        now = tick()
        result = ready.consume(db,key,*docs,slot[0],start,cut,issued,received,now)
        # Compare the same ready answer at the same instant, preserving
        # its original expiry. Re-issuing a fresh prediction would reset
        # that expiry and would measure a different comparison.
        same = (actual==docs[1].data and start<cut<issued<received<now<value.until)
        reviewed = value if same else m.EMPTY
        out.append([ready.generation,db.total_changes,actual,value,result,reviewed,
                    [start,cut,issued,received,now]])
    return out


def capture(probe):
    check(json.loads(LOCK.read_bytes())==pins())
    if not probe:
        check(not OUT.exists())
    archive = x.read(x.RECORDS)
    rows = archive['rows'][:24 if probe else 960]
    db = x.table()
    db.executescript('CREATE TABLE noise(v INTEGER); INSERT INTO noise VALUES(0);')
    rng = random.Random(248021)
    cases = []
    try:
        for index,row in enumerate(rows):
            order = rng.sample(MODES,len(MODES))
            arms = {mode:run(db,row,mode) for mode in order}
            cases.append(dict(index=index,order=order,arms=arms))
        faults = [generations(db,r) for r in rows]
    finally:
        db.close()
    check(json.loads(LOCK.read_bytes())==pins())
    return dict(pins=pins(),rows=cases,faults=faults,corporate=None,acceptance=None)


if __name__=='__main__':
    check(sys.argv[1:] in (['--pin'],['--probe'],['--write']))
    if sys.argv[1]=='--pin':
        with LOCK.open('xb') as f:
            f.write(x.pack(pins()))
        print(x.digest(LOCK))
    elif sys.argv[1]=='--probe':
        import score248b
        print('probe',score248b.audit(json.loads(x.pack(capture(True))),True)['n'])
    else:
        x.save(OUT,capture(False))
