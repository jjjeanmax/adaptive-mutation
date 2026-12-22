"""Audit repeated delivery decisions against separate process readback."""
from collections import Counter
from contextlib import closing
from hashlib import sha256
from itertools import product
import json
from statistics import median
import sqlite3

from adapter import AGE, BASE, FAULTS, PHASES, RULES, scope, Trial, consume, wire
from transfer import pins
from source_history import collected_sources


INDEX = {
    'observed': ('9aada57df59d62681b4f0f6616eb285732a13c45dc727ee38adc5497b00cee67',
                       'fa393ed76d19e6e03a9a61bfbda50fbb8b0792c139155bdff4a6c04503804aa3'),
    'observed_mtd': ('dce54970e14243bc1b77ef899a8308a8a2b9692e0dab1ca6b0b36168ff2d4d4a',
                       '3db61d6d9b588af175f751020cf18412380c4b96b4a8ac9caa9de0a7502e67de'),
}
ALL = list(PHASES)


def check(test, why):
    if not test:
        raise ValueError(why)


def archive(root):
    schedule_hash, index_hash = INDEX[root.name]
    data = (root/'index.json').read_bytes()
    check(sha256(data).hexdigest()==index_hash,'index')
    index = json.loads(data)
    check(set(index)=={'schedule.json','code.json','reference.jsonl','issued.jsonl',
                       'received.jsonl','result.sqlite'}, 'files')
    for n,h in index.items():
        check(sha256((root/n).read_bytes()).hexdigest()==h,n)
    check(index['schedule.json']==schedule_hash,'scheduled order')
    code = json.loads((root/'code.json').read_bytes())
    files = collected_sources(pins())
    check({'measure.py','adapter.py','transfer.py','PLAN.md','enrolled.py',
           'workflow_phase_review/task_delivery_order.py'} <= set(code), 'source list')
    check(set(code)<=set(files),'source archive')
    for n,h in code.items():
        check(sha256(files[n]).hexdigest()==h,n)
    schedule = json.loads((root/'schedule.json').read_bytes())
    check(len(schedule)==1080 and set(s[-1] for s in schedule)==set(FAULTS),'design')
    for fault in FAULTS:
        for i in [0,1]:
            stages = [s[i] for s in schedule if s[-1]==fault]
            check(Counter(tuple(x[:3]) for x in stages)==Counter(product(range(6),range(6),range(1,6)))
                  and all(len(x)==5 and set(x[3:])<={0,1} for x in stages),'ordered pairs')
    def lines(name):
        return [json.loads(l) for l in (root/(name+'.jsonl')).read_bytes().splitlines()]
    rows = list(zip(schedule,lines('issued'),lines('reference'),lines('received'),strict=True))
    with closing(sqlite3.connect((root/'result.sqlite').as_uri()+'?mode=ro', uri=True)) as db:
        check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'integrity')
        plans = {(t,v):row for t,v,*row in db.execute('SELECT * FROM plan')}
        orders = {tx:json.loads(doc) for tx,doc in db.execute('SELECT * FROM orders')}
        results = {tx:(sid,dest,slot,value,stamp) for sid,tx,dest,slot,value,stamp in
                   db.execute('SELECT * FROM readback')}
    check(len(plans)==len(orders)==len(results)==4320,'tables')
    return rows,plans,orders,results


def check_product(r, step):
    tx = r['tx']
    op = (None,'items','access','content','channel','content')[step]
    src = {1:'outside',4:'peer'}.get(step,'inside')
    check((r['field'],r['src'],r['channel'])==(op,src,tx if step==4 else None),'call')
    check(r['items']==(['resource'] if step in (3,5) else ['alpha'] if step==1 else None)
          and r['access'] is (True if step==2 else None),'response')
    if step in (3,5):
        expected = ['alpha',['record'],None] if step==3 else ['first',None,r['target']]
        check(r['started']<=r['start']<r['returned']<r['used']<=r['audited']<r['verified']
              and r['page']==['alpha','first'] and r['admitted']==3 and r['left']==2
              and [r['arg'],r['hits'],r['saved']]==r['readback']==expected,'content')
        return expected
    return {1:['alpha'],2:True,4:['peer',tx,'store']}[step]


def verify(spec,logs,ref,receipts,plans,orders,results,seen):
    left,right,fault = spec
    cells = ref['cells']
    check(len(set(cells))==2 and len(logs)==len(ref['jobs'])==len(receipts)==2,'pair')
    sid = ref['session']
    initial = logs[0]['info']
    tasks = initial['tasks']
    check(len(tasks)==2,'task count')
    ids = [sid,initial['epoch'],*cells,*tasks]
    guard = Trial(initial)
    prev = {}
    last = 0
    reads = []
    for version,(log,jobs,recs) in enumerate(zip(logs,ref['jobs'],receipts),1):
        f,tick,issued = log['info'],log['tick'],log['issued']
        begin = f['begin']
        check(sid==f['sid'] and f['epoch']==initial['epoch'] and f['v']==version
              and f['tasks']==tasks and last<begin<f['cut']<tick<issued,'session')
        check(len(recs)==len(jobs)==len(f['rows'])==2,'execution count')
        replay = guard.run(f,tick)
        check(wire(replay)==wire(log['replies']),'replay')
        for i,(job,r,ack,design) in enumerate(zip(jobs,f['rows'],recs,(left,right))):
            tx,task = r['tx'],tasks[i]
            ids.extend([tx,r['job'],r['root'],r['actor'],job['ticket'],job['case']])
            check(r['task']==task and tx==ack['tx'],'execution')
            check(all(type(t) is int for t in (begin,tick,issued,f['cut'],r['sent'],r['started'],
                  r['start'],r['verified'],ack['accepted'],ack['checked'],ack['applied'],ack['written']))
                  and begin<r['sent']<r['started']<=r['start']<r['verified']<f['cut']
                  and issued<ack['accepted']<=ack['checked']<=ack['applied']<ack['written'],'time')
            last = max(last,ack['written'])
            selected = cells[i^design[version+2]]
            assigned,mode,service,stamp = plans[task,version]
            check([assigned,mode,service,stamp]==[job['assignment'],job['mode'],job['service'],begin]
                  and mode==job['channel_seen'] and selected==job['selected']==r['target'],'assignment')
            incident = mode=='case'
            check(mode in ('routine','case') and (assigned!=selected)==incident
                  and assigned in cells, 'receiver plan')
            step = ('','index','membership','match','relationship','copy').index(service)
            phase = step if incident else 0
            check(phase==design[version-1] and step==(phase or design[2]),'scheduled role')
            role = 'q'+str(phase)
            value = check_product(r,step)
            rsid,cell,slot,content,read = results[tx]
            check((rsid,cell,slot,content)==(sid,selected,2*(version-1)+i,wire(value)),'readback')
            reads.append(read)
            doc = orders[tx]
            identity = scope(f,r)
            expected = identity.copy()
            if fault=='stale':
                expected[4] = version-1
            check(doc['scope']==expected and doc['ticket']==job['ticket']
                  and doc['target'] in cells and (doc['target']!=assigned)==(fault in ('wrong','common'))
                  and begin<=doc['approved']<=r['sent'] and doc['end']==begin+AGE,'sealed orders')
            if fault=='missing':
                check(r['order'] is None,'loss')
            else:
                target = f['rows'][i^int(fault=='swapped')]['tx']
                check(r['verified']<=r['order']['available']<f['cut'] and
                      r['order']==dict(orders[target],available=r['order']['available']),'ledger copy')
            if incident^(fault=='common'):
                marker, = r['cases']
                check(marker['case_ref']==job['case'] and marker['root']==r['root'] and
                      r['started']<=marker['confirmed_ns']<=r['start'],'case')
            else:
                check(r['cases']==[],'missing case')
            packet = dict(identity=identity,target=selected,tick=tick,issued=issued,answers=replay[task])
            check(sha256(wire(packet)).hexdigest()==ack['sha'],'ack')
            validated = consume(packet,identity,selected,begin,lambda:ack['checked'])
            check(wire(validated)==wire(ack['answers']),'consumption')
            usable = consume(packet,identity,selected,begin,lambda:ack['applied'])
            elapsed = ack['applied']-begin
            v = dict(role=role,answers=usable,elapsed=elapsed,step=step,version=version,
                     fault=fault,redirect=selected!=cells[i],previous=prev.get(task),
                     marker=bool(r['cases']),same=r['order'] and r['order']['target']==r['target'],
                     current=r['order'] is not None and r['order']['scope']==identity,
                     field=r['field'],stored=bool(r.get('saved')),actor_seen=r['src'])
            prev[task]=v
            yield v
    check(len(set(reads))==1 and min(reads)>last,'readback time')
    check(len(set(ids))==len(ids) and not seen.intersection(ids),'reused identifier')
    seen.update(ids)


def collect(folder):
    pairs,*tables = archive(folder)
    seen = set()
    return [v for pair in pairs for v in verify(*pair,*tables,seen)]


def counts(rows,rule='bound'):
    ok = sum(v['answers'][rule]==[v['role']] for v in rows)
    out = sum(v['role'] not in v['answers'][rule] for v in rows)
    multiple = sum(len(v['answers'][rule])>1 for v in rows)
    check(ok+out+multiple==len(rows),'unclassified error')
    return len(rows),ok,out,multiple


def change(rows,rule='bound'):
    pairs = [(r['previous'],r) for r in rows if r['previous']]
    changed = [(a,b) for a,b in pairs if a['role']!=b['role']]
    return dict(pairs=len(pairs),changes=len(changed),
                both=sum(a['answers'][rule]==[a['role']] and b['answers'][rule]==[b['role']]
                         for a,b in changed),
                updated=sum(b['answers'][rule]==[b['role']] for a,b in changed),
                reused=sum(a['answers'][rule]==[b['role']] for a,b in changed),
                stable=sum(a['role']==b['role'] and a['answers'][rule]==[a['role']]
                           and b['answers'][rule]==[b['role']] for a,b in pairs))


def report(rows):
    for rule in RULES:
        print(rule,counts(rows,rule),change(rows,rule))
    for k,options in [('role',PHASES),('fault',FAULTS)]:
        for option in options:
            group = [v for v in rows if v[k]==option]
            print(option,*(counts(group,r) for r in RULES))
            if k=='fault':
                print('bound',change(group))
    good = [v for v in rows if v['fault']=='correct']
    print('control per role',[(q,counts([r for r in good if r['role']==q])) for q in PHASES])
    print('routine redirects',counts([r for r in good if r['role']=='q0' and r['redirect']]))
    print('elapsed ns',median(r['elapsed'] for r in rows),max(r['elapsed'] for r in rows),
          'late',sum(r['elapsed']>=AGE for r in rows))


if __name__=='__main__':
    for node in INDEX:
        print(node)
        report(collect(BASE/node))
