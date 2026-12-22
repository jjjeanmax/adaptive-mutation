"""Reproduce the two intake series, matching initiation, application and product."""
from collections import Counter, defaultdict
from contextlib import closing
from hashlib import sha256
from itertools import product
import json
from statistics import median
import sqlite3

from adapter import AGE, BASE, FAULTS, MODES, PHASES, RULES, scope, Trial, consume, wire
from transfer import pins
from source_history import collected_sources


INDEX = {
    'observed': ('8a561556b38b598219bcda32dd9cf868dbb6c98390e781f823e8ca1219332eea',
                 '3a3f551bebaa5111c597e647252049ad741b026d8a66618ba503c72e52f9d8eb'),
    'observed_mtd': ('39aa1bf52c572f8d9abb5ebb7cc2f9a19ab40907d2eb7ea7bb4996b1a97627d1',
                     '16603ee832edbec66b5a1d6823595a78c377887516158e5520011f025be2af87'),
}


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
           'workflow_phase_review/task_intake.py','history.py','processes.py'} <= set(code), 'source list')
    check(set(code)<=set(files),'source archive')
    for n,h in code.items():
        check(sha256(files[n]).hexdigest()==h,n)
    schedule = json.loads((root/'schedule.json').read_bytes())
    check(len(schedule)==1440 and set(tuple(s[2:]) for s in schedule)==set(product(FAULTS,MODES)),'design')
    for fault,mode in product(FAULTS,MODES):
        for i in [0,1]:
            stages = [s[i] for s in schedule if s[2:]==[fault,mode]]
            check(Counter(tuple(x[:3]) for x in stages)==Counter(product(range(6),range(6),range(1,6)))
                  and all(len(x)==5 and set(x[3:])<={0,1} for x in stages),'ordered pairs')
    def lines(name):
        return [json.loads(l) for l in (root/(name+'.jsonl')).read_bytes().splitlines()]
    rows = list(zip(schedule,lines('issued'),lines('reference'),lines('received'),strict=True))
    with closing(sqlite3.connect((root/'result.sqlite').as_uri()+'?mode=ro', uri=True)) as db:
        check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'integrity')
        for table in ('plan','orders','readback'):
            check(db.execute('SELECT count(*) FROM '+table).fetchone()==(5760,),table)
        plans = {(t,v):row for t,v,*row in db.execute('SELECT * FROM plan')}
        orders = {tx:json.loads(doc) for tx,doc in db.execute('SELECT * FROM orders')}
        results = {tx:(sid,dest,slot,value,stamp) for sid,tx,dest,slot,value,stamp in
                   db.execute('SELECT * FROM readback')}
    check(len(plans)==len(orders)==len(results)==5760,'tables')
    return rows,plans,orders,results


def check_product(r, step, cut):
    tx = r['tx']
    op = (None,'items','access','content','channel','content')[step]
    src = {1:'outside',4:'peer'}.get(step,'inside')
    check((r['field'],r['src'],r['channel'])==(op,src,tx if step==4 else None),'call')
    check(r['items']==(['resource'] if step in (3,5) else ['alpha'] if step==1 else None)
          and r['access'] is (True if step==2 else None),'response')
    if step in (3,5):
        expected = ['alpha',['record'],None] if step==3 else ['first',None,r['target']]
        check(r['started']<=r['start']<r['returned']<r['used']<=r['audited']<cut<r['verified']
              and r['page']==['alpha','first'] and r['admitted']==3 and r['left']==2
              and [r['arg'],r['hits'],r['saved']]==r['readback']==expected,'content')
        return expected
    return {1:['alpha'],2:True,4:['peer',tx,'store']}[step]


def verify(spec,logs,ref,receipts,plans,orders,results,seen):
    left,right,fault,mode = spec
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
        check(max(r['at'] for r in f['rows'])<min(r['sent'] for r in f['rows'])
              and max(r['sent'] for r in f['rows'])<min(r['start'] for r in f['rows']), 'dispatch')
        replay = guard.run(f,tick)
        check(wire(replay)==wire(log['replies']),'replay')
        for i,(job,r,ack,design) in enumerate(zip(jobs,f['rows'],recs,(left,right))):
            tx,task = r['tx'],tasks[i]
            doc = orders[tx]
            ids.extend([tx,r['job'],r['root'],r['actor'],doc['ticket'],job['case']])
            check(r['task']==task and tx==ack['tx'],'execution')
            check(all(type(t) is int for t in (begin,tick,issued,f['cut'],doc['asof_ns'],r['at'],r['sent'],r['started'],
                  r['start'],r['verified'],ack['accepted'],ack['checked'],ack['applied'],ack['written']))
                  and begin<doc['asof_ns']<r['at']<r['sent']<r['started']<=r['start']
                  and r['start']<f['cut']<r['verified']<tick
                  and issued<ack['accepted']<=ack['checked']<=ack['applied']<ack['written'],'time')
            last = max(last,ack['written'])
            selected,route,service,stamp = plans[task,version]
            check([selected,route,service,stamp]==[job['selected'],job['mode'],job['service'],begin]
                  and route==job['channel_seen'] and selected==r['target'] and selected in cells,'plan')
            check(route in ('routine','case'),'channel')
            incident = route=='case'
            step = ('','index','membership','match','relationship','copy').index(service)
            phase = step if incident else 0
            check(phase==design[version-1] and step==(phase or design[2]),'scheduled role')
            role = 'q'+str(phase)
            value = check_product(r,step,f['cut'])
            rsid,cell,slot,content,read = results[tx]
            check((rsid,cell,slot,content)==(sid,selected,2*(version-1)+i,wire(value)),'readback')
            reads.append(read)
            identity = scope(f,r)
            instruction = dict(binding=['node',sid,f['epoch'],'resource','monotonic'],task_id=task,
                               kind='original_instruction',operation_id=tx,operation_version=version,
                               root=r['root'],job=r['job'],process=r['actor'],tx=tx,client=r['src'],
                               endpoint='store',ticket=doc['ticket'],target=doc['target'],
                               action=('','items','access','lookup','channel','retain')[step],
                               asof_ns=doc['asof_ns'],end_ns=doc['asof_ns']+AGE)
            check(wire(instruction)==wire(doc)==wire(r['instruction'])
                  and doc['target'] in cells,'original')
            different = selected!=doc['target']
            expected = dict(contrast=incident,balanced=bool(design[version+2]),aligned=False,changed=True)
            check(different==expected[mode],'recipient')
            marked = incident^(fault=='inverted')
            if marked:
                marker, = r['anchors']
                check(not r['orders'] and marker['case_ref']==job['case'] and marker['root']==r['root']
                      and r['started']<=marker['confirmed_ns']<r['start'],'case')
            else:
                check(r['anchors']==[] and r['orders']==[dict(root=r['root'],ticket=doc['ticket'],
                      approved_ns=doc['asof_ns'])],'order')
            packet = dict(identity=identity,target=selected,tick=tick,issued=issued,answers=replay[task])
            check(sha256(wire(packet)).hexdigest()==ack['sha'],'ack')
            validated = consume(packet,identity,selected,begin,lambda:ack['checked'])
            check(wire(validated)==wire(ack['answers']),'consumption')
            usable = consume(packet,identity,selected,begin,lambda:ack['applied'])
            elapsed = ack['applied']-begin
            v = dict(role=role,answers=usable,elapsed=elapsed,step=step,version=version,
                     fault=fault,mode=mode,previous=prev.get(task),
                     marked=bool(r['anchors']),same=doc['target']==r['target'],
                     mechanism={'content':5 if r.get('saved') else 3,'access':2,
                                'channel':4,'items':1}[r['field']],
                     revised=validated!=usable,write_ns=ack['written']-begin,
                     issue_ns=issued-begin,calc_ns=issued-tick,session=sid)
            prev[task]=v
            yield v
    check(len(set(reads))==1 and min(reads)>last,'readback time')
    check(len(set(ids))==len(ids) and not seen.intersection(ids),'reused identifier')
    seen.update(ids)


def collect(folder):
    pairs,*tables = archive(folder)
    seen = set()
    return [v for pair in pairs for v in verify(*pair,*tables,seen)]


def counts(rows,rule='checked'):
    ok = sum(v['answers'][rule]==[v['role']] for v in rows)
    out = sum(v['role'] not in v['answers'][rule] for v in rows)
    multiple = sum(len(v['answers'][rule])>1 for v in rows)
    check(ok+out+multiple==len(rows),'unclassified error')
    return len(rows),ok,out,multiple


def change(rows,rule='checked'):
    pairs = [(r['previous'],r) for r in rows if r['previous']]
    changed = [(a,b) for a,b in pairs if a['role']!=b['role']]
    return dict(pairs=len(pairs),changes=len(changed),
                both=sum(a['answers'][rule]==[a['role']] and b['answers'][rule]==[b['role']]
                         for a,b in changed),
                updated=sum(b['answers'][rule]==[b['role']] for a,b in changed),
                reused=sum(a['answers'][rule]==[b['role']] for a,b in changed),
                stable=sum(a['role']==b['role'] and a['answers'][rule]==[a['role']]
                           and b['answers'][rule]==[b['role']] for a,b in pairs))



def passes(rows):
    n,c,e,_ = counts(rows)
    return bool(n and 5*c>=4*n and 20*e<=n)


def overlap(rows):
    """Empirical upper limits on a fixed observation projection. No latency credit."""
    groups = defaultdict(Counter)
    for r in rows:
        groups[r['mechanism'],r['marked'],r['same']][r['role']] += 1
    mass = Counter(r['role'] for r in rows)
    possible = Counter()
    for (j,_,_),g in groups.items():
        check(set(g)=={'q0','q'+str(j)},'unpaired observations')
        # A deterministic singleton assigned to this cell excludes the other
        # label on every such row. Even one cell can exhaust its entire budget.
        for label in g:
            if all(20*g[other]<=mass[other] for other in g if other!=label):
                possible[label] += g[label]
    return dict(cells=len(groups),oracle=sum(max(g.values()) for g in groups.values()),
                minimum=min(min(g.values()) for g in groups.values()),
                capacity=[possible[k] for k in PHASES],n=[mass[k] for k in PHASES])


def report(rows):
    for rule in RULES:
        print(rule,counts(rows,rule),change(rows,rule))
    for role in PHASES:
        group = [v for v in rows if v['role']==role]
        print(role,counts(group),passes(group))
    for fault,mode in product(FAULTS,MODES):
        group = [v for v in rows if v['fault']==fault and v['mode']==mode]
        print(fault,mode,counts(group,'ledger'),counts(group))
        if mode=='balanced':
            for routine,same in product((True,False),repeat=2):
                block = [v for v in group if (v['role']=='q0')==routine and v['same']==same]
                print('routine',routine,'same',same,counts(block))
    for k in ('calc_ns','issue_ns','elapsed','write_ns'):
        seq = [v[k] for v in rows]
        print(k,median(seq),max(seq),sum(t>=AGE for t in seq))
    print('revisions at application',sum(r['revised'] for r in rows))
    print('strict at write',counts([dict(v,answers={'checked':list(PHASES)})
                                   if v['write_ns']>=AGE else v for v in rows]))
    print('overlap',overlap(rows))
    print('balanced only',overlap([r for r in rows if r['mode']=='balanced']))
    transitions = Counter((r['previous']['role'],r['role']) for r in rows if r['previous'])
    check(len(transitions)==36 and set(transitions.values())=={80}, 'transition totals')
    for k in PHASES:
        both = [r for r in rows if r['previous'] and r['previous']['role']==k and
                r['previous']['answers']['checked']==[k] and r['answers']['checked']==[r['role']]]
        print('both correct per 80',k,[sum(v['role']==q for v in both) for q in PHASES])
    print('affected sessions',len({r['session'] for r in rows if r['role'] not in r['answers']['checked']}))
    print('q0 by service', [counts([v for v in rows if v['step']==j and v['role']=='q0'])
                            for j in range(1,6)])


if __name__=='__main__':
    for node in INDEX:
        print(node)
        report(collect(BASE/node))
