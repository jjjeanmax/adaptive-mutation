"""Replay the causal cut and check a second operand challenge after both workers applied it."""
from collections import Counter, defaultdict
from contextlib import closing
from hashlib import sha256
from itertools import product
import json
from statistics import median
import sqlite3

from adapter import AGE, BASE, FAULTS, PHASES, RULES, scope, Trial, consume, wire
from transfer import pins
from source_history import collected_sources
from workflow_phase_review.task_input_influence import forecast


INDEX = {
    'observed': ('704acbc11c59253114a8957ffb9c4d930b332177f565d9e96a2529cb6b4cf832',
                       'c5b3ae51375fc09c7b58fb4195c9f2062e1cff7c60c743003c8d1cfba6db0daa'),
    'observed_mtd': ('83c1c9ba05b7934e6b322aae39934b4ba3e2e9a762c2fb3ebb1f9a66e8a59ef0',
                       '99970cbaf3f42e09e1bd30b652fc64acdf023ddad011f8a29eb0e2f50cf83a60'),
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
           'workflow_phase_review/task_input_influence.py'} <= set(code), 'source list')
    check(set(code)<=set(files),'source archive')
    for n,h in code.items():
        check(sha256(files[n]).hexdigest()==h,n)
    schedule = json.loads((root/'schedule.json').read_bytes())
    check(len(schedule)==1440 and set(s[-1] for s in schedule)==set(FAULTS),'design')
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
    check(len(plans)==len(orders)==len(results)==5760,'tables')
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
            ids.extend([tx,r['job'],r['root'],r['actor'],job['ticket']])
            check(r['task']==task and tx==ack['tx'],'execution')
            check(all(type(t) is int for t in (begin,tick,issued,f['cut'],r['sent'],r['started'],
                  r['start'],r['verified'],ack['accepted'],ack['checked'],ack['applied'],ack['written']))
                  and begin<r['sent']<r['started']<=r['start']<r['verified']<f['cut']
                  and issued<ack['accepted']<=ack['checked']<=ack['applied']<ack['written'],'time')
            last = max(last,ack['written'])
            selected = cells[i]
            assigned,mode,service,stamp = plans[task,version]
            check([assigned,mode,service,stamp]==[job['assignment'],job['mode'],job['service'],begin]
                  and assigned==design[version+2] and selected==job['selected']==r['target'],'assignment')
            incident = mode=='case'
            check(mode in ('routine','case') and assigned in (0,1), 'source plan')
            step = ('','index','membership','match','relationship','copy').index(service)
            phase = step if incident else 0
            check(phase==design[version-1] and step==(phase or design[2]),'scheduled role')
            value = check_product(r,step)
            rsid,cell,slot,content,read = results[tx]
            released = job['released']
            challenge = job['challenge']
            check(max(p['applied'] for p in recs)<released<ack['written']
                  and len(challenge)==2 and all(type(x) is int for x in challenge)
                  and abs(challenge[0]-challenge[1])>=2048, 'challenge timing or separation')
            check((rsid,cell,slot)==(sid,selected,2*(version-1)+i),'destination')
            _,number = json.loads(content)
            good = challenge[assigned]
            outside = challenge[1-assigned]
            expected_final = ((good+outside)//2 if fault=='mixed' else outside) if incident else good
            check(type(number) is int and content==wire([value,expected_final])
                  and (number!=good)==incident,'separate readback')
            # Outcome of this laboratory calculation, not an incident classification.
            role = 'q'+str(step if number!=good else 0)
            reads.append(read)
            doc = orders[tx]
            identity = scope(f,r)
            expected = identity.copy()
            check(doc['scope']==expected and doc['ticket']==job['ticket']
                  and doc['target']==assigned^int(fault=='wrong')
                  and begin<=doc['approved']<=r['sent'] and doc['end']==begin+AGE,'sealed orders')
            if fault=='missing':
                check(r['order'] is None,'loss')
            else:
                target = f['rows'][i^int(fault=='swapped')]['tx']
                check(r['verified']<=r['order']['available']<f['cut'] and
                      r['order']==dict(orders[target],available=r['order']['available']),'ledger copy')
            check('cases' not in r and 'mode' not in r and r['probe_scope']==identity
                  and r['verified']<r['tested']<f['cut'],'probe binding')
            samples,baseline = r['samples'],r['base']
            check(samples[0]==samples[-1]==[0,0,baseline] and 300<=baseline<=600,'baseline')
            expected_grid = {(k,0) for k in (-256,-2,2,256)} | {(0,k) for k in (-256,-2,2,256)}
            grid = {(x,y) for x,y,z in samples[1:-1]}
            check(grid<=expected_grid and len(grid)==len(samples)-2==8-int(fault=='loss'),'grid')
            for x,y,z in samples:
                valid = (x,y)[assigned]
                other = (y,x)[assigned]
                shift = valid
                if incident:
                    if fault=='mixed':
                        shift = (x+y)//2
                    elif abs(x-y)>{'near':32,'far':1024}.get(fault,-1):
                        shift = other
                check(z==baseline+shift,'wrong response')
            packet = dict(identity=identity,target=selected,tick=tick,issued=issued,answers=replay[task])
            check(sha256(wire(packet)).hexdigest()==ack['sha'],'ack')
            validated = consume(packet,identity,selected,begin,lambda:ack['checked'])
            check(wire(validated)==wire(ack['answers']),'consumption')
            usable = consume(packet,identity,selected,begin,lambda:ack['applied'])
            elapsed = ack['applied']-begin
            stages = (('tested',max(x['tested'] for x in f['rows'])),('tick',tick),
                      ('issued',issued),('accepted',ack['accepted']),('applied',ack['applied']))
            late_stage = next((name for name,t in stages if t>=begin+AGE),None)
            flipped = None
            if len(usable['multi'])==1:
                # Post-hoc sensitivity only. No timing credit for an offline invocation.
                other = dict(r['order'],target=1-r['order']['target'])
                flipped = forecast(usable['open'],other,identity,r['sent'],f['cut'],tick,r['samples'])[0]
            v = dict(role=role,answers=usable,elapsed=elapsed,step=step,version=version,
                     fault=fault,previous=prev.get(task),sid=sid,task=task,
                     flipped=flipped,late_stage=late_stage,mechanism=tuple(replay[task]['open'][0]),
                     valid=r['order'] is not None and r['order']['scope']==identity,
                     grant=assigned,base=baseline,visible=r['order'] and r['order']['target'],
                     crossed=ack['checked']<begin+AGE<=ack['applied'],waited=r['tested']-begin,issued=issued-begin,lag=ack['applied']-issued,
                     samples=tuple(sorted((x,y,z-baseline) for x,y,z in samples)))
            prev[task]=v
            yield v
    check(len(set(reads))==1 and min(reads)>last,'readback time')
    check(len(set(ids))==len(ids) and not seen.intersection(ids),'reused identifier')
    seen.update(ids)


def collect(folder):
    pairs,*tables = archive(folder)
    seen = set()
    return [v for pair in pairs for v in verify(*pair,*tables,seen)]


def counts(rows,rule='multi'):
    ok = sum(v['answers'][rule]==[v['role']] for v in rows)
    out = sum(v['role'] not in v['answers'][rule] for v in rows)
    multiple = sum(len(v['answers'][rule])>1 for v in rows)
    check(ok+out+multiple==len(rows),'unclassified error')
    return len(rows),ok,out,multiple


def change(rows,rule='multi'):
    pairs = [(r['previous'],r) for r in rows if r['previous']]
    changed = [(a,b) for a,b in pairs if a['role']!=b['role']]
    return dict(pairs=len(pairs),changes=len(changed),
                both=sum(a['answers'][rule]==[a['role']] and b['answers'][rule]==[b['role']]
                         for a,b in changed),
                updated=sum(b['answers'][rule]==[b['role']] for a,b in changed),
                reused=sum(a['answers'][rule]==[b['role']] for a,b in changed),
                stable=sum(a['role']==b['role'] and a['answers'][rule]==[a['role']]
                           and b['answers'][rule]==[b['role']] for a,b in pairs))


def contrasts(rows):
    """Empirical upper limit for this feature key, without imposing deadlines."""
    far = defaultdict(Counter)
    alternatives = [r for r in rows if r['flipped'] is not None]
    for r in rows:
        if r['fault']=='far':
            key = (r['mechanism'],r['valid'],r['visible'],r['samples'])
            far[key][r['role']] += 1
    return dict(groups=len(far),ceiling=sum(max(c.values()) for c in far.values()),
                matched=sum(min(c['q0'],c.total()-c['q0']) for c in far.values()),
                tested=len(alternatives),
                flipped=sum(r['flipped']!=r['answers']['multi'] for r in alternatives),
                late=dict(Counter(r['late_stage'] for r in rows if r['late_stage'])))


def ordinary_ceiling(rows):
    """Best possible timely q0 count for the specified deterministic key only.

    The oracle can know all the labels afterwards. Outside the bins it
    selects for q0 it can return every phase, with no penalty for ambiguity.
    """
    groups = defaultdict(Counter)
    budget = Counter(r['role'] for r in rows)
    for r in rows:
        if r['elapsed'] < AGE:
            groups[r['mechanism'],r['valid'],r['visible'],r['samples']][r['role']] += 1
    candidates = defaultdict(list)
    pure = 0
    for c in groups.values():
        if not c['q0']:
            continue
        if len(c)==1:
            pure += c['q0']
        else:
            check(len(c)==2,'key has more than one alternative')
            other, = set(c)-{'q0'}
            candidates[other].append((c[other],c['q0']))
    additions = []
    for phase in PHASES[1:]:
        limit = budget[phase]//20
        best = [0]*(limit+1)
        for cost,gain in candidates[phase]:
            for b in range(limit,cost-1,-1):
                best[b] = max(best[b],best[b-cost]+gain)
        additions.append(best[-1])
    return (sum(map(len,candidates.values())),pure,additions,pure+sum(additions))


def report(rows):
    print('q0 upper limit',ordinary_ceiling(rows))
    print('post hoc',contrasts(rows))
    for rule in RULES:
        print(rule,counts(rows,rule),change(rows,rule))
    for k,options in [('role',PHASES),('fault',FAULTS)]:
        for option in options:
            group = [v for v in rows if v[k]==option]
            print(option,*(counts(group,r) for r in RULES))
            if k=='fault':
                print('multi',change(group))
    good = [v for v in rows if v['fault']=='correct']
    print('control per role',[(q,counts([r for r in good if r['role']==q])) for q in PHASES])
    print('timing medians to measurements, issue and transport ns',
          *(median(r[k] for r in rows) for k in ('waited','issued','lag')))
    print('elapsed ns',median(r['elapsed'] for r in rows),max(r['elapsed'] for r in rows),
          'late',sum(r['elapsed']>=AGE for r in rows),'crossed',sum(r['crossed'] for r in rows))


if __name__=='__main__':
    for node in INDEX:
        print(node)
        report(collect(BASE/node))
