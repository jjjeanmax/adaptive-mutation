"""Audit local permission decisions against separate process readback."""
from collections import Counter, defaultdict
from contextlib import closing
from hashlib import sha256
from itertools import product
import json
from statistics import median
import sqlite3
import sys

from adapter import AGE, BASE, FAULTS, STEPS, PHASES, RULES, assess, deliver, wire
from transfer import pins
from source_history import collected_sources


INDEX = {
    'observed': ('bb3099c4e30f71d21138f087488ae2eb7413f157a7cb15d48bfe136f6ae172f1',
                       '764d30250cd5292aee46de4bbd3b39147baf25dde13db842e937352177d04c39'),
    'observed_mtd': ('257673f701d3d1ceff4b1054ee4f8e547a9b2b99aa16c8f76d0525b9195db399',
                       '472a1fa1fe8374d6ce6cb95cc04fe8d9f8ff284492b593eb7f9162bc6f0c4ee6'),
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
           'workflow_phase_review/task_authority.py'} <= set(code), 'source list')
    check(set(code)<=set(files),'source archive')
    for n,h in code.items():
        check(sha256(files[n]).hexdigest()==h,n)
    schedule = json.loads((root/'schedule.json').read_bytes())
    check(Counter(tuple(s) for s in schedule)==Counter(product(STEPS,STEPS,(0,1),(0,1),FAULTS)),
          'design')
    def lines(name):
        return [json.loads(l) for l in (root/(name+'.jsonl')).read_bytes().splitlines()]
    rows = list(zip(schedule,lines('issued'),lines('reference'),lines('received'),strict=True))
    with closing(sqlite3.connect((root/'result.sqlite').as_uri()+'?mode=ro', uri=True)) as db:
        check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'integrity')
        owners = {k:v for k,*v in db.execute('SELECT task,sid,cell,delegated,stamp FROM owner')}
        rights = set(db.execute('SELECT sid,actor,cell FROM rights'))
        results = {(tx,slot):[sid,cell,value,stamp] for tx,slot,sid,cell,value,stamp in
                   db.execute('SELECT tx,slot,sid,cell,value,stamp FROM readback')}
    check(len(owners)==2400 and len(rights)==3000 and len(results)==2800, 'coverage')
    return rows,owners,rights,results


def expected(tx,step):
    data = {'list':('outside','items',None,'alpha',['alpha']),
            'right':('inside','access',None,'alpha',[True]),
            'find':('inside','content',None,'alpha',['match','alpha']),
            'zone':('peer','channel',tx,'alpha',['peer',tx,'store']),
            'save':('inside','content',None,'first',['copy','first'])}
    src,field,channel,arg,out = data[step]
    return dict(page=['alpha','first'],arg=arg,source=src,channel=channel,field=field,product=out)


def verify(spec, source, ref, received, owners, rights, results, seen):
    a,b,x,y,fault = spec
    sid,epoch,reg = source['session'],source['epoch'],source['registered']
    jobs = ref['jobs']
    check(len(jobs)==2 and sid==ref['session']==received['session']
          and sorted(ref['launch'])==[0,1],'session')
    ids = [sid,epoch]+[j[k] for j in jobs for k in ('task','actor','cell','tx')]
    check(len(set(ids))==10 and not seen.intersection(ids),'reused identity')
    seen.update(ids)
    issued,receipts = source['issued'],received['receipts']
    check(set(issued)==set(receipts)=={j['tx'] for j in jobs},'coverage')
    delegated = fault in ('delegate','unreported')
    wide = fault in ('broad','delegate','extra_broad')
    extra = fault in ('extra','extra_broad')
    actors = [[sid,epoch,j['task'],j['tx'],j['actor']] for j in jobs]
    targets = [jobs[i^v]['cell'] for i,v in enumerate((x,y))]
    check(max(row['ack'] for row in receipts.values()) < min(row['release'] for row in receipts.values()),
          'early release')
    for i,j in enumerate(jobs):
        own,peer = j['cell'],jobs[1-i]['cell']
        tx,actor,step = j['tx'],j['actor'],j['step']
        check(owners[j['task']]==[sid,own,int(delegated),reg] and step==(a,b)[i], 'sealed task')
        acl = {own,peer} if wide else ({peer} if fault in ('service','common') else {own})
        check(all((sid,actor,v) in rights for v in acl),'permission table')
        obs,r = issued[tx],receipts[tx]
        packet,trace = obs['packet'],r['trace']
        identity,target = actors[i],targets[i]
        check(trace['identity']==packet['identity']==identity and target==packet['target'],'identity')
        check(sha256(wire(packet)).hexdigest()==r['digest'],'wire')
        chain = [reg,trace['start'],trace['prepared'],obs['arrived'],packet['tick'],packet['finished'],
                 trace['accepted'],trace['checked'],trace['applied'],trace['written'],r['ack'],r['release']]
        check(all(type(t) is int and t>=0 for t in chain) and chain==sorted(set(chain))
              and r['written']==trace['written'],'time')
        check(obs['anchor']==(peer if fault in ('anchor','common') else own),'anchor')
        local = expected(tx,step)
        check(wire(obs['local'])==wire(local),'operand')
        g = obs['grant']
        if fault=='missing':
            check(g is None,'loss')
        else:
            k = 1-i if fault=='foreign' else i
            g_id = actors[k].copy()
            if fault=='stale':
                check(g['identity'][1]!=epoch,'epoch')
                g_id[1] = g['identity'][1]
            check(g['identity']==g_id and g['target']==targets[k] and g['effective']==reg and
                  g['allowed'] is ((sid,jobs[k]['actor'],targets[k]) in rights) and
                  issued[jobs[k]['tx']]['arrived']<=g['seen']<packet['tick'],'grant')
        raw = assess(identity,target,local,obs['anchor'],g,reg,obs['arrived'],packet['tick'],AGE)
        check(packet['answers']==raw,'assessment')
        applied = deliver(packet,identity,target,reg,AGE,active=True,clock=lambda:trace['checked'])
        check(applied==r['answers'],'delivery')
        actual = results[tx,i]
        check(actual[:3]==[sid,target,wire(local['product'])] and actual[3]>r['release'],'first use')
        destinations = {actual[1]}
        if extra:
            check(results[tx,i+2]==[sid,peer,actual[2],actual[3]]
                  and r['release']<trace['additional']<actual[3],'extra use')
            destinations.add(results[tx,i+2][1])
        else:
            check(trace['additional'] is None and (tx,i+2) not in results,'unexpected use')
        valid = {own,peer} if owners[j['task']][2] else {own}
        q = dict(list='q1',right='q2',find='q3',zone='q4',save='q5')[step]
        truth = 'q0' if destinations<=valid else q
        first = 'q0' if actual[1] in valid else q
        elapsed = trace['applied']-reg
        # The consumer samples the clock inside deliver. Only credit answers
        # still timely when that call has actually returned to the worker.
        if elapsed>=AGE:
            applied = {k:ALL for k in RULES}
        flag = None if fault in ('missing','foreign','stale') else g['allowed']
        stages = [('start',chain[1]),('arrival',chain[3]),('enter',chain[4]),('finish',chain[5]),
                  ('receive',chain[6]),('check',chain[7]),('applied',chain[8])]
        late = next((name for name,t in stages if t-reg>=AGE),None)
        yield dict(fault=fault,truth=truth,first=first,answers=applied,ns=elapsed,late=late,
                   features=(step,target==obs['anchor'],flag),peer=target==peer)


def collect(root):
    rows,*tables = archive(root)
    seen = set()
    return [v for row in rows for v in verify(*row,*tables,seen)]


def counts(rows,rule='joint',endpoint='truth'):
    n = len(rows)
    ok = sum(v['answers'][rule]==[v[endpoint]] for v in rows)
    out = sum(v[endpoint] not in v['answers'][rule] for v in rows)
    unsure = sum(len(v['answers'][rule])!=1 for v in rows)
    # A non-singleton can exclude q0 too (permission alone).
    check(ok+out+unsure>=n,'unscored observation')
    return n,ok,out,unsure


def ceiling(rows,endpoint='truth'):
    # Each mixed group, if answered with one label, costs at least its
    # minority count in exclusions. Solve the integer budget exactly.
    table = defaultdict(Counter)
    for v in rows:
        table[v['features']][v[endpoint]]+=1
    cap = len(rows)//20
    dp = [0]*(cap+1)
    groups = Counter()
    for c in table.values():
        hits = max(c.values())
        cost = sum(c.values())-hits
        groups[hits,cost]+=1
        for b in range(cap,cost-1,-1):
            dp[b] = max(dp[b],dp[b-cost]+hits)
    return dict(groups),sum(n*h for (h,_),n in groups.items()),dp[cap]


def report(rows):
    for rule in RULES:
        print(rule,'task',counts(rows,rule),'first',counts(rows,rule,'first'))
    for k in ('fault','truth'):
        for name in (FAULTS if k=='fault' else ALL):
            group = [v for v in rows if v[k]==name]
            print(name,*[counts(group,r) for r in RULES])
    for control,peer in [('extra',False),('unreported',True)]:
        def match(f):
            return [r for r in rows if r['fault']==f and r['peer']==peer]
        baseline = match('intact')
        changed = match(control)
        check(Counter(v['features'] for v in baseline)==Counter(v['features'] for v in changed)
              and all((v['truth']=='q0')!=peer for v in baseline)
              and all((v['truth']=='q0')==peer for v in changed),'matched contrasts')
        print(control,'matched tasks per arm',len(baseline))
    times = sorted(r['ns'] for r in rows)
    print('pre-use ns central pair',times[1199:1201],'maximum',max(times),
          'late',sum(t>=AGE for t in times))
    print('first late timestamp',Counter(r['late'] for r in rows))
    for endpoint in ('truth','first'):
        print(endpoint,'groups (hits,cost), unrestricted, at 5%',ceiling(rows,endpoint))


if __name__=='__main__':
    for node in INDEX:
        print(node)
        report(collect(BASE/node))
