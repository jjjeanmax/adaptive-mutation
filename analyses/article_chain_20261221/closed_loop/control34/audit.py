"""Audit the two node archives. No access to real objects or code execution."""
from collections import Counter
from contextlib import closing
from hashlib import sha256
from itertools import product
import json
from statistics import median
import sqlite3

from adapter import AGE, BASE, MODES, RULES, PHASES, decide, usable, wire
from transfer import pins
from source_history import collected_sources


INDEX = {
    'observed': ('4e47c1e6f3a16c6ff4b7b1030a4ff987626e184a943b466a638df9d5b6d98d4d',
                 '864a5c9fc3f68ecd9ba6969e3e5a07c8cb2f4f74e4c56f669d4506df453e9cb1'),
    'observed_mtd': ('4d830dddc3f248329f195aaa3736da2d2ba69d2cc45c4e84a45cf932dc3c402c',
                     '15260989a18938ae1088c2baddfe0160d2a016d9191ffb2f7006711923f6376e')
}


def check(test, why):
    if not test:
        raise ValueError(why)


def validate(schedule):
    check(len(schedule)==600 and set(m for a,b,m in schedule)==set(MODES),'conditions')
    for i,mode in product(range(2),MODES):
        group = [s[i] for s in schedule if s[-1]==mode]
        expected = product(range(1,6),range(1,6),range(2),range(2))
        check(Counter(tuple(g[:4]) for g in group)==Counter(expected),'transition balance')
        check(Counter(tuple(g[4:]) for g in group)==Counter({k:25 for k in product(range(2),repeat=2)}),
              'fault schedule')


def archive(node):
    root = BASE/node
    def read(name,expected):
        raw = (root/name).read_bytes()
        check(sha256(raw).hexdigest()==expected,name)
        return raw
    scheduled,checksum = INDEX[node]
    doc = json.loads(read('index.json',checksum))
    check(set(doc)=={'schedule.json','code.json','result.sqlite','received.jsonl','reference.jsonl',
                     'issued.jsonl'} and doc['schedule.json']==scheduled,'index')
    files = {k:read(k,v) for k,v in doc.items()}
    code = json.loads(files['code.json'])
    loaded = collected_sources(pins())
    check({'workflow_phase_review/task_control_input.py','adapter.py','PLAN.md','measure.py',
           'enrolled.py','transfer.py'}<=set(code)<=set(loaded),'code list')
    for name,value in code.items():
        check(sha256(loaded[name]).hexdigest()==value,name)
    schedule = json.loads(files['schedule.json'])
    validate(schedule)
    with closing(sqlite3.connect((root/'result.sqlite').as_uri()+'?mode=ro',uri=True)) as db:
        check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'database')
        grants = db.execute('SELECT * FROM orders').fetchall()
        orders = {tx:json.loads(data) for tx,data in grants}
        effects = {tx:row for tx,*row in db.execute('SELECT * FROM product')}
        check(len(grants)==len(orders)==len(effects)==2400,'tables')
    def lines(name):
        return [json.loads(v) for v in files[name+'.jsonl'].splitlines()]
    return list(zip(schedule,lines('issued'),lines('reference'),lines('received'),strict=True)),orders,effects


def verify_probe(mode,role,record,report,begin,cut):
    driver = {'basic':('internal','partner'),'delegate':('partner','partner'),
              'loss':('internal','partner'),'mixed':('both','either'),
              'same':('internal','internal'),'wrong':('partner','partner')}[mode][role]
    check(record['source']==record['driver']==driver,'executed function')
    truth = {'internal':[1,0,1,0,1],'partner':[1,1,0,0,1],
             'both':[1,0,0,0,1],'either':[1,1,1,0,1]}[driver]
    expected = [[a,b,y] for (a,b),y in zip([(1,1),(0,1),(1,0),(0,0),(1,1)],truth)]
    probes = report['samples']
    actual = [r[:3] for r in probes]
    if mode=='loss':
        check(any(expected[:i]+expected[i+1:]==actual for i in range(5)),'loss')
    else:
        check(actual==expected,'probe table')
    times = [begin,report['start'],*(r[3] for r in probes),report['seen'],cut]
    check(all(type(t) is int for t in times) and times==sorted(set(times)),'probe clock')


def inspect(spec,logs,refs,receipts,orders,effects,seen):
    a,b,mode = spec
    check(len(logs)==len(refs)==len(receipts)==2,'versions')
    first = [x['key'] for x in logs[0]['rows']]
    ids = list(first[0][:2])+[x[k] for x in first for k in (2,6)]
    last = 0
    reads = []
    prior = {}
    for v,(frame,reference,acks) in enumerate(zip(logs,refs,receipts)):
        begin,cut,issued = frame['begin'],frame['tick'],frame['issued']
        obs = frame['rows']
        check(len(obs)==len(acks)==len(reference)==2 and last<begin<cut<issued,'frame')
        replay = decide(obs,begin,cut)
        check(wire(replay)==wire(frame['answers']),'replay')
        for i,(r,ref,ack,plan) in enumerate(zip(obs,reference,acks,(a,b))):
            key = r['key']
            sid,epoch,task,tx,version,proc,cell = key
            ids.extend([tx,proc])
            op,role,flip = plan[v],plan[v+2],plan[v+4]
            check(key[:2]==first[0][:2] and [task,cell]==[first[i][2],first[i][-1]]
                  and version==str(v+1) and key==ack['key']==r['report']['key']==ref['key'],'binding')
            check(op==ref['op']==ref['operation'] and ref['role']==role and flip==ref['flip']
                  and r['mark'] is bool(role^flip),'assigned role')
            signed = orders[tx]
            order = r['order']
            stamp = order['received']
            permitted = mode in ('delegate','wrong') and role==0
            check(signed==dict(key=key,delegated=permitted,signed=signed['signed'],end=begin+AGE)
                  and ref['grant'] is permitted and begin<signed['signed']<stamp<r['report']['start']
                  and wire(order)==wire(dict(signed,received=stamp,delegated=permitted^(mode=='wrong'))),
                  'original order')
            verify_probe(mode,role,ref,r['report'],begin,cut)
            work = r['report']['work']
            expected = (None,['alpha'],[True],['match','alpha'],['peer',tx,'store'],['copy','record'])[op]
            dest,ver,value,read = effects[tx]
            check(cell==dest and ver==v+1 and wire(expected)==value==wire(work['product']),'readback')
            reads.append(read)
            times = [issued,ack['received'],ack['checked'],ack['applied'],ack['written']]
            check(all(type(t) is int for t in times) and times==sorted(times)
                  and ack['applied']<ack['written'],'clock')
            last = max(last,ack['written'])
            packet = dict(key=key,tick=cut,issued=issued,answers=replay[i])
            check(sha256(wire(packet)).hexdigest()==ack['sha']
                  and wire(usable(packet,key,begin,ack['checked']))==wire(ack['answers']),'receipt')
            applied = usable(packet,key,begin,ack['applied'])
            observed = {'items':1,'access':2,'channel':4,'content':3 if work['arg']=='alpha' else 5}[work['field']]
            check(observed==op,'mechanism')
            row = dict(op=observed,truth='q'+str(role*op),mark=r['mark'],answers=applied,
                       elapsed=ack['applied']-begin,issued=issued-begin,write=ack['written']-begin,
                       revised=applied!=ack['answers'],mode=mode,previous=prior.get(task))
            prior[task]=row
            yield row
    check(len(ids)==len(set(ids)) and set(ids).isdisjoint(seen),'duplicate')
    seen.update(ids)
    check(last<min(reads),'readback time')


def collect(node):
    data,*tables = archive(node)
    seen = set()
    return [r for pair in data for r in inspect(*pair,*tables,seen)]


def counts(rows,variant='mandate'):
    good = sum(r['answers'][variant]==[r['truth']] for r in rows)
    out = sum(r['truth'] not in r['answers'][variant] for r in rows)
    return len(rows),good,out,len(rows)-good-out


def shortcut(rows):
    results = Counter()
    for r in rows:
        a = r['previous']
        if a and a['op']!=r['op'] and a['mark']==r['mark']:
            results[r['truth']=='q'+str(r['op'])]+=1
    return results[True],results[False]


def report(rows):
    for mode in ('all',*MODES):
        g = [r for r in rows if mode=='all' or mode==r['mode']]
        print(mode,*(counts(g,m) for m in RULES),shortcut(g))
    for role in PHASES:
        g = [r for r in rows if r['truth']==role]
        n,c,e,other = counts(g)
        print(role,(n,c,e,other),5*c>=4*n and 20*e<=n)
    for changed in (True,False):
        g = [r for r in rows if r['previous'] and (r['truth']!=r['previous']['truth'])==changed]
        print('change',changed,len(g),[sum(all(v['answers'][m]==[v['truth']] for v in (r['previous'],r))
                                            for r in g) for m in RULES])
    for key in ('issued','elapsed','write'):
        times = [r[key] for r in rows]
        print(key,median(times),max(times),sum(t>=AGE for t in times))
    print('expiry while checking',sum(r['revised'] for r in rows))


if __name__=='__main__':
    for node in INDEX:
        print(node)
        report(collect(node))
