"""Open a sealed run read-only. Reconstruct outputs independently of the estimator."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

HERE = Path(__file__).resolve().parent
K = ('operands','probes','exact','separating')
M = ('order',*K,'cautious','unbound')
A = ('none','monitor','operands','probes','phase','direct')
CASES = ('base','twins','missing','program_changed','order_changed')
PAIRS = ((1,1),(8,8),(32,32),(1,8),(1,32))


def check(ok):
    if not ok:
        raise ValueError('invalid archive')


def verify(root):
    seal = json.loads((HERE/'seal332.json').read_text('utf8'))
    lab = HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
    for k,v in seal['files'].items():
        check(sha256((root/k).read_bytes()).hexdigest()==v)
    for k,v in seal['code'].items():
        path = (lab if k.startswith('phase_') else HERE)/k
        check(sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()==v)
    db = sqlite3.connect((root/'measurements.sqlite').as_uri()+'?mode=ro',uri=True)
    db.execute('pragma temp_store=memory')
    check(db.execute('pragma integrity_check').fetchall()==[('ok',)])
    h = sha256()
    for j,a,decision in db.execute('select j,arm,decision from timing order by j,arm'):
        h.update(struct.pack('<II',j,a)+decision)
    check(h.hexdigest()==seal['predictions'])
    return db


def reference(db):
    result = {}
    for doc,blob in db.execute('select * from inputs'):
        b,n = divmod(doc,1024)
        check(0<=b<24 and n in (16,256) and len(blob)==12*n)
        x,y,z = zip(*struct.iter_unpack('<III',blob))
        cost = [q*p for q,p in zip(y,z)]
        result[b,n] = {k:struct.pack('<%dq'%n,*v) for k,v in ((1,cost),(8,x),(32,y))}
        check(len(set(result[b,n].values()))==3)
    check(len(result)==48)
    return result


def percentile(values):
    seq = sorted(values)
    return [seq[(len(seq)*p-1)//100] for p in (50,95,100)]


def assess(root):
    db = verify(root)
    outputs = reference(db)
    keys = json.loads((root/'keys.json').read_text('ascii'))
    jobs = set(product(range(24),(16,256),PAIRS,range(4),CASES))
    check(len(keys)==len(jobs)==4800)
    for table,n in [('outcome',28800),('timing',28800),('stimulus',4800)]:
        check(db.execute('select count(*) from '+table).fetchone()[0]==n)
    masks = defaultdict(Counter)
    paired = defaultdict(dict)
    timings = defaultdict(Counter)
    policies = defaultdict(Counter)
    kinds = defaultdict(Counter)
    timing_samples = defaultdict(list)
    differences = Counter()
    tasks = {}
    for index,(j,b,n,o,k,f,c,arms) in enumerate(keys):
        check(j==index and sorted(arms)==list(range(6)))
        jobs.remove((b,n,(o,k),f,c))
        stimulus, = db.execute('select pair from stimulus where j=?',(j,)).fetchone()
        reg,actual = json.loads(stimulus)
        key = b,n,o,k,f,('base' if c=='twins' else c)
        check(tasks.setdefault(actual[0][0],key)==key)
        check(actual[0][1:]==[2,n+1024*b,1,1,2] and actual[1]==o)
        if c in ('base','twins'):
            check(reg==actual)
        elif c=='missing':
            check(reg is None)
        elif c=='program_changed':
            check(reg[0][1]==1 and reg[2:]!=actual[2:] and reg[1]==o)
        elif c=='order_changed':
            check(reg[0][-1]==1 and reg[1]!=o and reg[2:]==actual[2:])
        role = (k if o==k else 1) if c=='twins' else (1 if o==k else k)
        rows = list(db.execute("""select arm,seen,prepared,t0,issued,registered,reading,
               decision,used,saved from timing join outcome using(j,arm)
               where j=? order by arm""",(j,)))
        check(len(rows)==6 and [r[0] for r in rows]==list(range(6)))
        check(sorted(range(6),key=lambda a:rows[a][3])==arms)
        control = rows[0]
        read0 = control[6]-control[3]
        use0 = control[8]-control[3]
        check(control[7]==b'[]' and 0<=read0<=use0)
        check(control[9]==outputs[b,n][k])
        decisions = []
        for a,seen,prepared,t0,issue,t1,read,box,used,saved in rows:
            check(seen<=prepared<=t0<=read)
            stop = saved is None
            check((stop and used==0) or (not stop and read<=used and saved==control[9]))
            decisions.append(stop)
            p = policies[c+'/'+A[a]]
            p.update(n=1,ordinary=int(role==1),extra=int(role!=1),different=int(o!=k),
                     harmed=int(role==1 and stop),prevented=int(role!=1 and stop),
                     delivered_extra=int(role!=1 and not stop),stopped_difference=int(o!=k and stop))
            if not a:
                check(not stop)
                continue
            ((fo,ph,blocked),) = json.loads(box)
            check(len(fo)==4 and len(ph)==7 and blocked is stop and (a!=1 or not stop))
            check(t0<=issue<=t1<=read)
            if c not in ('base','twins'):
                check(fo==[63]*4 and ph[1:6]==[63]*5 and not stop)
            elapsed = t1-t0
            valid = issue<t1<read and elapsed<250000000
            timely = valid and elapsed<use0
            strict = timely and elapsed<read0
            p.update(timely_prevented=int(role!=1 and stop and timely),
                     timely_harmed=int(role==1 and stop and timely))
            t = timings[str(n)+'/'+A[a]]
            t.update(n=1,timely=int(timely),strict=int(strict),registered=int(valid),
                     tied=int(issue==t1 or t1==read),blocked=int(stop),late_stops=int(stop and not timely))
            if a!=1:
                continue
            for key,ns in [('paired_use',use0),('paired_read',read0),('registration',elapsed),
                           ('preparation',prepared-seen),('full',t1-seen)]:
                if c in ('base','twins'):
                    timing_samples[str(n)+'/'+key].append(ns)
            if c in ('base','twins'):
                paired[b,n,o,k,f][c] = (stimulus,box,control[9],role)
            for name,pred in zip(K,fo):
                for sub in (c,c+'/form'+str(f),c+'/kind'+str(k)):
                    kinds[sub+'/'+name].update(n=1,correct=int(pred==k),unknown=int(pred==63),
                                                wrong=int(pred not in (k,63)),timely_correct=int(pred==k and timely))
            for name,mask in zip(M,ph):
                for sub in (c,c+'/q'+str(role.bit_length()-1)):
                    masks[sub+'/'+name].update(n=1,correct=int(mask==role),timely_correct=int(mask==role and timely),
                        ambiguous=int(mask.bit_count()>1),excluded=int(not(mask&role)),strict_correct=int(mask==role and strict))
        differences[c] += int(decisions[4]!=decisions[5])
    db.close()
    check(not jobs and len(paired)==960 and len(tasks)==3840)
    pairs = Counter()
    for unit in paired.values():
        u,v = unit['base'],unit['twins']
        check(u[0]==v[0] and u[2]==v[2])
        pairs.update(n=1,opposite=int(u[3]!=v[3]),same_input=1,same_prediction=int(u[1]==v[1]))
    for d in masks.values():
        d['pass'] = d['timely_correct']*5>=d['n']*4 and d['excluded']*20<=d['n']
    return dict(pairs=pairs,policy_differences=differences,policies=policies,phases=masks,kind=kinds,
                timing=timings,ns={k:percentile(v) for k,v in timing_samples.items()})


if __name__=='__main__':
    payload = json.dumps(assess(Path(sys.argv[1]).resolve()),sort_keys=True,indent=2)
    with (HERE/'scores332.json').open('x',encoding='utf8',newline='\n') as f:
        f.write(payload+'\n')
    print(sha256(payload.encode('ascii')).hexdigest())
