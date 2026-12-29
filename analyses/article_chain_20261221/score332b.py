"""Audit matched registration deadlines, predictions and output digests."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from score332 import check, percentile, verify


def audit(root):
    old = verify(root)
    seal = json.loads((HERE/'seal332b.json').read_text('utf8'))
    path = root/'delivery.sqlite'
    check(sha256(path.read_bytes()).hexdigest()==seal['delivery'])
    for k,v in seal['code'].items():
        folder = HERE.parents[1]/'experiments/article2-attack-state-lab-v02' if k.startswith('phase_') else HERE
        check(sha256((folder/k).read_bytes().replace(b'\r\n',b'\n')).hexdigest()==v)
    db = sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)
    db.execute('pragma temp_store=memory')
    check(db.execute('pragma integrity_check').fetchall()==[('ok',)])
    trace = sha256()
    for j,a,d in db.execute('select j,a,d from delivery order by rowid'):
        trace.update(struct.pack('<II',j,a)+d)
    check(trace.hexdigest()==seal['predictions'])
    check(db.execute('select count(*) from delivery').fetchone()==(14400,))
    counts = defaultdict(Counter)
    samples = defaultdict(list)
    keys = json.loads((root/'keys.json').read_text('ascii'))
    check(len(keys)==4800)
    for j,_,n,o,k,_,c,_ in keys:
        truth = (k if k==o else 1) if c=='twins' else (1 if k==o else k)
        data = db.execute('select * from delivery where j=? order by a',(j,)).fetchall()
        check([r[1] for r in data]==[0,1,2])
        baseline = data[0]
        read0 = baseline[7]-baseline[4]
        use0 = baseline[8]-baseline[4]
        check(baseline[9]==b'[]' and 0<=read0<=use0)
        saved, = old.execute('select saved from outcome where j=? and arm=0',(j,)).fetchone()
        check(all(r[-1]==sha256(saved).digest() for r in data))
        forecast, = old.execute('select decision from timing where j=? and arm=1',(j,)).fetchone()
        tags = [c,c+'/'+str(n),c+'/q'+str(truth.bit_length()-1)]
        successes = []
        for arm,row in zip(('standard','bound'),data[1:]):
            _,_,s,p,t,i,r,b,u,d,_ = row
            check(s<=p<=t<=i<=r<=b<=u)
            ((kinds,roles,stop),) = json.loads(d)
            check(not stop)
            check(c in ('base','twins') or kinds==[63]*4 and roles[1:6]==[63]*5)
            pre = i<r<b and r-t<250000000
            passed = pre and r-t<use0
            strict = passed and r-t<read0
            right = roles[3]==truth
            success = passed and right
            successes.append(success)
            for tag in tags:
                counts[tag+'/'+arm].update(n=1,same_as_original=int(d==forecast),
                    correct=int(right),pre=int(pre),timely=int(passed),timely_correct=int(success),
                    strict_correct=int(strict and right),excluded=int(not (roles[3]&truth)),
                    within_paired_use=int(r-t<use0),ties=int(i==r or r==b),
                    within_250ms=int(r-t<250000000),full_before_use=int(r-s<use0))
            if c in ('base','twins'):
                for label,value in [('prep',p-s),('registered',r-t),('full',r-s),('use0',use0),('read0',read0)]:
                    samples[str(n)+'/'+arm+'/'+label].append(value)
        for tag in tags:
            counts[tag+'/matched'].update(n=1,equal=int(data[1][9]==data[2][9]),
                gain=int(successes==[False,True]),loss=int(successes==[True,False]))
    for d in counts.values():
        if 'excluded' in d:
            d['pass'] = d['timely_correct']*5>=d['n']*4 and d['excluded']*20<=d['n']
    db.close()
    old.close()
    return dict(counts=counts,ns={k:percentile(v) for k,v in samples.items()})


if __name__=='__main__':
    data = json.dumps(audit(Path(sys.argv[1]).resolve()),sort_keys=True,indent=2)
    with (HERE/'scores332b.json').open('x',encoding='utf8',newline='\n') as output:
        output.write(data+'\n')
    print(sha256(data.encode('ascii')).hexdigest())
