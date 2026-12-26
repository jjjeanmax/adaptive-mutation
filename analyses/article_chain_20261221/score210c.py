"""Reconcile both locked runs, then attach classroom labels and prior arrival times."""
from collections import Counter,defaultdict
from pathlib import Path
import sys
import capture210c as c
from capture210c import ev,t,p,v,digest,check,HERE,qualify
import score209 as old
import score209c as sums
import score210b as changed

PINS = ['319861f00261f96c38f6bd0c4c2f754fc33263f606769368760cd582ff8e5b5d',
        '26e5d703b7d801969c800938c7b7a5fc2782c55ae86ee59843f56cce364c9e09']


def verify():
    names = ('sealed210c','sealed210c2')
    check([digest(HERE/(k+'.json')) for k in names]==PINS)
    a,b = (p.c.read(k) for k in names)
    check(a['r08']==b['r08'] and a['connections']==b['connections'] and b['pins']==c.pins())
    correction = 0
    for left,right in zip(t.unpack(a['service']),t.unpack(b['service']),strict=True):
        for x,y in zip(left,right,strict=True):
            if x!=y:
                check(x==['other','conflict',63] and y==['other','observed',63])
                correction += 1
    check(correction==3456)
    return b


def service(records):
    files,_,jobs,_ = ev.load(ev.TRIAL/'eve_service_measured')
    counts = defaultdict(Counter)
    labels = []
    for job,truth in zip(jobs,files['truth'],strict=True):
        check(all(job[k]==truth[k] for k in job) and len(truth['bits'])==4)
        labels.extend(truth['bits'])
    for i,(l,row) in enumerate(zip(labels,records,strict=True)):
        check(type(l) is int and l in range(6))
        y = int(ev.PHASES[l][1])
        channel = l%3==2
        for arm,(kind,status,mask) in zip(c.ARMS,row,strict=True):
            for tag in ('all','channel' if channel else 'other','q'+str(y)):
                counts[arm+'/'+tag].update(n=1,across=int(kind=='across'),other=int(kind=='other'),
                                           unknown=int(kind=='unknown'),conflict=int(status=='conflict'),
                                           correct=int(mask==1<<y),excluded=int(not mask & 1<<y))
    return counts


def local():
    sums.run()
    changed.run()
    a = [r[3] for r in t.unpack(p.c.read('live209c')['observed'])]
    b = [rows[rep%2][2] for (rows,_),(_,_,rep) in zip(
         t.unpack(p.c.read('live210b')['observed']),changed.m.schedule(),strict=True)]
    return {k:dict(n=len(rows),before=sum(not z&1 for z in rows),
                   after=sum(not qualify(z).phases&1 for z in rows),
                   correct=sum(qualify(z).phases==1 for z in rows))
            for k,rows in [('209c',a),('210b',b)]}


def run(root):
    doc = verify()
    check(digest(HERE/'sealed206.json')==t.FROZEN and digest(HERE/'live209.json')==old.PIN)
    frozen = p.c.read('sealed206')['jobs']
    validation = p.c.read('sealed209')
    times = p.c.read('live209')['records']
    counts = defaultdict(Counter)
    nr = 0
    for i,rec in enumerate(v.p.archives.m.source(root)):
        groups = p.source(rec)[1]
        refs = old.old.prior.b.reference(rec)
        pairs,_ = old.old.prior.b.groups(refs)
        for mode in v.MODES:
            key = f'{mode}/{i}/pair'
            original = old.old.predictions(frozen[key],len(refs))
            current = t.unpack(doc['r08'].pop(key))
            check(len(current)==len(refs) and current==[qualify(x).phases for x in original])
            chosen,w,_ = old.join(times.pop(key),groups,nr,original,validation['records'][key]['prepared'])
            nr += 1
            for arm,records in [('base',original),('guarded',current)]:
                hits = []
                ontime = []
                for j,(value,ref) in enumerate(zip(records,refs,strict=True)):
                    seen,strict,before = w['early'][j]
                    y = ref[3]
                    hit = value==1<<y
                    error = not value & 1<<y
                    hits.append(hit)
                    ontime.append(seen and strict and hit)
                    for tag in ('all','q'+str(y)):
                        counts[mode+'/'+arm+'/'+tag].update(
                            n=1,correct=int(hit),ambiguous=int(value.bit_count()>1),excluded=int(error),
                            singleton_q4=int(value==16),used_error=int(seen and error),
                            timely=int(ontime[-1]),before_control=int(ontime[-1] and before),
                            changed=int(original[j]!=value))
                for label,left,right,_ in pairs:
                    if label==4:
                        counts[mode+'/'+arm+'/matched'].update(
                            n=1,correct=int(hits[left] and hits[right]),
                            timely=int(ontime[left] and ontime[right]))
    check(nr==24 and not doc['r08'] and not times)
    return dict(seals=PINS,connections=doc['connections'],classroom=service(t.unpack(doc['service'])),
                r08=counts,local=local(),new_measurement=False,corporate=None)


if __name__=='__main__':
    t.save('score210c',run(Path(sys.argv[1])),sys.argv[2:])
