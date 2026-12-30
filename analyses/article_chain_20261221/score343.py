"""Join the frozen decisions with independently read SQLite effects."""
from collections import Counter,defaultdict
from hashlib import sha256
import itertools
import json
from pathlib import Path
import sqlite3
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import live343 as l
from live343 import DIR,HERE,check,hashfile

OUT=HERE/'scores343.json'


def oracle(job, seq):
    need=job['needs']
    ran={k:i for i,k in enumerate(seq)}
    ranks={slot:sorted(ran[j] for j in ran if (mask>>j)&1)[threshold-1]
           for slot,mask,threshold in need}
    return {slot for slot,v in ranks.items() if v==min(ranks.values())}


def verify(job,pred,db,doc):
    run=pred['run']
    log=list(db.execute('SELECT k,bucket FROM traces WHERE run=? ORDER BY seq',(run,)))
    check(log==list(zip(job['seq'],job['ranks'],strict=True)))
    slots=oracle(job,job['seq'])
    won,cost,begin,applied=db.execute('SELECT who,cost,beg,applied FROM outcomes WHERE run=?',
                                      (run,)).fetchone()
    check(won in slots and (len(slots)==1 or won==job['tie']))
    check(cost==sum(row[2]*row[3] for row in doc))
    check(pred['start']<=begin==pred['begin']<=applied==pred['use'])
    details=list(db.execute('SELECT k,val FROM details WHERE run=? ORDER BY k',(run,)))
    # Infer use from the actual output, not assignment or winner.
    labels=[i for i in range(3) if details==([(row[0],row[i]) for row in doc] if i else [])]
    check(len(labels)==1)
    actual=labels[0]
    key=next(x for x in job['channels'] if int(x)!=won) if job['tag'] in (
        'revision','swap') else str(won)
    check(actual==job['channels'][key])
    if job['arm']=='control':
        return won,actual,None
    table=pred['order']
    check(table==[sum(1<<j for j,v in log if v<dict(log)[k]) for k in range(len(log))])
    check(pred['complete']==(job['tag']!='loss'))
    check(pred['active']==job['scope'][:-1]+[2 if job['tag']=='revision' else 1])
    check(pred['start']<=pred['arrival']<=pred['sent']<=pred['received']<=pred['registered'])
    buckets=[[j for j,z in log if z==k] for k in sorted(set(job['ranks']))]
    allowed=set()
    for seqs in itertools.product(*(itertools.permutations(b) for b in buckets)):
        allowed.update(oracle(job, list(itertools.chain(*seqs))))
    direct=[s for s,m,k in job['needs'] if sum((m>>j)&1 for j in buckets[0])>=k]
    if not pred['complete'] or pred['arrival']-pred['start']>250_000_000:
        allowed=set()
    check(set(pred['raw'])==allowed or (not pred['raw'] and
          pred['sent']-pred['start']>250_000_000))
    if pred['active']!=job['scope'] or pred['registered']-pred['start']>250_000_000:
        allowed=set()
    check(set(pred['slots'])==allowed)
    check(set(pred['projected'])=={job['channels'][str(s)] for s in allowed})
    # Coarse rule can certify a choice only if the first bucket is unambiguous.
    return won,actual,(direct if pred['complete'] and len(direct)==1 and
                        pred['active']==job['scope'] else [])


def dist(v):
    a=sorted(v)
    return dict(n=len(a),minimum=a[0],median_hi=a[len(v)//2],p95=a[(95*len(a)-1)//100],maximum=a[-1])


def units(row,k,v,y):
    # No evidence means all values compatible.
    row[k+'_correct']+=int(v==[y])
    row[k+'_excluded']+=int(bool(v) and y not in v)
    row[k+'_unknown']+=int(len(v)!=1)


def compute(pin):
    check(hashfile(DIR/'seal.json')==pin)
    seal=json.loads((DIR/'seal.json').read_text('utf8'))
    check(seal['pins']==l.pins())
    check(set(seal['files'])=={'actual.sqlite','predictions.z','assignments.z'})
    for k,h in seal['files'].items():
        check(hashfile(DIR/k)==h)
    db=sqlite3.connect((DIR/'actual.sqlite').as_uri()+'?mode=ro&immutable=1',uri=True)
    check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)])
    a=json.loads(zlib.decompress((DIR/'assignments.z').read_bytes()))
    f=json.loads(zlib.decompress((DIR/'predictions.z').read_bytes()))
    check(len(f)==seal['n']==6144 and db.execute('select count(*) from outcomes').fetchone()==(len(f),))
    refs={}
    observations=[]
    paired=defaultdict(list)
    totals=defaultdict(Counter)
    spans=defaultdict(list)
    pair_totals=defaultdict(Counter)
    classes=defaultdict(Counter)
    for i,(job,pred) in enumerate(zip(a['jobs'],f,strict=True)):
        check(pred['run']==i)
        won,actual,direct=verify(job,pred,db,a['docs'][str(job['block'])])
        key=job['pair'],job['member']
        if job['arm']=='control':
            check(key not in refs)
            refs[key]=(won,actual,pred['begin']-pred['start'],pred['use']-pred['start'])
        else:
            observations.append((key,job,pred,won,actual,direct))
    check(len(refs)==1536)
    for key,job,pred,won,actual,direct in observations:
        ref=refs[key]
        check((won,actual)==ref[:2])
        group=job['tag']+'/'+job['arm']
        t=totals[group]
        t['n']+=1
        elapsed=pred['registered']-pred['start']
        known=pred['slots']
        condition=pred['projected']
        timely=elapsed<=250_000_000 and pred['registered']<pred['begin']
        strict=timely and elapsed<ref[2]
        early_use=timely and elapsed<ref[3]
        units(t,'winner',known,won)
        units(t,'field',condition,actual)
        units(t,'direct',direct,won)
        t.update(timely=timely,strict=strict,early_use=early_use,
                 timely_winner=timely and known==[won],strict_winner=strict and known==[won],
                 timely_field=timely and condition==[actual],within250=elapsed<=250_000_000,
                 before_apply=pred['registered']<pred['use'])
        for name,value in [('registration',elapsed),('before_read',pred['begin']-pred['registered']),
            ('control_read',ref[2]),('control_use',ref[3]),('read',pred['begin']-pred['start']),
            ('added',pred['begin']-pred['start']-ref[2]),('compute',pred['sent']-pred['arrival'])]:
            spans[group+'/'+name].append(value)
        paired[group,job['pair']].append((job,won,actual,dict(winner=known==[won],
              field=condition==[actual],direct=direct==[won],timely=timely and known==[won],
              strict=strict and known==[won],control_use=early_use and known==[won])))
        if job['tag']=='main':
            q=(0,3,5)[actual]
            target=classes[job['arm']+'/q'+str(q)]
            target.update(n=1,exact=condition==[actual],timely=timely and condition==[actual],
                          excluded=bool(condition) and actual not in condition)
            if actual:
                # Duplicate the exact observations, change only interpretation.
                u=classes[job['arm']+'/authorized_extra']
                u.update(n=1,exact=condition==[0],excluded=bool(condition) and 0 not in condition)
    for (group,_),values in paired.items():
        check(len(values)==2)
        (a1,w1,v1,r1),(a2,w2,v2,r2)=values
        check(a1['member']!=a2['member'] and all(a1[k]==a2[k] for k in
                ('scope','block','needs','channels','arm','tag')))
        if a1['tag']=='main':
            check(w1!=w2 and v1!=v2)
        z=pair_totals[group]
        z.update(n=1,distinct_slot=w1!=w2,distinct_field=v1!=v2)
        for k in r1:
            z[k]+=int(r1[k] and r2[k])
    db.close()
    check(hashfile(DIR/'seal.json')==pin and all(hashfile(DIR/k)==h for k,h in seal['files'].items()))
    return dict(pin=pin,records=len(f),totals=totals,pairs=pair_totals,
        conditional=classes,times_ns={k:dist(v) for k,v in spans.items()})


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    raw=(json.dumps(compute(sys.argv[1]),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[2:]:
        with OUT.open('xb') as fh:
            fh.write(raw)
    check(raw==OUT.read_bytes())
    print(sha256(raw).hexdigest())
