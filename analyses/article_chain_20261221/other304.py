"""Recheck consumer mechanism on a held-out family, without refitting."""
import json
from pathlib import Path
import sys
from collections import Counter
import itertools
from archive304 import HERE,write,require
from repeat304 import samples,available
from predict304 import model
from direct304 import audit_one,summarize
from score304 import collect,outcome,compare


def totals(rows):
    tally={}
    for arm in rows[0]['arms']:
        pairs=[(x,y) for x,y in itertools.product(rows,repeat=2) if x['reason']!='xz'
               and y['reason']=='xz' and x['source']==y['source']]
        tally[arm]=dict(overall=Counter(outcome(x['arms'][arm],x['reason']) for x in rows),
                        pairs=Counter(compare(x['arms'][arm],y['arms'][arm]) for x,y in pairs),
                        by_class={lab:Counter(outcome(x['arms'][arm],x['reason']) for x in rows
                                  if x['reason']==lab) for lab in sorted({x['reason'] for x in rows})})
    return tally


def old_groups():
    data=json.loads((HERE/'observations304.json').read_text('utf8'))['rows']
    manifests=json.loads((HERE/'exact304.json').read_text('utf8'))['records']
    old=json.loads((HERE/'controls304.json').read_text('utf8'))['records']
    rows=data[:34]+data[46:]
    for i,(r,m,h) in enumerate(zip(rows,manifests,old,strict=True)):
        require(r['job']==m['job']==h['job'])
        family='event' if i<34 else 'sound'
        history=h['answers']['history']
        def rule(fallback):
            return model.joint_requirement(history,m['predictions']['complete'],
                                           family=family,fallback=fallback)
        r['arms']=dict(history=history,combined=rule(True),strict=rule(False))
    return rows


def main(cache):
    chosen=samples(cache,paired=True)
    records=json.loads((HERE/'transfer304.json').read_text('utf8'))['forecasts']
    rows=[]
    proofs={}
    evidence=[]
    for row,p in zip(chosen,records,strict=True):
        _,run=available(cache,row)
        r=collect(cache,row,run)
        require((r['job'],r['notice'],r['dispatch'],r['source'],r['revision'])==
                (p['job'],p['notice'],p['dispatch'],p['name'],p['version']))
        r['arms']=p['arms']
        r.update(history=p['arms']['history'],fallback=p['arms']['combined'])
        rows.append(r)
        ev,proof=audit_one(cache,run,r)
        evidence.append(ev)
        proofs[r['job']]=proof
    old=old_groups()
    require(not {z['source'] for z in old}&{z['source'] for z in rows})
    pairs=summarize(rows,proofs)
    samples_by_job={}
    for pair in pairs['per_pair']:
        for job in pair['jobs']:
            k=pair['first']
            samples_by_job.setdefault(str(job),{})[k]=proofs[job][k]
    tables={k:totals(subset) for k,subset in [('original',old[:34]),('triple',old[34:]),
              ('subsequent',[r for r in old[34:] if r['dispatch']>'2024-03-30']),('test',rows)]}
    write('other304.json',dict(records=rows,confirmation=evidence,matched=pairs,
          examples=samples_by_job,tables=tables))
    for k in tables:
        print(k,tables[k]['combined'])
    print(pairs['receiver'])


if __name__=='__main__':
    main(Path(sys.argv[1]))
