"""Transfer to a different dependency in 23 other projects. No current logs."""
from collections import defaultdict, Counter
from itertools import product
from pathlib import Path
import sys
import json
from repeat304 import samples,available
from archive304 import HERE,LAB,require,write,digest
from predict304 import stamp,info,model
from exact304 import check
from control304 import packages
from snap304 import collect,metadata,DAYS,DIST,SECTIONS

PACKAGE='libmpg123-0'


def main(cache):
    rows=samples(cache,paired=True)
    require(not set(r[1] for r in rows)&set(r[1] for r in samples(cache)))
    names={r[1] for r in rows}
    idx=defaultdict(lambda:defaultdict(dict))
    snap=collect(cache)
    require(all(snap))
    for day,dist,section in product((DAYS[1],DAYS[4],DAYS[5]),DIST,SECTIONS):
        for src,ver,unit,deps,sha,size in packages(metadata(cache,day,dist,section),
                                                   names,(PACKAGE,)):
            idx[day,src][ver][dist+'/'+section+'/'+unit]=(deps,sha,size)
    forecasts=[]
    for row in rows:
        cutoff,name,revision,_,month,num=row
        prev,run=available(cache,row)
        at=run['date_first_dispatched']
        require(stamp(at)>stamp(cutoff)+1000000)
        old='unknown'
        verified='unknown'
        facts={}
        prior={}
        if prev and prev[2]:
            job,p,raw=prev
            deps=info(raw,job)
            old='sound' if PACKAGE in deps else 'xz'
            prior=dict(job=int(job['self_link'].split('/')[-1]),version=job['source_package_version'],
                       published=p['date_published'],finished=job['datebuilt'],
                       list_sha256=digest(raw),former=deps.get(PACKAGE),current=deps.get(PACKAGE+'t64'))
            target=dict(alt='sound',wanted=prior['version'],day=DAYS[5] if cutoff>'2024-04-04' else DAYS[1])
            verified,facts=check(cache,row,target,idx,False,runtime=PACKAGE)
        def joint(history,fallback):
            return model.joint_requirement(history,verified,family='sound',fallback=fallback)
        forecasts.append(dict(name=name,version=revision,accepted=cutoff,notice=month+'/'+num,
            job=int(run['self_link'].split('/')[-1]),dispatch=at,prior=prior,info=facts,
            arms=dict(history=old,product=verified,combined=joint(old,True),
                      strict=joint(old,False),no_history=joint('unknown',True))))
    files=[HERE/n for n in ('PLAN304G.md','snap304.py','control304.py','exact304.py',
                            'repeat304.py','transfer304.py')]
    files.append(LAB/'phase_consumer_history.py')
    write('transfer304.json',dict(inputs={p.name:digest(p.read_bytes().replace(b'\r\n',b'\n')) for p in files},
                                  index=snap,forecasts=forecasts))
    print(len(forecasts),'forecasts')


if __name__=='__main__':
    main(Path(sys.argv[1]))
