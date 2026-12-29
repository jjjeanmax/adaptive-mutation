"""Check completeness of the exact consumer binary set without retrieving binaries."""
from collections import Counter, defaultdict
from datetime import datetime
import json
from pathlib import Path
import sys
import re
from control304 import assemble,analyze,DAYS,LEGACY
from repeat304 import samples
from archive304 import HERE,UTC,history,release,digest,require,selected,write
from predict304 import model,info,stamp


def inventory(raw):
    entries=raw.decode('utf8').split('Checksums-Sha256:\n')[1].split('\nBuild-')[0].splitlines()
    result=[]
    for line in entries:
        sha,size,file=line.split()
        if file.endswith(('_amd64.deb','_all.deb')):
            result.append((file.split('_')[0],int(size),sha))
    return tuple(sorted(result))


def check(cache,row,r,catalog,allow_release,runtime='libasound2'):
    cutoff,name,version,_,_,_=row
    task=model.Task(name,version,'amd64',stamp(cutoff))
    item=history(cache,row)
    if not item and allow_release:
        item=release(cache,row)
    if not item or not item[2]:
        return 'unknown',{}
    run,pub,raw=item
    require(r['wanted']==pub['source_package_version']==run['source_package_version'])
    deps=info(raw,run)
    t1,t2=stamp(pub['date_published']),stamp(run['datebuilt'])
    prior=model.Previous(run['source_package_name'],run['source_package_version'],
                        run['arch_tag'],t1,t2,max(t1,t2),True,tuple(deps))
    products=inventory(raw)
    facts=dict(n=len(products),checked=[],fingerprint=digest(json.dumps(products).encode()))
    hypothesis='unknown'
    for day in dict.fromkeys((r['day'],DAYS[4])):
        instant=datetime.strptime(day,'%Y%m%dT%H%M%SZ').replace(tzinfo=UTC)
        if not prior.received<stamp(instant.isoformat())<task.accepted:
            continue
        found=[]
        matches=catalog[day,name].get(prior.revision,{})
        for locator,(related,sha,size) in matches.items():
            present=(any(LEGACY.fullmatch(x) for x in related)
                     if r['alt']=='event' else runtime in related)
            found.append(model.Product(locator.rsplit('/',1)[1],size,sha,present))
        idx=model.ConsumerIndex(name,prior.revision,'amd64',stamp(instant.isoformat()),tuple(found))
        hypothesis=model.product_context(task,prior,products,idx,r['alt'])
        facts['checked'].append([day,len(set(p.unit for p in found)),hypothesis,
                              sorted({p.unit for p in found if p.requires_legacy})])
        if hypothesis!='unknown':
            break
    return hypothesis,facts


def ceiling(rows,key):
    cells=defaultdict(Counter)
    for r in rows:
        cells[key(r)][r['reason']]+=1
    return sum(max(c.values()) for c in cells.values())


def audit(rows):
    return {name:ceiling(rows,key) for name,key in dict(
        operation=lambda r:tuple(r['query']),number=lambda r:r['ordinal'],
        day=lambda r:r['dispatch'][:10],name=lambda r:r['source'],
        batch=lambda r:r['at'][:10],sequence=lambda r:tuple(r['prefix']),
        snapshot=lambda r:r['answers']['complete']).items()}


def main(cache):
    group,extracted,index=assemble(cache)
    require(json.loads((HERE/'controls304.json').read_text('utf8'))==dict(**extracted,score=analyze(group)))
    rows=selected(cache)[:34]+samples(cache)
    recorded=[]
    for i,(r,row) in enumerate(zip(group,rows,strict=True)):
        answer,facts=check(cache,row,r,index,i<34)
        base=r['arm']
        main='unknown'
        if facts and facts['checked'] and facts['checked'][0][0]==r['day']:
            main=facts['checked'][0][2]
        r['answers']=dict(recent=main,complete=answer,
                          fallback=base if answer=='unknown' else answer,
                          aligned=answer if answer==base else 'unknown')
        recorded.append(dict(job=r['job'],**facts,predictions=r['answers']))
    data=dict(records=recorded,score=analyze(group),
              ceiling=dict(april=audit(group[:34]),repeated=audit(group[34:]),
                           late=audit([r for r in group[34:] if r['accepted']>'2024-03-30'])))
    write('exact304.json',data)
    for k in ('april','late','repeated'):
        print(k,{arm:dict(v['labels']) for arm,v in data['score'][k].items()})
    print(data['ceiling'])


if __name__=='__main__':
    main(Path(sys.argv[1]))
