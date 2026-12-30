"""One public time window. Store only blinded equality classes and event times."""
from collections import Counter, defaultdict
from datetime import datetime
import json
from hashlib import sha256
from pathlib import Path
import re
import sys
from urllib.request import urlopen
from urllib.error import HTTPError, URLError

HERE=Path(__file__).resolve().parent
RAW=Path('G:/dissertation/Lab02/series350/moz.json')
OUT=HERE/'moz350.json'
BASE='https://firefox-ci-tc.services.mozilla.com/api/'
DATE='2026-12-30T'
LOW,HIGH=DATE+'07:00',DATE+'08:15'
MODES=('production','testing')


def check(test):
    if not test:
        raise ValueError('incomplete or inconsistent source')


def get(url):
    try:
        with urlopen(BASE+url,timeout=12) as res:
            return json.load(res)
    except HTTPError as e:
        if e.code in (403,404,410):
            return {}
        raise


def url(key):
    check(re.fullmatch(r'[A-Za-z0-9_-]{22}',key))
    return 'queue/v1/task/'+key


def time(stamp):
    return int(datetime.fromisoformat(stamp.replace('Z','+00:00')).timestamp()*1000+.5) if stamp else None


def collect():
    sources,groups,keys={}, {}, set()
    rows=[]
    for mode,expected in zip(MODES,[26,18]):
        hook='code-review-'+mode
        batch=get('hooks/v1/hooks/project-relman/'+hook+'/last-fires')['lastFires']
        check(batch[-1]['taskCreateTime']<LOW and batch[0]['taskCreateTime']>=HIGH)
        selected=[x for x in batch if LOW<=x['taskCreateTime']<HIGH]
        check(len(selected)==expected)
        for item in selected:
            ident=item['taskId']
            check(ident not in keys and item['hookId']==hook)
            keys.add(ident)
            p=url(ident)
            task=get(p)
            status=get(p+'/status').get('status',{})
            stamp=time(item['taskCreateTime'])
            record=dict(hook=mode,stamp=stamp,available=bool(task and status))
            rows.append(record)
            if not task or not status:
                continue
            check(ident==status['taskId'])
            worker=task['metadata']['name']
            labels=[s for s in MODES if worker=='Code review publication ('+s+')']
            env=task['payload'].get('env',{})
            group=env.get('TRY_TASK_GROUP_ID')
            kind=env.get('ANALYSIS_MODE')
            runs=status['runs']
            start=min((time(x['started']) for x in runs if x.get('started')),default=None)
            end=max((time(x['resolved']) for x in runs if x.get('resolved')),default=None)
            record.update(label=labels[0] if labels else None,created=time(task['created']),
                          start=start,end=end,runs=len(runs),state=status['state'])
            if not group or not kind:
                continue
            if group not in sources:
                decision=get(url(group))
                path=decision.get('metadata',{}).get('source','')
                revision=re.search('/([0-9a-f]{40})/',path)
                sources[group]=(time(decision.get('created')),revision[1] if revision else None)
            created,version=sources[group]
            record.update(group=groups.setdefault(group,len(groups)),kind=kind,
                          source=bool(created and start and created<start and version))
            versions=[]
            for run in runs:
                endpoint=p+'/runs/'+str(run['runId'])+'/artifacts'
                listing=get(endpoint)
                if not listing:
                    record['listing_missing']=True
                    continue
                check(not listing.get('continuationToken'))
                if any(x['name']=='public/results/report.json' for x in listing['artifacts']):
                    report=get(endpoint+'/public/results/report.json')
                    head=(report.get('revision') or {}).get('head_changeset')
                    versions.append('equal' if version and version==head else
                                    'different' if version and head else 'unknown')
            record['reports']=versions
    return rows


def summary(rows):
    by=defaultdict(list)
    totals=defaultdict(Counter)
    for r in rows:
        mode=r['hook']
        c=totals[mode]
        c.update(n=1,available=r['available'])
        if not r['available']:
            continue
        c.update(matched_name=r['label']==mode, early=bool(r['start'] and r['stamp']<r['start']),
                 matched_stamp=r['stamp']==r['created'],retries=r['runs']>1,
                 **{r['state']:1})
        if 'group' not in r:
            continue
        c.update(with_group=1,version_source=r['source'],reports=len(r['reports']),
                 listing_missing=r.get('listing_missing',False))
        c.update(r['reports'])
        by[r['group'],r['kind']].append(r)
    pairs=Counter()
    for block in by.values():
        if len(block)!=2 or {x['hook'] for x in block}!=set(MODES):
            pairs.update(unpaired=len(block))
            continue
        x,y=sorted(block,key=lambda r:r['hook'])
        pairs.update(n=1, by_creation=x['created']<y['created'],
                     tied_creation=x['created']==y['created'],same_mode=x['label']==y['label'])
        if not all(r['start'] and r['end'] for r in block):
            pairs.update(no_clock=1)
            continue
        pairs.update(by_start=x['start']<y['start'],tied_start=x['start']==y['start'],
                     overlap=max(x['start'],y['start'])<min(x['end'],y['end']),
                     prior=all(r['stamp']<r['start'] and r['label']==r['hook'] for r in block),
                     both_before_first=max(r['stamp'] for r in block)<min(r['start'] for r in block),
                     same_source=all(r['source'] for r in block),
                     report_and_failure=x['reports']==['equal'] and not y['reports'] and
                        x['state']=='completed' and y['state']=='failed')
    return dict(pairs=pairs,totals=totals,groups=len({g for g,_ in by}))


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--capture']))
    if sys.argv[1:]:
        check(not RAW.exists() and RAW.parent.resolve(strict=True).drive.upper()=='G:')
        data=collect()
        with RAW.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=2)
    raw=RAW.read_bytes()
    result=summary(json.loads(raw))
    result['sha256']=sha256(raw).hexdigest()
    formatted=(json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(formatted)
    check(OUT.read_bytes()==formatted)
    print(formatted.decode())
