"""One-day metadata-only passive replay for PLAN386. Never fetch job logs or files."""
from collections import Counter
from datetime import datetime
import hashlib
from itertools import groupby
import json
from pathlib import Path
import sys
from urllib.request import Request, urlopen
from urllib.error import HTTPError

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_parallel_context import (Change,Registration,Execution,Finish,inspect,PriorPatterns)

REPO='open-mercato/cezar'
TARGET=1243317327
DAY='2026-12-26'
CI='.github/workflows/ci.yml'
CLEAN='.github/workflows/npm-preview-cleanup.yml'
EVENT='pull_request'
PUBLIC=(51900644971,51934512698,51958765492,51973489383)
DELAYS=(0,30,180,240)
NS=10**9
MARGIN=NS//2
STEP='Publish snapshot'
MAX=4800000


def require(ok,what):
    if not ok:
        raise ValueError(what)


def save(name,data):
    target=HERE/(name+'.json')
    if target.exists():
        require(json.loads(target.read_bytes())==data,'changed input or output')
    else:
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=1)
            f.write('\n')


def digest(data):
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def stamp(value):
    dt=datetime.fromisoformat(value)
    require(dt.tzinfo is not None,'timezone')
    return int(dt.timestamp())


def metadata(url):
    req=Request(url,headers={'Accept':'application/json','User-Agent':'Lab02-public-lifecycle-research'})
    with urlopen(req,timeout=22) as r:
        raw=r.read(MAX+1)
        require(len(raw)<=MAX,'response size')
        return json.loads(raw)


def actions(path):
    return metadata('https://api.github.com/repos/'+REPO+'/actions/'+path)


def registration(r):
    require(r['repository']['id']==TARGET and r['created_at'].startswith(DAY),'wrong population')
    ctx=Change(TARGET,(r.get('head_repository') or {}).get('id'),
               (r.get('actor') or {}).get('id'),r.get('event'),
               r.get('head_branch'),r.get('head_sha'))
    return Registration(r['id'],r['path'],ctx,stamp(r['created_at'])*NS)


def day():
    data={}
    total=None
    for page in range(1,11):
        value=actions(f'runs?created={DAY}&per_page=100&page={page}')
        if total is None:
            total=value['total_count']
        require(total==value['total_count'],'page drift')
        for r in value['workflow_runs']:
            entry=registration(r)
            require(entry.run not in data,'duplicate')
            data[entry.run]=entry
        if len(data)==total:
            break
    require(len(data)==total and all(i in data for i in PUBLIC),'incomplete day')
    return data


def jobs(run):
    page=actions(f'runs/{run}/attempts/1/jobs?per_page=100')
    rows=page['jobs']
    require(page['total_count']==len(rows),'job pagination')
    require(all(j['run_id']==run and j['run_attempt']==1 for j in rows),'wrong job attempt')
    return rows


def publication(rows):
    seen=[(j,s) for j in rows for s in j.get('steps',[])
          if s['name']==STEP and s.get('started_at') and s.get('conclusion')!='skipped']
    if len(seen)!=1:
        return None,'multiple' if seen else 'absent'
    j,s=seen[0]
    key=Execution(TARGET,j['run_id'],1,j['id'])
    return (stamp(s['started_at']),key,tuple(x['name'] for x in j['steps'])),'matched'


def cleanup(rows):
    matches=[j for j in rows if j['name']=='Remove pr-<N> dist-tag']
    if len(matches)!=1:
        return None
    j=matches[0]
    if not j.get('completed_at'):
        return None
    return Finish(Execution(TARGET,j['run_id'],1,j['id']),
                  stamp(j['completed_at'])*NS,j['conclusion']=='success')


def fetch(rows):
    todo={r.run for r in rows.values() if r.workflow==CI and r.change.event==EVENT}
    require(set(PUBLIC)<=todo,'public reference outside population')
    clean={r.run for r in rows.values() if r.workflow==CLEAN}
    print('registrations',len(rows),'eligible',len(todo),'cleanups',len(clean),flush=True)
    records,stops,status={},[],{}
    # Fetch the predeclared examples first. Do not silently drop inaccessible jobs.
    order=list(PUBLIC)+sorted(clean)+sorted(todo-set(PUBLIC))
    for run in order:
        try:
            batch=jobs(run)
        except HTTPError as exc:
            if exc.code not in (404,410):
                raise
            status[run]='http'+str(exc.code)
            continue
        if run in clean:
            item=cleanup(batch)
            if item:
                stops.append(item)
            status[run]='completed' if item else 'unknown'
        else:
            item,status[run]=publication(batch)
            if item:
                records[run]=item
    return todo,clean,records,stops,status


def evaluate(rows,records,stops,delay):
    finishes=[Finish(s.execution,s.arrived+delay*NS,s.success) for s in stops]
    catalog=[Registration(r.run,r.workflow,r.change,r.arrived+delay*NS)
             for r in rows.values()]
    # The current job supplies its own registration. The synthetic lag is
    # applied only to the observational channel for its peers.
    prior=PriorPatterns()
    output={}
    for at,items in groupby(sorted(records,key=lambda i:records[i][0]),key=lambda i:records[i][0]):
        samples=[]
        ids=[]
        for i in items:
            r=rows[i]
            _,task,_=records[i]
            observed=[v for v in catalog if v.run!=i]+[r]
            evidence,ended=inspect(task,1,at*NS,observed,finishes,margin=MARGIN)
            require(evidence.local_status=='unknown' and evidence.remaining==1,'cross-job retirement')
            done={e.run for e in ended if rows[e.run].workflow==CLEAN}
            link={v for v in evidence.exact if rows[v].workflow==CLEAN}
            require(done<=link,'unregistered finish')
            gaps=[at-s.arrived//NS for s in stops if s.execution.run in done]
            output[i]=dict(clean=bool(link),prior_finish=bool(done),lead=min(gaps,default=None),
                   version=any(rows[v].workflow==CLEAN for v in evidence.by_version),
                   initiator=any(rows[v].workflow==CLEAN for v in evidence.by_initiator),
                   exact_peers=len(evidence.exact),possible_peers=evidence.uncertain,
                   patterns=len(evidence.processes),distinct_version=len(evidence.by_version-evidence.exact),
                   distinct_actor=len(evidence.by_initiator-evidence.exact))
            samples.append((TARGET,CI,None if evidence.uncertain else evidence.processes))
            ids.append(i)
        for i,novel in zip(ids,prior.batch(at,samples),strict=True):
            output[i]['novel']=novel
    return output


def summary(ids,status,signals):
    table=[signals[k] for k in ids if k in signals]
    return dict(n=len(ids),steps=len(table),coverage=dict(Counter(status[k] for k in ids)),
                counts={field:sum(v[field] is True for v in table) for field in
                        ('clean','prior_finish','initiator','version','novel')},
                unknown_novel=sum(v['novel'] is None for v in table),
                extra_actor=sum(v['distinct_actor'] for v in table),
                extra_version=sum(v['distinct_version'] for v in table),
                uncertain=sum(v['possible_peers'] for v in table))


def calculate(rows):
    todo,clean,records,stops,status=fetch(rows)
    require(all(k in records for k in PUBLIC),'target missing')
    by_actor=rows[PUBLIC[-1]].change.actor
    before=stamp(DAY+'T15:24:00Z')*NS
    bg={i for i in todo if rows[i].arrived<before}
    same={i for i in bg if rows[i].change.actor==by_actor}
    sets={'all':todo,'background':bg,'same_actor':same,'remaining':todo-bg-{PUBLIC[-1]}}
    result=dict(total=len(rows),cleanups=dict(Counter(status[k] for k in clean)),
                attempts=len(records),registered=len(todo),public={},profiles={})
    pair=PUBLIC[0],PUBLIC[-1]
    require(all(rows[i].change.actor==by_actor for i in pair),'changed actor')
    result['same_steps']=records[pair[0]][2]==records[pair[1]][2]
    result['job_steps']=[len(records[i][2]) for i in pair]
    for i in PUBLIC:
        at,key,_=records[i]
        # Hash only used independently to check the revision join afterwards.
        result['public'][str(i)]=dict(job=key.job,at=at,revision=digest(rows[i].change.revision))
    for d in DELAYS:
        signals=evaluate(rows,records,stops,d)
        result['profiles'][str(d)]=dict(seal=digest(sorted(signals.items())),
                  groups={k:summary(v,status,signals) for k,v in sets.items()},
                  public={str(i):signals[i] for i in PUBLIC})
    return result


if __name__=='__main__':
    data=calculate(day())
    print('sealed',data['attempts'],digest(data))
    save('seal386',data)
