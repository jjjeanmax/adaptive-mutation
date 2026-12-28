"""Passive replay, only main-branch updates and earlier public registry metadata."""
import json
from score289e import prefix
from activity296 import BRANCH,DOCUMENTS,required
from predict296 import inputs,ms,HERE,sha,check,save,sys,Path,PAIRS,pins as original
import phase_release_snapshot as model

OUT = HERE/'forecasts296c.json'
DELAYS = (0,250,1000,5000,10000,30000,60000)


def pins():
    paths = (Path(__file__),Path(model.__file__),BRANCH,DOCUMENTS,
             HERE/'activity296.py',HERE/'PLAN296C.md',HERE/'score289e.py')
    return original() | {p.name:sha(p) for p in paths}


def stream():
    requests,jobs,_,manifests,registered = inputs()
    changes = json.loads(BRANCH.read_bytes())
    records = json.loads(DOCUMENTS.read_bytes())
    for key,source in (('manifests',manifests),('registry',registered)):
        for group,entries in records[key].items():
            values = source.setdefault(group,{})
            for name,value in entries.items():
                check(values.setdefault(name,value)==value)
    for rev,name in required(changes,json.loads(PAIRS.read_bytes())):
        check(name in manifests[rev])
    check(all(a['after']==b['before'] and ms(a['at'])<ms(b['at'])
              for a,b in zip(changes,changes[1:])))
    return requests,jobs,changes,manifests,registered


def replay(data,lag,guard,*,blind=None):
    requests,jobs,changes,manifests,registered = data
    result = []
    prefix_jobs = prefix(jobs,[t-guard for t,_,_ in requests],'active',0,False)
    observed = {(row['run'],row['attempt']):{k:row[k] for k in ('revision','active','job')}
                for row in jobs}
    for at,name,proposed in requests:
        cut = at-guard
        context = model.Branch()
        seen = [entry for entry in changes if ms(entry['at'])+lag<cut]
        if blind=='branch':
            seen = seen[:-1]
        timeline = []
        for entry in seen:
            source = ms(entry['at'])
            timeline.append((source+lag,'update',(source,entry['before'],entry['after'])))
        if seen and blind!='manifest':
            rev = seen[-1]['after']
            declared = manifests.get(rev,{}).get(name)
            if declared:
                timeline.append((ms(seen[-1]['at'])+lag,'file',(rev,name,declared)))
        if blind!='registry':
            for version,stamp in registered.get(name,{}).items():
                if stamp and ms(stamp)<cut:
                    timeline.append((ms(stamp),'publication',(ms(stamp),name,version)))
        for when,method,args in sorted(timeline,key=lambda t:t[0]):
            getattr(context,method)(when,*args)
        if any(ms(e['at'])+lag==cut for e in changes):
            result.append(['unknown','unknown',None,None,None])
            continue
        direct = context.decide(cut,name,proposed)
        active = prefix_jobs[cut]
        if active and len(active)==1:
            selected, = active
            job = observed[selected]
            linked = context.decide(cut,name,proposed,job_revision=job['revision'],
                                    job_start=ms(job['active']))
            job_key = job['job']
        else:
            linked = model.Assessment()
            job_key = None
        result.append([direct.context.value,linked.context.value,direct.age,linked.changed,job_key])
    return result


def capture():
    data = stream()
    results = {f'{lag}/{guard}':replay(data,lag,guard) for lag in DELAYS for guard in (0,1000)}
    for lost in ('branch','manifest','registry'):
        results[lost] = replay(data,0,0,blind=lost)
    return dict(pins=pins(),rows=results)


if __name__=='__main__':
    save(OUT,capture(),sys.argv[1:])
    print(sha(OUT))
