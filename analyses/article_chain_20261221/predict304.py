"""Compute forecasts using previous releases only. No current logs or final states."""
from datetime import datetime, timedelta
import re
import sys
from pathlib import Path
from archive304 import (selected,history,release,current,publications,require,iso,UTC,
                        match,HERE,LAB,ARCHES,write,digest)
import phase_consumer_history as model


def stamp(t):
    return int((iso(t)-datetime(1970,1,1,tzinfo=UTC))//timedelta(microseconds=1))


def info(data,job):
    lines = data.decode('utf-8').splitlines()
    def field(name):
        x, = [l[len(name)+2:] for l in lines if l.startswith(name+': ')]
        return x
    require(field('Source')==job['source_package_name'] and
            field('Version')==job['source_package_version'] and
            field('Build-Architecture')==job['arch_tag'])
    require(lines.count('Installed-Build-Depends:')==lines.count('Environment:')==1)
    deps = lines[lines.index('Installed-Build-Depends:')+1:lines.index('Environment:')]
    require(len(deps)>0 and all(l.endswith(',') for l in deps[:-1])
            and not deps[-1].endswith(','))
    out = {}
    for line in deps:
        m = re.fullmatch(r' ([a-z0-9][a-z0-9+.-]*)(?::[\w-]+)? \(= ([^\s)]+)\),?',line)
        require(m and m[1] not in out, 'invalid dependency row')
        out[m[1]]=m[2]
    return out


def predict(cache,row):
    cutoff,name,version,_,month,num = row
    task = model.Task(name,version,'amd64',stamp(cutoff))
    base = history(cache,row)
    data = base or release(cache,row)
    obs,expected = None,None
    facts = {}
    if data:
        prior,pub,raw=data
        expected = pub['source_package_version']
        if raw:
            deps = info(raw,prior)
            t1,t2 = stamp(pub['date_published']),stamp(prior['datebuilt'])
            obs = model.Previous(prior['source_package_name'],prior['source_package_version'],
                prior['arch_tag'],t1,t2,max(t1,t2),True,tuple(deps))
            facts = dict(job=int(prior['self_link'].split('/')[-1]),series=prior['distro_series_link'].split('/')[-1],
                version=expected,published=pub['date_published'],finished=prior['datebuilt'],
                source=pub['pocket'],record=pub['self_link'].split('/')[-1],sha256=digest(raw),
                related=sorted(n for n in deps if n.startswith('libevent-')),installed=len(deps))
    def arm(item,query=task):
        return list(model.estimate(query,expected,item))
    def delay(seconds):
        return arm(obs._replace(received=obs.received+seconds*1000000) if obs else None)
    arms = dict(proposed=arm(obs if base else None),both=arm(obs),
                late300=delay(300),late86400=delay(86400),dropped=arm(None))
    if obs:
        for missing in (task._replace(consumer=''),task._replace(architecture='other')):
            require(arm(obs,missing)==list(model.UNKNOWN))
        require(arm(obs._replace(revision=version))==list(model.UNKNOWN))
    return dict(name=name,version=version,accepted=cutoff,notice=month+'/'+num,prior=facts,arms=arms)


def pubguess(entries,at):
    return model.latest(stamp(at) if at else None,
                        ((stamp(d),stamp(d),v) for d,v,_,_ in entries))


def main(cache):
    rows = selected(cache)
    pubs = {arch:publications(cache,arch) for arch in ARCHES}
    estimates = []
    for row in rows:
        day,name,v,_,month,num = row
        _,runs = current(cache,row)
        out = predict(cache,row) if name!='fuse-zip' else dict(
            name=name,version=v,notice=month+'/'+num,accepted=day)
        out['dispatch'] = {}
        for arch in (ARCHES if name=='fuse-zip' else ('amd64',)):
            job, = [j for j in runs if match(j,name,v,arch)]
            at = job['date_first_dispatched']
            require(not at or iso(day)+timedelta(seconds=1)<iso(at))
            out['dispatch'][arch]=[int(job['self_link'].split('/')[-1]),at,pubguess(pubs[arch],at)]
        estimates.append(out)
    files = [HERE/n for n in ('PLAN304.md','PLAN304B.md','archive304.py','predict304.py')]
    files.append(LAB/'phase_consumer_history.py')
    write('forecasts304.json',dict(inputs={p.name:digest(p.read_bytes().replace(b'\r\n',b'\n')) for p in files},
                                  publications=pubs,forecasts=estimates))
    print(len(estimates),'notices,',sum(len(e['dispatch']) for e in estimates),'jobs')


if __name__ == '__main__':
    main(Path(sys.argv[1]))
