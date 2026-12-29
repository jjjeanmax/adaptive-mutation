"""Frozen comparisons for same consumer under three assignments."""
from pathlib import Path
import sys
from repeat304 import samples,available
from archive304 import LAB,HERE,digest,require,write
from predict304 import info,stamp,model

# Day after public disclosure. No known live delivery times in the archive.
NEWS = stamp('2024-03-30T00:00:00+00:00')


def record(cache,row):
    cutoff,name,version,_,month,num = row
    prior,job = available(cache,row)
    require(job and job['date_first_dispatched'])
    task = model.Task(name,version,'amd64',stamp(cutoff))
    facts,obs,expected,deps = {},None,None,{}
    if prior and prior[2]:
        run,pub,raw=prior
        expected=pub['source_package_version']
        deps=info(raw,run)
        t1,t2 = stamp(pub['date_published']),stamp(run['datebuilt'])
        obs=model.Previous(run['source_package_name'],run['source_package_version'],
            run['arch_tag'],t1,t2,max(t1,t2),True,tuple(deps))
        facts=dict(job=int(run['self_link'].split('/')[-1]),version=expected,
                   source=int(pub['self_link'].split('/')[-1]),
                   published=pub['date_published'],finished=run['datebuilt'],
                   installed=len(deps),sha256=digest(raw),
                   related=sorted(n for n in deps if n in ('libasound2','libasound2t64','libasound2-dev')),
                   lzma=deps.get('liblzma5'))
    def answer(delay,news):
        entry=obs._replace(received=obs.received+delay*1000000) if obs else None
        return model.repeated(task,expected,entry,deps.get('liblzma5'),advisory_visible=news)
    return dict(name=name,version=version,accepted=cutoff,notice=month+'/'+num,prior=facts,
                job=int(job['self_link'].split('/')[-1]),dispatch=job['date_first_dispatched'],
                arms=dict(seen=answer(0,task.accepted>NEWS),day=answer(86400,task.accepted>NEWS),
                          hindsight=answer(0,True)))


def main(cache):
    forecasts = [record(cache,r) for r in samples(cache)]
    files=[HERE/n for n in ('PLAN304C.md','predict304.py','archive304.py','repeat304.py','issue304.py')]
    files.append(LAB/'phase_consumer_history.py')
    write('forecasts304c.json',dict(inputs={p.name:digest(p.read_bytes().replace(b'\r\n',b'\n')) for p in files},
                                   forecasts=forecasts))
    print(len(forecasts),'tasks',sum(bool(f['prior']) for f in forecasts),'prior lists')


if __name__=='__main__':
    main(Path(sys.argv[1]))
