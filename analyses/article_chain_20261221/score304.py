"""Verify operation and installed version separately from precomputed hypotheses."""
from collections import Counter,defaultdict
from datetime import datetime
import itertools
from functools import lru_cache
import json
from pathlib import Path
import re
import sys
from concurrent.futures import ThreadPoolExecutor

from archive304 import (ROOT,BASE,LAB,HERE,UTC,selected,current,match,entries,fetch,unpack,
                        urlencode,iso,require,write,digest)
from predict304 import info,stamp,model
from repeat304 import samples,available


@lru_cache(None)
def calendar(cache,arch):
    url=ROOT+'?ws.op=getPublishedBinaries&'+urlencode(dict(binary_name='liblzma5',
        exact_match='true',distro_arch_series=BASE+'noble/'+arch))
    rows=entries(cache,url)
    out=[]
    for row in rows:
        require(row['binary_package_name']=='liblzma5' and
                row['distro_arch_series_link']==BASE+'noble/'+arch)
        if row['pocket'] not in ('Proposed','Release') or not row['date_published']:
            continue
        if row['date_published']<'2024-04-15':
            ends=[row[k] for k in ('date_removed','date_superseded') if row[k]]
            out.append((row['date_published'],min(ends,default=None),row['binary_package_version'],
                        row['pocket'],int(row['self_link'].split('/')[-1])))
    return sorted(out)


def forecasts(cal,at,dispatch):
    arr=[(stamp(x),stamp(end) if end else None,v) for x,end,v,_,_ in cal]
    def latest(cut,drop=0):
        if not cut:
            return None
        visible=[(x,x,v) for x,_,v in arr if x<cut]
        return model.latest(cut,visible[:-drop] if drop else visible)
    t = stamp(at) if at else None
    d = stamp(dispatch) if dispatch else None
    return {'dispatch':latest(d),'actual':latest(t),'no_last':latest(t,1),
            'active':model.active_version(t,arr),'active_dispatch':model.active_version(d,arr),
            'end_lost':model.active_version(t,arr,lost_end=True),'no_clock':latest(None)}


def collect(cache,row,run):
    job=int(run['self_link'].split('/')[-1])
    arch=run['arch_tag']
    data=fetch(cache,run['build_log_url'])
    log=unpack(data,95000000).splitlines()
    require(log[0]==run['web_link'])
    mark = 'Starting target for build PACKAGEBUILD-'+str(job)
    require(log.count(mark)==1 and log.index(mark)<18)
    prefix=log[:log.index(mark)]
    ntp=[r for r in prefix if re.match(r'^ *\d+ \w{3} \d\d:\d\d:\d\d ntpdate\[',r)]
    dispatch=run['date_first_dispatched']
    at=None
    if len(ntp)==1:
        year=iso(dispatch).year
        parts=ntp[0].split()
        month='Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split().index(parts[1])+1
        dt=datetime(year,month,int(parts[0]),*map(int,parts[2].split(':')),tzinfo=UTC)
        if iso(dispatch)<dt:
            at=dt.isoformat()
    guesses=forecasts(calendar(cache,arch),at,dispatch)
    # From here onwards use held-out current log/manifest fields only for verification.
    require(at is None or iso(at)<iso(run['datebuilt']))
    gets=[(i,r.split()) for i,r in enumerate(log) if r.startswith('Get:') and ' liblzma5 ' in r]
    setups=[(i,r) for i,r in enumerate(log) if r.startswith('Setting up liblzma5')]
    (j,g),=gets
    (k,line),=setups
    require(log.index(mark)<j<k and g[3]==arch==g[5] and g[4]=='liblzma5')
    version=g[6]
    require(g[1].endswith('/ubuntu') and g[2] in ('noble/main','noble-proposed/main'))
    require(line.startswith('Setting up liblzma5:'+arch+' ('+version+')'))
    ih=None
    if run['buildinfo_url']:
        data2=fetch(cache,run['buildinfo_url'])
        require(info(data2,run)['liblzma5']==version)
        ih=digest(data2)
    op=[g[1].split('://')[0],g[2],arch,'liblzma5',version]
    return dict(job=job,reason=row[3],source=row[1],revision=row[2],arch=arch,notice=row[4]+'/'+row[5],
                log_sha256=digest(data),buildinfo_sha256=ih,completed=run['datebuilt'],
                state=run['buildstate'],dispatch=dispatch,at=at,query=op,mirror_id=digest(g[1].encode()),
                ordinal=int(g[0][4:]),get_line=j+1,setup_line=k+1,estimates=guesses)


def inputs(cache,key):
    repeated=(key=='c')
    rows=samples(cache) if repeated else selected(cache)
    predictions=json.loads((HERE/('forecasts304'+key+'.json')).read_text('utf8'))['forecasts']
    def each(pair):
        row,forecast=pair
        require((forecast['name'],forecast['version'],forecast['accepted'])==(row[1],row[2],row[0]))
        if repeated:
            run=available(cache,row)[1]
            require(run['date_first_dispatched']==forecast['dispatch'] and
                    run['self_link'].endswith('/'+str(forecast['job'])))
            return [collect(cache,row,run)]
        runs=current(cache,row)[1]
        new=[]
        for arch,(job,at,v) in forecast['dispatch'].items():
            run, = [j for j in runs if match(j,row[1],row[2],arch)]
            r=collect(cache,row,run)
            require((r['job'],r['dispatch'],r['estimates']['dispatch'])==(job,at,v))
            new.append(r)
        return new
    with ThreadPoolExecutor(4) as pool:
        return [v for group in pool.map(each,zip(rows,predictions,strict=True)) for v in group]


def count(values):
    return dict(sorted(Counter(values).items()))


def outcome(h,label):
    return 'unknown' if h=='unknown' else 'hit' if h==label else 'error'


def compare(x,y):
    if 'unknown' in (x,y):
        return 'unknown'
    if x==y:
        return 'same'
    return 'correct' if y=='xz' else 'reversed'


def groups(obs,arms):
    results={}
    for arm,idx in arms:
        ident=arm+str(idx)
        scored=[dict(r,h=r['arms'][arm][idx]) for r in obs]
        by_label={lab:count(outcome(x['h'],lab) for x in scored if x['reason']==lab)
                  for lab in sorted({x['reason'] for x in scored})}
        order=[(x,y) for x in scored for y in scored if x['reason']!='xz' and y['reason']=='xz']
        matched=[(x,y) for x,y in order if x['query']==y['query'] and x['mirror_id']==y['mirror_id']]
        def compare_sets(pairs):
            return count(compare(x['h'],y['h']) for x,y in pairs)
        per_source=defaultdict(list)
        classes=defaultdict(Counter)
        for x in scored:
            per_source[x['source']].append(x)
            classes[x['h']][x['reason']]+=1
        results[ident]=dict(labels=by_label,matched=compare_sets(matched),
            same_ordinal=compare_sets([(x,y) for x,y in matched if x['ordinal']==y['ordinal']]),
            same_source=compare_sets([(x,y) for x,y in matched if x['source']==y['source']]),
            both=compare_sets([(x,y) for x,y in matched if x['source']==y['source']
                              and x['ordinal']==y['ordinal']]),
            sources=count('all' if all(x['h']==x['reason'] for x in z) else 'some_miss'
                          for z in per_source.values()),
            ceiling_on_signal=sum(max(g.values()) for g in classes.values()))
    return results


def evaluate(obs):
    a,b,c=obs[:34],obs[34:46],obs[46:]
    require(len(c)==123 and len({r['job'] for r in obs})==169)
    for group,key in [(a,''),(c,'c')]:
        pred=json.loads((HERE/('forecasts304'+key+'.json')).read_text('utf8'))['forecasts']
        for r,p in zip(group,pred[:len(group)],strict=True):
            require(r['source']==p['name'] and r['revision']==p['version'] and r['notice']==p['notice'])
            r['arms']=p['arms']
    def time_table(records):
        return {k:count('unknown' if not r['estimates'][k] else
                        'hit' if r['estimates'][k]==r['query'][-1] else 'error' for r in records)
                for k in records[0]['estimates']}
    pair=[(a,i) for a in ('both','proposed','late300','late86400','dropped') for i in (0,1)]
    triple=[(a,i) for a in ('seen','day') for i in (0,1,2)]+[('hindsight',2)]
    after=[x for x in c if x['dispatch']>'2024-03-30']
    require(len(after)==82)
    return dict(april=groups(a,pair),without_second=groups(a[:-1],pair[:2]),
                repeated=groups(c,triple),after=groups(after,triple),
                times={k:time_table(rs) for k,rs in [('april',a),('dev',b),('repeated',c),('all',obs)]},
                states=count(r['state'] for r in obs),
                manifests=sum(r['buildinfo_sha256'] is not None for r in obs))


if __name__=='__main__':
    cache=Path(sys.argv[1])
    rows=inputs(cache,'')+inputs(cache,'c')
    pub={a:calendar(cache,a) for a in sorted({r['arch'] for r in rows})}
    write('observations304.json',dict(rows=rows,publications=pub))
    score=evaluate(rows)
    write('scores304.json',score)
    print(score['times']['all'],score['states'],score['manifests'])
    for k,i in [('april','both1'),('after','seen1')]:
        print(k,score[k][i])
