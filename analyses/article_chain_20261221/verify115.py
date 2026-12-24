"""Rebuild both inputs, clocks of arrival and numerical scores from the raw records."""
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
from pathlib import Path
import random
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure115 as b
from verify114 import (MODES, HERE, require, server, clients, packets, validate, numerical,
                       LAGS, SOURCES, p, read, sha, stats, pack)

def audit(root,mode,workers):
    require(mode in MODES and type(workers) is int and workers>=1,'arguments')
    name=mode+'115_trace'
    pin=sha(HERE/(name+'.json'))
    trace=read(name)
    plan={k:sha(HERE/k) for k in b.FILES}
    require(trace['mode']==mode and trace['files']==plan and 'PLAN115.md' in plan,'plan')
    require(len(trace['runs'])==216,'stream coverage')
    j=MODES.index(mode)
    loss,jitter,drops=(random.Random(seed+j) for seed in (1152026,1153026,1154026))
    counts=Counter()
    digest=sha256()
    jobs=[]
    for n,(r,saved) in enumerate(zip(p.runs(root,'r06'),trace['runs'],strict=True)):
        uid,expected,stamp,raw,_=saved
        require(r['run_id']==uid and all(r['source_status'][k]=='available' for k in SOURCES),
                'record identity')
        batches,scope=server(r['events'],mode,loss,jitter)
        messages,discarded=clients(r['clients'],drops)
        require(scope==expected,'server scope')
        result=packets(n,batches,messages)
        require(stamp==result,'input packets differ')
        digest.update(bytes.fromhex(result))
        rows=p.decode(raw)
        validate(rows)
        counts.update(streams=1,server_raw=scope[0],server_dropped=scope[1],
                      server_outside=scope[2],server_received=sum(map(len,batches)),
                      clients_raw=len(r['clients']),clients_dropped=discarded)
        for channel in LAGS:
            counts['clients_'+channel]+=sum(len(item[channel]) for item in messages)
        jobs.append((batches,[row[2:] for row in rows]))
    require(counts['server_raw']==sum(counts[k] for k in
            ('server_dropped','server_outside','server_received')),'population')
    groups=[jobs[k:k+12] for k in range(0,len(jobs),12)]
    with ProcessPoolExecutor(max_workers=workers) as pool:
        checks=list(pool.map(numerical,groups))
    population=sum((c for c,_ in checks),Counter())
    require(population.total()==216*477 and pin==sha(HERE/(name+'.json')),'coverage or trace')
    return dict(trace=pin,plan_sha256=plan['PLAN115.md'],ticks=population.total(),
                status=population,counts=counts,inputs_sha256=digest.hexdigest(),
                scores_status_sha256=sha256(pack(checks)).hexdigest())


if __name__=='__main__':
    folder,workers,*flags=sys.argv[1:]
    result={}
    for mode in MODES:
        result[mode]=audit(Path(folder),mode,int(workers))
        print(mode,result[mode]['ticks'],result[mode]['status'],flush=True)
    stats.write('verify115_result',result,flags)
