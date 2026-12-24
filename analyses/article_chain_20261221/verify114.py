"""Input and numerical audit of the two frozen 114 schedules, without replaying rules."""
from bisect import bisect_right
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
from pathlib import Path
import random
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure114 as b
from score109 import HERE, pack, sha, stats, read, p, require
from measure98 import setup, code, threadpool_limits
from phase_volume import classify
from live96 import aligned

MODES=('single','bursts')
LAGS=dict(regular=50,zero=0,slow=150,loss=50)
FIELDS=dict(http=('method','status','bytes'),flow=('bytes',),auth=('success',))
SOURCES={k:True for k in FIELDS}
TICKS=range(4,481)
ENDS=tuple(i/20 for i in TICKS)
NANO=tuple(i*50_000_000 for i in TICKS)


def server(events,mode,loss,jitter):
    """Stable order on equal arrivals. Project and number resources after delivery."""
    require(mode in MODES,'unknown condition')
    burst=mode=='bursts'
    omit=burst and loss.random()<.1
    retained=[]
    for event in sorted(events,key=lambda e:e['received_s']):
        if not burst:
            omit=loss.random()<.1
        if not omit:
            at=event['received_s']+jitter.randrange(50001)/1_000_000
            retained.append((at,event))
        if burst and loss.random()<(1/5 if omit else 1/45):
            omit=not omit
    services,objects={},{}
    batches=[[] for _ in ENDS]
    beyond=0
    for at,e in sorted(retained,key=lambda item:item[0]):
        i=bisect_right(ENDS,at)
        if i==len(ENDS):
            beyond+=1
            continue
        kind=e['source']
        require(0<=e['occurred_s']<=e['received_s']<=at and kind in FIELDS,'timestamp')
        obs=dict(source=kind,occurred_s=e['occurred_s'],received_s=at)
        obs.update({k:e[k] for k in FIELDS[kind]})
        if kind=='http':
            service=e['target']
            target=(service,e['path'])
            obs['local_ref']=[services.setdefault(service,len(services)),
                              objects.setdefault(target,len(objects))]
        batches[i].append(obs)
    return batches,[len(events),len(events)-len(retained),beyond]


def clients(log,loss):
    """Independent clocks and arrival-order pseudonyms for four return channels."""
    lanes={k:{} for k in LAGS}
    batches=[{k:[] for k in LAGS} for _ in NANO]
    dropped=0
    for c in sorted(log,key=lambda item:item['time_s']):
        omit=loss.random()<.1
        dropped+=omit
        start=round(c['time_s']*10**9)
        require(start>=0 and type(c['status']) is int,'client record')
        for mode,delay in LAGS.items():
            if mode=='loss' and omit:
                continue
            at=start+delay*1_000_000
            i=bisect_right(NANO,at)
            if i<len(NANO):
                local=lanes[mode]
                alias=local.setdefault(c['actor'],len(local))
                batches[i][mode].append([at,start,alias,c['status']])
    return batches,dropped


def packets(n,events,returns):
    digest=sha256()
    for tick,batch,messages in zip(TICKS,events,returns,strict=True):
        row=dict(session='s'+str(n//2).zfill(11),task='t'+str(n).zfill(11),tick=tick,
                 final=tick==480,sources=SOURCES,events=batch,returns=messages)
        digest.update(pack(row))
    return digest.hexdigest()


def validate(rows):
    require(len(rows)==len(TICKS),'incomplete schedule')
    for row in rows:
        require(len(row)==7 and all(type(x) is int for x in row) and
                0<row[0]<=row[1] and row[-1] in (0,1),'clock or status')
        b.check_scores(row[2:6])


def numerical(group):
    """Workers receive no ground truth, client records, serial IDs or decision digests."""
    status_hist=Counter()
    digest=sha256()
    with threadpool_limits(limits=1):
        state,models,onset=setup()
        for seq,(batches,expected) in enumerate(group):
            key=('local',str(seq))
            for tick,events,row in zip(TICKS,batches,expected,strict=True):
                t=tick*.05
                status,y,z,pair,parts=state.cut(key,t,aligned(events),SOURCES)
                head=classify(models,status,y,z,parts,t,constant=True)
                scores=[code(head.possible),code(onset.score(pair)[0])]
                scores.extend([round(x*1_000_000) for x in head.probabilities[4:]] or [0,-1])
                require(scores==row[:4],'score mismatch')
                require(int(status=='observed')==row[4],'observed status mismatch')
                status_hist[status]+=1
                digest.update(pack([*scores,int(status=='observed')]))
            state.close(key)
    return status_hist,digest.hexdigest()


def audit(root,mode,workers):
    require(mode in MODES and type(workers) is int and workers>=1,'arguments')
    name=mode+'114_trace'
    pin=sha(HERE/(name+'.json'))
    trace=read(name)
    plan={k:sha(HERE/k) for k in b.FILES}
    require(trace['mode']==mode and trace['files']==plan and 'PLAN114.md' in plan,'plan')
    require(len(trace['runs'])==216,'stream coverage')
    j=MODES.index(mode)
    loss,jitter,drops=(random.Random(seed+j) for seed in (1142026,1143026,1144026))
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
    return dict(trace=pin,plan_sha256=plan['PLAN114.md'],ticks=population.total(),
                status=population,counts=counts,inputs_sha256=digest.hexdigest(),
                scores_status_sha256=sha256(pack(checks)).hexdigest())


if __name__=='__main__':
    folder,workers,*flags=sys.argv[1:]
    result={}
    for mode in MODES:
        result[mode]=audit(Path(folder),mode,int(workers))
        print(mode,result[mode]['ticks'],result[mode]['status'],flush=True)
    stats.write('verify114_result',result,flags)
