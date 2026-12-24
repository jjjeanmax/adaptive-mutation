"""Audit the two passive 119 schedules. Decision seals are checked separately."""
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
from pathlib import Path
import random
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify114 import MODES, HERE, SOURCES, TICKS, server, p, read, sha, stats, pack, require
from measure98 import setup, code, threadpool_limits
from phase_volume import classify
from live96 import aligned

UNIT=1_000_000


def validate(rows):
    require(type(rows) is list and len(rows)==len(TICKS),'tick coverage')
    for row in rows:
        require(type(row) is list and len(row)==9 and all(type(v) is int for v in row),
                'record type')
        parsed,total,current,onset,p4,p5,observed,top,prob=row
        require(0<parsed<=total and current in range(7) and onset in range(7)
                and observed in (0,1),'clock, code or observation')
        if top==6:
            require((current,onset,p4,p5,observed,prob)==(6,6,0,-1,0,-1),'unavailable scores')
        else:
            require(observed==1 and current in (6,top)
                    and 0<=top<6 and 0<=p4<=prob<=UNIT and 0<=p5<=prob
                    and (top!=4 or p4==prob) and (top!=5 or p5==prob),'score range')


def scores(probs):
    """Select the first maximum before rounding any of the probabilities."""
    if not probs:
        return 0,-1,6,-1
    require(len(probs)==6 and all(0<=v<=1 for v in probs) and abs(sum(probs)-1)<1e-9,
            'invalid distribution')
    q=max(range(6),key=probs.__getitem__)
    return round(probs[4]*UNIT),round(probs[5]*UNIT),q,round(probs[q]*UNIT)


def numerical(group):
    """Only anonymous observations and the measured numerical rows enter this worker."""
    digest=sha256()
    status_count=Counter()
    maxima=Counter()
    with threadpool_limits(limits=1):
        state,models,onset=setup()
        for seq,(batches,expected) in enumerate(group):
            scope=('audit',str(seq))
            for tick,batch,row in zip(TICKS,batches,expected,strict=True):
                # verify114.server partitions on exactly tick/20. The frozen model
                # translates exact grid boundaries to its own internal float clock.
                t=tick*.05
                status,y,z,pair,parts=state.cut(scope,t,aligned(batch),SOURCES)
                head=classify(models,status,y,z,parts,t,constant=True)
                p4,p5,q,prob=scores(head.probabilities)
                values=[code(head.possible),code(onset.score(pair)[0]),p4,p5,
                        int(status=='observed'),q,prob]
                require(values[:4]==row[:4],f'channel mismatch at tick {tick}')
                require(values[4]==row[4],f'observation mismatch at tick {tick}')
                require(values[5:]==row[5:],f'maximum mismatch at tick {tick}')
                digest.update(pack(values))
                status_count[status]+=1
                maxima[str(q)]+=1
            state.close(scope)
    return status_count,maxima,digest.hexdigest()


def rebuild(record,saved,mode,loss,jitter):
    """Compare all 477 batches including empty ones, on the full r06 stream order."""
    require(type(saved) is list and len(saved)==5,'stream record')
    uid,expected,stamp,raw,_=saved
    require(uid==record['run_id'] and all(record['source_status'][k]=='available' for k in SOURCES),
            'record identity')
    batches,counts=server(record['events'],mode,loss,jitter)
    require(expected==counts and all(type(v) is int for v in expected),'server scope')
    digest=sha256()
    for batch in batches:
        digest.update(pack(batch))
    require(stamp==digest.hexdigest(),'packet mismatch')
    rows=p.decode(raw)
    validate(rows)
    return (batches,[row[2:] for row in rows]),counts,digest.digest()


def audit(root,mode,workers):
    from measure119 import FILES
    require(mode in MODES and type(workers) is int and workers>=1,'arguments')
    name=mode+'119_trace'
    path=HERE/(name+'.json')
    pin=sha(path)
    trace=read(name)
    plan={k:sha(HERE/k) for k in FILES}
    require(set(trace)=={'mode','files','clock','runs'} and trace['mode']==mode
            and trace['files']==plan and 'PLAN119.md' in plan,'source or plan')
    require(type(trace['clock']) is str and trace['clock'].strip() and
            type(trace['runs']) is list and len(trace['runs'])==216,'clock or coverage')
    offset=MODES.index(mode)
    loss=random.Random(1192026+offset)
    jitter=random.Random(1193026+offset)
    counts=Counter()
    digest=sha256()
    jobs=[]
    for record,saved in zip(p.runs(root,'r06'),trace['runs'],strict=True):
        job,scope,packet_digest=rebuild(record,saved,mode,loss,jitter)
        jobs.append(job)
        digest.update(packet_digest)
        counts.update(streams=1,server_raw=scope[0],server_dropped=scope[1],
                      server_outside=scope[2],server_received=sum(map(len,job[0])))
    require(counts['server_raw']==sum(counts[k] for k in
            ('server_dropped','server_outside','server_received')),'population')
    groups=[jobs[k:k+12] for k in range(0,len(jobs),12)]
    with ProcessPoolExecutor(max_workers=workers) as pool:
        checks=list(pool.map(numerical,groups))
    population=sum((c for c,_,_ in checks),Counter())
    maxima=sum((c for _,c,_ in checks),Counter())
    require(population.total()==maxima.total()==216*477 and pin==sha(path)
            and plan=={k:sha(HERE/k) for k in FILES},'coverage or changed file')
    return dict(trace=pin,mode=mode,plan_sha256=plan['PLAN119.md'],ticks=population.total(),
                status=population,top=maxima,counts=counts,inputs_sha256=digest.hexdigest(),
                scores_status_sha256=sha256(pack(checks)).hexdigest())


if __name__=='__main__':
    folder,condition,jobs,*flags=sys.argv[1:]
    require(flags in ([],['--write']),'flags')
    result=audit(Path(folder),condition,int(jobs))
    stats.write(condition+'119_verify',result,flags)
    print(condition,result['ticks'],result['status'],result['top'],flush=True)
