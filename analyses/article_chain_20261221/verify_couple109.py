"""Re-evaluate every code and score from the retained, locally numbered streams."""
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from paired109 import trial, independent
from verify109 import ordered, numerical, p, read, require, HERE, sha, stats, pack, sha256


def histories(pair, n, mode):
    streams=[[],[]]
    resources=[{},{}]
    services=[{},{}]
    batches,flips=trial.packets(n,pair,mode)
    removed=set()
    for batch in batches:
        mask=independent(batch)
        removed.update(mask)
        for key,lane,_,event,ref in batch:
            if int(key) in mask:
                continue
            clean=event.copy()
            if ref is not None:
                a,b=services[lane],resources[lane]
                clean['local_ref']=[a.setdefault(ref[0],len(a)),b.setdefault(ref,len(b))]
            streams[lane].append(clean)
    wrong=sum(flips[i] for i in removed)
    return streams,dict(seen=len(flips),moved=sum(flips.values()),lost_correct=len(removed)-wrong,
                        lost_moved=wrong,kept_moved=sum(flips.values())-wrong)


def groups(root,archives):
    tasks={m:[] for m in trial.OPTIONS}
    for i,pair in enumerate(ordered(root)):
        for mode,records in archives.items():
            n,counts,digest,_,raw=records[i]
            streams,totals=histories(pair,i,mode)
            require(n==i and counts==totals,'totals')
            h=sha256()
            batches=zip(*(p.b.slices(row,p.DENSE) for row in streams),strict=True)
            for tick,items in enumerate(batches,4):
                for lane,(_,batch) in enumerate(items):
                    h.update(pack(dict(session=f's{i:011d}',task=p.LANES[lane],
                                       tick=tick,events=batch,final=tick==480,sources=p.b.SOURCES)))
            require(h.hexdigest()==digest,'different packet')
            decoded=p.decode(raw)
            for j,stream in enumerate(streams):
                tasks[mode].append((stream,[r[:2]+r[2+j] for r in decoded]))
        if i%6==5:
            yield tasks
            tasks={m:[] for m in trial.OPTIONS}
    require(not any(tasks.values()),'incomplete batch')


def verify(root,workers):
    archives={}
    traces={}
    for m in trial.OPTIONS:
        path=m+'109_trace'
        obj=read(path)
        traces[m]=sha(HERE/(path+'.json'))
        require(len(obj['runs'])==108 and obj['mode']==m and
                obj['files']=={k:sha(HERE/k) for k in trial.PINS}
                and read(m+'109_result')['trace']==traces[m],'trace')
        archives[m]=obj['runs']
    with ProcessPoolExecutor(max_workers=workers) as pool:
        values=list(pool.map(numerical,groups(root,archives)))
    total={m:sum(batch[m][0] for batch in values) for m in trial.OPTIONS}
    require(len(values)==18 and set(total.values())=={216*477},'incomplete')
    return dict(ticks=total,streams_sha256=sha256(pack(values)).hexdigest(),traces=traces)


if __name__=='__main__':
    folder,workers,*flags=sys.argv[1:]
    result=verify(Path(folder),int(workers))
    print(result['ticks'])
    stats.write('verify_couple109_result',result,flags)
