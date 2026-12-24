"""Reconstruct paired streams without using the router or the joint monitor."""
from concurrent.futures import ProcessPoolExecutor
from collections import Counter
import itertools
from pathlib import Path
import random
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score109 as s
from score109 import p, read, require, HERE, sha, stats, pack, sha256
from verify104 import recalculate


def ordered(root):
    by_name=sorted(p.runs(root,'r06'),key=lambda v:(v['profile'],v['run_id']))
    rnd=random.Random(1092026)
    for _,rows in itertools.groupby(by_name,key=lambda v:v['profile']):
        scans=list(rows)
        rnd.shuffle(scans)
        yield from zip(scans[::2],scans[1::2],strict=True)


def reconstruct(pair,n):
    raw=sorted(((e['received_s'],k,i,e) for k,row in enumerate(pair)
                for i,e in enumerate(row['events']) if e['received_s']<24),
               key=lambda tag: tag[:3])
    noise=random.Random(1093000+n)
    rows={m:[[] for _ in range(1 if m=='pool' else 2)] for m in p.MODES}
    services={}
    resources={}
    missing=0
    for _,side,_,event in raw:
        error=noise.random()<.1
        missing+=error
        for mode,targets in rows.items():
            if mode=='conflict' and error:
                continue
            j=0 if mode=='pool' else side ^ int(error and mode=='shared')
            clean=p.sanitize(event)
            if clean['source']=='http':
                a=services.setdefault((mode,j),{})
                b=resources.setdefault((mode,j),{})
                u=event['target']
                v=u,event['path']
                clean['local_ref']=[a.setdefault(u,len(a)),b.setdefault(v,len(b))]
            targets[j].append(clean)
    return rows,len(raw),missing


def numerical(group):
    return {m:recalculate(batch) for m,batch in group.items()}


def flatten(root,archives):
    tasks={m:[] for m in p.MODES}
    seen=Counter()
    for i,rec in enumerate(ordered(root)):
        pairs,count,distorted=reconstruct(rec,i)
        for mode,streams in pairs.items():
            k,c,digest,pins,compressed=archives[mode][i]
            require(k==i and c['seen']==count and c['draws']==distorted
                    and c.get('changed',0)==distorted*(mode=='shared')
                    and c.get('omitted',0)==distorted*(mode=='conflict'),'condition')
            expected=p.decode(compressed)
            h=sha256()
            for j,batches in enumerate(zip(*(p.b.slices(stream,p.DENSE) for stream in streams),
                                           strict=True)):
                for lane,(_,batch) in enumerate(batches):
                    h.update(pack(dict(session=f's{i:011d}',task=(p.COMMON if mode=='pool' else p.LANES[lane]),
                                       tick=j+4,events=batch,final=j==476,sources=p.b.SOURCES)))
            require(h.hexdigest()==digest,'different packet')
            for j,stream in enumerate(streams):
                tasks[mode].append((stream,[row[:2]+row[2+j] for row in expected]))
                seen[mode]+=len(stream)
        if i%6==5:
            yield tasks
            tasks={m:[] for m in p.MODES}
    require(not any(tasks.values()) and seen['split']==seen['pool']==seen['shared'],'end')


def verify(root,workers):
    archives={}
    for m in p.MODES:
        path=m+'109_trace'
        obj=read(path)
        require(len(obj['runs'])==108 and obj['mode']==m
                and all(sha(HERE/f)==v for f,v in obj['files'].items()),'trace')
        archives[m]=obj['runs']
    # Preserve the order of the 18 six-pair batches regardless of scheduling.
    with ProcessPoolExecutor(max_workers=workers) as pool:
        values=list(pool.map(numerical,flatten(root,archives)))
    total={m:sum(batch[m][0] for batch in values) for m in p.MODES}
    require(len(values)==18 and all(n==(108 if m=='pool' else 216)*477
                                   for m,n in total.items()),'incomplete')
    return dict(ticks=total,streams_sha256=sha256(pack(values)).hexdigest(),
                traces={m:sha(HERE/(m+'109_trace.json')) for m in p.MODES})


if __name__=='__main__':
    folder,workers,*flags=sys.argv[1:]
    result=verify(Path(folder),int(workers))
    print(result['ticks'])
    stats.write('verify109_result',result,flags)
