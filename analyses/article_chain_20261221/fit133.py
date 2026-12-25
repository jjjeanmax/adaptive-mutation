"""Only earlier r05 families. Inputs use exactly the selected shifted clock."""
from bisect import bisect_left,bisect_right
from pathlib import Path
import random
import sys
import measure132 as a
from measure132 import m,STEP,OFFSETS,HERE,sha,pack,require,ARCHIVES
from phase_episode_age import Pattern,GapModel

f=m.f
DEST=HERE/'episode133_weights.json'
FILES=('fit133.py','PLAN133.md',*a.FILES,*f.FILES,
       '../../experiments/article2-attack-state-lab-v02/phase_episode_age.py')


def pins():
    return {p:sha(HERE/p) for p in FILES}


def dataset(folder,split):
    seed=1330000+100*('train','validation','test').index(split)
    records=f.partition(folder,split)
    x,y,n=[],[],{}
    offset=OFFSETS[1]
    for i,mode in enumerate(m.MODES):
        for j,scale in enumerate((1.,1.5)):
            drop,delay,aux=(random.Random(seed+10*(2*i+j)+k) for k in range(3))
            start=len(x)
            for record in records:
                events=[dict(e,occurred_s=e['occurred_s']*scale,received_s=e['received_s']*scale)
                        for e in record['events']]
                batches,_=m.server(events,mode,drop,delay)
                slots=a.z.lanes(dict(clients=[dict(c,time_s=c['time_s']*scale)
                                              for c in record['clients']]))
                data=0,batches,slots,[[aux.random()<.1 for _ in range(2)] for _ in batches]
                reader=Pattern()
                times=[z['time_s']*scale for z in record['truth']]
                phases=[z['state'] for z in record['truth']]
                for row,snapshot in a.messages(data,offset):
                    tick=row['tick']
                    vec=reader.step(tick,row['events'],snapshot)
                    require(reader.valid,'clock')
                    if vec is None:
                        continue
                    cut=tick*STEP-offset
                    at=bisect_left(times,cut/1e9)-1
                    end=bisect_right(times,(cut+10000000)/1e9)-1
                    require(0<=at<=end and len(vec)==142,'training input')
                    x.append(vec)
                    y.append((phases[at],phases[end]))
            n[mode+str(j)]=len(x)-start
    return f.np.asarray(x,dtype=f.np.float64),f.np.asarray(y),n


def main(root,flags):
    require(flags in ([],['--write'],['--test']),'arguments')
    if flags==['--test']:
        data=f.json.loads(DEST.read_bytes())
        require(data['files']==pins(),'inputs')
        engine=GapModel(data['weights'])
        x,y,n=dataset(root,'test')
        p=f.np.asarray([engine.score(row.tolist(),'observed').probabilities for row in x])
        print(n,len(y),flush=True)
        for k in (0,1):
            print(k,f.stats(p,y[:,k]))
        return
    x,y,n=dataset(root,'train')
    v,w,b=dataset(root,'validation')
    print(n,b,flush=True)
    weights,scores=f.learn(x,y,v,w,x.shape[1])
    doc=dict(files=pins(),source=ARCHIVES['r05'][1],sklearn=f.sklearn_version,
             numpy=f.np.__version__,train=n,validation=b,weights=weights,scores=scores)
    if flags:
        with DEST.open('xb') as fp:
            fp.write(pack(doc))
    else:
        require(f.json.loads(DEST.read_bytes())==doc,'refit drift')
    print(scores,sha(DEST))


if __name__=='__main__':
    with f.threadpool_limits(limits=1):
        main(Path(sys.argv[1]),sys.argv[2:])
