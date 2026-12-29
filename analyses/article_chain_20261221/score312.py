"""Verify the frozen observations without reseeding or executing copy tasks."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from statistics import median
import json
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
DEST = HERE/'score312.json'
MODES = ('plain','misroute','missing','stale','collision','common','late','refresh')


def check(ok):
    if not ok:
        raise ValueError('inconsistent trial or evidence')


def raw(p):
    return p.read_bytes().replace(b'\r\n',b'\n')


def push(t,outcome,truth,ready):
    t.update(n=1,correct=outcome==truth,timely=outcome==truth and ready,
             unknown=outcome is None,error=outcome is not None and outcome!=truth)


def evaluate(doc):
    groups = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(list)
    shape = Counter()
    saved = None
    check(doc['workers']==2 and len(doc['rows'])==256)
    last = -1
    for j,row in enumerate(doc['rows']):
        mode,size = row['mode'],row['size']
        check(mode in MODES and size in (4096,262144))
        check((row['block'],row['gen'])==(j//2,1+j%2))
        shape[mode,size,row['gen']] += 1
        check(len(row['source'])==64 and row['source']==row['retained'])
        batch = mode,size,row['source']
        if j%2:
            check(saved==batch)
        saved = batch
        check(row['audit'] in ([[1,0],[0,1]],[[0,1],[1,0]]))
        tags = ('total',mode,f'{mode}/{size}',f'g{row["gen"]}')
        pairs = defaultdict(list)
        intervals = []
        for pos,(trace,audit) in enumerate(zip(row['observed'],row['audit'],strict=True)):
            answer = 'AB'[audit.index(1)]
            start = trace['start']
            t0,t1,ready,entered,accepted,before,after,done = trace['times']
            first,fr,initial = trace['first']
            out,reason,stamp = trace['final']
            check(last < start <= t0 <= t1 <= ready <= initial <= stamp <= entered
                  <= accepted <= before <= after <= done)
            intervals.append((start,done))
            check((mode=='refresh' and initial<stamp) or trace['first']==trace['final'])
            check(first in ('A','B',None) and out in ('A','B',None))
            check((first is None)==(fr!='observed') and (out is None)==(reason!='observed'))
            claim = trace['claimed']
            check(claim in ('A','B'))
            code = trace['base']
            check(type(code) is int and 0<=code<=6 and 0<=trace['confidence']<=10000)
            base = 1<<code if code!=6 else 63
            check(trace['mask']==(base|int(out is not None)))
            timely = accepted < min(start+250000000,before,done)
            early = initial < min(start+250000000,before,done)
            attempts = dict(rights=None,first_lane='AB'[pos],claim=claim,
                            first=first,final=out,agree=out if claim==out else None)
            for name,value in attempts.items():
                usable = early if name=='first' else timely
                pairs[name].append(value==answer and usable)
                for tag in (*tags,'recipient/'+answer,mode+'/'+answer):
                    push(groups[tag][name],value,answer,usable)
            for tag in tags:
                for name,mask in [('old',base),('updated',trace['mask'])]:
                    groups[tag][name].update(n=1,correct=mask==1,excluded=not mask&1,
                            ambiguous=mask.bit_count()>1,timely=mask==1 and timely)
                groups[tag]['copy_as_q5'].update(n=1,false_q5=answer=='B')
            for k,v in dict(to_destination=stamp-start,to_accept=accepted-start,
                    observe=initial-ready,phase=accepted-entered,
                    read=after-before,write_and_audit_lock=done-after,
                    to_finish=done-start).items():
                for label in ('all',str(size)):
                    delays[label+'/'+k].append(v)
        last = max(x[1] for x in intervals)
        check(max(x[0] for x in intervals)<min(x[1] for x in intervals))
        for name,values in pairs.items():
            for tag in tags:
                groups[tag]['pairs'].update({'n_'+name:1,name:all(values)})
    check(len(shape)==32 and set(shape.values())=={8})
    timings = {name:[len(v),min(v),median(v),sorted(v)[(95*len(v)-1)//100],max(v)]
               for name,v in delays.items()}
    return dict(counts=groups,ns=timings)


def run(seal):
    r = raw(HERE/'records312.json')
    check(sha256(r).hexdigest()==seal)
    doc = json.loads(r)
    lab = ('phase_copy_destination.py','tests/test_phase_copy_destination.py')
    files = ('PLAN312.md','SPEC312.md','live312.py','score312.py','trained308.json',
             'numeric308.py','dispatch308.c')
    paths = [HERE/f for f in files]+[LAB/f for f in (*lab,'phase_lane_dispatch.py')]
    check(doc['pins']=={f.name:sha256(raw(f)).hexdigest() for f in paths})
    return dict(capture=seal,**evaluate(doc))


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    result = run(sys.argv[1])
    output = (json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
    if len(sys.argv)==3:
        with DEST.open('xb') as f:
            f.write(output)
    check(raw(DEST)==output)
    print(result['counts']['total']['final'],result['counts']['total']['updated'])
