"""Randomised triplets with identical local reads, same model and same suffix."""
from collections import Counter
from contextlib import ExitStack
from itertools import permutations
import json
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as now
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture454 import Origin, Watcher, ALL, c, prepare, load, require, commit, seal_digest, fixture, describe
from phase_dispatch454 import Dispatch, Early
import subprocess
import sqlite3


def worker():
    db = sqlite3.connect(':memory:')
    db.execute('create table page(i integer primary key, kind text, code integer)')
    print(1,flush=True)
    for line in sys.stdin:
        if line.startswith('['):
            epoch, rows = json.loads(line)
            db.execute('delete from page')
            db.executemany('insert into page values(?,?,?)',rows)
            cursor = 0
            print(epoch,flush=True)
            continue
        token, slot, kind = line.split()
        require(int(token)==epoch and int(slot)==cursor//3)
        start = now()
        record = db.execute('select code from page where i=? and kind=?',(slot,kind)).fetchone()
        print(epoch,slot,start,record[0],flush=True)
        cursor += 1
    db.close()


from capture454 import Pipe as BasePipe


class Worker(BasePipe):
    def __init__(self):
        self.p = subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker'],
                                  stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
                                  creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        require(self.p.stdout.readline()=='1\n')


ORDERS = list(permutations('cwf'))


def run(k,plan,pipes,rng,table,clock,active,stats,live):
    targets = [[],[]]
    for lane,op,code in plan:
        line = targets[lane]
        line.append([len(line),op,code])
    shuffle = rng.randrange(2)
    epochs = rng.sample(range(10000000,99999999),2)
    lanes = []
    for i,commands in enumerate(targets):
        p = pipes[i^shuffle] if live else None
        token = epochs[i]
        if live:
            require(p.request(json.dumps([token,commands])+'\n')==(token,))
        a,b = Origin(),Origin()
        lanes.append((p,token,{'w':(a,Watcher(a.channel,table.model)),
                              'f':(b,Early(b.channel,table))}))
    out = []
    better = worse = 0
    for j,(lane,op,expected) in enumerate(plan):
        p,token,arms = lanes[lane]
        index = arms['w'][0].index
        cmd = f'{token} {index} {op}\n'
        order = rng.choice(ORDERS)
        gap = (j+k)%32<4
        missing = (j+k)%5==4
        answers,lag,masks,frames = {},{}, {},{}
        for arm in order:
            if arm!='c':
                origin,watch = arms[arm]
            start = now()
            if arm!='c':
                x = origin.begin(op)
                result = watch.issue(None if gap else x)
                done = now()
            if live:
                ep,slot,read,code = p.request(cmd)
                require((ep,slot)==(token,index) and read>=start)
                if arm!='c':
                    require(read>=done)
                answers[arm] = (code,read-start)
            else:
                answers[arm] = (expected,0)
            if arm!='c':
                masks[arm] = result
                frames[arm] = x
                lag[arm] = -1 if gap or not live else done-start
        require(masks['w']==masks['f'] and (not gap or masks['f']==ALL))
        require(all(a[0]==expected for a in answers.values()))
        both = []
        for arm in 'wf':
            origin,watch = arms[arm]
            code,elapsed = answers[arm]
            origin.complete(frames[arm],code)
            watch.observe(None if gap else frames[arm],None if missing else code)
            values = (lag[arm],answers['c'][1],elapsed)
            if live:
                clock[arm][''.join(order)].append(values)
            both.append(0<=values[0]<min(*values[1:],250000000))
        if both[0]!=both[1]:
            better += both[1]
            worse += both[0]
        out.append([lane,masks['f'],lag['w'],lag['f'],answers['c'][1],answers['w'][1],answers['f'][1]])
    stats['fast'] += sum(s['f'][1].fast for _,_,s in lanes)
    stats['observed'] += sum((j+k)%32>=4 for j in range(len(plan)))
    active.append([better,worse])
    return out


def packed(a):
    return zlib.compress(json.dumps(a,separators=(',',':')).encode(),1)


def capture(live,smoke):
    rng = Random(4544)
    model = prepare()
    begin = now()
    table = Dispatch(model)
    setup = now()-begin
    clock = {arm:{''.join(order):[] for order in ORDERS} for arm in 'wf'}
    stats = Counter()
    blocks,pins,logical,active = [],[],[],[]
    with ExitStack() as stack:
        pipes = []
        if live:
            for _ in range(2):
                p = Worker()
                stack.callback(p.close)
                pipes.append(p)
        for k,(src,_,row,rec) in enumerate(c.inputs(False)):
            plan,_ = fixture(row,0)
            rows = run(k,plan,pipes,rng,table,clock,active,stats,live)
            data = [src,rec['id'],rows]
            pins.append(seal_digest(data))
            logical.append(seal_digest([src,rec['id'],[r[:2] for r in rows]]))
            blocks.append(packed(data))
            if smoke and k==1:
                break
    meta = dict(compiled=len(table.rows),counts=dict(stats),logical=seal_digest(logical))
    timing = {}
    if live:
        for arm,tags in clock.items():
            timing[arm] = {k:describe(v) for k,v in tags.items()}
            timing[arm]['all'] = describe([t for v in tags.values() for t in v])
        timing['setup_ns'] = setup
        timing['new_only'] = sum(a for a,b in active)
        timing['old_only'] = sum(b for a,b in active)
        timing['sessions'] = [sum(a>b for a,b in active),sum(a<b for a,b in active),
                              sum(a==b for a,b in active)]
    return blocks,pins,meta,timing


def score_one(blocks,pins,i):
    from score454 import score
    other,indices = [],[]
    for raw,digest in zip(blocks,pins,strict=True):
        src,key,rows = data = json.loads(zlib.decompress(raw))
        require(seal_digest(data)==digest)
        obj = [src,key,[[r[0],[r[1]],r[2+i],r[4],r[5+i]] for r in rows]]
        other.append(packed(obj))
        indices.append(seal_digest(obj))
    return score(other,indices,['recover'])


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    live,smoke = sys.argv[1]!='--verify',sys.argv[1]=='--smoke'
    result = HERE/'results454d.json'
    if live and not smoke:
        require(not result.exists() and not (HERE/'seal454d.json').exists())
    blocks,pins,meta,timing = capture(live,smoke)
    if smoke:
        print(meta,timing['f']['all'],timing['w']['all'])
        return
    if live:
        seal = commit(pins,meta,'seal454d.json')
        require(seal['observations']==seal_digest(pins))
    else:
        seal = load('seal454d.json')
    require(seal['blocks']==len(blocks) and all(seal[k]==v for k,v in meta.items()))
    from capture454 import strip_clock
    old = load('results454.json')['primary']
    runs = {}
    for i,name in enumerate(('previous','compiled')):
        by = score_one(blocks,pins,i)
        runs[name] = {key:f['recover'] for key,f in by.items()}
        for key,f in runs[name].items():
            require(strip_clock(f)==strip_clock(old[key]['recover']))
    if live:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(seal=seal,timing=timing,**runs),f,sort_keys=True,indent=1)
            f.write('\n')
    doc = load(result.name)
    require(doc['seal']==seal)
    for name in runs:
        require(strip_clock(doc[name])==strip_clock(runs[name]))
        if live:
            require(doc[name]==runs[name] and doc['timing']==timing)
    print([doc[name]['total']['first'] for name in runs])


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        worker()
    else:
        main()
