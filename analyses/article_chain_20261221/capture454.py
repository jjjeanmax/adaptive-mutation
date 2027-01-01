"""Private pipes over a local fixture. No network or original response as a predictor."""
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
import json
from random import Random
import sqlite3
import subprocess
import sys
from time import perf_counter_ns as now
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))


def worker():
    # The fixture has neither an actor name nor a phase. A read returns
    # a status from a preloaded table, never from a network service.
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
        if int(token)!=epoch or int(slot)!=cursor//2:
            raise ValueError('bad generation or cursor')
        start = now()
        record = db.execute('select code from page where i=? and kind=?',(slot,kind)).fetchone()
        print(epoch,slot,start,record[0],flush=True)
        cursor += 1
    db.close()


if __name__=='__main__' and sys.argv[1:]==['--worker']:
    worker()
    sys.exit(0)

from capture451 import prepare, c, commit, seal_digest, load, require, BASE
from capture440 import sequence
from phase_channel454 import Origin, Watcher, ALL

METHODS = ('now','full','lost','recover','shared','headers','damaged')


class Pipe:
    def __init__(self):
        self.p = subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker'],
                                  stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
                                  creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        require(self.p.stdout.readline()=='1\n')

    def request(self,line):
        self.p.stdin.write(line)
        self.p.stdin.flush()
        return tuple(map(int,self.p.stdout.readline().split()))

    def close(self):
        self.p.stdin.close()
        try:
            require(self.p.wait(timeout=10)==0)
        finally:
            self.p.stdout.close()


def fixture(row,flip):
    # Reconstruct a possible assignment solely for *generating* inputs.
    # It cannot establish the true historical sender of ambiguous requests.
    seq = sequence(row)
    links = c.ref.compatibility(c.ref.direct(row),row['clients'])
    active = [(i,e) for t,i,e in seq if i is not None and t<row['observation_end_s']]
    lanes, disputed = {}, []
    for pos,(i,e) in enumerate(active):
        actor = links[i][0]
        if actor in c.ref.ACTORS:
            lanes[pos] = c.ref.ACTORS.index(actor)
        else:
            disputed.append(pos)
    for j,k in zip(disputed[::2],disputed[1::2],strict=True):
        require(k==j+1 and active[j][1]['status']==active[k][1]['status'])
        lanes[j],lanes[k] = flip,1-flip
    return [(lanes[p],c.operation(e),e['status']) for p,(_,e) in enumerate(active)],len(disputed)


def run(block,plan,pipes,rng,model,timing,counts):
    targets = [[],[]]
    for lane,op,code in plan:
        line = targets[lane]
        line.append([len(line),op,code])
    shuffle = rng.randrange(2)
    epochs = rng.sample(range(10000000,99999999),2)
    lanes = []
    for i,commands in enumerate(targets):
        pipe = pipes[i^shuffle] if pipes else None
        token = epochs[i]
        if pipe:
            require(pipe.request(json.dumps([token,commands])+'\n')==(token,))
        a,b = Origin(),Origin()
        lanes.append((pipe,token,a,b,Watcher(a.channel,model,recover=False),
                      Watcher(a.channel,model),Watcher(b.channel,model),
                      Watcher(a.channel,model),Watcher(b.channel,model)))
    out = []
    for j,(lane,op,expected) in enumerate(plan):
        pipe,token,a,b,loss,restore,shared,head,damaged = lanes[lane]
        index = a.index
        cmd = f'{token} {index} {op}\n'
        first = rng.randrange(2)
        # A burst of four missing issue notices and every fifth completion
        # on the observer link. These losses do not stop the actual read.
        gap = (j+block)%32<4
        missing = (j+block)%5==4
        counts['missing_start'] += gap
        counts['missing_return'] += missing
        answers = []
        cost = -1
        for arm in (first,1-first):
            start = now()
            if arm:
                frame = a.begin(op)
                result = restore.issue(None if gap else frame)
                done = now()
                if not gap and pipe:
                    cost = done-start
            if pipe:
                ep,slot,read,code = pipe.request(cmd)
                require((ep,slot)==(token,index) and read>=start)
                if arm:
                    require(read>=done)
                answers.append((code,read-start))
        if pipe:
            code,plain = answers[first]
            other,worker_time = answers[1-first]
            require(code==other==expected)
            timing[first].append((cost,plain,worker_time))
        else:
            code,plain,worker_time = expected,0,0
        # The following comparators use immutable prefixes and op only.
        # Neither the current return code nor arm order enter their calls.
        fault = b.begin(op)
        direct = model.issue((),(),op)[BASE]
        complete = model.issue(frame.tail,frame.tail,op)[BASE]
        delivered = None if gap else frame
        damaged_input = None if gap else fault
        blind = loss.issue(delivered)
        common = shared.issue(damaged_input)
        reliable = head.issue(frame)
        impaired = damaged.issue(fault)
        require(reliable==complete and result==(ALL if gap else complete))
        require(blind in (result,ALL) and common in (result,ALL) and impaired in (complete,ALL))
        masks = [direct,complete,blind,result,common,reliable,impaired]
        out.append([lane,masks,cost,plain,worker_time])
        a.complete(frame,code)
        status = None if missing else code
        b.complete(fault,status)
        loss.observe(delivered,status)
        restore.observe(delivered,status)
        head.observe(frame,status)
        shared.observe(damaged_input,status)
        damaged.observe(fault,status)
    return out


def describe(rows):
    measured = [(x,y,z) for x,y,z in rows if x>=0]
    def quantile(items):
        v = sorted(items)
        return [v[(len(v)-1)*q//100] for q in (50,95,99,100)]
    return dict(n=len(rows),available=len(measured),
                timely=sum(x<min(y,z,250000000) for x,y,z in measured),
                cost_ns=quantile(x for x,y,z in measured),
                control_ns=quantile(y for x,y,z in measured),
                instrumented_ns=quantile(z for x,y,z in measured),
                extra_ns=quantile(z-y for x,y,z in measured))


def replay(live,smoke,flip):
    blocks,pins,logical = [],[],[]
    counts = Counter()
    rng = Random(454)
    timing = [[],[]]
    model = prepare()
    with ExitStack() as stack:
        pipes = []
        if live:
            for _ in range(2):
                p = Pipe()
                stack.callback(p.close)
                pipes.append(p)
        for k,(src,_,row,rec) in enumerate(c.inputs(False)):
            plan,disputed = fixture(row,flip)
            counts['ambiguous'] += disputed
            counts['rows'] += len(plan)
            rows = run(k,plan,pipes,rng,model,timing,counts)
            data = [src,rec['id'],rows]
            pins.append(seal_digest(data))
            logical.append(seal_digest([src,rec['id'],[r[:2] for r in rows]]))
            blocks.append(zlib.compress(json.dumps(data,separators=(',',':')).encode(),1))
            if smoke and len(blocks)==2:
                break
    if not smoke:
        require(counts['rows']==204786 and counts['ambiguous']==2320 and len(blocks)==276)
    meta = dict(methods=list(METHODS),counts=dict(counts),logical=seal_digest(logical))
    clock = {key:describe(v) for key,v in zip(('control_first','estimate_first'),timing) if v}
    return blocks,pins,meta,clock


def strip_clock(doc):
    if not isinstance(doc,dict):
        return doc
    return {k:strip_clock(v) for k,v in doc.items() if k!='strict_h'}


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    live,smoke = sys.argv[1]!='--verify',sys.argv[1]=='--smoke'
    result = HERE/'results454.json'
    if live and not smoke:
        require(not result.exists() and not (HERE/'seal454.json').exists())
    blocks,pins,meta,clock = replay(live,smoke,0)
    swapped,reverse,alt,_ = replay(False,smoke,1)
    info = dict(primary=meta,alternate=alt,reverse=seal_digest(reverse))
    if smoke:
        print(info,clock)
        return
    if live:
        seal = commit(pins,dict(**info,timing=clock),'seal454.json')
        require(seal['observations']==seal_digest(pins))
    else:
        seal = load('seal454.json')
    require(seal['blocks']==len(pins) and all(seal[k]==v for k,v in info.items()))
    from score454 import score
    a = score(blocks,pins,METHODS)
    b = strip_clock(score(swapped,reverse,METHODS))
    if live:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(seal=seal,primary=a,alternate=b),f,sort_keys=True,indent=1)
            f.write('\n')
    doc = load(result.name)
    require(doc['seal']==seal and doc['alternate']==b and strip_clock(doc['primary'])==strip_clock(a))
    if live:
        require(doc['primary']==a)
    print(a['total']['recover'])


if __name__=='__main__':
    main()
