"""Local arithmetic tasks only. The estimator never reads terminal audit files."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
import json
import multiprocessing as mp
from pathlib import Path
from random import Random
import subprocess as sp
import sys
import tempfile
from time import perf_counter_ns as now, sleep

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_task_tree import Tree, Receiver, Task, End, ALL
from job298 import Group
import pilot132 as pilot
from worker298 import launch

MS = 1_000_000
OUT = HERE/'records298.json'
METHODS = ('root','group')


def schedule():
    # Pair a short with a long workload, varying the side of each.
    rng = Random(298)
    tiers = [[(i,lag,code) for _ in range(4) for code in (0,7) for i in range(4)]
             for lag in (0,320)]
    for tier in tiers:
        rng.shuffle(tier)
    return [pair[::1-2*(idx%2)] for idx,pair in enumerate(zip(*tiers,strict=True))]


def require(test):
    if not test:
        raise ValueError('bad trial data')


def pins():
    files = [HERE/name for name in ('PLAN298.md','SPEC298.md','live298.py','job298.py',
             'worker298.py','pilot132.py','live96.py','score298.py')]
    files.extend(LAB/name for name in ('phase_task_completion.py','phase_task_tree.py',
                                      'tests/test_phase_task_tree.py'))
    return {p.name:sha256(p.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for p in files}


def consumer(channel):
    channel.send('ready')
    while True:
        try:
            packet = channel.recv()
        except EOFError:
            return
        if packet is None:
            return
        roots,snapshot,output,origin = packet
        age = now()-origin-snapshot['until_ns']
        base = pilot.at_use(snapshot,output,age)
        sinks, rows = {},[]
        for initial in roots:
            task = initial.task
            row = next(r for r in output['tasks'] if r['task']==task.operation)
            require(task.session == snapshot['session'])
            mask = sum(1<<j for j in row['possible'])
            expiry = origin+row['request_ns']+pilot.DUE
            for method in METHODS:
                sinks[method,task] = Receiver(initial,mask,expiry)
            seen = now()-origin
            label = base[task.operation]['label'] if seen < expiry-origin else None
            rows.append([mask,label,seen])
        receipts = []
        while True:
            msg = channel.recv()
            at = now()
            if msg is None:
                break
            method,notice = msg
            task = notice.task
            sink = sinks[method,task]
            good = sink.receive(notice,at)
            checked = now()
            status = sink.status(checked)
            applied = now()
            require(good and status[0]==ALL and status[1] in ('coincident','retired'))
            # No stale generation or sibling may receive the same withdrawal.
            k = next(i for i,c in enumerate(roots) if c.task==task)
            neighbor = sinks[method,roots[1-k].task]
            stale = notice._replace(task=task._replace(version='past'))
            require(not neighbor.receive(notice,now()) and not sink.receive(notice,now()))
            fresh = Receiver(roots[k],sink.mask,sink.expires)
            require(not fresh.receive(stale,now()))
            receipts.append([k,method,notice.source-origin,notice.issued-origin,
                             at-origin,checked-origin,applied-origin,status[1]])
        channel.send([rows,receipts])


def witness(group,path):
    # Independent validation, started before work. No connection to consumer.
    deadline = now()+12_000*MS
    while not (path/'leaf').exists():
        if now()>deadline:
            raise TimeoutError('no final arithmetic worker')
        sleep(.001)
    pid = int((path/'leaf').read_text('ascii'))
    return group.witness(pid,path/'enrolled')


def wait_until(stamp):
    gap = stamp-now()
    if gap>0:
        sleep(gap/1e9)


def measure(channel, engine, idx, plans):
    session = f'session298{idx:04d}'
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='arith298-')))
        paths, procs, groups, monitors, items = [],[],[],[],[]
        for j,(kind,lag,code) in enumerate(plans):
            path = folder/str(j)
            path.mkdir()
            paths.append(path)
            cmd = launch((0,1,2,1)[kind],lag,code)+['root']
            proc = sp.Popen(cmd,cwd=path,stdin=sp.PIPE,stdout=sp.DEVNULL,
                            creationflags=sp.CREATE_NO_WINDOW)
            stack.enter_context(proc)
            procs.append(proc)
            task = Task('numeric',session,'current','local','mono',f'slot298task{j}')
            group = Group(proc,task,session+task.operation)
            stack.callback(group.close)
            groups.append(group)
            monitors.append(Tree(group.initial,confined=True))
            items.append(dict(task=task.operation,complete=True,events=[]))
        for proc,path in zip(procs,paths,strict=True):
            until = now()+5000*MS
            while not (path/'identity').exists():
                if now() >= until:
                    raise TimeoutError('no live root')
                sleep(.001)
            require(int((path/'identity').read_text('ascii')) == proc.pid)
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=2))
        audit = [pool.submit(witness,g,p) for g,p in zip(groups,paths,strict=True)]
        start = now()
        for p in procs:
            p.stdin.write(b'G')
            p.stdin.flush()
        for delay in (25,90,150):
            wait_until(start+delay*MS)
            for k in (idx%2,1-idx%2):
                at = now()-start
                procs[k].stdin.write(bytes(range(256))*4)
                procs[k].stdin.flush()
                items[k]['events'].append(dict(occurred_ns=at,received_ns=now()-start,bytes=1024))
        until = 250*MS
        wait_until(start+until)
        snapshot = dict(session=session,until_ns=until,tasks=items)
        reply = pilot.estimate(engine,snapshot)
        release = now()-start
        channel.send(([g.initial for g in groups],snapshot,reply,start))
        for k in (idx%2,1-idx%2):
            procs[k].stdin.write(b'W')
            procs[k].stdin.close()
        roots, empty, dropped = [None]*2, [None]*2, [0]*2
        changes = [[],[]]
        sent = set()
        while len(sent)<4:
            if now()-start>10_000*MS:
                raise TimeoutError('failed to observe group end')
            for k in (idx%2,1-idx%2):
                group,tree = groups[k],monitors[k]
                if roots[k] is None and procs[k].poll() is not None:
                    source = now()
                    roots[k] = source-start
                    channel.send(('root',End(group.task,group.token,source,now())))
                    sent.add(('root',k))
                if ('group',k) in sent:
                    continue
                sample = group.sample()
                counts = [sample.total,sample.active]
                if not changes[k] or changes[k][-1][1:]!=counts:
                    changes[k].append([sample.observed-start,*counts])
                if sample.active==0:
                    if empty[k] is None:
                        empty[k] = sample.observed-start
                    if plans[k][0]==3 and sample.observed-start-empty[k] < 50*MS:
                        dropped[k] += 1
                        tree.observe(None)
                        continue
                if tree.observe(sample):
                    msg = tree.emit(now())
                    require(msg is not None)
                    channel.send(('group',msg))
                    sent.add(('group',k))
                require(not tree.invalid)
            if len(sent)<4:
                sleep(.001)
        channel.send(None)
        require(channel.poll(10))
        base,rx = channel.recv()
        # Read the independent worker logs only after all consumer checks.
        data = []
        for j,(path,future) in enumerate(zip(paths,audit,strict=True)):
            joined,code = future.result(timeout=15)
            begin,compute,done,value,declared = map(int,(path/'out').read_text('ascii').split())
            data.append(dict(join=joined-start,exit=code,declared=declared,
                             root_exit=procs[j].returncode,value=value,begin=begin-start,
                             compute=compute-start,done=done-start,root=roots[j],
                             empty=empty[j],dropped=dropped[j],census=changes[j],
                             payload=items[j]['events']))
        return dict(plan=plans,release=release,base=base,rx=rx,workers=data)


def collect(smoke):
    import live96
    ctx = mp.get_context('spawn')
    a,b = ctx.Pipe()
    sink = ctx.Process(target=consumer,args=(b,))
    sink.start()
    b.close()
    try:
        require(a.poll(20) and a.recv()=='ready')
        with live96.frozen.threadpool_limits(limits=1):
            engine = live96.Stream()
            jobs = [((2,0,0),(3,320,7))] if smoke else schedule()
            rows = []
            for j,pair in enumerate(jobs):
                rows.append(measure(a,engine,j,pair))
                if (j+1)%8==0:
                    print('pairs',j+1,flush=True)
            a.send(None)
            sink.join(10)
            require(sink.exitcode==0)
            return rows
    finally:
        a.close()
        sink.join(12)


if __name__=='__main__':
    if sys.argv[1:]==['--smoke']:
        print(collect(True))
    elif sys.argv[1:]==['--collect'] and not OUT.exists():
        fixed = pins()
        rows = collect(False)
        require(fixed==pins())
        with OUT.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(dict(pins=fixed,rows=rows),sort_keys=True,separators=(',',':'))+'\n')
        print(sha256(OUT.read_bytes()).hexdigest())
    else:
        raise SystemExit('choose --smoke or --collect once')
