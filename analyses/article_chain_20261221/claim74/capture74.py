"""Passive capture of a synthetic batch on the four enrolled lab nodes."""
from contextlib import ExitStack
from itertools import product
from pathlib import Path
import json
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'pool72'))
import capture72
from capture72 import LAB, check, digest, wire, ROLES, uid, rng, now
from workflow_phase_review.task_capacity import ARMS

CASES=('clean','one','both','lost','borrow','stale','wrong','common')


def grid():
    return [list(row) for row in product(range(1,6), ('sql','python'), (1,32),
            ('open','fixed','amended'), (0,1), (0,1), CASES)]


def pins():
    files=capture72.pins()
    for path in (LAB/'workflow_phase_review/task_capacity.py', HERE/'worker74.py'):
        files[('workflow_phase_review/' if path.parent!=HERE else '')+path.name]=path.read_bytes().replace(b'\r\n',b'\n')
    return files


def manifest():
    frozen={n:digest((HERE/n).read_bytes().replace(b'\r\n',b'\n'))
            for n in ('PLAN.md','capture74.py','audit74.py')}
    return dict(guest={k:digest(v) for k,v in pins().items()},local=frozen)


def peer(stack,client,role):
    check(role in ROLES)
    sftp = stack.enter_context(client.open_sftp())
    sftp.get_channel().settimeout(45)
    dest = '.claim74-'+uid()
    sftp.mkdir(dest,mode=0o700)
    files = pins()
    for sub in sorted({k.split('/')[0] for k in files if '/' in k}):
        sftp.mkdir(dest+'/'+sub,mode=0o700)
    for name,raw in files.items():
        path = dest+'/'+name
        with sftp.file(path,'wx') as f:
            f.write(raw)
        with sftp.file(path,'rb') as f:
            check(f.read()==raw)
    channel, out, err = client.exec_command(
        'cd '+dest+' && umask 077 && python3 -IBS -u worker74.py '+role, timeout=60)
    stack.callback(channel.close)
    def read():
        value = out.readline()
        if not value:
            raise RuntimeError(err.read()[-600:])
        return json.loads(value)
    hello = read()
    check(hello['role']==role)

    def call(op,data):
        t = now()
        channel.write(wire([op,data]))
        channel.flush()
        a,b,result = read()
        return [t,now(),a,b],result
    return hello,call


def capture(clients,folder,mode):
    check(mode in ('smoke','full') and set(clients)==set(ROLES))
    folder.mkdir(exist_ok=False)
    plan=grid()
    rng.shuffle(plan)
    if mode=='smoke':
        plan=[next(p for p in plan if p[-1]==case) for case in CASES]
    with ExitStack() as stack:
        peers={role:peer(stack,clients[role],role) for role in ROLES}
        info=time.get_clock_info('perf_counter')
        rolls=[[rng.randrange(2) for _ in range(4)] for _ in plan]
        header=dict(mode=mode,code=manifest(),plan=plan,rolls=rolls,
                    guests={k:v[0] for k,v in peers.items()},
                    clock=info.implementation,resolution=info.resolution,utc_ns=time.time_ns())
        raw=wire(header)
        (folder/'plan.json').write_bytes(raw)
        print(mode,digest(raw),time.time_ns(),flush=True)
        with (folder/'observed.jsonl').open('xb') as log:
            for n,(kind,lang,length,mode0,flip,offset,case) in enumerate(plan):
                lane,neighbor,prior,reverse=rolls[n]
                page=[rng.choice('abcdef'),'from_a_to_b']
                ids=[uid() for _ in range(3)]
                group=[uid(),uid(),uid()]
                keys=[group+[uid(),page[0],uid(),uid()] for _ in range(2)]
                units=ids[:2]
                times={}
                def request(op,body):
                    times[op],v=peers['receiver' if op=='pair' else op][1](op,body)
                    return v
                initial=[units,units]
                final=[units,units]
                if mode0!='open':
                    final[1-lane]=[units[flip]]
                    initial[1-lane]=[units[flip ^ (mode0=='amended')]]
                else:
                    initial[1-lane]=[units[prior]]
                old,ledger=request('budget',[keys,[initial,final]])
                assigned=request('owner',[ledger,units[flip] if mode0=='open' else None])
                check(set(assigned)==set(units))
                claims=assigned[:]
                if case in ('one','both','common'):
                    claims[lane]=assigned[1-lane]
                if case in ('both','common'):
                    claims[1-lane]=assigned[lane]
                receipts=request('order',[keys,claims])
                if case=='lost':
                    receipts[lane]=None
                if case=='borrow':
                    receipts[lane]=receipts[1-lane]
                if case=='stale':
                    ledger=old
                if case in ('wrong','common') and mode0!='open':
                    ledger[1-lane]['allowed']=[assigned[lane]]
                dest=[neighbor,neighbor]
                dest[lane]=ids.index(assigned[lane]) ^ offset
                frame=dict(keys=keys,units=units,destination=[ids[j] for j in dest],
                           ledger=ledger,receipts=receipts)
                result=request('pair',[[page,ids,dest,kind,lang,length,frame],reverse])
                check(all(z['ack']==digest(wire(z['answers'])) for z in result['measured']['updates']))
                log.write(wire(dict(index=n,times=times,**result)))
                log.flush()
                if n%320==319:
                    print('sessions',n+1,flush=True)
        seal=digest((folder/'observed.jsonl').read_bytes())
        print('observations sealed',seal,flush=True)
        audit={}
        for role,(_,call) in peers.items():
            stamps,records=call('audit',[])
            audit[role]=stamps
            with (folder/(role+'.jsonl')).open('xb') as f:
                for r in records:
                    f.write(wire(r))
        (folder/'finish.json').write_bytes(wire(dict(observed=seal,reads=audit,
                                                       utc_ns=time.time_ns())))
