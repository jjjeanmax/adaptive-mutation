"""Matched benign tasks using four enrolled transports and local SQLite services."""
from contextlib import ExitStack
from itertools import product
from pathlib import Path
import json
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'prepared67'))
sys.path.insert(0,str(HERE.parent/'response67'))
import run67
from run67 import rng, now, uid, LAB, wire, digest, check, shift, orders, ROLES
from guest68 import Trial, ARMS
from warm67 import prepared


CASES=('clean','shared','before','after','silent','substitute')
MODES=('follow','free','switch')


def grid():
    return [list(row) for row in product(range(1,6), ('sql','python'), (1,32),
            MODES, range(3), ('clean','both'), CASES)]


def pins():
    files=run67.pins()
    for path in (LAB/'workflow_phase_review/task_reservation.py', HERE/'guest68.py',
                 HERE.parent/'prepared67/warm67.py'):
        name='workflow_phase_review/'+path.name if path.name.startswith('task_') else path.name
        files[name]=path.read_bytes().replace(b'\r\n',b'\n')
    return files


def manifest():
    frozen={n:digest((HERE/n).read_bytes().replace(b'\r\n',b'\n'))
            for n in ('PLAN.md','run68.py','audit68.py')}
    return dict(guest={k:digest(v) for k,v in pins().items()},
                local=frozen,previous=run67.manifest())


def peer(stack,client,role):
    check(role in ROLES)
    sftp = stack.enter_context(client.open_sftp())
    sftp.get_channel().settimeout(45)
    dest = '.commitment68-'+uid()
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
        'cd '+dest+' && umask 077 && python3 -IBS -u guest68.py '+role, timeout=60)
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
        plan=plan[:8]
    with ExitStack() as stack:
        peers={role:peer(stack,clients[role],role) for role in ROLES}
        info=time.get_clock_info('perf_counter')
        lanes=[rng.randrange(2) for _ in plan]
        rolls=[[[rng.choice((-1,1)) for _ in range(2)] for i in range(2)] for _ in plan]
        header=dict(mode=mode,code=manifest(),plan=plan,rolls=rolls,lanes=lanes,
                    guests={k:v[0] for k,v in peers.items()},
                    clock=info.implementation,resolution=info.resolution,utc_ns=time.time_ns())
        raw=wire(header)
        (folder/'plan.json').write_bytes(raw)
        print(mode,digest(raw),time.time_ns(),flush=True)
        with (folder/'observed.jsonl').open('xb') as log:
            for n,(kind,lang,length,policy,offset,fault,case) in enumerate(plan):
                page=[rng.choice('abcdef'),'from_a_to_b']
                ids=[uid() for _ in range(3)]
                group=[uid(),uid(),uid()]
                keys=[group+[uid(),page[0],uid(),uid()] for _ in range(2)]
                times={}
                def request(role,body):
                    times[role],answers=peers['budget' if role=='reserve' else role][1](role,body)
                    check([k for k,_ in answers]==keys)
                    return [v for _,v in answers]
                lane=lanes[n]
                pending=request('budget',[[k,ids] for k in keys])
                mandate=request('owner',[[k,ids,pending[i][1],policy if i==lane else 'free']
                                          for i,k in enumerate(keys)])
                reservations=request('reserve',[[k,mandate[i][0],uid()] for i,k in enumerate(keys)])
                assigned=[v[1] for v in mandate]
                dest=(ids.index(assigned[lane])+offset)%3
                docs=request('order',[[k,*orders(ids,assigned[i],fault if i==lane else 'clean',
                                                  *rolls[n][i][:2])] for i,k in enumerate(keys)])
                batch=[]
                for i,k in enumerate(keys):
                    visible=pending[i][0]
                    line,unit=reservations[i]
                    cancel='none'
                    if i==lane:
                        wrong=shift(ids,assigned[i],rolls[n][i][0])
                        if fault=='both':
                            visible=wrong
                        if case=='shared':
                            line=reservations[1-i][0]
                        elif case=='substitute':
                            unit=wrong
                        elif case in ('before','after','silent'):
                            cancel=case
                    batch.append([k,docs[i],visible,line,unit,cancel])
                times['pair'],result=peers['receiver'][1]('pair',
                        [page,ids,dest,kind,lang,length,batch])
                check(result['outputs']['ack']==digest(wire(result['outputs']['answers'])))
                log.write(wire(dict(index=n,times=times,**result)))
                log.flush()
                if n%480==479:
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
