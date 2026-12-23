"""Run a registered series on the four supplied isolated laboratory guests."""
from contextlib import ExitStack
from itertools import product
from pathlib import Path
import json
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'continuation63'))
import run63
from run63 import rng, now, ROLES, uid, inputs, LAB, wire, digest, check
from guest64 import ARMS, METHODS, predict, update

FAULTS=('base','alternate','missing','shared')


def grid():
    return [list(row) for row in product(range(1,6), range(1,6), range(3), range(3), FAULTS, (1,32))]


def pins():
    files=run63.pins()
    name='workflow_phase_review/task_columns.py'
    files[name]=(LAB/name).read_bytes().replace(b'\r\n',b'\n')
    files['guest64.py']=(HERE/'guest64.py').read_bytes().replace(b'\r\n',b'\n')
    return files


def manifest():
    frozen={n:digest((HERE/n).read_bytes().replace(b'\r\n',b'\n'))
            for n in ('PLAN.md','run64.py','audit64.py')}
    return dict(guest={k:digest(v) for k,v in pins().items()},
                local=frozen,previous=run63.manifest())


def peer(stack,client,role):
    check(role in ROLES)
    sftp = stack.enter_context(client.open_sftp())
    sftp.get_channel().settimeout(45)
    dest = '.columns64-'+uid()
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
        'cd '+dest+' && umask 077 && python3 -IBS -u guest64.py '+role, timeout=60)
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
        random_order=[rng.sample(ARMS,len(ARMS)) for _ in plan]
        lanes=[rng.randrange(2) for _ in plan]
        peerspec=[[rng.randint(1,5),rng.randint(1,5),rng.randrange(3)] for _ in plan]
        header=dict(mode=mode,code=manifest(),plan=plan,sequence=random_order,lanes=lanes,
                    peerspec=peerspec,guests={k:v[0] for k,v in peers.items()},
                    clock=info.implementation,resolution=info.resolution,utc_ns=time.time_ns())
        raw=wire(header)
        (folder/'plan.json').write_bytes(raw)
        print(mode,digest(raw),time.time_ns(),flush=True)
        with (folder/'observed.jsonl').open('xb') as log:
            for n,(old,current,initial,dest,fault,length) in enumerate(plan):
                page=[uid(),uid()]
                accounts=[uid() for _ in range(3)]
                group=[uid(),uid(),uid()]
                keys=[group+[uid(),page[0],uid(),uid()] for _ in range(2)]
                args=[(old,current,initial,fault) if i==lanes[n] else (*peerspec[n],'base')
                      for i in range(2)]
                commands=[inputs(accounts,k,row[2],row[3]) for k,row in zip(keys,args)]
                times={}
                docs=[[],[]]
                for role in ROLES[:-1]:
                    times[role],events=peers[role][1](role,[cmd[role] for cmd in commands])
                    for r in events:
                        docs[keys.index(r['attempt'])].append(r)
                batch=[]
                for i,(before,after,_,f) in enumerate(args):
                    early=docs[i].copy()
                    rng.shuffle(early)
                    batch.append([keys[i],before,after,f,early])
                times['pair'],result=peers['receiver'][1]('pair',[page,accounts,dest,batch,random_order[n],length])
                for out in result['outputs'].values():
                    check(out['ack']==digest(wire(out['answers'])))
                log.write(wire(dict(index=n,times=times,**result)))
                log.flush()
                if n%300==299:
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
