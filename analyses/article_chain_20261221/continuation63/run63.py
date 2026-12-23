"""Only supplied, enrolled laboratory transports are used. No network discovery."""
from contextlib import ExitStack
from itertools import product
from pathlib import Path
from random import SystemRandom
import json
import sys
import time
from uuid import uuid4

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[2]/'experiments'/'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from guest63 import ARMS, predict, check, digest, wire

rng=SystemRandom()
now=time.perf_counter_ns
FAULTS=('base','same','change','twice','back','silent','late','one','peer','broad','shared','no_history')
ROLES=('owner','budget','order','receiver')


def uid():
    return uuid4().hex


def grid():
    return [list(row) for row in product(range(1,6),range(1,6),range(3),range(3),FAULTS)]


def history(initial,f):
    newer=(initial+1)%3
    if f=='same':
        return [initial,initial]
    if f=='twice':
        return [initial,newer,(initial+2)%3]
    if f=='back':
        return [initial,newer,initial]
    if f in ('change','silent','late','one'):
        return [initial,newer]
    return [initial]


def inputs(accounts,key,initial,f):
    chain=history(initial,f)
    out={}
    out['owner']=[key,[accounts[n] for n in chain]]
    for role,step in [('order',1),('budget',-1)]:
        docs=[]
        for i in chain:
            if f=='shared':
                i=(i+1)%3
            # The two lists have no distinguished first entry.
            d=1 if f=='broad' else step
            docs.append(sorted([accounts[i],accounts[(i+d)%3]]))
        out[role]=[key,docs]
    return out


def send(records,other,f):
    if f=='peer':
        return other.copy(),[]
    early,late=[],[]
    for r in records:
        if r['version']==2:
            if f=='silent' or (f=='one' and r['source']=='route'):
                continue
            if f=='late' and r['source']!='notice':
                late.append(r)
                continue
        early.append(r)
    return early,late


def pins():
    name='workflow_phase_review/task_continuation.py'
    return {k:p.read_bytes().replace(b'\r\n',b'\n')
            for k,p in [('guest63.py',HERE/'guest63.py'),(name,LAB/name)]}


def manifest():
    return dict(guest={k:digest(v) for k,v in pins().items()},
                local={n:digest((HERE/n).read_bytes().replace(b'\r\n',b'\n'))
                       for n in ('PLAN.md','run63.py','audit63.py')})


def peer(stack,client,role):
    check(role in ROLES)
    sftp = stack.enter_context(client.open_sftp())
    sftp.get_channel().settimeout(45)
    dest = '.continuation63-'+uid()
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
        'cd '+dest+' && umask 077 && python3 -IBS -u guest63.py '+role, timeout=60)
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
            for n,(old,current,initial,dest,fault) in enumerate(plan):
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
                    early,late=send(docs[i],docs[1-i],f)
                    rng.shuffle(early)
                    batch.append([keys[i],before,after,f=='no_history',early,late])
                times['pair'],result=peers['receiver'][1]('pair',[page,accounts,dest,batch,random_order[n]])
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
