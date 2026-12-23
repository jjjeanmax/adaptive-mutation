"""Four already enrolled guest connections. Only local SQLite inputs and outputs."""
from contextlib import ExitStack
from itertools import product
from pathlib import Path
import json
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'columns64'))
import run64
from run64 import rng, now, ROLES, uid, inputs, LAB, wire, digest, check
from guest66 import Observer, EARLY, CHANNELS
from workflow_phase_review.task_properties import LATE

FAULTS=('clean','shared','permit','combined')
LOSS=('none','columns','relations','both')


def grid():
    return [list(row) for row in product(range(1,6), range(3), range(3),
            (False,True), (1,32), (False,True), LOSS, FAULTS)]


def documents(accounts,key,initial,fault,step,flip,offset):
    command=inputs(accounts,key,initial,'base')
    if fault in ('shared','combined'):
        changed=inputs(accounts,key,(initial+offset)%3,'base')
        command.update(order=changed['order'],budget=changed['budget'])
    if flip:
        command['budget'],command['order']=command['order'],command['budget']
    permit=([a for j,a in enumerate(accounts) if j!=initial] if fault in ('permit','combined')
            else [accounts[initial],accounts[(initial+step)%3]])
    command['owner'].append(sorted(permit))
    return command


def pins():
    files=run64.pins()
    name='workflow_phase_review/task_properties.py'
    files[name]=(LAB/name).read_bytes().replace(b'\r\n',b'\n')
    files['guest66.py']=(HERE/'guest66.py').read_bytes().replace(b'\r\n',b'\n')
    return files


def manifest():
    frozen={n:digest((HERE/n).read_bytes().replace(b'\r\n',b'\n'))
            for n in ('PLAN.md','run66.py','audit66.py')}
    return dict(guest={k:digest(v) for k,v in pins().items()},
                local=frozen,previous=run64.manifest())


def peer(stack,client,role):
    check(role in ROLES)
    sftp = stack.enter_context(client.open_sftp())
    sftp.get_channel().settimeout(45)
    dest = '.relations66-'+uid()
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
        'cd '+dest+' && umask 077 && python3 -IBS -u guest66.py '+role, timeout=60)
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
        peerspec=[[rng.randint(1,5),rng.randrange(3)] for _ in plan]
        history=[[rng.randint(1,5),rng.randint(1,5)] for _ in plan]
        steps=[[rng.choice((-1,1)),rng.choice((-1,1))] for _ in plan]
        flips=[[rng.randrange(2),rng.randrange(2)] for _ in plan]
        offsets=[[rng.choice((-1,1)),rng.choice((-1,1))] for _ in plan]
        header=dict(mode=mode,code=manifest(),plan=plan,steps=steps,flips=flips,offsets=offsets,
                    lanes=lanes,history=history,
                    peerspec=peerspec,guests={k:v[0] for k,v in peers.items()},
                    clock=info.implementation,resolution=info.resolution,utc_ns=time.time_ns())
        raw=wire(header)
        (folder/'plan.json').write_bytes(raw)
        print(mode,digest(raw),time.time_ns(),flush=True)
        with (folder/'observed.jsonl').open('xb') as log:
            for n,(current,initial,dest,alt,length,collision,loss,fault) in enumerate(plan):
                page=[rng.choice('abcdef'),'from_a_to_b'] if collision else [uid()[:rng.randrange(8,33)],uid()]
                accounts=[uid() for _ in range(3)]
                group=[uid(),uid(),uid()]
                keys=[group+[uid(),page[0],uid(),uid()] for _ in range(2)]
                args=[(current,initial,alt,loss,fault) if i==lanes[n]
                      else (*peerspec[n],False,'none','clean') for i in range(2)]
                commands=[documents(accounts,k,row[1],row[4],steps[n][i],flips[n][i],offsets[n][i])
                          for i,(k,row) in enumerate(zip(keys,args))]
                times={}
                docs=[[],[]]
                grants=[None,None]
                for role in ROLES[:-1]:
                    times[role],events=peers[role][1](role,[cmd[role] for cmd in commands])
                    for r in events:
                        j=keys.index(r['attempt'])
                        if r['source']=='grant':
                            check(grants[j] is None)
                            grants[j]={k:v for k,v in r.items() if k!='source'}
                        else:
                            docs[j].append(r)
                batch=[]
                for i,(after,_,alternate,dropped,_) in enumerate(args):
                    early=docs[i].copy()
                    rng.shuffle(early)
                    batch.append([keys[i],history[n][i],after,alternate,dropped,early,grants[i]])
                times['pair'],result=peers['receiver'][1]('pair',[page,accounts,dest,batch,length])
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
