"""Paired timing repeat on three transport-enrolled guests, with a separate local reader."""
from contextlib import ExitStack
from copy import deepcopy
from itertools import product
from pathlib import Path
import json
from random import SystemRandom
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'quota58'))
import run58
from run58 import LAB, check, digest, wire, uid, intent, DELAYS, ALL
from guest59 import observed, amend, ARMS, estimate_local

rng = SystemRandom()
now = time.perf_counter_ns
FAULTS=run58.FAULTS+('debit_lost','debit_wrong','debit_shared','run_lost','run_wrong',
                    'run_foreign','late_switch','late_cancel')
ROLES=('budget','order','receiver')


def grid():
    return [list(row) for row in product(range(1,6),range(2),range(2),DELAYS,FAULTS)]


def schedule():
    paired, other = [], []
    for j in range(1,6):
        group = [r for r in grid() if r[0]==j]
        rng.shuffle(group)
        mid = len(group)//2
        paired.extend([group[i:i+2] for i in range(0,mid,2)])
        other.extend(group[mid:])
    rng.shuffle(other)
    paired.extend([other[i:i+2] for i in range(0,len(other),2)])
    rng.shuffle(paired)
    return paired


def issue(page,pair,scopes,docs,orders):
    jobs,submitted,base=[],[],[]
    for s,(j,_,use,delay,f) in zip(scopes,pair):
        req=intent(s,j,use)
        action=f if f in ('switch','cancel','late_switch','late_cancel') else 'same'
        jobs.append([s,req,delay,action])
        submitted.append(dict(intent=req,queue=req))
    views=run58.distort([p[:4]+['shared' if p[4]=='debit_shared' else p[4]] for p in pair],
                        [d['view'] for d in docs],orders,submitted)
    for (_,_,_,_,f),doc,m in zip(pair,docs,views):
        movement=deepcopy(doc['debit'])
        if f=='debit_lost':
            movement=None
        elif f in ('debit_wrong','debit_shared'):
            movement['after']=movement['before']+(movement['cost']
                                if movement['after']==movement['before'] else 0)
        base.append(dict(proposal=m,debit=movement))
    return [page,jobs,base,[p[4] for p in pair]]


def pins():
    files=run58.pins()
    rel='workflow_phase_review/task_local_debit.py'
    files[rel]=(LAB/rel).read_bytes().replace(b'\r\n',b'\n')
    files['guest59.py']=(HERE/'guest59.py').read_bytes().replace(b'\r\n',b'\n')
    return files


def manifest():
    pinned=run58.manifest()
    return dict(previous=pinned,guest={k:digest(v) for k,v in pins().items()},
                local={n:digest((HERE/n).read_bytes().replace(b'\r\n',b'\n'))
                       for n in ('PLAN.md','run59.py')})


def peer(stack,client,role):
    check(role in ROLES)
    sftp = stack.enter_context(client.open_sftp())
    sftp.get_channel().settimeout(45)
    dest = '.local59-'+uid()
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
        'cd '+dest+' && umask 077 && python3 -IBS -u guest59.py '+role, timeout=60)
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
    plan=schedule()
    if mode=='smoke':
        plan=plan[:8]
    with ExitStack() as stack:
        peers={role:peer(stack,clients[role],role) for role in ROLES}
        budget,order,receiver=[peers[k][1] for k in ROLES]
        info=time.get_clock_info('perf_counter')
        random_order=[rng.sample(ARMS,3) for _ in plan]
        header=dict(mode=mode,code=manifest(),plan=plan,sequence=random_order,
                    guests={k:v[0] for k,v in peers.items()},clock=info.implementation,
                    resolution=info.resolution,utc_ns=time.time_ns())
        raw=wire(header)
        (folder/'plan.json').write_bytes(raw)
        print(mode,digest(raw),time.time_ns(),flush=True)
        with (folder/'observed.jsonl').open('xb') as log:
            for n,pair in enumerate(plan):
                session,boot,page=uid(),uid(),[uid(),uid()]
                scopes=[dict(key=[session,boot,uid(),uid(),1,uid(),1],resource=page[0],
                             accounts=[uid(),uid()],nonce=uid()) for _ in pair]
                times={}
                times['budget'],docs=budget('budget',[[s,enough,f=='concurrent']
                           for s,(_,enough,_,_,f) in zip(scopes,pair)])
                times['order'],orders=order('order',[doc['receipt'] for doc in docs])
                times['pair'],result=receiver('pair',issue(page,pair,scopes,docs,orders)+[random_order[n]])
                for out in result['outputs'].values():
                    check(out['ack']==digest(wire(out['answers'])))
                log.write(wire(dict(index=n,times=times,**result)))
                log.flush()
                if n%120==119:
                    print('sessions',n+1,flush=True)
        seal=digest((folder/'observed.jsonl').read_bytes())
        print('observations sealed',seal,flush=True)
        audit={}
        for role,call in (('budget',budget),('order',order),('receiver',receiver)):
            stamps,records=call('audit',[])
            audit[role]=stamps
            with (folder/(role+'.jsonl')).open('xb') as f:
                for r in records:
                    f.write(wire(r))
        (folder/'finish.json').write_bytes(wire(dict(observed=seal,reads=audit,
                                                       utc_ns=time.time_ns())))
