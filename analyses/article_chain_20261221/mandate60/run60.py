"""Paired timing, faults and independent SQL ownership on four enrolled lab nodes."""
from contextlib import ExitStack
from itertools import product
from pathlib import Path
from random import SystemRandom
import json
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'local59'))
import run59
from run59 import LAB, check, digest, wire, uid, intent, DELAYS, ALL
from guest60 import observed, amend, ARMS, envelope_for, evaluate_at_pickup

rng=SystemRandom()
now=time.perf_counter_ns
FAULTS=run59.FAULTS+('limit_only','two_destinations','all_destinations','misbook',
                     'reassigned','late_replace')
ROLES=('owner','budget','order','receiver')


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
    result=run59.issue(page,pair,scopes,docs,orders)
    for job,view,f in zip(result[1],result[2],result[3]):
        if f=='late_replace':
            job[3]=f
        p=view['proposal']
        b=p['budget']
        if f=='limit_only':
            b['limit']+=b['price'] if b['spent']+b['price']>b['limit'] else -b['price']
        if f in ('two_destinations','all_destinations'):
            accounts=p['scope']['accounts']
            # The two original fields can point to the same dict in memory.
            target=accounts[1-accounts.index(p['intent']['destination'])]
            p['intent']['destination']=p['queue']['destination']=target
    return result


def pins():
    files=run59.pins()
    rel='workflow_phase_review/task_dispute.py'
    files[rel]=(LAB/rel).read_bytes().replace(b'\r\n',b'\n')
    files['guest60.py']=(HERE/'guest60.py').read_bytes().replace(b'\r\n',b'\n')
    return files


def manifest():
    pinned=run59.manifest()
    return dict(previous=pinned,guest={k:digest(v) for k,v in pins().items()},
                local={n:digest((HERE/n).read_bytes().replace(b'\r\n',b'\n'))
                       for n in ('PLAN.md','run60.py','audit60.py')})


def peer(stack,client,role):
    check(role in ROLES)
    sftp = stack.enter_context(client.open_sftp())
    sftp.get_channel().settimeout(45)
    dest = '.mandate60-'+uid()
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
        'cd '+dest+' && umask 077 && python3 -IBS -u guest60.py '+role, timeout=60)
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
        owner,budget,order,receiver=[peers[k][1] for k in ROLES]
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
                times['commission'],instructions=owner('commission',scopes)
                check([r['scope'] for r in instructions]==scopes)
                assignments=[[r['scope'],r['route'] ^ int(f in ('misbook','concurrent')),f=='concurrent']
                             for r,(_,_,_,_,f) in zip(instructions,pair)]
                times['budget'],docs=budget('budget',assignments)
                times['order'],orders=order('order',[doc['receipt'] for doc in docs])
                changed=[s['key'][3] for s,(_,_,_,_,f) in zip(scopes,pair) if f=='reassigned']
                times['change'],total=owner('change',changed)
                check(total==len(changed))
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
        for role,call in (('owner',owner),('budget',budget),('order',order),('receiver',receiver)):
            stamps,records=call('audit',[])
            audit[role]=stamps
            with (folder/(role+'.jsonl')).open('xb') as f:
                for r in records:
                    f.write(wire(r))
        (folder/'finish.json').write_bytes(wire(dict(observed=seal,reads=audit,
                                                       utc_ns=time.time_ns())))
