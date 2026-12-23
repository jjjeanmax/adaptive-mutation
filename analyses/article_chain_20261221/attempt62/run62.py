"""Private laboratory transport passed by the operator. Record predictions before unsealing."""
from contextlib import ExitStack
from itertools import product
from pathlib import Path
from random import SystemRandom
import json
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'mandate60'))
import run60
from run60 import LAB, check, digest, wire, uid, intent, ALL, ROLES
from guest62 import tags, ARMS, envelope

rng=SystemRandom()
now=time.perf_counter_ns
FAULTS=('clean','lost_order','lost_post','lost_both','peer_repeat','misroute',
        'mispost','shared','withdrawn','silent_change','amended','fork')
DELAYS=(2,20)


def grid():
    return [list(row) for row in product(range(1,6),range(2),range(2),range(2),range(2),DELAYS,FAULTS)]


def instructions(scopes,choices,fault,lane):
    payments,orders,changes=[],[],[]
    for i,(s,c) in enumerate(zip(scopes,choices)):
        f=fault if lane==i else 'clean'
        payments.append([s,c^int(f in ('mispost','shared'))])
        history=[[1,c^int(f in ('misroute','shared'))]]
        if f in ('amended','silent_change'):
            changes.append(s['key'][3])
        if f=='amended':
            history.append([2,1-c])
        if f=='withdrawn':
            history.append([2,None])
        if f=='fork':
            history.append([1,1-c])
        orders.append([s,history])
    return payments,orders,changes


def messages(docs,posts,fault,lane):
    delivered=dict(orders=[],routes=[],postings=[])
    for i,(doc,post) in enumerate(zip(docs,posts)):
        f=fault if i==lane else 'clean'
        if f not in ('lost_order','lost_both'):
            delivered['orders'].extend(doc['orders'])
            delivered['routes'].extend(doc['routes'])
        if f not in ('lost_post','lost_both'):
            delivered['postings'].append(posts[1-i] if f=='peer_repeat' else post)
    return delivered


def pins():
    files=run60.pins()
    rel='workflow_phase_review/task_attempt.py'
    files[rel]=(LAB/rel).read_bytes().replace(b'\r\n',b'\n')
    files['guest62.py']=(HERE/'guest62.py').read_bytes().replace(b'\r\n',b'\n')
    return files


def manifest():
    return dict(guest={k:digest(v) for k,v in pins().items()},
                local={n:digest((HERE/n).read_bytes().replace(b'\r\n',b'\n'))
                       for n in ('PLAN.md','run62.py','audit62.py')},
                effect=digest((HERE.parent/'transfer56'/'reference56.py').read_bytes().replace(b'\r\n',b'\n')))


def peer(stack,client,role):
    check(role in ROLES)
    sftp = stack.enter_context(client.open_sftp())
    sftp.get_channel().settimeout(45)
    dest = '.attempt62-'+uid()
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
        'cd '+dest+' && umask 077 && python3 -IBS -u guest62.py '+role, timeout=60)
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
        owner,budget,order,receiver=[peers[k][1] for k in ROLES]
        info=time.get_clock_info('perf_counter')
        random_order=[rng.sample(ARMS,len(ARMS)) for _ in plan]
        lanes=[rng.randrange(2) for _ in plan]
        header=dict(mode=mode,code=manifest(),plan=plan,sequence=random_order,lanes=lanes,
                    guests={k:v[0] for k,v in peers.items()},clock=info.implementation,
                    resolution=info.resolution,utc_ns=time.time_ns())
        raw=wire(header)
        (folder/'plan.json').write_bytes(raw)
        print(mode,digest(raw),time.time_ns(),flush=True)
        with (folder/'observed.jsonl').open('xb') as log:
            for n,(j,a,b,x,y,delay,fault) in enumerate(plan):
                session,boot,task,page,accounts=uid(),uid(),uid(),[uid(),uid()],[uid(),uid()]
                scopes=[dict(key=[session,boot,task,uid(),1,uid(),i],resource=page[0],
                             accounts=accounts,nonce=uid()) for i in rng.sample([1,2],2)]
                times={}
                times['commission'],choices=owner('commission',list(zip(scopes,[a,b])))
                check(choices==[a,b])
                p,o,changes=instructions(scopes,choices,fault,lanes[n])
                times['budget'],posts=budget('budget',p)
                times['change'],total=owner('change',changes)
                check(total==len(changes))
                times['order'],docs=order('order',o)
                received=messages(docs,posts,fault,lanes[n])
                for fields in received.values():
                    rng.shuffle(fields)
                jobs=[[s,intent(s,j,use),delay,'same'] for s,use in zip(scopes,[x,y])]
                times['pair'],result=receiver('pair',[page,jobs,received,random_order[n]])
                for out in result['outputs'].values():
                    check(out['ack']==digest(wire(out['answers'])))
                log.write(wire(dict(index=n,times=times,**result)))
                log.flush()
                if n%240==239:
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
