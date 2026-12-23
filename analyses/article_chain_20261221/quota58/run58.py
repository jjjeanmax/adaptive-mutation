"""Run a predeclared passive comparison on four enrolled lab transports."""
from contextlib import ExitStack
from copy import deepcopy
from itertools import product
from pathlib import Path
import json
from random import SystemRandom
import sys
import time
from uuid import uuid4

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'transfer56'))
import run56
from common45 import check, digest, wire, LAB
from guest58 import intent
from workflow_phase_review.task_quota import estimate, ARMS, ALL

rng = SystemRandom()
now = time.perf_counter_ns
FAULTS = ('clean','bad_order','no_order','no_budget','foreign_budget','bad_budget',
          'concurrent','shared','no_intent','wrong_use','switch','no_queue','foreign_queue',
          'bad_work','joint_work','cancel')
DELAYS = (1,20,60)
ROLES = ('budget','order','observer','receiver')


def uid():
    return uuid4().hex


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


def distort(plan, budgets, orders, submitted):
    rows = []
    for i, (j,_,use,_,condition) in enumerate(plan):
        s = orders[i]['scope']
        b, d, x = deepcopy([budgets[i], orders[i], submitted[i]])
        if condition=='no_order':
            d=None
        elif condition in ('bad_order','shared'):
            d['owner']=s['accounts'][1-s['accounts'].index(d['owner'])]
        if condition=='no_budget':
            b=None
        elif condition=='foreign_budget':
            b=budgets[1-i]
        elif condition in ('bad_budget','shared'):
            available=b['limit']-b['spent']
            b['spent'] += b['price'] if available>=b['price'] else -b['price']
        if condition=='no_intent':
            x['intent']=None
        elif condition=='wrong_use':
            x['intent']=intent(s,j,1-use)
        elif condition=='no_queue':
            x['queue']=None
        elif condition=='foreign_queue':
            x['queue']=submitted[1-i]['queue']
        elif condition in ('bad_work','joint_work'):
            x['intent']=intent(s,{1:2,2:4,3:5,4:1,5:3}[j],use)
            if condition=='joint_work':
                x['queue']=deepcopy(x['intent'])
        rows.append(dict(scope=s,order=d,budget=b,**x))
    return rows


def pins():
    files = run56.pins()
    del files['guest56.py']
    name='workflow_phase_review/task_quota.py'
    files[name]=(LAB/name).read_bytes().replace(b'\r\n',b'\n')
    files['guest58.py']=(HERE/'guest58.py').read_bytes().replace(b'\r\n',b'\n')
    return files


def manifest():
    files = pins()
    for path in (HERE/'PLAN.md',HERE/'run58.py',run56.HERE/'reference56.py',run56.HERE/'run56.py'):
        files[path.name]=path.read_bytes().replace(b'\r\n',b'\n')
    return {k:digest(v) for k,v in files.items()}


def peer(stack,client,role):
    check(role in ROLES)
    sftp = stack.enter_context(client.open_sftp())
    sftp.get_channel().settimeout(45)
    dest = '.quota58-'+uid()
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
        'cd '+dest+' && umask 077 && python3 -IBS -u guest58.py '+role, timeout=60)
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


def capture(clients, folder, mode):
    check(mode in ('smoke','full') and set(clients)==set(ROLES))
    folder.mkdir(exist_ok=False)
    plan = schedule()
    if mode=='smoke':
        plan = plan[:8]
    with ExitStack() as stack:
        peers = {role:peer(stack,clients[role],role) for role in ROLES}
        budget,order,observer,receiver = [peers[k][1] for k in ROLES]
        info = time.get_clock_info('perf_counter')
        header = dict(mode=mode,code=manifest(),plan=plan,
                      guests={k:v[0] for k,v in peers.items()},clock=info.implementation,
                      resolution=info.resolution,utc_ns=time.time_ns())
        raw = wire(header)
        (folder/'plan.json').write_bytes(raw)
        print(mode,digest(raw),time.time_ns(),flush=True)
        with (folder/'observed.jsonl').open('xb') as log:
            for n,pair in enumerate(plan):
                session,boot,page = uid(),uid(),[uid(),uid()]
                scopes=[dict(key=[session,boot,uid(),uid(),1,uid(),1],resource=page[0],
                             accounts=[uid(),uid()],nonce=uid()) for _ in pair]
                times={}
                times['budget'],docs=budget('budget',[[s,enough,f=='concurrent']
                           for s,(_,enough,_,_,f) in zip(scopes,pair)])
                times['order'],orders=order('order',[doc['receipt'] for doc in docs])
                times['start'],submitted=receiver('start',[
                    [s,j,page,use,delay,f if f in ('switch','cancel') else 'same']
                    for s,(j,_,use,delay,f) in zip(scopes,pair)])
                values=distort(pair,[d['view'] for d in docs],orders,submitted)
                times['predict'],answers=observer('predict',values)
                times['accept'],acks=receiver('accept',answers)
                check(acks==[digest(wire(a)) for a in answers])
                times['wait'],done=receiver('wait',[s['nonce'] for s in scopes])
                check(done is True)
                log.write(wire(dict(index=n,times=times,input=values,answers=answers,acks=acks)))
                log.flush()
                if n%100==99:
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
