"""Run via three supplied, enrolled laboratory transports. No service discovery."""
from contextlib import ExitStack
from copy import deepcopy
from itertools import product
from pathlib import Path
from random import SystemRandom
import json
import sys
import time
from uuid import uuid4

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'pool45'))
from common45 import check, digest, wire, LAB
import launch45
sys.path.insert(0,str(HERE.parent/'transfer56'))
import run56
from workflow_phase_review.task_transfer_hold import evaluate

rng = SystemRandom()
now = time.perf_counter_ns
FAULTS = run56.FAULTS + ('tail','truncation','no_balance','neighbor_balance','false_balance','shared')
MODES = ('cancel','accept')
ROLES = ('sender','receiver','observer')


def uid():
    return uuid4().hex


def grid():
    return [[j,change,f,[a,b]] for j,change,f,a,b in
            product(range(1,6),MODES,FAULTS,range(2),range(2))]


def distort(grants, results, prior, fault):
    work = [{k:v for k,v in r.items() if k!='hold'} for r in results]
    msgs = run56.distort(grants,work,prior,fault if fault in run56.FAULTS else 'clean')
    out = []
    for i,m in enumerate(msgs):
        movement=deepcopy(results[i]['hold'])
        if fault in ('tail','shared'):
            for source in ('sender','receiver'):
                last=m[source]['journal'][2]
                last[1]='cancel' if last[1]=='accept' else 'accept'
        if fault=='truncation':
            for source in ('sender','receiver'):
                m[source]['journal']=m[source]['journal'][:1]
        if fault in ('false_balance','shared'):
            movement['after'].reverse()
        if fault=='no_balance':
            movement=None
        if fault=='neighbor_balance':
            movement=results[1-i]['hold']
        out.append(dict(message=m,hold=movement))
    return out


def pins():
    files = run56.pins()
    del files['guest56.py']
    for name in ('task_transfer_hold.py','task_transfer_history.py'):
        files['workflow_phase_review/'+name]=(LAB/'workflow_phase_review'/name).read_bytes().replace(b'\r\n',b'\n')
    files['guest57.py']=(HERE/'guest57.py').read_bytes().replace(b'\r\n',b'\n')
    return files


def manifest():
    code = {name:digest(raw) for name,raw in pins().items()}
    for path in (HERE/'PLAN.md',HERE/'run57.py',run56.HERE/'reference56.py',run56.HERE/'run56.py'):
        code[path.name]=digest(path.read_bytes().replace(b'\r\n',b'\n'))
    return code


def peer(stack,client,role):
    check(role in ROLES)
    sftp = stack.enter_context(client.open_sftp())
    sftp.get_channel().settimeout(45)
    dest = '.release57-'+uid()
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
        'cd '+dest+' && umask 077 && python3 -IBS -u guest57.py '+role, timeout=60)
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
    plan = grid()
    rng.shuffle(plan)
    if mode=='smoke':
        plan = plan[:12]
    with ExitStack() as stack:
        peers = {role:peer(stack,clients[role],role) for role in ROLES}
        sender,receiver,observer = [peers[k][1] for k in ROLES]
        info = time.get_clock_info('perf_counter')
        header = dict(mode=mode,code=manifest(),plan=plan,
                      guests={k:v[0] for k,v in peers.items()},clock=info.implementation,
                      resolution=info.resolution,utc_ns=time.time_ns())
        raw = wire(header)
        (folder/'plan.json').write_bytes(raw)
        print(mode,digest(raw),time.time_ns(),flush=True)
        with (folder/'observed.jsonl').open('xb') as log:
            for n,(j,change,fault,indices) in enumerate(plan):
                session,boot = uid(),uid()
                keys = [[session,boot,uid(),uid(),1,uid(),1] for _ in range(2)]
                accounts = [[uid(),uid()] for _ in range(2)]
                page = [uid(),uid()]
                prior = []
                for part in (1,2):
                    scopes = [dict(key=key,accounts=acc,resource=page[0],part=part,nonce=uid())
                              for key,acc in zip(keys,accounts)]
                    used = indices if part==2 else [rng.randrange(2) for _ in scopes]
                    times = {}
                    times['grant'],grants = sender('grant',[[s,change if part==2 else 'stay'] for s in scopes])
                    times['apply'],results = receiver('apply',[[g,j,page,x] for g,x in zip(grants,used)])
                    messages = distort(grants,results,prior,fault if part==2 else 'clean')
                    times['predict'],answers = observer('predict',messages)
                    prior = [s['nonce'] for s in scopes]
                    log.write(wire(dict(index=n,part=part,times=times,input=messages,answers=answers)))
                    log.flush()
                    for side,call in (('receiver',receiver),('sender',sender)):
                        stamps,closed=call('close',prior)
                        check(closed is True)
                        log.write(wire(dict(index=n,part=part,closed=side,times=stamps)))
                if n%100==99:
                    print('sessions',n+1,flush=True)
        before = digest((folder/'observed.jsonl').read_bytes())
        print('observations sealed',before,flush=True)
        audit = {}
        for role,call in (('sender',sender),('receiver',receiver)):
            stamps,records=call('audit',[])
            audit[role]=stamps
            with (folder/(role+'.jsonl')).open('xb') as f:
                for r in records:
                    f.write(wire(r))
        (folder/'finish.json').write_bytes(wire(dict(observed=before,reads=audit,
                                                       utc_ns=time.time_ns())))
