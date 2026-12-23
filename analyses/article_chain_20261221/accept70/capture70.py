"""Separate preregistered cohort. New attempts, pre-enrolled guest transports."""
from contextlib import ExitStack
from itertools import product
from pathlib import Path
import json
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'commitment68'))
sys.path.insert(0,str(HERE.parent/'consumer69'))
import consumer69
import run68
from run68 import rng, now, uid, LAB, wire, digest, check, shift, orders, ROLES, MODES
from guest70 import ARMS

CASES=('fresh','missing','peer','early','silent','altered','shared','withdrawn')


def grid():
    return [list(row) for row in product(range(1,6), ('sql','python'), (1,32),
            MODES, range(3), ('clean','both'),
            CASES)]


def pins():
    files=consumer69.pins()
    for path in (LAB/'workflow_phase_review/task_acceptance.py',):
        files['workflow_phase_review/'+path.name]=path.read_bytes().replace(b'\r\n',b'\n')
    files['guest70.py']=(HERE/'guest70.py').read_bytes().replace(b'\r\n',b'\n')
    return files


def manifest():
    frozen={n:digest((HERE/n).read_bytes().replace(b'\r\n',b'\n'))
            for n in ('PLAN.md','capture70.py','audit70.py')}
    return dict(guest={k:digest(v) for k,v in pins().items()},
                local=frozen,previous=consumer69.manifest())


def peer(stack,client,role):
    check(role in ROLES)
    sftp = stack.enter_context(client.open_sftp())
    sftp.get_channel().settimeout(45)
    dest = '.accept70-'+uid()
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
        'cd '+dest+' && umask 077 && python3 -IBS -u guest70.py '+role, timeout=60)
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
            for n,(kind,lang,length,policy,offset,fault,condition) in enumerate(plan):
                page=[rng.choice('abcdef'),'from_a_to_b']
                ids=[uid() for _ in range(3)]
                group=[uid(),uid(),uid()]
                keys=[group+[uid(),page[0],uid(),uid()] for _ in range(2)]
                times={}
                def request(role,body):
                    times[role],answers=peers['budget' if role in ('accept','lookup') else role][1](role,body)
                    check([k for k,_ in answers]==keys)
                    return [v for _,v in answers]
                lane=lanes[n]
                pending=request('budget',[[k,ids,[uid() for j in ids]] for k in keys])
                registered=request('owner',[[k,pending[i]['eligible'],pending[i]['unit'],
                                        policy if i==lane else 'free',[uid(),uid()]]
                                        for i,k in enumerate(keys)])
                assigned=[v[0] for v in registered]
                sent=[]
                for i,(k,(unit,releases)) in enumerate(zip(keys,registered)):
                    slots={u:s for s,u in pending[i]['mapping']}
                    if i==lane and condition=='shared':
                        unit,=set(pending[i]['eligible'])-{unit}
                    sent.append([k,[[releases[0],slots[pending[i]['unit']]],
                                    [releases[1],slots[unit]]]])
                accepted=request('accept',sent)
                headers=[]
                for i,k in enumerate(keys):
                    idx=registered[i][1][-1]
                    entry=accepted[i][-1]
                    if i==lane:
                        if condition=='peer':
                            entry=accepted[1-i][-1]
                        elif condition=='missing':
                            entry=None
                        elif condition in ('early','silent'):
                            entry=accepted[i][0]
                            if condition=='silent':
                                idx=registered[i][1][0]
                        elif condition=='altered':
                            wrong,=set(pending[i]['eligible'])-{entry['unit']}
                            entry=dict(entry,unit=wrong)
                    headers.append([k,idx,entry])
                times['headers'],ack=peers['receiver'][1]('headers',headers)
                check(ack==keys)
                dest=(ids.index(assigned[lane])+offset)%3
                docs=[]
                for i,k in enumerate(keys):
                    other,=set(pending[i]['eligible'])-{assigned[i]}
                    who=other if i==lane and fault=='both' else assigned[i]
                    docs.append([k,*orders(ids,who,'clean',*rolls[n][i])])
                papers=request('order',docs)
                current=request('lookup',[[k,i==lane and condition=='withdrawn']
                                          for i,k in enumerate(keys)])
                batch=[[k,papers[i],pending[i]['eligible'],pending[i]['mapping'],
                        pending[i]['original'],current[i]] for i,k in enumerate(keys)]
                times['pair'],result=peers['receiver'][1]('pair',
                        [page,ids,dest,kind,lang,length,batch])
                check(all(z['ack']==digest(wire(z['answers'])) for z in result['updates']))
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
