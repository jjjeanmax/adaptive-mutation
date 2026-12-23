"""Passive capture of a synthetic batch on the four enrolled lab nodes."""
from contextlib import ExitStack
from itertools import product
from pathlib import Path
import json
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'accept70'))
import capture70
from capture70 import LAB, check, digest, wire, ROLES, uid, rng, now
from worker72 import ARMS

CASES=('clean','dispatch','common','old','missing','peer','tie','revision')


def grid():
    return [list(row) for row in product(range(1,6), ('sql','python'), (1,32),
            ('equal','distinct'), ('fixed','keep','reverse'), (0,1), (0,1), CASES)]


def pins():
    files=capture70.pins()
    for path in (LAB/'workflow_phase_review/task_pool_usage.py', HERE/'worker72.py'):
        files[('workflow_phase_review/' if path.parent!=HERE else '')+path.name]=path.read_bytes().replace(b'\r\n',b'\n')
    return files


def manifest():
    frozen={n:digest((HERE/n).read_bytes().replace(b'\r\n',b'\n'))
            for n in ('PLAN.md','capture72.py','audit72.py','check_answers.py')}
    return dict(guest={k:digest(v) for k,v in pins().items()},local=frozen)


def peer(stack,client,role):
    check(role in ROLES)
    sftp = stack.enter_context(client.open_sftp())
    sftp.get_channel().settimeout(45)
    dest = '.pool72-'+uid()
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
        'cd '+dest+' && umask 077 && python3 -IBS -u worker72.py '+role, timeout=60)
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
        plan=[next(p for p in plan if p[-1]==case) for case in CASES]
    with ExitStack() as stack:
        peers={role:peer(stack,clients[role],role) for role in ROLES}
        info=time.get_clock_info('perf_counter')
        rolls=[[rng.randrange(2) for _ in range(4)] for _ in plan]
        header=dict(mode=mode,code=manifest(),plan=plan,rolls=rolls,
                    guests={k:v[0] for k,v in peers.items()},
                    clock=info.implementation,resolution=info.resolution,utc_ns=time.time_ns())
        raw=wire(header)
        (folder/'plan.json').write_bytes(raw)
        print(mode,digest(raw),time.time_ns(),flush=True)
        with (folder/'observed.jsonl').open('xb') as log:
            for n,(kind,lang,length,weight,policy,offset,flip,case) in enumerate(plan):
                lane,other_flip,other_change,cost=rolls[n]
                page=[rng.choice('abcdef'),'from_a_to_b']
                ids=[uid() for _ in range(3)]
                group=[uid(),uid(),uid()]
                keys=[group+[uid(),page[0],uid(),uid()] for _ in range(2)]
                amounts=[1,1] if weight=='equal' else [1+cost,2-cost]
                times={}
                def request(op,body):
                    host={'accept':'budget','lookup':'budget','headers':'receiver','pair':'receiver'}.get(op,op)
                    times[op],answers=peers[host][1](op,body)
                    if op in ('headers','pair','order'):
                        return answers
                    check([k for k,_ in answers]==keys)
                    return [v for _,v in answers]
                pending=request('budget',[[k,ids[:2],[uid(),uid()],flip if i==lane else other_flip,
                                i==lane and policy!='fixed' and case=='tie'] for i,k in enumerate(keys)])
                original=[p['queue'][0] for p in pending]
                if case=='old':
                    note=request('order',[keys,ids[:2],amounts,original,1])
                changes=[(policy=='reverse') if i==lane else bool(other_change) for i in range(2)]
                registered=request('owner',[[k,ids[:2],original[i],
                                        'switch' if changes[i] else 'follow',[uid(),uid()]]
                                        for i,k in enumerate(keys)])
                assigned=[v[0] for v in registered]
                sent=assigned[:]
                if case in ('common','dispatch'):
                    sent[lane]=ids[1-ids.index(assigned[lane])]
                if case!='old':
                    note=request('order',[keys,ids[:2],amounts,sent if case=='common' else assigned,2])
                acc=request('accept',[[k,[[registered[i][1][1],pending[i]['mapping'][sent[i]]]]]
                                      for i,k in enumerate(keys)])
                check(request('headers',[[k,registered[i][1][1],acc[i][0]] for i,k in enumerate(keys)])==keys)
                latest=request('lookup',[[k,False] for k in keys])
                dest=ids.index(assigned[lane]) ^ offset
                batch=[]
                for i,k in enumerate(keys):
                    change=registered[i][1][2]
                    pool=note
                    if i==lane:
                        if case=='missing':
                            change=pool=None
                        elif case=='peer':
                            change=registered[1-i][1][2]
                            pool=dict(note,attempts=[keys[1-i]]*2)
                        elif case=='revision':
                            change=dict(change,reverse=not change['reverse'])
                    batch.append([k,pending[i],amounts[i],i==lane and policy=='fixed',
                                  change,pool,i==lane and case=='tie',latest[i]])
                result=request('pair',[page,ids,dest,kind,lang,length,batch])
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
