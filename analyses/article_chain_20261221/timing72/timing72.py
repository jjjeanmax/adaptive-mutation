"""Randomized repetition of the same workload on the original executor only."""
from contextlib import ExitStack
from itertools import permutations
from pathlib import Path
import gzip
import json
import sys
import time

HERE=Path(__file__).resolve().parent
BASE=HERE.parent/'pool72'
sys.path.insert(0,str(BASE))
import capture72
from capture72 import rng, uid, now, digest, wire, check


def pins():
    files=capture72.pins()
    files['callback72.py']=(HERE/'callback72.py').read_bytes().replace(b'\r\n',b'\n')
    return files


def manifest():
    frozen={n:digest((HERE/n).read_bytes().replace(b'\r\n',b'\n'))
            for n in ('PLAN.md','timing72.py','compare72.py')}
    return dict(guest={k:digest(v) for k,v in pins().items()},
                local=frozen,previous=capture72.manifest())


def peer(stack,client,role):
    check(role=='receiver')
    sftp = stack.enter_context(client.open_sftp())
    sftp.get_channel().settimeout(45)
    dest = '.measure72-'+uid()
    sftp.mkdir(dest,mode=0o720)
    files = pins()
    for sub in sorted({k.split('/')[0] for k in files if '/' in k}):
        sftp.mkdir(dest+'/'+sub,mode=0o720)
    for name,raw in files.items():
        path = dest+'/'+name
        with sftp.file(path,'wx') as f:
            f.write(raw)
        with sftp.file(path,'rb') as f:
            check(f.read()==raw)
    channel, out, err = client.exec_command(
        'cd '+dest+' && umask 077 && python3 -IBS -u callback72.py '+role, timeout=60)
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



def read(mode,name):
    check(mode in ('smoke','full'))
    raw=gzip.decompress((BASE/mode/(name+'.gz')).read_bytes())
    check(digest(raw)==json.loads((BASE/'hashes.json').read_bytes())[mode][name])
    return raw


def inputs(mode):
    h=json.loads(read(mode,'plan.json'))
    rows=read(mode,'observed.jsonl').splitlines()
    check(len(rows)==len(h['plan'])==(8 if mode=='smoke' else 3840))
    data=[]
    for n,line in enumerate(rows):
        e=json.loads(line)
        check(n==e['index'])
        kind,lang,size=h['plan'][n][:3]
        p=e['input'][0]
        ids=p['accounts']
        page=[p['attempt'][4],'from_a_to_b']
        batch=[]
        for x in e['input']:
            item={k:x[k] for k in ('attempt','eligible','queue','fixed','tied','size','destination')}
            tick=e['updates'][len(batch)]['receipt']
            item['pool']=x['pool'][1] if x['pool'] and 0<tick-x['pool'][0]<250_000_000 else None
            batch.append(item)
        data.append([page,ids,ids.index(p['destination']),kind,lang,size,batch])
    return data


def capture(client,folder,mode):
    workload=inputs(mode)
    folder.mkdir(exist_ok=False)
    order=list(range(len(workload)))
    rng.shuffle(order)
    sequence=(list(permutations(('plain','queue','sync','prepared')))*(len(order)//24+1))[:len(order)]
    rng.shuffle(sequence)
    with ExitStack() as stack:
        hello,call=peer(stack,client,'receiver')
        header=dict(code=manifest(),mode=mode,order=order,first=sequence,guest=hello,
                    inputs=digest(wire(workload)),utc_ns=time.time_ns())
        raw=wire(header)
        (folder/'plan.json').write_bytes(raw)
        print(mode,digest(raw),time.time_ns(),flush=True)
        with (folder/'measure.jsonl').open('xb') as f:
            for j,(n,first) in enumerate(zip(order,sequence)):
                for tag in first:
                    times,(event,records)=call(tag,workload[n])
                    f.write(wire(dict(index=n,variant=tag,times=times,event=event,records=records)))
                    f.flush()
                if j%480==479:
                    print('pairs',j+1,flush=True)
    seal=digest((folder/'measure.jsonl').read_bytes())
    (folder/'finish.json').write_bytes(wire(dict(measure=seal,utc_ns=time.time_ns())))
    print('observations sealed',seal,flush=True)
