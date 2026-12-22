"""One enrolled transport supplied by the existing laboratory control plane."""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys
from uuid import uuid4

import observe
from observe import HERE, LAB, wire


def pins():
    modules = [Path(m.__file__).resolve().relative_to(LAB) for m in list(sys.modules.values())
               if getattr(m,'__file__',None) and Path(m.__file__).resolve().is_relative_to(LAB)]
    modules.append(Path('workflow_queue_v1/runtime.py'))
    return {f.as_posix():(LAB/f).read_bytes().replace(b'\r\n',b'\n') for f in modules} | {
        n:(HERE/n).read_bytes().replace(b'\r\n',b'\n') for n in ('measure.py','observe.py','PLAN.md')}


def check(flag):
    if not flag:
        raise ValueError('collection protocol mismatch')


def execute(client, out, mode):
    check(mode in ('smoke','full'))
    files = pins()
    with ExitStack() as stack:
        out.mkdir(exist_ok=False)
        sftp = stack.enter_context(client.open_sftp())
        sftp.get_channel().settimeout(30)
        dest = '.lab02-sender-'+uuid4().hex
        sftp.mkdir(dest,mode=0o700)
        for sub in sorted({k.split('/')[0] for k in files if '/' in k}):
            sftp.mkdir(dest+'/'+sub,mode=0o700)
        for name,raw in files.items():
            path = dest+'/'+name
            with sftp.file(path,'wx') as f:
                f.write(raw)
            with sftp.file(path,'rb') as f:
                check(f.read()==raw)
        entry = 'python3 -I -B -S -u measure.py '+mode
        channel, log, err = client.exec_command('cd '+dest+' && umask 077 && '+entry,timeout=60)
        stack.callback(channel.close)
        plan = log.readline().strip()
        if len(plan)!=64:
            raise RuntimeError(err.read()[-1050:])
        (out/'code.json').write_bytes(wire({name:sha256(raw).hexdigest() for name,raw in files.items()}))
        print(mode,plan,flush=True)
        channel.write('begin\n')
        channel.flush()
        for line in log:
            print(line.strip(),flush=True)
        text = err.read()
        if log.channel.recv_exit_status() or text:
            raise RuntimeError(text[-1400:])
        for name in ('issued.jsonl','schedule.json','reference.jsonl','received.jsonl','result.sqlite'):
            check(0<sftp.stat(dest+'/'+name).st_size<12_000_000)
            sftp.get(dest+'/'+name,str(out/name))
        check(sha256((out/'schedule.json').read_bytes()).hexdigest()==plan)
        index = {x.name:sha256(x.read_bytes()).hexdigest() for x in sorted(out.iterdir())}
        payload = wire(index)
        (out/'index.json').write_bytes(payload)
        print(sha256(payload).hexdigest(),flush=True)
