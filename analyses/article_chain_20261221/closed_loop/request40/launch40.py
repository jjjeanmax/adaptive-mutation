"""Deploy only via the existing enrolled guest session to a fresh isolated directory."""
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

from policy40 import HERE40, wire
import launch


def pins():
    files = launch.pins()
    for previous, name in (('measure.py','previous.py'),('PLAN.md','DIRECT.md')):
        files[name] = files.pop(previous)
    for name in ('measure.py','policy40.py','PLAN.md','launch40.py'):
        files[name] = (HERE40/name).read_bytes().replace(b'\r\n',b'\n')
    return files


def check(ok):
    if not ok:
        raise ValueError('invalid trial transfer')


def execute(client, out, mode):
    check(mode in ('smoke','full'))
    files = pins()
    with ExitStack() as stack:
        out.mkdir(exist_ok=False)
        sftp = stack.enter_context(client.open_sftp())
        sftp.get_channel().settimeout(45)
        dest = '.lab02-request-'+uuid4().hex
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
        channel, log, err = client.exec_command('cd '+dest+' && umask 077 && '+entry,timeout=140)
        stack.callback(channel.close)
        plan = log.readline().strip()
        if len(plan)!=64:
            raise RuntimeError(err.read()[-1200:])
        (out/'code.json').write_bytes(wire({name:sha256(raw).hexdigest() for name,raw in files.items()}))
        print(mode,plan,flush=True)
        channel.write('begin\n')
        channel.flush()
        for line in log:
            print(line.strip(),flush=True)
        text = err.read()
        if log.channel.recv_exit_status() or text:
            raise RuntimeError(text[-2400:])
        for name in ('issued.jsonl.gz','schedule.json','reference.jsonl.gz','received.jsonl.gz','result.sqlite'):
            check(0<sftp.stat(dest+'/'+name).st_size<20_000_000)
            sftp.get(dest+'/'+name,str(out/name))
        check(sha256((out/'schedule.json').read_bytes()).hexdigest()==plan)
        index = {x.name:sha256(x.read_bytes()).hexdigest() for x in sorted(out.iterdir())}
        payload = wire(index)
        (out/'index.json').write_bytes(payload)
        print(sha256(payload).hexdigest(),flush=True)
