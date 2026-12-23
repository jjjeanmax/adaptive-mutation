"""Only supplied registered guest clients. No network discovery or real services."""
from pathlib import Path
import sys
from uuid import uuid4
from contextlib import ExitStack
import re

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'delegation53'))
import launch53 as base
sys.path.insert(0,str(base.HERE))
from common45 import LAB, check, digest, wire


def pins():
    files = base.pins()
    for path in [LAB/'workflow_phase_review/task_obligation.py',
                 HERE/'driver54.py',HERE/'launch54.py',HERE/'PLAN.md']:
        name = path.relative_to(LAB).as_posix() if path.is_relative_to(LAB) else path.name
        files[name] = path.read_bytes().replace(b'\r\n',b'\n')
    files['plan53.md'] = (base.HERE/'PLAN.md').read_bytes().replace(b'\r\n',b'\n')
    return files


OUTPUT = ('obligations.jsonl','requests.jsonl','register.jsonl','intent.jsonl','reserved.jsonl','clock.json','events.jsonl','grid.json','orders.sqlite','use.sqlite','current.sqlite','observed.sqlite','received.jsonl')


def execute(client, out, mode):
    check(mode in ('smoke','full'))
    files = pins()
    with ExitStack() as stack:
        out.mkdir(exist_ok=False)
        sftp = stack.enter_context(client.open_sftp())
        sftp.get_channel().settimeout(50)
        dest = '.lab02-obligation-'+uuid4().hex
        sftp.mkdir(dest,mode=0o700)
        for sub in sorted({k.split('/')[0] for k in files if '/' in k}):
            sftp.mkdir(dest+'/'+sub,mode=0o700)
        for name,raw in files.items():
            path = dest+'/'+name
            with sftp.file(path,'wx') as f:
                f.write(raw)
            with sftp.file(path,'rb') as f:
                check(f.read()==raw)
        entry = 'python3 -I -B -S -u driver54.py '+mode
        channel, log, err = client.exec_command('cd '+dest+' && umask 077 && '+entry,timeout=140)
        stack.callback(channel.close)
        plan = log.readline().strip()
        if not re.fullmatch('[a-f0-9]{64}',plan):
            raise RuntimeError(err.read()[-900:])
        (out/'code.json').write_bytes(wire({name:digest(raw) for name,raw in files.items()}))
        (out/'prepared.json').write_bytes(wire(dict(grid=plan,mode=mode)))
        print(mode,plan,flush=True)
        channel.write('begin\n')
        channel.flush()
        for line in log:
            print(line.strip(),flush=True)
        text = err.read()
        if log.channel.recv_exit_status() or text:
            raise RuntimeError(text[-1400:])
        for name in OUTPUT:
            check(0<sftp.stat(dest+'/'+name).st_size<80_000_000)
            sftp.get(dest+'/'+name,str(out/name))
        check(digest((out/'grid.json').read_bytes())==plan)
        index = {x.name:digest(x.read_bytes()) for x in sorted(out.iterdir())}
        payload = wire(index)
        (out/'index.json').write_bytes(payload)
        print(digest(payload),flush=True)
