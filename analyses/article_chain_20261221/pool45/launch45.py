"""Only an existing enrolled Lab02 transport. One private folder per trial."""
from contextlib import ExitStack
from pathlib import Path
import re
import sys
from uuid import uuid4

from common45 import HERE, LAB, check, digest, wire


def pins():
    modules = [Path(m.__file__).resolve().relative_to(LAB) for m in list(sys.modules.values())
               if getattr(m,'__file__',None) and Path(m.__file__).resolve().is_relative_to(LAB)
               and Path(m.__file__).resolve().relative_to(LAB).parts[0].startswith('workflow_')]
    modules.append(Path('workflow_queue_v1/runtime.py'))
    return {f.as_posix():(LAB/f).read_bytes().replace(b'\r\n',b'\n') for f in modules} | {
        n:(HERE/n).read_bytes().replace(b'\r\n',b'\n') for n in ('measure.py','common45.py','launch45.py','PLAN.md')}


def execute(client, out, mode):
    check(mode in ('smoke','full'))
    files = pins()
    with ExitStack() as stack:
        out.mkdir(exist_ok=False)
        sftp = stack.enter_context(client.open_sftp())
        sftp.get_channel().settimeout(50)
        dest = '.lab02-pool-'+uuid4().hex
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
        for name in ('issued.jsonl','grid.json','applied.jsonl','service.sqlite','owner.sqlite'):
            check(0<sftp.stat(dest+'/'+name).st_size<12_000_000)
            sftp.get(dest+'/'+name,str(out/name))
        check(digest((out/'grid.json').read_bytes())==plan)
        index = {x.name:digest(x.read_bytes()) for x in sorted(out.iterdir())}
        payload = wire(index)
        (out/'index.json').write_bytes(payload)
        print(digest(payload),flush=True)
