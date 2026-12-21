"""Issue prospective processing scopes. No access to roles or observed products."""
import json
import os
from pathlib import Path
import re
import sys
import time
from uuid import uuid4


def serve():
    os.umask(0o077)
    config = json.loads(sys.stdin.buffer.readline(128))
    if set(config) != {'width'} or type(config['width']) is not int or config['width'] not in (0,4,16):
        raise ValueError('bad block')
    print(json.dumps(config), flush=True)
    used, jobs = set(), set()
    uuid = re.compile(r'[a-f0-9]{12}4[a-f0-9]{3}[89ab][a-f0-9]{15}')
    with Path('journal.jsonl').open('xb') as journal:
        for i, line in enumerate(sys.stdin.buffer, 1):
            req = json.loads(line.decode())
            ids = ('session','task','operation','nonce')
            if (set(req) != {*ids,'resource','version'} or req['resource'] != 'file'
                    or type(req['version']) is not int or req['version'] not in (1,2)
                    or any(not uuid.fullmatch(req[k]) for k in ids)):
                raise ValueError('bad enrollment')
            key = req['session'], req['task'], req['version']
            if key in jobs:
                raise ValueError('reused registration')
            jobs.add(key)
            record = dict(req, slot=uuid4().hex, width=config['width'], local_ns=time.monotonic_ns(), seq=i)
            used.update([req['operation'],req['nonce'],record['slot']])
            if len(used)!=3*i:
                raise ValueError('duplicate identifier')
            wire = (json.dumps(record,separators=(',',':'))+'\n').encode()
            journal.write(wire)
            journal.flush()
            sys.stdout.buffer.write(wire)
            sys.stdout.buffer.flush()
        if len(jobs)!=324:
            raise ValueError('incomplete enrollment')


if __name__=='__main__':
    serve()
