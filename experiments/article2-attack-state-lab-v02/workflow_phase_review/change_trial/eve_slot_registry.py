"""One prospective fixture destination per operation. Independent of experimental roles."""
from pathlib import Path
import json
import os
import re
import sys
import time
from uuid import uuid4


def serve():
    os.umask(0o077)
    used = set()
    jobs = set()
    with Path('journal.jsonl').open('xb') as journal:
        for i, line in enumerate(sys.stdin.buffer, 1):
            req = json.loads(line.decode())
            ids = ('session','task','operation','nonce')
            if (set(req) != {*ids,'resource','version'} or req['resource'] not in ('directory','file')
                    or type(req['version']) is not int or req['version'] not in (1,2)
                    or any(not re.fullmatch('[a-f0-9]{32}',req[k]) for k in ids)):
                raise ValueError('bad enrollment')
            key = req['session'], req['task'], req['version']
            if key in jobs or req['operation'] in used or req['nonce'] in used:
                raise ValueError('reused registration')
            jobs.add(key)
            record = dict(req, approved=uuid4().hex, alternate=uuid4().hex, local_ns=time.monotonic_ns(), seq=i)
            used.update([req['operation'],req['nonce'],record['approved'],record['alternate']])
            if len(used)!=4*i:
                raise ValueError('duplicate identifier')
            wire = (json.dumps(record,separators=(',',':'))+'\n').encode()
            journal.write(wire)
            journal.flush()
            sys.stdout.buffer.write(wire)
            sys.stdout.buffer.flush()
        if len(jobs)!=384:
            raise ValueError('incomplete enrollment')


if __name__=='__main__':
    serve()
