"""Isolated guest. Logical directory only, no infrastructure inspection."""
import json
from pathlib import Path
import sys
import time
from uuid import UUID


def directory():
    return [dict(endpoint=k, zone=z, external=outside)
            for k, z, outside in [('rim','a',True), ('inside','b',False), ('store','c',False)]]


def run(stream, journal, out):
    seen = set()
    for seq, raw in enumerate(stream, 1):
        row = json.loads(raw)
        if (len(raw) > 1024 or set(row) != {'nonce','session','task','operation','version'}
                or type(row['version']) is not int or row['version'] not in (1, 2)
                or any(UUID(row[k], version=4).hex != row[k] for k in ('nonce','session','task','operation'))
                or row['operation'] in seen or row['nonce'] in seen or row['nonce'] == row['operation']):
            raise ValueError('bad boundary request')
        seen.update((row['nonce'], row['operation']))
        response = dict(row, seq=seq, local_ns=time.monotonic_ns(), entries=directory())
        line = (json.dumps(response, separators=(',', ':')) + '\n').encode()
        journal.write(line)
        journal.flush()
        out.write(line)
        out.flush()


if __name__ == '__main__':
    with Path('journal.jsonl').open('xb') as journal:
        run(sys.stdin.buffer, journal, sys.stdout.buffer)
