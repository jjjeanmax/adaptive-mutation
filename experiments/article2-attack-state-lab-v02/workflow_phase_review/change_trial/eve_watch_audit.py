"""Two receiver-side snapshots per parallel pair. No access to orders or event logs."""
import json
import os
from pathlib import Path
import sys
from eve_handle_audit import CLOCK, FIELDS, SIZE, UUID4, require, scan, unique_fields


def serve():
    os.umask(0o077)
    used,finished,handles = set(),set(),set()
    tasks, binding = {},{}
    seq, previous = 0,-1

    def reserve(key):
        require(type(key) is str and UUID4.fullmatch(key) and key not in used)
        used.add(key)

    with Path('handle_audit.jsonl').open('xb') as log:
        while line := sys.stdin.buffer.readline(2049):
            require(len(line)<=2048 and line.endswith(b'\n'))
            row = json.loads(line.decode('ascii'), object_pairs_hook=unique_fields)
            index,pos = divmod(seq,8)
            slot = pos//4*2+pos%2
            repeat = pos%4>=2
            require(index<SIZE and type(row) is dict and row.keys()==FIELDS and row['op']=='audit'
                    and all(type(row[k]) is int for k in ('index','slot','version'))
                    and (row['index'],row['slot'],row['version'])==(index,slot,1+slot//2))
            reserve(row['nonce'])
            if pos==0:
                session = row['session']
                reserve(session)
            if pos<2:
                tasks[slot] = row['task']
                reserve(row['task'])
            require(session==row['session'] and tasks[slot%2]==row['task'])
            current = scan(finished)
            if slot%2==0:
                pair = current
            else:
                require(pair==current)
                if repeat:
                    finished.update(pair)
            token = row['operation']
            require(token in current)
            name,dev,ino = current[token]
            claim = token,row['root'],dev,ino
            if repeat:
                require(binding[slot]==claim)
            else:
                reserve(token)
                reserve(row['root'])
                require((dev,ino) not in handles)
                handles.add((dev,ino))
                binding[slot] = claim
            stamp = CLOCK()
            require(stamp>previous)
            previous = stamp
            seq += 1
            reply = dict(row,dev=dev,ino=ino,directory=name,seq=seq,local_ns=stamp)
            payload = (json.dumps(reply,separators=(',',':'))+'\n').encode('ascii')
            log.write(payload)
            log.flush()
            sys.stdout.buffer.write(payload)
            sys.stdout.buffer.flush()
        require(seq==SIZE*8 and len(finished)==SIZE*4)
        os.fsync(log.fileno())


if __name__=='__main__':
    require(len(sys.argv)==1)
    serve()
