"""Controller input for a read-only replay, using only two pinned observation files.

Output is a historical trace. It cannot authorize action or identify an attack.
Run in a separate Python process from article 3 (both projects import adapter).
"""
from collections import Counter
from hashlib import sha256
import json
import sys

from audit import AGE, BASE, INDEX, PHASES, check, consume, scope, wire


def observations(node):
    root = BASE/node
    def read(name, expected):
        data = (root/name).read_bytes()
        check(sha256(data).hexdigest()==expected,'changed '+name)
        return data
    index = json.loads(read('index.json',INDEX[node][1]))
    def records(name):
        return map(json.loads,read(name,index[name]).splitlines())
    return zip(records('issued.jsonl'),records('received.jsonl'),strict=True)


def decision(node,log,r,ack):
    f = log['info']
    t = r['task']
    begin = f['begin']
    identity = scope(f,r)
    packet = dict(identity=identity,target=r['target'],tick=log['tick'],
                  issued=log['issued'],answers=log['replies'][t])
    check(ack['tx']==r['tx'] and sha256(wire(packet)).hexdigest()==ack['sha'],'delivery')
    times = (begin,log['tick'],log['issued'],ack['accepted'],ack['checked'],ack['applied'])
    check(all(type(x) is int and x>0 for x in times) and tuple(sorted(times))==times,
          'time order')
    result = consume(packet,identity,r['target'],begin,lambda:ack['applied'])['open']
    check(result==ack['answers']['open'],'receipt mismatch')
    elapsed = ack['applied']-begin
    check((elapsed>=AGE and result==list(PHASES)) or
          (elapsed<AGE and len(result)==2 and result[0]=='q0' and result[1] in PHASES[1:]),
          'unexpected open answer')
    return dict(node=node,session=f['sid'],epoch=f['epoch'],task=t,operation=r['tx'],
                version=f['v'],profile='intake33/open',phases=result,
                issued_ns=log['issued']-begin,received_ns=ack['accepted']-begin,
                at_use_ns=elapsed,deadline_ns=AGE,timely=elapsed<AGE)


def export(node):
    seen = set()
    rows = []
    for logs,receipts in observations(node):
        check(len(logs)==len(receipts)==2,'operation versions')
        for v,(log,acks) in enumerate(zip(logs,receipts),1):
            frame = log['info']
            check(len(frame['rows'])==len(acks)==2 and frame['v']==v,'pair')
            for r,ack in zip(frame['rows'],acks):
                row = decision(node,log,r,ack)
                key = row['session'],row['epoch'],row['task'],v
                check(key not in seen and (v==1 or (*key[:3],1) in seen),'task sequence')
                seen.add(key)
                rows.append(row)
    check(len(rows)==5760 and len({r['operation'] for r in rows})==5760,'totals')
    return rows


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--jsonl']),'use --jsonl for export')
    for node in INDEX:
        rows = export(node)
        data = b''.join(map(wire,rows))
        if sys.argv[1:]:
            sys.stdout.buffer.write(data)
        else:
            print(node,len(rows),sha256(data).hexdigest(),Counter(tuple(x['phases']) for x in rows))
