"""What a physical endpoint at the dispatcher can establish on equal ordinals."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json
from statistics import median
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from live307b import verify, check, BLOCK
from anonymous365 import verify_or_write


def run():
    content = (HERE/'live307b.json').read_bytes().replace(b'\r\n',b'\n')
    pin = sha256(content).hexdigest()
    check(pin == 'a2c92bbb48fe2853e66c541612f03b8373aff6b25a86ac3a68efa2fb2b2ac3e2')
    data = json.loads(content)
    verify(data)
    role = (sum(BLOCK),sum(i*x for i,x in enumerate(BLOCK,1)))
    check(len(set(role))==2)
    audit = {event['call']:(lane,event) for lane,log in enumerate(data['audits']) for event in log}
    calls = {event['call']:event for event in data['server']}
    early = {}
    for packet in data['requests']:
        i = packet['call']
        # Only the channel and dispatcher timestamp. No service context key.
        early[i] = packet['endpoint'],packet['accepted']
    check(audit.keys()==calls.keys()==early.keys() and len(calls)==192)
    counts,clocks = Counter(),defaultdict(list)
    previous = {}
    for j in range(96):
        first,second = sorted([log[j]['call'] for log in data['audits']],key=lambda i:early[i][1])
        lane,t = early[first]
        check(t < early[second][1])
        counts['first'] += 1
        check(all(sum(x['end']<t for x in log)==j for log in data['audits']))
        counts['equal_count'] += 1
        for i in [first,second]:
            sender,begin = early[i]
            actual,w = audit[i]
            srv = calls[i]
            check(w['begin']<=begin<=srv['entered']<=srv['registered']<=srv['read_at']<w['used'])
            tag = 'first' if i==first else 'second'
            counts[tag+'_endpoint_right'] += int(sender==actual)
            for name,start,end in [('to_entry',begin,srv['entered']),
                                   ('to_read',begin,srv['read_at']),
                                   ('at_service',srv['registered'],srv['read_at'])]:
                clocks[tag+'/'+name].append(end-start)
            current = role.index(w['value'])
            if sender in previous:
                counts['prior_exists'] += 1
                counts['prior_wrong'] += int(previous[sender]!=current)
                if j%4==0:
                    counts['on_reassignment'] += 1
                    counts['on_reassignment_wrong'] += int(previous[sender]!=current)
            previous[sender] = current
    return dict(sha256=pin,counts=counts,elapsed_ns={k:dict(minimum=min(v),median=median(v),
        maximum=max(v),over100us=sum(t>100000 for t in v),over1ms=sum(t>1000000 for t in v))
        for k,v in clocks.items()})


if __name__=='__main__':
    data=run()
    verify_or_write('dispatch366.json',data)
    print(data['counts'])
    print(data['elapsed_ns']['first/to_entry'],data['elapsed_ns']['first/to_read'])
