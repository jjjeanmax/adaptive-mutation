"""Independent routine operations with no malicious calls. Measure the false alarms before deadlines."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import inputs308 as x
from numeric308 import load
from score308 import add


def replays(src):
    if src=='lookup_b':
        for row in json.loads((x.HERE/'routine308b.json').read_bytes())['rows']:
            yield row['calls'],row['delay_ms']
    else:
        yield from x.local(src)


def evaluate(src, models):
    counts, q1 = defaultdict(Counter),Counter()
    for calls,delay in replays(src):
        batch = [(e['start'],e['slot'],e['method'],e['finish'],e['status'],False)
                 for e in calls]
        record = dict(calls=batch,stop=max(c[3] for c in batch))
        lanes = [x.Dispatch(),x.Dispatch()]
        for event,idx in x.queries(record,'clean'):
            vec = x.step(lanes,event)
            if idx is None:
                continue
            code,_ = models[1].predict(vec,True)
            e = calls[idx]
            keys = ['all']
            if e['switch']:
                label = 'POST' if e['method'] else 'GET'
                keys += [label, f'{label}/{delay}']
            for key in keys:
                add(counts[key],code,0)
                q1[key] += code==1
    print(src,counts['all'],counts.get('GET'),dict(q1))
    return dict(counts=counts,q1=q1)


if __name__=='__main__':
    models = load()
    results = {s:evaluate(s,models) for s in ('d','f','routine','lookup_b')}
    x.save(x.HERE/'local308.json',results)
