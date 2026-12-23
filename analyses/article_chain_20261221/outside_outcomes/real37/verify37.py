"""Audit public event identity offline. No task, phase or payment classification."""
from collections import Counter, defaultdict
import csv
from hashlib import sha256
import json
from pathlib import Path
import re


HERE = Path(__file__).resolve().parent
PINS = {
    'projection.csv': 'ae8acdbbc8e59339fc0e3066de3d842071b63f226a72e95b78f27bedec463b97',
    'receipts.json': 'cb3c8876b123c66dc74daff45d226ac64dd97609ca7d7a881f6f7d2083b2c308',
}
FIELDS = 'block,tx_position,log_position,declared_from,value_class,contract,declared_to'


def require(valid, label):
    if not valid:
        raise ValueError(label)


def read(path=HERE):
    def pinned(name):
        data = (path/name).read_bytes().replace(b'\r\n', b'\n')
        require(sha256(data).hexdigest() == PINS[name], name)
        return data.decode('ascii')
    header, *lines = pinned('projection.csv').splitlines()
    require(header == FIELDS, 'columns')
    return json.loads(pinned('receipts.json')), [list(map(int,r)) for r in csv.reader(lines)]


def groups(rows, include_contract):
    # The target is the pair (emitter, declared recipient). No training or testing.
    cells = defaultdict(Counter)
    for _,_,_,src,amount,contract,dst in rows:
        key = (src,amount,contract) if include_contract else (src,amount)
        cells[key][contract,dst] += 1
    mixed = [g for g in cells.values() if len(g)>1]
    return dict(groups=len(cells), ambiguous_groups=len(mixed),
                ambiguous_events=sum(g.total() for g in mixed),
                minimum_mismatch=sum(g.total()-max(g.values()) for g in mixed))


def verify(meta, rows):
    require(meta['network'] == 8453 and meta['window'] == [45549760,45549765], 'scope')
    first,last = meta['window']
    blocks = meta['blocks']
    require(len(blocks) == len({n for n,_,_,_ in blocks}) == 9, 'blocks')
    times = {n:t for n,_,t,_ in blocks}
    raw = {n:k for n,_,_,k in blocks if k is not None}
    require(sorted(raw) == list(range(first,last+1)), 'window')
    require(all(times[n]+2 == times[n+1] for n in range(first,last)), 'clock')
    require(all(len(r)==7 and all(type(v) is int and v>=0 for v in r) for r in rows), 'schema')
    require(rows == sorted(rows) and len({(r[0],r[2]) for r in rows}) == len(rows), 'identity')
    counts = Counter(r[0] for r in rows)
    require(set(counts)==set(raw) and all(0<counts[n]<=raw[n] for n in raw), 'block counts')
    cases = meta['cases']
    require(len(cases)==len({r['ref'] for r in cases})==5 and
            all(re.fullmatch('0x[0-9a-f]{64}',r['ref']) for r in cases), 'transaction references')
    start,next_tx,intermediate,credit,other = [r['record'] for r in cases]
    require(start[4:6] == next_tx[4:6] and start[6] == next_tx[3], 'linked events')
    require(intermediate[6] == credit[3] and intermediate[5] == credit[5] == meta['official']
            and start[3] == credit[6], 'recipient link')
    require(credit[3:5] == other[3:5] and credit[6] != other[6] and credit[5] != other[5],
            'coincidence')
    require(cases[3]['sender'] == credit[3] and cases[4]['sender'] != other[3], 'sender')
    require([r for r in rows if r[3:5]==credit[3:5]] == [credit,other], 'window pair')
    t = [times[r['record'][0]] for r in cases]
    require(t == sorted(set(t)), 'order')
    return dict(raw=sum(raw.values()), events=len(rows), other_format=sum(raw.values())-len(rows),
                first_gap_s=t[1]-t[0], credit_gap_s=t[3]-t[0], pair_gap_s=t[4]-t[3],
                declared_source_and_amount=groups(rows,False), plus_contract=groups(rows,True))


if __name__ == '__main__':
    print(json.dumps(verify(*read()),indent=2,sort_keys=True))
