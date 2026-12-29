"""Passive capture. Input is consumed one request at a time, before its reply."""
from base64 import b64encode, b64decode
import json
from pathlib import Path
import sys
import zlib
import controls298b as b
from fit299 import DEST as MODEL, cap, a, d, check, HERE, s, subtype

NAMES = s.ARMS
DEST = HERE/'forecasts299.json'
PIN = '582462a4122f578d2139a4e1d31580a09fd20c9960d2a2056094967ac387f0e7'


def pins():
    check(a.c.digest(MODEL)==PIN and a.c.digest(cap.DEST)==d.BASE_SHA)
    return {p.name:a.c.digest(p) for p in (MODEL,cap.DEST,Path(__file__),
            Path(s.__file__),HERE/'PLAN299.md',HERE/'fit299.py',Path(cap.__file__))}


def predict(stream, baseline, subtypes, model):
    history = s.History()
    revoked = set()
    for at,q,receipts,notice,change,batch in stream:
        reset = notice is not None
        if change is not None and change not in revoked:
            revoked.add(change)
            reset = True
        sub = subtypes.get(q.token) if q.kind == 4 else None
        keys = history.issue(at,q,receipts,sub,changed=reset)
        yield s.estimates(model,next(baseline),keys)
        response,bit,size,source = next(stream)
        history.close(response)
    check(next(baseline,None) is None)


def pack(rows, book):
    data = bytearray()
    for masks,lengths,keys in rows:
        data.extend(masks)
        data.extend(n+1 for n in lengths)
        # Exact pre-decision signatures. No raw identifiers.
        data.extend(book.setdefault(keys[-1],len(book)).to_bytes(2,'little'))
    raw = bytes(data)
    return [len(rows),b64encode(zlib.compress(raw,9)).decode(),a.pin(raw)]


def unpack(item,book):
    n,block,signature = item
    raw = zlib.decompress(b64decode(block,validate=True))
    width = len(NAMES)+5
    check(a.pin(raw)==signature and len(raw)==width*n)
    for i in range(0,len(raw),width):
        row = raw[i:i+width]
        masks, lengths = tuple(row[:-5]), tuple(k-1 for k in row[-5:-2])
        key = book[int.from_bytes(row[-2:],'little')]
        check(0 < min(masks) <= max(masks) <= 63 and -1 <= min(lengths) <= max(lengths) <= 4)
        yield masks,lengths,s.signatures(key[:-1],key[-1])


def capture(root):
    hashes = pins()
    model = json.loads(MODEL.read_bytes())
    for name,value in model['pins'].items():
        check(a.c.digest(Path(s.__file__) if name==Path(s.__file__).name else HERE/name)==value)
    old = json.loads(cap.DEST.read_bytes())['archive']
    out,book = {},{}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        # Archive join by request, accessed exclusively when its type is visible.
        direct = [e for e in rec['events'] if cap.base.f.t.p.direct(e)]
        sub = {e['request_id']:subtype(e['path']) for e in direct}
        check(len(sub)==len(direct))
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            base = (row[0] for row in cap.unpack(old.pop(key)))
            rows = list(predict(cap.remote(rec,i,mode),base,sub,model['tables']))
            check(len(rows)==len(direct))
            out[key] = pack(rows,book)
    check(not old and len(out)==588 and sum(v[0] for v in out.values())==298312)
    return dict(pins=hashes,archive=out,book=list(book),arms=NAMES)


if __name__ == '__main__':
    check(sys.argv[2:] in ([],['--write']))
    doc = capture(Path(sys.argv[1]))
    print(len(doc['book']),cap.verify_or_write(DEST,doc,len(sys.argv)==3))
