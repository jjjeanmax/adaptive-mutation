"""Passive archive only. Consume no current status or reference before issue."""
from base64 import b64decode, b64encode
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture311b as b
from capture311b import a, cap, check
import phase_request_single_extension as model

PLAN = 'a48fa4a1fa61fbccdbbd3efceb24d4e85e714c33c530f91385fc38611524ed5f'
BASE = '0e06695bb914308c05b97a573bdd577a30926912c76bd46d984a28c54ab36762'
DEST = HERE/'forecasts317b.json'
ARMS = model.Prediction._fields
digest = cap.a.c.digest


def inputs():
    check(digest(HERE/'PLAN317B.md') == PLAN and digest(b.DEST) == BASE)
    check(digest(a.DEST) == b.PIN and digest(a.old.DEST) == a.PIN)
    doc = json.loads(b.DEST.read_bytes())
    check(doc['pins'] == b.pins() and tuple(doc['arms']) == a.new.ARMS)
    return doc['results']


def pins():
    return {f.name: digest(f) for f in (HERE/'PLAN317B.md', Path(__file__), Path(model.__file__),
        b.DEST, a.DEST, a.old.DEST, Path(b.__file__), Path(a.__file__), Path(cap.__file__),
        Path(cap.base.f.__file__), Path(cap.base.f.t.old.__file__))}


def packed(rows):
    raw = bytes(x for row in rows for x in row)
    check(len(raw) == 3*len(rows))
    return [len(rows), b64encode(zlib.compress(raw, 9)).decode('ascii'), sha256(raw).hexdigest()]


def unpack(entry):
    size, code, pin = entry
    data = zlib.decompress(b64decode(code, validate=True))
    check(len(data) == 3*size and sha256(data).hexdigest() == pin and 1 <= min(data) <= max(data) <= 63)
    return list(zip(*[iter(data)]*3, strict=True))


def capture(stream, masks):
    changes = set()
    engines = [model.SingleExtension() for _ in masks]
    columns = [[] for _ in masks]
    for at, q, receipts, notice, change, _ in stream:
        reset = notice is not None
        if change is not None and change not in changes:
            changes.add(change)
            reset = True
        for model_input, col, engine in zip(masks, columns, engines, strict=True):
            col.append(engine.issue(next(model_input), at, q, receipts, changed=reset))
        result, _, _, _ = next(stream)
        for engine in engines:
            engine.close(result)
            check(not engine.stopped)
    check(all(next(it, None) is None for it in masks))
    return columns


def run(root):
    docs = inputs()
    out = {s: dict(archive={}, controls={}, challenge=[]) for s in b.START}
    for i, record in enumerate(cap.a.ARCH.m.source(root)):
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            masks = [(row[-1] for row in a.unpack(docs[s]['archive'].pop(key))) for s in b.START]
            answers = capture(cap.remote(record, i, mode), masks)
            for s, col in zip(b.START, answers, strict=True):
                out[s]['archive'][key] = packed(col)
    check(all(not doc['archive'] for doc in docs.values()))
    template = json.loads(a.old.DEST.read_bytes())['control']
    controls = {s: {k: iter(x[-1] for x in a.unpack(v))
                    for k,v in docs[s]['controls'].items()} for s in b.START}
    for (name, meta, stream, _, _), stored in zip(a.schedules(), template, strict=True):
        check([name, json.loads(json.dumps(meta))] == stored[:2])
        size = len(stored[2])
        masks = [iter([63]*(len(stream)//2-size) + [next(controls[s][name]) for _ in range(size)])
                 for s in b.START]
        for s, col in zip(b.START, capture(iter(stream), masks), strict=True):
            out[s]['controls'].setdefault(name, []).extend(col[-size:])
    for s in b.START:
        check(all(next(it, None) is None for it in controls[s].values()))
        out[s]['controls'] = {name: packed(rows) for name,rows in out[s]['controls'].items()}
    for j,(prefix, delay, stream) in enumerate(a.challenge()):
        masks = []
        for s in b.START:
            p, d, entry = docs[s]['challenge'][j]
            check((prefix, delay) == (p, d))
            masks.append(iter([63]*(len(stream)//2-20)+[x[-1] for x in a.unpack(entry)]))
        for s, col in zip(b.START, capture(iter(stream), masks), strict=True):
            out[s]['challenge'].append([prefix, delay, packed(col[-20:])])
    return dict(pins=pins(), arms=ARMS, results=out)


if __name__ == '__main__':
    check(sys.argv[2:] in ([], ['--write']))
    print(cap.verify_or_write(DEST, run(Path(sys.argv[1])), len(sys.argv)==3))
