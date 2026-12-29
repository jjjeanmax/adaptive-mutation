"""Replay 311B masks on passive observations and generate controlled omissions."""
from base64 import b64decode, b64encode
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture317b as prev
from capture317b import a, b, cap, check, digest
import phase_request_prefix_evidence as model

DEST = HERE/'forecasts320.json'
ARMS = model.Predictions._fields
BASE = '6b686e7f1ea2dd4379bdbc74068ec5e2f17caafd745bdf690d4584c8109611c9'


def pins():
    check(digest(prev.DEST) == BASE)
    return {f.name: digest(f) for f in (HERE/'PLAN320.md', Path(__file__), Path(model.__file__),
        Path(prev.model.__file__), Path(prev.__file__), prev.DEST, b.DEST, Path(b.__file__),
        Path(a.__file__), Path(a.old.c.b.__file__), Path(a.old.__file__))}


def packed(rows):
    raw = bytes(x for row in rows for x in row)
    check(len(raw) == len(ARMS)*len(rows))
    return [len(rows), b64encode(zlib.compress(raw, 9)).decode('ascii'), sha256(raw).hexdigest()]


def unpack(entry):
    size, code, pin = entry
    data = zlib.decompress(b64decode(code, validate=True))
    check(len(data) == len(ARMS)*size and sha256(data).hexdigest() == pin
          and 1 <= min(data) <= max(data) <= 63)
    return list(zip(*[iter(data)]*len(ARMS), strict=True))


def capture(stream, masks):
    changes = set()
    engines = [model.PrefixEvidence() for _ in masks]
    columns = [[] for _ in masks]
    for at, q, receipts, notice, change, _ in stream:
        reset = notice is not None
        if change is not None and change not in changes:
            changes.add(change)
            reset = True
        for model_input, col, engine in zip(masks, columns, engines, strict=True):
            col.append(engine.issue(next(model_input), at, q, receipts, changed=reset))
        result, bit, _, source = next(stream)
        for engine in engines:
            engine.close(result, bit, verified=source)
            check(not engine.stopped)
    check(all(next(it, None) is None for it in masks))
    return columns


def omit(stream, loss):
    """Suppress selected prefix items and their receipts. Keep delivery of other receipts."""
    prior = None
    for j in range(9):
        removed = (1 << min(j, 2)) if j < 4 else 0
        if loss & removed:
            continue
        at, call, _, notice, change, _ = stream[2*j]
        seen, notes = ((), ()) if prior is None else (stream[2*prior+2][2], stream[2*prior+2][5])
        yield at, call, seen, notice, change, notes
        yield stream[2*j+1]
        prior = j


def omissions(out):
    setup = cap.base.f.model()
    table = json.loads(a.old.c.MODEL.read_bytes())['tables']['kind']
    for loss in range(8):
        columns = [[], []]
        for order, kinds, step in a.old.c.b.cases():
            source = tuple(a.old.c.b.observations('opened', order, kinds, step))
            stream = tuple(omit(source, loss))
            sub = a.ctrl.historical_subtypes('opened', kinds, order)
            check(stream[-10:] == source[-10:] or stream[-8:] == source[-8:])
            primary = list(a.old.c.b.issued(iter(stream), setup))
            base = [v.wide_second for v in a.old.answers(iter(stream), iter(primary), sub, table)]
            initial = b.capture(iter(stream), sub, iter(base))
            masks = [(row[-1] for row in rows) for rows in initial]
            result = capture(iter(stream), masks)
            for col, rows in zip(columns, result, strict=True):
                col.extend(rows[-5:])
        for s, col in zip(b.START, columns, strict=True):
            check(len(col) == 2250)
            if not loss:
                check(packed(col) == out[s]['controls']['opened'])
            out[s]['omitted'][str(loss)] = packed(col)


def run(root):
    origin = pins()
    docs = prev.inputs()
    out = {s: dict(archive={}, controls={}, challenge=[], omitted={}) for s in b.START}
    for i, record in enumerate(cap.a.ARCH.m.source(root)):
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            masks = [(row[-1] for row in a.unpack(docs[s]['archive'].pop(key))) for s in b.START]
            answers = capture(cap.remote(record, i, mode), masks)
            for s, col in zip(b.START, answers, strict=True):
                out[s]['archive'][key] = packed(col)
    check(all(not doc['archive'] for doc in docs.values()))
    print('Archive complete', flush=True)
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
    omissions(out)
    check(origin == pins())
    return dict(pins=origin, arms=ARMS, results=out)


if __name__ == '__main__':
    check(sys.argv[2:] in ([], ['--write']))
    print(cap.verify_or_write(DEST, run(Path(sys.argv[1])), len(sys.argv)==3))
