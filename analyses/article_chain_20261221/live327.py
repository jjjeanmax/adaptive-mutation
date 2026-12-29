"""One paired pass over frozen requests. No outcome is supplied before both registrations."""
from array import array
from base64 import b64encode, b64decode
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from live322 import cap, check, digest, FULL, MODES, now, control, expected, clock_info, prior
from equivalence327 import v, setup, pins as equivalence_pins, DEST as AGREEMENT

DEST = HERE / 'records327.zb64'
NAMES = ('selected', 'fused')
LAB = cap.a.LAB


def pins():
    paths = (Path(__file__), HERE/'score327.py', AGREEMENT, HERE/'score326t.py')
    return equivalence_pins() | {p.name:digest(p) for p in paths}


def compute(parts, model, sink, serial, pos, event, subtype):
    first, rest = parts
    start = now()
    ticket = sink.begin(serial, pos, start)
    total = sum(v*v for v in first)
    enter = now()
    answer = model.register(sink, ticket, event, subtype=subtype)
    issue, got, begin, done, applied, mask, failed = answer
    total += sum(v*v for v in rest)
    ready = now()
    check(total == expected(1024) and not failed and sink.active is None)
    check(start < enter <= issue <= got <= begin <= done <= ready)
    return start, enter, issue, got, begin, done, ready, mask, applied


def paired(stream, engines, serial, offset, data, parts, types):
    tables = [[], []]
    for event in stream:
        subtype = types.get(event[1].token) if event[1].kind == 4 else None
        pos = len(tables[0]) + 1
        first = (pos + offset) % 2
        order = first, 1-first
        jobs, closed = [None, None], [None, None]
        left = control((data,), 1, 1024)[0]
        split = control(parts, 1, 1024)[0]
        for k in order:
            model, sink = engines[k]
            jobs[k] = compute(parts, model, sink, serial + pos, pos, event, subtype)
        grants, reply, drop = next(stream)
        for k in order:
            before = now()
            ok = engines[k][0].finish(event[1].token, authorizations=grants, ordinary=reply)
            elapsed = now() - before
            # Last field is ready plus own finish time, excluding both
            # interleaving waits. It is not a wall clock for the next job.
            closed[k] = jobs[k][6] + elapsed
            check(ok)
        other = control(parts, 1, 1024)[0]
        right = control((data,), 1, 1024)[0]
        for k, (start, *clocks, mask, applied) in enumerate(jobs):
            check(closed[k] >= clocks[-1])
            times = tuple(t-start for t in (*clocks, closed[k]))
            tables[k].append((left, right, split, other, *times, mask, applied,
                              int(grants is not None), int(drop)))
    for _, sink in engines:
        check(sum(sink.totals) == len(tables[0]))
    return tables


def capture(root):
    stamp = pins()
    cap.audit.provenance(root)
    forecasts, wire, binary, selected, fused = setup()
    eq = json.loads(AGREEMENT.read_bytes())
    check(eq['binary'] == binary and eq['pins'] == equivalence_pins())
    check(eq['actions'] == 298312 and eq['disagreements'] == 0)
    data = array('I', range(1, 1025))
    parts = data[:32], data[32:]
    check(data.itemsize == 4 and parts[0] + parts[1] == data)
    serial = 0
    frames, index = [], []
    for i, rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in FULL:
            continue
        types = {e['request_id']:v.h.subtype(e['path']) for e in rec['events'] if cap.p.direct(e)}
        offset = FULL.index(i)*13
        for mode in MODES[offset:]+MODES[:offset]:
            engines = (selected(), wire(serial)), (fused(), wire(serial))
            rows = paired(cap.stream(rec, i, mode), engines, serial, i+MODES.index(mode), data, parts, types)
            frozen = cap.unpack(forecasts['records'][f'{i}/{mode}'])[1::5]
            pins_by_arm = []
            for group in rows:
                check(bytes(r[11] for r in group) == frozen)
                n, pin, frame = prior.frame(group)
                check(prior.unpack(n, pin, frame) == group)
                pins_by_arm.append(pin)
                frames.append(frame)
            index.append((i, mode, n, *pins_by_arm))
            serial += n
        print(i, serial, flush=True)
    check(serial == 113239 and len(index) == 196 and stamp == pins() and setup()[2] == binary)
    meta = dict(index=index, pins=stamp, binary=binary, clock=clock_info(), ns=1, final_clock="ready + own finish duration",
                python=list(sys.version_info[:3]), corporate=None, original_delivery=None)
    raw = json.dumps(meta, separators=(',', ':'), sort_keys=True).encode('ascii')
    return b64encode(zlib.compress(raw+b'\n'+b''.join(frames), 9))+b'\n'


def load():
    raw = b64decode(DEST.read_bytes().strip(), validate=True)
    head, buf = zlib.decompress(raw).split(b'\n', 1)
    meta = json.loads(head)
    check(meta['pins'] == pins() and meta['ns'] == 1)
    table = {name:{} for name in NAMES}
    start = 0
    for i, mode, n, *codes in meta['index']:
        for name, code in zip(NAMES, codes, strict=True):
            check((i, mode) not in table[name])
            end = start + n*prior.ROW.size
            table[name][i, mode] = prior.unpack(n, code, buf[start:end])
            start = end
    check(start == len(buf) and all(len(v) == 196 for v in table.values()))
    return meta, table


if __name__ == '__main__':
    check(sys.argv[2:] == ['--collect-once'] and not DEST.exists())
    payload = capture(Path(sys.argv[1]))
    with DEST.open('xb') as f:
        f.write(payload)
    print(sha256(payload).hexdigest(), len(payload))
