"""Evaluate the same intake adapter on schedules and clean/damaged records, no labels."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture322 as c
import capture299 as h
import capture311 as a
from phase_request_intake_history import Answers, IntakeHistory

DEST = HERE/'forecasts326c.json'
NAMES = Answers._fields
check = c.check
SOURCE = 'f23d43806a5e584e40d7c07d1270a71b7989e499591bab307901f7639f37d5ac'


def pins():
    check(c.digest(c.DEST) == SOURCE and c.digest(h.MODEL) == h.PIN)
    names = ('PLAN326C.md', 'capture326c.py', 'capture311.py', 'fit299.py',
             'controls298b.py', 'controls299.py', 'score326c.py', 'score294.py')
    lab = ('intake_history', 'denial_classes', 'line_history', 'prefix_evidence',
           'single_extension', 'confirmed_catalog', 'opening_order', 'access_route',
           'kind_check', 'sequence_support', 'two_lines')
    files = [HERE/name for name in names] + [c.a.LAB/f'phase_request_{s}.py' for s in lab]
    return c.pins() | {f.name:c.digest(f) for f in files + [h.MODEL, c.DEST]}


def synthetic(stream, types, factory):
    obs = factory()
    out = []
    for event in stream:
        q = event[1]
        out.append(obs.issue(event, subtype=types.get(q.token)))
        result, bit, size, auth = next(stream)
        if auth:
            grant = c.ing.Grant(q.token, q.before, q.service, result.after, bit)
            ok = obs.finish(q.token, authorizations=(grant,))
        else:
            ok = obs.finish(q.token, ordinary=(result, bit, size))
        check(ok and not obs.disabled)
    return out


def controls(factory):
    out = {}
    for mode in ('opened', 'missing'):
        rows = []
        for order, kinds, step in h.b.cases():
            types = a.ctrl.historical_subtypes(mode, kinds, order)
            both = [synthetic(h.b.observations(mode, order, kinds, step, reverse=swap),
                              types, factory) for swap in (False, True)]
            check(both[0] == both[1] and len(both[0]) == 9)
            rows.append(both[0][-5:])
        check(len(rows) == 450)
        out[mode] = rows
    out['challenge'] = [synthetic(iter(stream), {}, factory)[-20:]
                        for _, _, stream in a.challenge()]
    check(len(out['challenge']) == 40)
    return out


def archive(root, factory, baseline):
    out = {}
    disabled = {}
    for i, rec in enumerate(c.a.ARCH.m.source(root)):
        # Only the current handler is passed. No hidden or later route when lost.
        types = {e['request_id']: h.subtype(e['path']) for e in rec['events'] if c.p.direct(e)}
        for mode in c.MODES:
            obs = factory()
            seq = c.stream(rec, i, mode)
            raw = bytearray()
            key = f'{i}/{mode}'
            omitted = 0
            for event in seq:
                q = event[1]
                subtype = types.get(q.token) if q.kind == 4 else None
                omitted += int(obs.disabled)
                raw.extend(obs.issue(event, subtype=subtype))
                grants, ordinary, _ = next(seq)
                obs.finish(q.token, authorizations=grants, ordinary=ordinary)
            check(raw[::len(NAMES)] == c.unpack(baseline.pop(key))[::2])
            check(1 <= min(raw) <= max(raw) <= 63)
            out[key] = c.pack(bytes(raw))
            disabled[key] = omitted
        print('Checked record', i, flush=True)
    check(not baseline and len(out) == 588)
    return out, disabled


def run(root):
    c.audit.provenance(root)
    stamp = pins()
    reference = json.loads(c.DEST.read_bytes())
    make, _, binary = c.engines()
    check(reference['binary'] == binary and reference['pins'] == c.pins())
    table = json.loads(h.MODEL.read_bytes())['tables']['kind']
    factory = lambda: IntakeHistory(make(), table)
    tests = controls(factory)
    forecasts, fallback = archive(root, factory, reference['records'])
    check(pins() == stamp)
    return dict(pins=stamp, names=list(NAMES), records=forecasts, controls=tests,
                disabled_before_issue=fallback, binary=binary)


if __name__ == '__main__':
    check(sys.argv[2:] in ([], ['--write']))
    doc = run(Path(sys.argv[1]))
    # Normalize tuples when comparing with an existing JSON file.
    print(c.t.verify_or_write(DEST, json.loads(json.dumps(doc)), len(sys.argv) == 3))
