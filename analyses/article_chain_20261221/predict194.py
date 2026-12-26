"""Predict from archived synthetic request groups and closing rows without joining labels."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import base64
import zlib
import sys

import observe194
import replay186 as r
from replay186 import c, saved, review, comparison, HERE, check, digest, save
from prepare135 import LAB, pack
from phase_request_resilient import recent

SCOPE = review.observation.wire.Scope('s', 'batch', 1)
ARMS = ('trusted', 'old_first', 'old_every', 'ignore', 'union', 'refresh',
        'refresh_first', 'refresh_every')


def pins():
    check(review.profile() == review.PIN and digest(HERE/'sealed184c.json') == comparison.SEAL
          and digest(HERE/'times185.json') == saved.TIME)
    paths = (Path(__file__), HERE/'PLAN194.md', HERE/'observe194.py', HERE/'replay186.py',
             HERE/'score185.py', LAB/'phase_request_reconciled_hint.py')
    return {f.name: digest(f) for f in paths} | dict(base=review.PIN, forecasts=comparison.SEAL,
                                                     closures=saved.TIME)


def samples(root):
    # Reuse only the request extractor and the immutable (256 row) executor tape.
    # saved.verified also reads truth. Do not call it until after sealing.
    saved.a.c.p.p.provenance(root)
    tape = c.read('times185')
    check(tape['pins'] == saved.run.pins())
    for i, record in enumerate(c.model.b.m.source(root)):
        raw = c.model.b.m.incoming(record)
        groups = list(c.r.batches(raw))
        check([j for _, batch in groups for j, _, _ in batch] == list(range(len(raw))))
        for mode in c.MODES:
            lost = tuple(c.r.losses(len(raw), mode, i))
            rows = saved.a.c.p.p.unpack(tape['batches'][f'{mode}/256/{i}'])
            yield i, mode, groups, list(rows), lost


def original(groups, tape, lost):
    """Build the same input sequence as 186, independent of the tested stream."""
    state = review.observation.Tasks(0)
    lines = []
    out = BytesIO()

    def feed():
        for k, row in enumerate(r.inputs(groups, tape, lost, 'recover_repeat')):
            if not k % 2:
                for x, (_, item, _) in zip(row['calls'], groups[k//2][1], strict=True):
                    if 'resource' not in x:
                        owner = state.states.get(SCOPE)
                        past = owner.windows.get(x['before'], ()) if owner else ()
                        x['repeated'] = item.query.resource in recent(past, x['service'])
            lines.append(row)
            yield pack(row) + b'\n'

    review.observation.run(feed(), review.Output(out), 0, task_type=lambda _: state)
    check(not state.retired and len(lines) == 2*len(groups))
    return lines, review.original._rows(out.getvalue())


def corrupt(rows, arm):
    seen = 0
    for j, row in enumerate(rows):
        if j % 2 == 0:
            calls = []
            for item in row['calls']:
                x = item.copy()
                if 'repeated' in x:
                    seen += 1
                    if arm == 'ignore':
                        del x['repeated']
                    elif arm.endswith('_every') or (arm.endswith('_first') and seen == 1):
                        x['repeated'] = not x['repeated']
                calls.append(x)
            row = dict(row, calls=calls)
        yield pack(row) + b'\n'


def predict(rows, arm):
    check(arm in ARMS)
    state = (observe194.Tasks(0, refresh=arm != 'union')
             if arm.startswith('refresh') or arm == 'union' else review.observation.Tasks(0))
    stream = BytesIO()
    review.observation.run(corrupt(rows, arm), review.Output(stream), 0, task_type=lambda _: state)
    result = review.original._rows(stream.getvalue())
    owner = state.states.get(SCOPE)
    return result, getattr(owner, 'disagreements', 0), bool(state.retired)


def masks(rows, order):
    check([x['request'] for x in rows] == order)
    check(all(1 <= x['mask'] <= 63 and (x['bound'] or x['mask'] == 63) for x in rows))
    return bytes(x['mask'] for x in rows)


def replay(i, mode, groups, tape, lost, frozen):
    rows, original_rows = original(groups, tape, lost)
    order = [x.query.request for _, batch in groups for _, x, _ in batch]
    baseline = masks(original_rows, order)
    check(baseline == bytes(c.recover(frozen[f'r08b/{mode}/{i}'], 3)[2]))
    full = bytes(c.recover(frozen[f'r08b/clean/{i}'], 3)[2])
    by_arm = dict(trusted=baseline)
    first_end = next((batch[-1][0]+1 for _, batch in groups if any(lost[j] for j, _, _ in batch)),
                     len(lost))
    for arm in ARMS[1:]:
        result, noise, retired = predict(rows, arm)
        by_arm[arm] = values = masks(result, order)
        if arm.startswith('old_'):
            check(retired == any(lost))
            check(all(x['bound'] == (j < first_end) for j, x in enumerate(result)))
        else:
            check(not retired and all(x['bound'] for x in result))
        if arm.startswith('refresh'):
            count = dict(refresh=0, refresh_first=int(any(lost)), refresh_every=sum(lost))
            check(noise == count[arm] and values == by_arm['refresh'])
            check(all((x & y) == y if hidden else x == y
                      for x, y, hidden in zip(values, full, lost, strict=True)))
    if not any(lost):
        check(all(x == full for x in by_arm.values()))
    return dict(n=len(lost), missing=sum(lost), first_end=first_end,
                input_sha256=sha256(b''.join(corrupt(rows,'trusted'))).hexdigest(),
                estimates={arm: base64.b64encode(zlib.compress(values, 9)).decode() for arm, values in by_arm.items()})


def run(root):
    profile = pins()
    forecasts = c.read('sealed184c')['entries']
    records = {}
    for i, mode, groups, tape, lost in samples(root):
        records[f'{mode}/{i}'] = replay(i, mode, groups, tape, lost, forecasts)
        print(i, mode, flush=True)
    check(len(records) == 36 and pins() == profile)
    return dict(pins=profile, records=records)


if __name__ == '__main__':
    save('sealed194', run(Path(sys.argv[1])), sys.argv[2:])
