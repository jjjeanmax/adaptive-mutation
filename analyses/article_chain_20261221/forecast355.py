"""Only copies eligible at preparation; never issue a decision on the lab."""
from hashlib import sha256
from pathlib import Path
import gzip
import json
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from workflow_phase_review.task_journal import charges, slots


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation')


def stream(folder, key):
    check(key in ('budget', 'order', 'observed'))
    root = HERE / folder
    name = key + '.jsonl'
    h = json.loads((root / 'hashes.json').read_bytes())['full'][name]
    raw = gzip.decompress((root / 'full' / (name + '.gz')).read_bytes())
    check(sha256(raw).hexdigest() == h)
    for line in raw.splitlines():
        obj = json.loads(line)
        if key == 'observed':
            group = obj.get('measured', obj)
            obj = (obj.get('input', obj.get('frame')), group['opened'],
                   [z['copy'] for z in group['updates']], obj['times'])
        yield obj


def predict(folder):
    pool = folder == 'pool72'
    src = 'order' if pool else 'budget'
    model = charges if pool else slots
    for data, row in zip(stream(folder, 'observed'), stream(folder, src), strict=True):
        p, opened, copies, times = data
        start, end, a, b = times[src]
        check(a <= row.pop('registered') <= b and start < end < times['pair'][0])
        if pool:
            check((times['owner'][1] < start) == (row['entry']['revision'] == 2))
            # The tie condition rewrote the timestamp after opening. Only
            # messages already visible at opening are usable for these inputs.
            for msg in p:
                for k in ('change', 'pool'):
                    if msg[k] is not None and msg[k][0] >= opened:
                        msg[k] = None
                msg['receipts'] = [x for x in msg['receipts'] if x[0] < opened]
        else:
            check(end < times['owner'][0])
        # Counterfactual simultaneous co-delivery with the request, never subtract
        # a coordinator's clock from the timestamps on the consumer.
        stamp = opened if pool else p['stamp']
        entry = [stamp, row if pool else row['records'][1]]
        for i, copy in enumerate(copies):
            at = copy['at']
            out = model(p, i, entry, copy, opened, at, exercise=True)
            check(all(not x['automatic_defender_action_authorized']
                      and x['reason'] == 'candidate_only' for x in out.values()))
            y = {r: v['phases'] for r, v in out.items()}
            key = p[i]['attempt'] if pool else p['keys'][i]
            dest = p[i]['destination'] if pool else p['destination'][i]
            yield dict(k=key, at=at, opened=opened, origin=stamp, target=dest, y=y,
                       coordinator_gap=times['pair'][0]-end)


def payload():
    out = {k: list(predict(k)) for k in ('pool72', 'claim74')}
    check([len(v) for v in out.values()] == [7680, 3840])
    return json.dumps(out, sort_keys=True, separators=(',', ':')).encode()


if __name__ == '__main__':
    data = payload()
    print(sha256(data).hexdigest(), len(data))
