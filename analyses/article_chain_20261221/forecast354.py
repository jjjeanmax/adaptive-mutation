"""Seal exercise-only forecasts before opening the adjudication ledgers."""
import gzip
import json
import sys
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
ARCHIVE = HERE / 'consumer69'
sys.path.insert(0, str(LAB))
from workflow_phase_review.task_preference import RULES, estimate


def require(ok):
    if not ok:
        raise ValueError('inconsistent observation')


def stream(name):
    require(name in ('observed', 'budget'))
    pins = json.loads((ARCHIVE / 'hashes.json').read_bytes())['full']
    key = name + '.jsonl'
    blob = gzip.decompress((ARCHIVE / 'full' / (key + '.gz')).read_bytes())
    require(sha256(blob).hexdigest() == pins[key])
    for line in blob.splitlines():
        obj = json.loads(line)
        if name == 'budget':
            yield {k: obj[k] for k in ('original', 'attempt', 'eligible', 'mapping')}
        else:
            clocks = obj['times']
            require(clocks['budget'][1] < clocks['owner'][0] < clocks['pair'][0])
            require(len(obj['input']) == len(obj['updates']) == 2)
            for p, update in zip(obj['input'], obj['updates']):
                yield p, update['copy'], obj['opened']


def canonical(p, first, possible):
    """Quotient by account renaming. No condition, task id, lane, clock or plan."""
    k = p['attempt']
    msg = p['request']
    status = ('missing' if msg is None else 'peer' if msg['attempt'] != k else
              'old' if msg['version'] != 2 else 'present')
    mapping = dict(p['mapping'])
    original = mapping[first['slot']]
    current = mapping[msg['slot']] if status == 'present' else None
    base = [(v == p['destination'], v in p['route'], v in p['budget'], v in p['eligible'],
             v == current) for v in p['accounts']]
    extra = [row + (v == original,) for row, v in zip(base, p['accounts'])]
    return [(possible, status, sorted(rows)) for rows in (base, extra)]


def forecasts():
    for (p, copy, opened), b in zip(stream('observed'), stream('budget'), strict=True):
        require(all(p[k] == b[k] for k in ('attempt', 'mapping', 'eligible')))
        original = b['original']
        require(original['attempt'] == p['attempt'] and original['version'] == 2)
        require(dict(p['mapping'])[original['slot']] in p['eligible'])
        out = estimate(p, original, copy, opened, copy['at'], exercise=True)
        require(all(x['reason'] == 'preview_hypothesis' and
                    x['automatic_defender_action_authorized'] is False for x in out.values()))
        y = {r: out[r]['phases'] for r in RULES}
        possible = [q for q in y['boundary'] if q != 'q0']
        require(len(possible) == 1)
        yield dict(attempt=p['attempt'], opened=opened, at=copy['at'], y=y,
                   keys=canonical(p, original, possible))


def payload():
    rows = list(forecasts())
    require(len(rows) == 4320)
    return json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()


if __name__ == '__main__':
    data = payload()
    print(sha256(data).hexdigest(), len(data))
