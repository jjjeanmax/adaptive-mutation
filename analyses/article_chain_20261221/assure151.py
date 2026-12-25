"""Private, read-only recheck of one 149B observer transcript.

Usage: python -E -B assure151.py --observe U COMPLETION < INPUT > MASKS
       python -E -B assure151.py JOB SHA256 INPUT COMPLETION MASKS RECEIPTS REGISTRY INTERVALS

Only the observation mode emits scoped identifiers. The aggregate verifier
replays exactly the recorded stream
with the same clock bound, requires a successful end and byte-identical masks.
A replay is evidence of consistency only. The holder must independently pin
the original run and establish receipt times, provenance and revocations.
"""
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import sys

import intervals149 as clock
import observe149 as observer
import review149 as original
from request139 import HERE, LAB, digest

FILES = ('stream', 'completion', *original.FILES)
PIN = '1d25b3f8c612cf968be098e898ee3099add4d96c9ea9a11b0e588a15199a67b7'


def require(value):
    if not value:
        raise ValueError('inconsistent observation')


def profile():
    names = ('observe149.py','review149.py','intervals149.py','request139.py',
             'history138.json','table139.json','measure138.py','prepare138.py','prepare135.py',
             'ownership108.py','measure135.py')
    lab = ('tasks','deferred','checked','ready','switch','observer','history','partial',
           'run','receive','transition','context')
    files = [HERE/name for name in names] + [LAB/f'phase_request_{k}.py' for k in lab]
    for path in files:
        if path.suffix == '.py':
            require(Path(sys.modules[path.stem].__file__).resolve() == path.resolve())
    return {f.name:digest(f) for f in files}


def verify_profile():
    raw = json.dumps(profile(),sort_keys=True,separators=(',',':')).encode('ascii')
    require(sha256(raw).hexdigest() == PIN)
    # This profile is for the portable implementation only.
    require('_phase_inline' not in sys.modules)


class Output:
    """Keep the original emit/flush boundary. Count only successful writes."""
    def __init__(self, target):
        self.target = target
        self.digest = sha256()
        self.count = 0

    def write(self, text):
        raw = text.encode('ascii')
        require(self.target.write(raw) == len(raw))
        self.digest.update(raw)
        self.count += 1

    def flush(self):
        self.target.flush()


def completion(u, stream, masks, observations, groups):
    return dict(profile=PIN, uncertainty_ns=u, stream=stream, masks=masks,
                observations=observations, closed_groups=groups)


def observe(source, target, u, path):
    """Do not publish a completion record for a failed or partial group."""
    verify_profile()
    require(not path.exists())
    raw = sha256()
    lines = 0

    def feed():
        nonlocal lines
        for line in source:
            raw.update(line)
            lines += 1
            yield line

    sink = Output(target)
    observer.run(feed(), sink, u)
    require(lines > 0 and lines % 2 == 0)
    verify_profile()
    seal = completion(u, raw.hexdigest(), sink.digest.hexdigest(), sink.count, lines // 2)
    with path.open('xb') as f:
        f.write((json.dumps(seal, sort_keys=True) + '\n').encode('ascii'))


def transcript(raw, masks, u, seal):
    verify_profile()
    result = StringIO()
    observer.run(BytesIO(raw), result, u)
    require(result.getvalue().encode('ascii') == masks)
    limits = {}
    groups = 0
    source = iter(BytesIO(raw))
    for line in source:
        entry = observer.parse(line)
        closing = observer.parse(next(source))
        require(entry['at'] == closing['at'])
        groups += 1
        for proof in entry['assignments']:
            limits.setdefault(proof['request'], []).append(observer.assignment(proof))
    expected = completion(u, sha256(raw).hexdigest(), sha256(masks).hexdigest(),
                          masks.count(b'\n'), groups)
    require(json.dumps(original._parse(seal), sort_keys=True) == json.dumps(expected, sort_keys=True))
    verify_profile()
    return limits, groups


def expiry(row, proof, margin):
    """The verifier has independent evidence of a continuous lifetime.

    valid_until is exclusive and no later than first revocation, replacement,
    loss of coverage or end of monitoring. Unknown coverage is null.
    """
    cap = row['valid_until']
    require(cap is None or clock._ns(cap))
    call = proof.call
    require((call.scope.session, call.scope.task, call.scope.version, call.query.request)
            == (row['session'], row['task'], row['version'], row['request']))
    require(proof.received < row['at'] - margin and proof.expires > row['at'] + margin)
    return min(proof.expires, cap) if cap is not None else None


def audit(data, u):
    return _audit_transcript(data, u, transcript)


def _audit_transcript(data, u, replay):
    """Share the lifetime join. Each public profile selects its own fixed replay."""
    require(clock._ns(u))
    masks, receipts, roster, spans = (original._rows(data[f]) for f in original.FILES)
    answers = original._join(masks, receipts)
    require(all(set(row) == clock.COMMON | {'finish', 'valid_until'} for row in roster))
    require(all(row['valid_until'] is None or clock._ns(row['valid_until']) for row in roster))
    registry = [{k:v for k,v in row.items() if k != 'valid_until'} for row in roster]
    at_intake = clock.score(answers, registry, spans, uncertainty_ns=u)
    limits, groups = replay(data['stream'], data['masks'], u, data['completion'])
    by_id = {r['request']:r for r in answers}
    adjustments = dict(unrecorded_lifetime=0, assignment_deadline_not_met=0, lifetime_limited=0,
                       assignment_boundary=0, missing_receipt=0, unavailable_lifetime=0)
    eligible = []
    for row, plain in zip(roster,registry,strict=True):
        key = row['request']
        ans = by_id.get(key)
        if ans is None or not ans['bound'] or any(ans[k] != row[k] for k in clock.COMMON):
            eligible.append(plain)
            continue
        proofs = limits.get(key, [])
        require(len(proofs)==1)
        end = expiry(row,proofs[0],2*u)
        if end is None:
            adjustments['unrecorded_lifetime'] += 1
        delivery = ans['arrival']
        if delivery is None:
            adjustments['missing_receipt'] += 1
        elif delivery + 2*u >= proofs[0].expires:
            adjustments['assignment_deadline_not_met'] += 1
        elif end is not None and delivery + 2*u >= end:
            adjustments['lifetime_limited'] += 1
        if end is not None and delivery is not None and delivery-2*u < end <= delivery+2*u:
            adjustments['assignment_boundary'] += 1
        if end is None or end <= plain['at']:
            adjustments['unavailable_lifetime'] += 1
            finish = None
        else:
            finish = None if row['finish'] is None else min(end,row['finish'])
        eligible.append(dict(plain,finish=finish))
    usable = clock.score(answers,eligible,spans,uncertainty_ns=u)
    cells = {}
    for q, group in usable['phases'].items():
        old = at_intake['phases'][q]
        require(old['timely'] >= group['timely'])
        cells[q] = dict(n=old['n'], right=old['right'], excluded=old['excluded'],
                        unverified=old['unverified'], timely_before_lifetime=old['timely'],
                        timely_with_lifetime=group['timely'])
    complete = (all(c['n'] for c in cells.values()) and not usable['unknown']
                and not usable['unverified'] and not adjustments['unrecorded_lifetime']
                and not adjustments['unavailable_lifetime'] and not adjustments['missing_receipt']
                and all(i['phase'] is not None for i in spans)
                and all(r['finish'] is not None for r in roster))
    return dict(total=len(roster), phases=cells, unknown=usable['unknown'], unverified=usable['unverified'],
                groups_replayed=groups, provenance_verified=False, **adjustments,
                numeric_thresholds_met=usable['all_met'] if complete else None)


def review(job_path, pin, *paths):
    job = original._parse(original._pinned(job_path,pin))
    require(job.keys()==set(FILES)|{'uncertainty_ns','profile'} and job['profile']==PIN)
    data = {k:original._pinned(p,job[k]) for k,p in zip(FILES,paths,strict=True)}
    return audit(data,job['uncertainty_ns'])


def main(argv):
    try:
        if len(argv) == 3 and argv[0] == '--observe':
            observe(sys.stdin.buffer, sys.stdout.buffer, int(argv[1]), Path(argv[2]))
            return 0
        if len(argv) != 8:
            print(__doc__, file=sys.stderr)
            return 2
        answer = review(*argv)
    except (ValueError,TypeError,KeyError,StopIteration,OSError,RecursionError,OverflowError,AttributeError):
        print('Invalid or incomplete observation.',file=sys.stderr)
        return 2
    print(json.dumps(answer,sort_keys=True,allow_nan=False))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
