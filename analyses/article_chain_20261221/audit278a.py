"""Retrospective, all-routine control. Never reads the inputs of 278B.

Run python -B -E -S audit278a.py to reproduce and verify the saved counts.
The times are the logical event spacing from 265R, not receipt latencies.
"""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys
import zlib


HERE = Path(__file__).resolve().parent
DEST = HERE / 'audit278a.json'
PINS = {
    'PLAN278.md': '24f82da09a0cb3daec50b854e98a5540fad341b0b68f0bf0253a0d8db54cc7ec',
    'ordinary247c.json': 'c92d7347b83d004f60cff000da5beddc5be47d0b9c7cd028dfb8aaa0a52661db',
    'forecasts265r.json': '7a6ca3adedf810a8331781f148927bb7430536148b771f390f2beb3f7521e546',
    'forecasts266.json': 'ae64d53d9f4c5429b1c7643b3d95ebfd42c6f0e5c434593ddcdd31adfd6501bb',
    'forecasts277b.json': '1d171c7e41211360bd69020ad9f1f475cafa496746068a562cd3ae9e8316ff3a',
    'score277b.json': '004d6235e4b0a1878625b9d3d4c79521fc2887c3c323177c10691d9e38c75441',
}
STEPS = (25, 100, 150, 250, 251)
CAUSES = ('reason', 'missing', 'bit', 'collapsed')
HISTORY_MS = 250
ARMS = ['baseline', 'sliding', 'conditional', 'complete_only', 'optimistic',
        'conservative', 'retained']


def require(condition, detail):
    if not condition:
        raise ValueError(f'278A mismatch: {detail}')


def read(name):
    return (HERE/name).read_bytes().replace(b'\r\n', b'\n')


def positions(runs):
    # Rebuild the 247C factorial design. Count from one within each cycle.
    design = product(('stable', 'pair', 'rolling'), range(5), range(1, 6), (1, 2))
    for job, (record, spec) in enumerate(zip(runs, design, strict=True), 1):
        family, waits, length, cycles = spec
        require((record['family'], record['failures'], record['cycles']) ==
                (family, waits, cycles), job)
        events = iter(zip(record['events'], record['readiness'], strict=True))
        for cycle in range(1, cycles+1):
            for wait in range(waits+1):
                opened = wait == waits
                require(next(events) == (['POST', 0, 3, 200 if opened else 409, False],
                                         opened), (job, cycle, wait))
            for pos in range(1, length+1):
                require(next(events) == (['GET', 0, 2, 200, True], None), (job, cycle, pos))
                yield job, cycle, pos, waits, family
        require(next(events, None) is None, job)


def decode(segment, width):
    encoded, count, checksum = segment
    data = zlib.decompress(b64decode(encoded, validate=True))
    require(count == 675 and len(data) == count*width and
            sha256(data).hexdigest() == checksum, 'forecast segment')
    return zip(*[iter(data)]*width, strict=True)


def check_mask(before, initial, row, pos, waits, step):
    # For this particular control all previous reads are successful on one line.
    # Check the two paths that can restore q0, including scope and age.
    raw, bounded, sliding, _, _, flags = before
    serial = pos > 1 and step <= HISTORY_MS
    within = pos*step <= HISTORY_MS
    expected_retry = (7 if within else 2) if waits and serial else 0
    expected_first = int(not waits and serial and within)
    require(flags == expected_retry and initial[-1] == expected_first, 'chain support')
    require(bounded == raw | (flags & 1) and sliding == raw | int(bool(flags & 2)),
            '265R alternatives')
    mask = bounded | expected_first
    require(initial[:2] == (bounded, mask) and row == (mask,)*len(ARMS),
            '266 to 277B projection')
    require(mask in (1, 2, 3, 8, 9, 11, 25), 'unexpected phase set')
    require(bool(mask & 1) or (serial and not within), 'outside diagnostic band')
    return mask


def tally(c, mask):
    c.update(n=1, correct=int(mask == 1), ambiguous=int(mask.bit_count() > 1),
             excluded=int(not mask & 1), false_q1=int(mask == 2), false_q3=int(mask == 8))


def bound(c):
    # A pure set expansion cannot turn a nonempty non-{q0} mask into {q0}.
    need = (4*c['n']+4)//5
    return dict(n=c['n'], correct_max=c['correct'], needed=need,
                additional_singletons_required=max(0, need-c['correct']),
                exclusion_limit=c['n']//20, exclusions_if_q0_always_added=0,
                ambiguous_if_q0_always_added=c['n']-c['correct'])


def audit():
    sources = {}
    for name, pin in PINS.items():
        raw = read(name)
        require(sha256(raw).hexdigest() == pin, name)
        if name.endswith('.json'):
            sources[name] = json.loads(raw)
    readings = tuple(positions(sources['ordinary247c.json']['runs']))
    require(len(readings) == len(set(readings)) == 675, 'positions')
    all_jobs = {r[0] for r in readings}
    all_cycles = {r[:2] for r in readings}
    require((len(all_jobs), len(all_cycles)) == (150, 225), 'jobs and cycles')
    archives = [sources[f'forecasts{x}.json'] for x in ('265r', '266', '277b')]
    score = sources['score277b.json']
    require(archives[-1]['arms'] == ARMS and score['seal'] == PINS['forecasts277b.json'],
            '277B arms or seal')
    keys = {f'{cause}/{step}' for cause, step in product(CAUSES, STEPS)}
    require(all(set(s['normal']) == keys for s in archives) and
            set(score['ordinary']) == keys, 'control coverage')
    groups = defaultdict(lambda: defaultdict(Counter))
    total, frequency, distinct = Counter(), Counter(), Counter()
    retained, per_step = {}, {}
    for step, cause in product(STEPS, CAUSES):
        key = f'{cause}/{step}'
        cols = [decode(s['normal'][key], w) for s, w in zip(archives, (6, 5, 7), strict=True)]
        cell = Counter()
        for item, before, initial, row in zip(readings, *cols, strict=True):
            job, cycle, pos, waits, family = item
            mask = check_mask(before, initial, row, pos, waits, step)
            age = pos*step
            if pos > 1:
                require(per_step.setdefault((item, step), mask) == mask, 'cause sensitivity')
            if not mask & 1:
                frequency[item] += 1
                require(retained.setdefault(item, mask) == mask, 'inconsistent error phase')
            tally(total, mask)
            tally(cell, mask)
            for dimension, value in (
                    ('condition', key), ('step_ms', step), ('age_from_open_ms', age),
                    ('read_in_cycle', pos), ('step_and_read', f'{step}/{pos}'),
                    ('cycle', cycle), ('family', family), ('waits', waits),
                    ('age_and_gap', f'age_{int(age <= HISTORY_MS)}_gap_{int(step <= HISTORY_MS)}')):
                tally(groups[dimension][value], mask)
        expected = {field: cell[field] for field in ('n', 'correct', 'excluded', 'ambiguous')}
        expected['changed'] = 0
        require(score['ordinary'][key] == dict.fromkeys(ARMS, expected), key)
    for mask in retained.values():
        tally(distinct, mask)
    for name, values in groups.items():
        require(sum(values.values(), Counter()) == total, name)
    require(total == dict(n=13500, correct=5220, excluded=4248, ambiguous=4032,
                          false_q1=1800, false_q3=2448), 'all masks')
    require([groups['step_ms'][n]['excluded'] for n in STEPS] == [0, 936, 1656, 1656, 0],
            'spacing')
    require([(c['false_q1'], c['false_q3']) for _, c in sorted(groups['read_in_cycle'].items())]
            == [(0, 0), (1152, 288), (324, 1296), (216, 648), (108, 216)], 'read position')
    jobs = {k[0] for k in frequency}
    cycles = {k[:2] for k in frequency}
    multiplicity = Counter(frequency.values())
    require((len(jobs), len(cycles), len(frequency)) == (120, 180, 414) and
            multiplicity == {8: 180, 12: 234}, 'distinct observations')
    require(distinct['false_q1'] == 198 and distinct['false_q3'] == 216,
            'distinct exclusions')
    band = groups['age_and_gap']['age_0_gap_1']
    require((band['n'], band['ambiguous'], band['excluded']) == (4680, 432, 4248),
            'between clocks')
    for cause, step in product(CAUSES, STEPS):
        c = groups['condition'][f'{cause}/{step}']
        gap = 0 if step == 251 else (315 if cause == 'missing' else 405)
        require(bound(c)['additional_singletons_required'] == gap, '80 percent per condition')
    require(bound(total)['additional_singletons_required'] == 5580, '80 percent bound')
    return dict(pins=PINS, program=sha256(read(Path(__file__).name)).hexdigest(),
                history_cut_ms=HISTORY_MS, logical_spacing_only=True,
                age_and_gap_key='1 if <= history_cut_ms, 0 otherwise',
                delivery=None, corporate=None, totals=total, groups=groups,
                different_jobs=len(all_jobs), different_cycles=len(all_cycles),
                different_readings=len(readings),
                affected_jobs=len(jobs), affected_cycles=len(cycles),
                distinct_false_answers=distinct, projections_per_affected_read=multiplicity,
                expansion_only=bound(total),
                expansion_by_condition={k: bound(v) for k, v in groups['condition'].items()})


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--write']), 'arguments')
    summary = audit()
    data = (json.dumps(summary, sort_keys=True, indent=2)+'\n').encode()
    if sys.argv[1:]:
        with DEST.open('xb') as f:
            f.write(data)
    require(read(DEST.name) == data, 'saved report')
    print(summary['totals'], summary['expansion_only'])
