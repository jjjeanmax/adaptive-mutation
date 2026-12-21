"""Paired task and revision collisions. No EVE deployment or internet required."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'experiments/article2-attack-state-lab-v02'))
from workflow_phase_review.change_trial import eve_serial_score as audit
from workflow_phase_review.evaluate import require


def recount():
    calls, journal, ticks = audit.load()
    # Check both physical transcripts, time order, versions and replayed row contents.
    audit.score(calls, journal, ticks)
    reads = defaultdict(list)
    for event in journal:
        if event['op'] == 'read':
            key = event['session'], event['task'], event['version']
            reads[key].append((event['operation'], event['resource'], event['parts'], event['sha256']))

    pairs = defaultdict(dict)
    for tick in ticks:
        if tick['step'] != 0:
            continue
        msg = tick['decisions']['serial']
        row = msg['row']
        key = row['binding'][1], row['task_id'], tick['version']
        parts = reads.pop(key)
        require([p[2] for p in parts] == [1, 2, 3] and len({p[0] for p in parts}) == 1, 'read sequence')
        token = parts[0][0]
        if len(row['phases']) == 1:
            ref = row['operation_binding']
            require((ref['operation_id'], ref['operation_version']) == (token, key[2]), 'wrong instance')
        # Outcome fingerprints are retrospective, never inputs at prediction time.
        pairs[tick['index']][tick['lane'], tick['version']] = (msg, token, [p[1:] for p in parts])
    require(not reads and len(pairs) == 180, 'missing or duplicated operation')

    counts = Counter()

    def compare(first, later, *, parallel):
        (d, token, a), (e, other, b) = first, later
        r, s = d['row'], e['row']
        require(r['binding'] == s['binding'] and token != other and
                (r['task_id'] != s['task_id']) == parallel, 'task or operation mismatch')
        require(d['issued_ns'] <= d['received_ns'] < s['tick_ns'] <
                e['received_ns'] < r['valid_until_ns'], 'no overlap at receipt')
        require(len(r['phases']) == 1, 'expected a first singleton')
        if parallel:
            require(len(s['phases']) == 1 and r['phases'] != s['phases'], 'parallel labels')
            counts['parallel'] += 1
            if a == b:
                counts['parallel_equal'] += 1
                counts['parallel_equal_q0'] += ['q0'] in (r['phases'], s['phases'])
        else:
            counts['serial'] += 1
            if a == b:
                counts['serial_equal'] += 1
                if len(s['phases']) != 1:
                    counts['serial_equal_unresolved'] += 1
                elif r['phases'] == s['phases']:
                    counts['serial_equal_same_code'] += 1
                else:
                    counts['serial_equal_changed'] += 1

    for group in pairs.values():
        compare(group[0, 1], group[1, 1], parallel=True)
        for lane in (0, 1):
            compare(group[lane, 1], group[lane, 2], parallel=False)
    return dict(counts)


if __name__ == '__main__':
    observed = recount()
    require(observed == dict(parallel=180, parallel_equal=120, parallel_equal_q0=48,
                             serial=360, serial_equal=240, serial_equal_changed=70,
                             serial_equal_unresolved=160, serial_equal_same_code=10), 'changed result')
    for key in sorted(observed):
        print(f'{key} = {observed[key]}')
