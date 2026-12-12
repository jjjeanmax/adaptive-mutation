"""Retrospective audit of the frozen linked-transaction series. Run offline with
python -B -m workflow_phase_link_trial.history_audit from the experiment directory.
The history bound uses one scheduled observation per stage. It is an empirical
best-case lookup on observed labels, not a held-out predictive score.
"""
import gzip
import json
from collections import Counter, defaultdict

from .journal import digest
from .score import must, score, stage_rows
from .study import ARMS, HERE, MS, PLAN, canonical, schedule


# Digest of the sorted manifest of the 24 prediction/reference pairs in result.json.
MANIFEST_SHA256 = '64240d216bdf2f3146825bcf1192eec9b23229bc47d5c8442d01ad7e442624f6'


def observed_history(events, tick):
    """Only enrollment and worker snapshots already available before the tick."""
    enrollments = []
    operations = defaultdict(set)
    for event in events:
        if event['available_ns'] >= tick:
            break
        if event['kind'] == 'enroll':
            enrollments.append(event)
        elif event['kind'] == 'snapshot':
            for operation, child, *_ in event['items']:
                must(child == event['child'] and operation in ('A', 'B'), 'invalid observed operation')
                operations[child].add(operation)
    must(enrollments, 'no public enrollment before checkpoint')
    prefix = []
    for booking in enrollments:
        kinds = operations[booking['child']]
        must(len(kinds) == 1, 'operation history incomplete or inconsistent at checkpoint')
        prefix.append(next(iter(kinds)))
    current = enrollments[-1]
    return current['child'], (len(prefix), current['facility'], ''.join(prefix))


def phase_history_bound():
    groups = defaultdict(Counter)
    for index, case in enumerate(schedule()):
        src = HERE / 'measured'
        public = json.loads(gzip.decompress((src / f'pred-{index:02}.json.gz').read_bytes()))
        reference = json.loads((src / f'ref-{index:02}.json').read_bytes())
        grid = [public['origin_ns'] + step * PLAN['period_ms'] * MS
                for step in range(1, PLAN['ticks'] + 1)]
        # The receiver cannot see the caller's private task receipts. They
        # determine the checkpoint and ground truth only when scoring offline.
        for stage in stage_rows(public, reference, case):
            midpoint = (stage['sent_ns'] + stage['returned_ns'] + 1) // 2
            tick = next((t for t in grid if midpoint <= t < stage['returned_ns']), None)
            must(tick is not None, 'missing registered checkpoint')
            child, signature = observed_history(public['events'], tick)
            must(child == stage['child'] and signature[0] == stage['slot'] + 1,
                 'public history belongs to another stage')
            groups[signature][stage['phase']] += 1
    bounds = {}
    for name, slots in [('middle', (2, 3)), ('all', (1, 2, 3, 4))]:
        selected = [counts for (slot, _, _), counts in groups.items() if slot in slots]
        bounds[name] = dict(stages=sum(c.total() for c in selected),
                            maximum_correct=sum(max(c.values()) for c in selected),
                            groups=len(selected), conflicting_groups=sum(len(c) > 1 for c in selected))
    return dict(bound=bounds, signatures={'/'.join(map(str, k)): dict(v) for k, v in sorted(groups.items())})


def audit():
    published = json.loads((HERE / 'result.json').read_bytes())
    manifest = published['sha256']
    names = {name for i in range(24) for name in (f'pred-{i:02}.json.gz', f'ref-{i:02}.json')}
    src = HERE / 'measured'
    files = {f.name for pattern in ('pred-*', 'ref-*') for f in src.glob(pattern)}
    must(len(schedule()) == PLAN['sessions'] == 24 and set(manifest) == files == names,
         'expected the registered 24 archive pairs')
    must(digest(canonical(manifest)) == MANIFEST_SHA256, 'published archive manifest changed')
    for name in sorted(names):
        must(digest((src / name).read_bytes()) == manifest[name], 'archive digest mismatch: ' + name)

    # Replay every registered control and primary prediction from source events
    # and compare the prior published measurements, including all transition rows.
    replay = score()
    must(json.loads(canonical(replay)) == published, 'replay disagrees with original results or controls')
    outcomes = {}
    for arm in ARMS:
        stages, changes = replay['stage'][arm], replay['changed_boundaries'][arm]
        outcomes[arm] = dict(stages=stages['opportunities'], included=stages['bound'] - stages['excluded'],
                             correct_singletons=stages['correct_singleton'], wrong_singletons=stages['wrong_singleton'],
                             changed=changes['changed_boundaries'], bound_new_child=changes['linked_child_receipt_count'],
                             timely_correct_transitions=changes.get('timely_correct_singleton', 0))
    return dict(archive_pairs=len(names) // 2, manifest_sha256=MANIFEST_SHA256,
                registered_outcomes=outcomes, retrospective_history=phase_history_bound())


if __name__ == '__main__':
    print(json.dumps(audit(), indent=2, sort_keys=True))
