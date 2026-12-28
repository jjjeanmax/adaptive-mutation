"""Retrospective build-substitution checks on the six pinned Taskcluster extracts.

The worker's clock is local. A later test summary is an outcome only. Neither
the delivery time of the scheduler's allocation nor a live mandate is inferred.
"""
from collections import Counter, defaultdict
from itertools import combinations
import json
from pathlib import Path
import sys

from pair251a import PINS, early, read, require


def sources():
    # early checks 40 distinct tasks, each observed in attempt 0, seven distinct
    # builds, and relative order at the first worker-side catalog observation.
    groups, clocks = early()
    initial, transfer = read('moz196'), read('transfer196')
    plans, allocations = read('dispatch196'), read('allocation196')
    first, second = read('outcome196')['rows'], read('outcome196d')['rows']
    require(not first.keys() & second.keys())
    outcomes = first | second
    require(set(outcomes) == set().union(*groups.values()))
    require(groups.keys() == allocations.keys() == transfer.keys())
    require(len(initial) == 3 and len(transfer) == 7)
    require(set(plans) == set(first))
    require(Counter(o['family'] for o in outcomes.values()) ==
            Counter({'web-platform': 34, 'reftest': 4, None: 2}))

    version, scopes, tests, inputs = {}, {}, {}, {}
    for group, tasks in groups.items():
        part = transfer[group]
        data = initial[group] if group in initial else part['data']
        work = part.get('lists', plans)
        bindings = allocations[group]
        require(set(tasks) == set(part['extra']))
        require(set(bindings) == {i for i in tasks if outcomes[i]['family'] == 'web-platform'})
        for r in data['rows']:
            i = r['task']
            require(i not in version and i in tasks and r['run'] == 0)
            require((i in first) == (group in initial))
            version[i] = data['build']
            plan = work[i]
            extract = part['extra'][i]['extract']
            common = r['common']
            require(r['fetch_end'] < r['manifest'] < plan['at'] <= common['at'] < common['done'])
            require(r['manifest'] < extract['at'] <= common['at'])
            require(all(z['done'] < common['at'] for z in r['prior']))
            inputs[i] = r, plan, extract
            if i not in bindings:
                continue
            record = bindings[i]
            require(record['links'] == 1 and record['scheduler'] == record['dispatch'])
            require(len(set(record['scheduler'])) == len(record['scheduler']))
            require(common['done'] < outcomes[i]['test_start'] <= outcomes[i]['test_end'])
            # The first equality tag is the actual test. Ancestors are used
            # for scope membership only, never as an exact test identifier.
            paths = tuple(record['observed'])
            require(paths and len(paths) == len(set(paths)))
            tests[i] = paths
            if record['scheduler']:
                scopes[i] = frozenset(record['scheduler'])
                require(not scopes[i].isdisjoint(paths))
    require((len(version), len(set(version.values())), len(tests), len(scopes)) == (40, 7, 34, 30))
    return version, scopes, tests, inputs, clocks


def ambiguity(version, scopes, tests):
    """Keep unknown competing assignments possible. Count only testable anchors."""
    result = {}
    for name, pool in [('complete', scopes), ('web', tests), ('all', version)]:
        same, any_build = 0, 0
        by_build = Counter()
        for i in scopes:
            viable = {j for j in pool if j not in scopes or not scopes[j].isdisjoint(tests[i])}
            local = {j for j in viable if version[j] == version[i]}
            require(i in local)
            any_build += int(viable == {i})
            same += int(local == {i})
            by_build[version[i]] += int(local == {i})
        result[name] = dict(pool=len(pool), testable=len(scopes), without_build=any_build,
                            with_build=same, same_build_unique_pairs=sum(
                                n*(n-1)//2 for n in by_build.values()))
    return result


def substitutions(version, scopes, tests):
    """Test both directions separately. The denominator is not independent trials."""
    out = {}
    for label, same in [('other_build', False), ('same_build', True)]:
        pairs = [(i, j) for i, j in combinations(scopes, 2) if (version[i] == version[j]) == same]
        cross = [(i, j) for pair in pairs for i, j in (pair, pair[::-1])
                 if not scopes[j].isdisjoint(tests[i])]
        reciprocal = [(i, j) for i, j in pairs if (i, j) in cross and (j, i) in cross]
        identical = [(i, j) for i, j in pairs if scopes[i] == scopes[j]]
        out[label] = dict(pairs=len(pairs), directions=2*len(pairs), compatible=len(cross),
                          anchors_with_alternative=len({i for i, _ in cross}),
                          both_directions=len(reciprocal),
                          reciprocal_same_test=sum(tests[i][0] == tests[j][0] for i,j in reciprocal),
                          same_scope=len(identical),
                          same_scope_and_test=sum(tests[i][0] == tests[j][0] for i,j in identical))
    return out


def shared_keys(version, values):
    """Number of distinct non-ID signatures present in more than one build."""
    groups = defaultdict(list)
    for i, sig in values.items():
        groups[sig].append(version[i])
    repeated = [v for v in groups.values() if len(set(v)) > 1]
    return dict(tasks=len(values), signatures=len(groups), shared_signatures=len(repeated),
                tasks_sharing=sum(map(len, repeated)),
                max_builds=max((len(set(v)) for v in groups.values()), default=0),
                cross_build_pairs=sum(a != b for v in repeated for a,b in combinations(v, 2)))


def timing(version, scopes, tests, inputs):
    """Pre-request availability on worker time only. Never use a later size."""
    out = {}
    for stage in ('catalog', 'common'):
        flags, keys = {}, {}
        for i, (row, plan, extract) in inputs.items():
            at = row['manifest'] if stage == 'catalog' else row['common']['at']
            # Eliminate unavailable fields, including records in the same ms.
            # The request endpoint is held fixed within the stage. Omit build
            # and task identifiers on purpose to measure transport ambiguity.
            planned = plan['at'] < at
            unpack = extract['at'] < at
            flags[i] = planned, unpack
            keys[i] = (tuple(sorted(map(tuple, row['tools']))),
                       tuple((z['name'], z['size']) for z in row['prior'] if z['done'] < at),
                       tuple(plan['packages']) if planned else None,
                       (extract['scope'], extract['whole']) if unpack else None)
        info = {}
        for name, pool in [('all', version), ('complete', scopes)]:
            cohort = {i:keys[i] for i in pool}
            both = {i:keys[i] for i in pool if all(flags[i])}
            info[name] = dict(plan_strictly_prior=sum(flags[i][0] for i in pool),
                              extraction_strictly_prior=sum(flags[i][1] for i in pool),
                              available_projection=shared_keys(version, cohort),
                              both_strictly_prior=shared_keys(version, both))
        # The input projection is strictly earlier. The two compatibility
        # tests below are retrospective checks against a separate outcome.
        eligible = [(i,j) for i,j in combinations(scopes, 2)
                    if version[i] != version[j] and keys[i] == keys[j]]
        info['complete']['same_projection_different_build'] = dict(
            pairs=len(eligible),
            matching_assignment=sum(scopes[i] == scopes[j] for i,j in eligible),
            compatible_directions=sum(not scopes[j].isdisjoint(tests[i])
                                      for pair in eligible for i,j in (pair, pair[::-1])),
            same_first_test=sum(tests[i][0] == tests[j][0] for i,j in eligible))
        out[stage] = info
    return out


def audit():
    version, scopes, tests, inputs, clocks = sources()
    unique = ambiguity(version, scopes, tests)
    crossed = substitutions(version, scopes, tests)
    require([unique[k]['with_build'] for k in ('complete','web','all')] == [27, 10, 6])
    require(crossed['other_build']['directions'] + crossed['same_build']['directions'] == 30*29)
    require(crossed['same_build']['pairs'] == 72)
    return dict(source_sha256=PINS, builds=len(set(version.values())), worker_catalog_ms=clocks,
                unique_assignments=unique, complete_substitutions=crossed,
                retrospective_scope_only=shared_keys(version, scopes),
                strict_worker_prefix=timing(version, scopes, tests, inputs),
                limits=dict(assignment_received_before_request=None, active_revision_confirmed=None,
                            observer_delivery=None, incident_phase_labels=0,
                            first_test_used_as_input=False, repeated_attempts_checked=False,
                            operational_error_rate=None, prospective_validation=False))


if __name__ == '__main__':
    result = audit()
    data = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
    dest = Path(__file__).with_suffix('.json')
    if sys.argv[1:] == ['--record']:
        with dest.open('xb') as f:
            f.write(data)
    else:
        require(not sys.argv[1:])
        require(json.loads(dest.read_bytes()) == result)
    print(data.decode(), end='')
