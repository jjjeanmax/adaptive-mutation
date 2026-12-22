"""Verify raw STORE observations and controlled same-use comparisons.

No experiment imports, predictions or overlays. Local times are checked only
within a process. Neither a phase-accuracy nor a delivery-time measurement.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re


HERE = Path(__file__).resolve().parent
ROOT = (HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
        / 'workflow_phase_review/change_trial/eve_store_measured')
INDEX = '67704a1d2bb20fce3c617f1e0b0cfcae2ecb809191f505f912fec3bef03280d5'
UUID = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
COORD = {'session', 'task', 'operation', 'version', 'part', 'seq'}
LIVE = COORD | {'nonce', 'local_ns'}
OUTPUT = {'matches', 'object_id'}
VARIANTS = ((0, 'lookup'), (0, 'storage'), (3, 'lookup'), (5, 'storage'))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), 'duplicate JSON field')
    return obj


def digest(raw):
    return sha256(raw).hexdigest()


def load(root, pin):
    raw = (root / 'index.json').read_bytes()
    require(digest(raw) == pin, 'unrecognized STORE archive')
    index = json.loads(raw, object_pairs_hook=unique)

    def get(name):
        data = (root / name).read_bytes()
        require(digest(data) == index[name], 'changed ' + name)
        return data

    def rows(name):
        return [json.loads(row, object_pairs_hook=unique)
                for row in get(name + '.jsonl').splitlines()]

    public = json.loads(get('public.json'), object_pairs_hook=unique)
    require(public['truth_sha256'] == index['truth.jsonl'] and len(public['jobs']) == 256,
            'changed assignment or incomplete public roster')
    return public, rows


def check_clock(row, seq, previous, fresh):
    require(type(row['seq']) is int and row['seq'] == seq and type(row['local_ns']) is int
            and row['local_ns'] > previous, 'invalid sequence or local clock')
    fresh(row['nonce'])
    return row['local_ns']


def read_pages(rows, enrolled, fresh):
    """Track both parallel tasks separately. Never join two pages on time alone."""
    state, closed, pages = {}, set(), {}
    previous = -1
    counts = Counter()
    steps = (('begin', 0), ('deliver', 1), ('current', 1),
             ('deliver', 2), ('current', 2), ('deliver', 3))
    for seq, row in enumerate(rows, 1):
        previous = check_clock(row, seq, previous, fresh)
        task = row['session'], row['task']
        op = row['op']
        counts[op] += 1
        require(task in enrolled and task not in closed, 'foreign or closed task')
        pos, token = state.get(task, (0, None))
        fields = {'session', 'task', 'op', 'nonce', 'local_ns', 'seq'}
        if op == 'close':
            require(row.keys() == fields and pos == 2 * len(steps), 'premature task closure')
            closed.add(task)
            continue
        version, part = row['version'], row['parts']
        require(pos < 2 * len(steps) and type(version) is int and type(part) is int
                and version == 1 + pos // len(steps) and (op, part) == steps[pos % len(steps)]
                and row['resource'] == 'file', 'unexpected task progression')
        if op == 'begin':
            token = row['operation']
            fresh(token)
        require(token == row['operation'], 'reader changed operation')
        fields.update(('resource', 'operation', 'version', 'parts'))
        if op == 'deliver':
            fields.update(('data', 'sha256'))
            expected = bytes(range((part - 1) * 64, part * 64))
            require(row['data'] == expected.hex() and row['sha256'] == digest(expected),
                    'unexpected page bytes or digest')
            pages[task + (version, token, part)] = bytes.fromhex(row['data'])
        require(row.keys() == fields, 'unexpected reader fields')
        state[task] = pos + 1, token
    require(closed == enrolled and len(pages) == 3072, 'missing reader operations')
    return pages, dict(counts)


def inspect(pages, rows, fresh):
    """Derive use from committed operands, check the two reports independently."""
    seen, hits = set(), {}
    results = defaultdict(list)
    last = {'consumer': -1, 'audit': -1}
    streams = zip(rows('consumer'), rows('audit'), rows('consumer_final'), strict=True)
    for seq, (consumer, audit, final) in enumerate(streams, 1):
        require(consumer.keys() == LIVE | OUTPUT | {'query_digest', 'stored_digest'}
                and audit.keys() == LIVE | {'input_digest', 'found_ids', 'write_id'}
                and final.keys() == COORD | OUTPUT | {'query_key', 'stored_bytes'}, 'wrong result format')
        for name, row in (('consumer', consumer), ('audit', audit)):
            last[name] = check_clock(row, seq, last[name], fresh)
        require(all(type(row[f]) is int and row[f] == final[f]
                    for row in (consumer, audit, final) for f in ('seq', 'part', 'version'))
                and all(consumer[k] == audit[k] == final[k] for k in COORD), 'crossed database records')
        key = tuple(final[k] for k in ('session', 'task', 'version', 'operation', 'part'))
        require(key in pages and key not in seen, 'unbound or repeated database page')
        seen.add(key)
        session, task, version, _, part = key
        page = pages[key]
        history = results[session, task, version]
        require(part == len(history) + 1, 'database pages out of order')
        lookup = final['query_key'] is not None
        found, oid = final['matches'], final['object_id']
        if lookup:
            require(type(found) is list and len(found) == 1 and oid is None
                    and final['stored_bytes'] is None, 'inconsistent lookup')
            if part not in hits:
                fresh(found[0])
                hits[part] = found[0]
            use, operand = 'lookup', final['query_key']
            reader_ok = operand == page[:4].hex() and hits[part] == found[0]
        else:
            require(found is None, 'inconsistent storage')
            fresh(oid)
            use, operand = 'storage', final['stored_bytes']
            reader_ok = operand == page[12:16].hex()
        require(type(operand) is str and re.fullmatch('[a-f0-9]{8}', operand), 'invalid database operand')
        fp = digest(bytes.fromhex(operand))
        actual = (fp if lookup else None, fp if not lookup else None, found, oid)
        first = tuple(consumer[k] for k in ('query_digest', 'stored_digest', 'matches', 'object_id'))
        second = audit['input_digest'], audit['found_ids'], audit['write_id']
        as_consumer = (second[0] if second[1] else None, second[0] if second[2] else None,
                       second[1], second[2])
        errors = (not reader_ok, first != actual, second != (fp, found, oid), first != as_consumer)
        # Fresh object IDs are checked above but never used as role-bearing features.
        signature = (page, use, operand, tuple(found) if found else None)
        history.append((signature, errors))
    require(seen == pages.keys() and len(results) == 1024 and len(hits) == 3,
            'incomplete coverage of database outcomes')
    return results


def counts(observed, jobs, labels):
    design = Counter()
    groups = {part: defaultdict(Counter) for part in (1, 2, 3)}
    checks = defaultdict(Counter)
    for job, truth in zip(jobs, labels, strict=True):
        roles = truth['bits']
        require(truth == dict(job, bits=roles) and len(roles) == 4 and
                all(type(q) is int and q in (0, 3, 5) for q in roles), 'wrong assignment')
        pattern = []
        for i, role in enumerate(roles):
            history = observed[job['session'], job['tasks'][i % 2], 1 + i // 2]
            require(len(history) == 3 and len({sig[1] for sig, _ in history}) == 1,
                    'missing pages or mixed database use')
            pattern.append((role, history[0][0][1]))
            prefix = []
            for part, (signature, errors) in enumerate(history, 1):
                prefix.append(signature)
                groups[part][tuple(prefix)][role] += 1
                stats = checks[part]
                stats['pages'] += 1
                stats['any_mismatch'] += int(any(errors))
                for k, mismatch in zip(('reader_vs_final', 'consumer_vs_final',
                                        'audit_vs_final', 'consumer_vs_audit'), errors):
                    stats[k] += int(mismatch)
        design[tuple(pattern)] += 1
    require(design == Counter(product(VARIANTS, repeat=4)), 'incomplete factorial design')
    cuts = {}
    for part in (1, 2):
        cut = {}
        for role, use in ((3, 'lookup'), (5, 'storage')):
            cells = [c for prefix, c in groups[part].items() if prefix[-1][1] == use]
            matched = sum(min(c[0], c[role]) for c in cells)
            cut[use] = dict(ordinary=sum(c[0] for c in cells), exercise=sum(c[role] for c in cells),
                            exercise_role='q' + str(role), distinct_prefixes=len(cells),
                            disjoint_pairs=matched, same_counts_by_prefix=all(c[0] == c[role] for c in cells))
        cuts[str(part)] = cut
    return dict(by_page={str(p): dict(checks[p]) for p in (1, 2, 3)}, by_cut=cuts,
                mismatched_pages=sum(c['any_mismatch'] for c in checks.values()))


def report(root=ROOT, pin=INDEX):
    public, rows = load(root, pin)
    seen, enrolled = set(), set()

    def fresh(value):
        require(type(value) is str and UUID.fullmatch(value) and value not in seen,
                'invalid or repeated identifier')
        seen.add(value)

    for job in public['jobs']:
        require(set(job) == {'session', 'tasks', 'resource'} and job['resource'] == 'file'
                and type(job['tasks']) is list and len(job['tasks']) == 2, 'wrong public job')
        fresh(job['session'])
        for task in job['tasks']:
            fresh(task)
            enrolled.add((job['session'], task))
    pages, reader = read_pages(rows('reader'), enrolled, fresh)
    observed = inspect(pages, rows, fresh)
    return dict(index_sha256=pin, plan=public['plan'], sessions=len(public['jobs']),
                operations=len(observed), pages=len(pages), reader=reader,
                scope='Two processes on a shared store. No independent incident labels or timing claims.',
                **counts(observed, public['jobs'], rows('truth')))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = report()
    if args.verify:
        require(result['mismatched_pages'] == 0, 'source disagreements')
        require(json.loads((HERE / 'store_observations.json').read_bytes()) == result,
                'stored aggregate differs')
        print('OK', result['operations'], 'operations,', result['pages'], 'pages')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
