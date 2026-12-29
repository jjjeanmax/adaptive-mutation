"""Only after commitment of predictions. Compare with separately observed registry changes."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture326b import (load, attempts, pins, digest, hashed, check, path_for, HERE,
                         MOLE, RULES, SEAL, GET, TAG)


def classify(view, log):
    a = view.at
    if not view.data:
        return 'unbound_view'
    old = set(view.data['approvers'])
    if view.data['approved']:
        return 'already_approved'
    if a.actor in old:
        return 'already_participated'
    selected = None
    for e in log:
        b = e.at
        if e.op != TAG or b.clock < a.clock:
            continue
        if b.clock == a.clock or b.stamp <= a.stamp:
            return 'ambiguous_order'
        if e.code != 0:
            continue
        if not e.data or e.revision != view.revision:
            return 'unresolved_intervention'
        if not e.data['approved']:
            return 'intervening_review'
        if b.actor == e.revision[-1] or b.actor in old or set(e.data['approvers']) != old | {b.actor}:
            return 'inconsistent_change'
        if b.actor == a.actor:
            if b.session != a.session or e.batch <= view.batch:
                return 'same_actor_other_or_unordered_session'
        elif a.session == b.session:
            return 'ambiguous_session'
        selected = e
        break
    if selected is None:
        return 'no_observed_approval'
    b = selected.at
    if not (selected.following and selected.stamp and b.clock < selected.following
            and b.stamp < selected.stamp):
        return 'no_later_witness_in_approver_session'
    for e in log:
        c = e.at
        if c.clock <= b.clock:
            continue
        if e.op == TAG and e.code == 0:
            return 'another_approval_before_confirmation'
        if (e.op != GET or c.actor in (a.actor, b.actor) or c.session in (a.session, b.session)
                or c.clock <= selected.following or c.stamp <= selected.stamp or not e.data):
            continue
        if (e.revision != view.revision or not e.data['approved']
                or set(e.data['approvers']) != old | {b.actor}):
            return 'inconsistent_witness'
        return int(a.actor == b.actor)
    return 'unconfirmed'


def ratio(n, d):
    return n / d if d else None


def matrix(rows, col):
    values = Counter((truth, bits[col]) for _, _, _, truth, bits in rows)
    tn, fp, fn, tp = (values[k] for k in ((0,0), (0,1), (1,0), (1,1)))
    return dict(tn=tn, fp=fp, fn=fn, tp=tp, precision=ratio(tp, tp + fp),
                recall=ratio(tp, tp + fn), correct=tn + tp)


def matching(rows, same_actor):
    pools = defaultdict(lambda: [[], []])
    for stamp, actor, card, truth, bits in rows:
        pools[(card, actor if same_actor else None)][truth].append((stamp, bits))
    pairs = [(p[1], q[1]) for neg, pos in pools.values()
             for p, q in zip(sorted(neg, key=lambda x:x[0]), sorted(pos, key=lambda x:x[0]))]
    return dict(n=len(pairs), both_right={name: sum(not x[c] and y[c] for x, y in pairs)
                                         for c, name in enumerate(RULES)},
                same_own=sum(x[1] == y[1] for x, y in pairs),
                different_prior=sum(x[2] != y[2] for x, y in pairs),
                same_both=sum(x[1:3] == y[1:3] for x, y in pairs))


def main(root):
    seal = json.loads(SEAL.read_bytes())
    p = path_for(root)
    check(seal['pins'] == pins() and digest(p) == seal['predictions']
          and seal['manifest'] == digest(MOLE / 'upstream_manifest.json')
          and seal['rules'] == list(RULES))
    frozen = {uid: (bits, versions) for uid, bits, versions in
              map(json.loads, p.read_bytes().splitlines())}
    check(len(frozen) == seal['counts']['forecasts'])
    calls = load(root, score=True)
    by_key = defaultdict(list)
    for e in calls:
        by_key[e.at.day, e.at.object_id].append(e)
    stats, counts, validation = Counter(), Counter(), defaultdict(Counter)
    resolved, changed, tags = [], set(), set()
    for uid, e in attempts(calls, stats):
        bits, revisions = frozen.pop(uid)
        check(bits[1] == bits[-1] and bits[3] == int(any(bits[1:3])))
        truth = classify(e, by_key[e.at.day, e.at.object_id])
        counts[str(truth)] += 1
        for label, rev in zip(('prior','drop_even','drop_odd'), revisions):
            valid = ('absent' if not rev else 'unbound' if not e.data else
                     'match' if rev == hashed(e.revision) else 'different')
            validation[label][valid] += 1
            if type(truth) is int:
                validation[label + '_scored'][valid] += 1
        validation['prior_outcomes' if bits[2] else 'no_prior_outcomes'][str(truth)] += 1
        if type(truth) is int:
            changed.add(e.revision)
            if truth:
                tags.add(e.revision)
            resolved.append(((e.at.clock, e.at.stamp, uid), e.at.actor,
                             hashed((e.args,e.data)), truth, bits))
    check(not frozen and dict(stats) == seal['counts'] and sum(counts.values()) == stats['forecasts'])
    result = dict(attempts=stats, outcomes=counts, linkage=validation,
                  n=len(resolved), distinct_versions=len(changed), distinct_positive_versions=len(tags),
                  matrices={label: matrix(resolved, c) for c, label in enumerate(RULES)},
                  same_card=matching(resolved, False), same_actor_card=matching(resolved, True))
    out = HERE / 'scores326b.json'
    if out.exists():
        check(json.loads(out.read_bytes()) == result)
    else:
        with out.open('x', encoding='utf8', newline='\n') as stream:
            print(json.dumps(result, indent=2, sort_keys=True), file=stream)
    print(dict(stats), dict(counts), result['same_card'])


if __name__ == '__main__':
    main(Path(sys.argv[1]))
