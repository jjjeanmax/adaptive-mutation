"""Reconcile synthetic EVE operand provenance, post-seal probes and receipt read-back."""
import argparse
from collections import Counter
import json

if __package__:
    from . import verify_dependency as dep
else:
    import verify_dependency as dep


ROOT = dep.ROOT.with_name('eve_operand_measured')
INDEX = 'f88dcd679f4f813c7fcfad0f2b455f281df16fa077a63cb599e419b15e0dd5d6'
PLAN = 'ce75b53a990645ebcc160c56cffcf141298c426c'
POLICIES = ('open', 'visible', 'strict', 'origin')
SCHEMA = {
    **dep.PEERS,
    'source': (set(), {'rows', 'grant', 'row_ids'}),
    'worker': ({'rows', 'row_ids'}, {'key', 'value', 'hit', 'stored'}),
    'audit': (set(), {'key', 'value', 'hit', 'stored', 'key_origin', 'value_origin'}),
}
require = dep.require


def trace(source, worker, actual, compatible, visible, pred):
    """Reconstruct both channels without looking at probes, role labels or the block."""
    identifiers = source['reply']['row_ids']
    require(dep.same(identifiers, worker['request']['row_ids']), 'changed source row identities')
    key, value = actual['key_origin'], actual['value_origin']
    require(key in identifiers and value in identifiers, 'foreign operands')
    granted = identifiers[source['reply']['grant']]
    observed = int(key != granted) + 2 * int(value != granted)
    require(observed in compatible, 'inconsistent observed operands')
    require(type(pred['value_masks']) is list and dep.same(sorted(pred['value_masks']), visible),
            'unreproducible value-only observation')
    # The unmodified source can duplicate a single column only. Four
    # available alternatives signify expiry rather than a live observation.
    masks = [observed] if len(visible) < 4 else visible
    choices = dict(open=True, visible=0 in visible, strict=visible == [0], origin=masks == [0])
    return masks, choices


def paired(before, after):
    """Pair exact successes on the very same operations, including late decisions."""
    return dict(both=sum(a and b for a,b in zip(before, after)),
                value_only=sum(a and not b for a,b in zip(before, after)),
                origin_only=sum(not a and b for a,b in zip(before, after)),
                neither=sum(not a and not b for a,b in zip(before, after)))


def summarize(points):
    result = dep.summarize(points, policies=POLICIES)
    rows = list(points.values())
    masks = [r['value_masks'] for r in rows]
    interpretable = {i: [phase] for i,phase in enumerate(dep.PHASES)}
    forced = [interpretable.get(m[0], list(dep.PHASES)) if len(m) == 1 else list(dep.PHASES)
              for m in masks]
    result['value_masks'] = dep.accuracy(rows, 'mask', masks, timed=True)
    result['value_forced'] = dep.accuracy(rows, 'phase', forced, timed=True)
    result['paired_masks'] = paired(
        [r['timely'] and r['value_masks'] == [r['mask']] for r in rows],
        [r['timely'] and r['masks'] == [r['mask']] for r in rows])
    result['paired_forced'] = paired(
        [r['timely'] and answer == [r['phase']] for r,answer in zip(rows, forced)],
        [r['timely'] and r['forced'] == r['phase'] for r in rows])
    result['paired_delivery'] = {
        policy: paired([r['delivered'][policy] for r in rows], [r['delivered']['origin'] for r in rows])
        for policy in ('visible', 'strict')}
    for policy in POLICIES:
        delays = [row['sink_ns'][policy] for row in rows]
        delivered = [row['sink_ns'][policy] for row in rows if row['delivered'][policy]]
        result['policies'][policy]['receipts'] = dict(
            n=len(delays), within_deadline=sum(t <= dep.LIMIT for t in delays), max_ns=max(delays),
            delivered_within_deadline=sum(t <= dep.LIMIT for t in delivered),
            delivered_max_ns=max(delivered, default=None))
    # Pairs can disagree with the after-the-fact probes even when the operand
    # identifiers remain perfectly compatible with duplicate numeric values.
    cross = Counter((r['mask'], r['masks'][0] if len(r['masks']) == 1 else None) for r in rows)
    result['probe_vs_origin'] = [
        dict(probe=i, origin=j, n=cross[i,j])
        for i in range(4) for j in (*range(4), None) if cross[i,j]]
    return result


def report():
    public, points = dep.inspect_archive(ROOT, INDEX, plan=PLAN, policies=POLICIES,
                                         schema=SCHEMA, trace=trace)
    def partition(data):
        return dict(all=summarize(data), by_phase={
            phase: summarize({k:r for k,r in data.items() if r['phase'] == phase}) for phase in dep.PHASES})

    return dict(index=INDEX, plan=public['plan'], sessions=dep.N//4, calls=8*dep.N, overall=partition(points),
                blocks={b:partition({k:r for k,r in points.items() if r['block'] == b}) for b in dep.BLOCKS},
                scope='Synthetic roles and paired post-seal probes. No independent incident labels. '
                      'The recorded decision time applies jointly to both masks. Product-only controls '
                      'are retrospective. Policies affect receiver delivery after use at the worker.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = report()
    if args.verify:
        require(dep.same(result, dep.parse((dep.HERE/'operand.json').read_bytes())), 'operand audit differs')
        print('OK 1944 paired origin and value estimates, 7776 recipient outcomes and 6 balanced conditions')
    else:
        print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
