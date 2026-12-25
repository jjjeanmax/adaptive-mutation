"""Posthoc stress tests on the sealed 139 tape, never a deployment rule.

An imposed match at every incident call simulates a common context error.
The other test removes the task key and looks for *any* old exact template.
Neither test can identify the intent of a particular caller. Template matches
are observations about prefix collisions, not attack labels.
"""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path

import score139 as s
from score135 import UNIT
from score139 import check


def library(sequences):
    """Trie of completed calls. The final edge has no result at lookup."""
    root = {}
    n = 0
    for entries in sequences:
        node = root
        seen = set()
        for method, obj, status in entries:
            check(method in ('GET', 'POST') and type(obj) is int and
                  0 <= obj <= len(seen) and type(status) is int and 100 <= status <= 599)
            seen.add(obj)
            node = node.setdefault((method, obj), {}).setdefault(status, {})
        check(seen)
        n += 1
    check(n)
    return root, n


def prefixes(rows, trie):
    """Check chronological *eligibility* offline before interpreting overlaps.

    Each row carries the archived receive tick (ns), incoming and outgoing
    server binding, and the recorded client return tick (ns). A same-tick
    rotation, concurrent use of one lineage, or unconfirmed prior return
    censors that prefix and its continuations. Independent lineages may share
    a tick. The current status and return can only affect the next comparison.
    """
    live = {}
    retired = set()
    for tick, items in groupby(rows, lambda row: row[0]):
        block = list(items)
        starts = Counter(before for _, (_, before, _, _), _, _ in block)
        ends = Counter(after for _, _, (after, _), _ in block)
        conflict = {key for key, n in starts.items() if n > 1}
        conflict.update(key for key, n in ends.items() if n > 1)
        conflict.update(after for _, (_, before, _, _), (after, _), _ in block
                        if after != before and after in starts)
        next_states = {}
        closed = set()
        for _, (_, before, obj, method), (after, status), end in block:
            check(before not in retired and after not in retired)
            if before != after:
                check(after not in live)
                closed.add(before)
            previous = live.get(before, (trie, {}, -1, 0))
            if before in conflict or after in conflict:
                reason = 'concurrent'
            elif previous is None:
                reason = 'incomplete'
            elif previous[2] >= tick:
                reason = 'prior_return_not_earlier'
            else:
                reason = 'usable'
            if reason != 'usable':
                yield reason, False, 0
                next_states[after] = None
                continue
            node, objects, _, length = previous
            ident = objects.setdefault(obj, len(objects))
            outcomes = node.get((method, ident), {})
            yield reason, bool(outcomes), length + 1
            if type(status) is int and 100 <= status <= 599 and end is not None:
                next_states[after] = outcomes.get(status, {}), objects, end, length + 1
            else:
                next_states[after] = None
        retired.update(closed)
        for key in closed:
            live.pop(key, None)
        live.update((key, state) for key, state in next_states.items() if key not in retired)


def record(cell, q, base, match):
    """Count all calls, including missed matches. A larger set is not a hit."""
    truth = 1 << q
    union = base | 1 if match else base
    forced = 1 if match else base
    cell['n'] += 1
    cell['matched'] += int(match)
    for label, mask in (('original', base), ('union', union), ('forced', forced)):
        cell[label+'_right'] += int(mask == truth)
        cell[label+'_excluded'] += int(not mask & truth)
        cell[label+'_ambiguous'] += int(mask.bit_count() > 1)
        cell[label+'_lost'] += int(base == truth and mask != truth)


def measure(root, old_sequences):
    trie, n = library(old_sequences)
    s.p.provenance(root)
    tape = s.tape()
    imposed = defaultdict(Counter)
    external = defaultdict(Counter)
    lengths = defaultdict(Counter)
    eligibility = defaultdict(Counter)
    for i, run in enumerate(s.m.source(root)):
        rows = s.m.incoming(run)
        out = s.decode(tape[f'r08b/clean/{i}'], 0, len(rows))
        refs = s.reference(run)
        # Return times are used on the label side to reject unresolved order.
        # Rounding to the observation tick deliberately keeps ambiguous ties.
        timeline = []
        for row, ref in zip(rows, refs, strict=True):
            check(abs(row[0]*UNIT - ref[0])*2 <= UNIT)
            timeline.append((*row, (ref[-1]+UNIT//2)//UNIT))
        for ref, (_, mask), result in zip(refs, out, prefixes(timeline, trie), strict=True):
            q = ref[3]
            reason, found, depth = result
            names = ['all', f'q{q}']
            if q:
                names.append('active')
                if not ref[5]:
                    names.extend(('inner', f'inner/q{q}'))
            for name in names:
                eligibility[name][reason] += 1
                record(external[name], q, mask, found)
                if q and name != 'all':
                    record(imposed[name], q, mask, True)
            if depth:
                band = str(depth) if depth < 3 else '3+'
                record(lengths[('active/' if q else 'q0/')+band], q, mask, found)
    check(external['all']['n'] == 6088 and external['all']['original_right'] == 5928)
    check(imposed['active']['n'] == 1751 and imposed['active']['original_right'] == 1612)
    return dict(code=s.digest(Path(__file__)), tape=s.PIN, templates=n,
                imposed=dict(imposed), any_prior=dict(external), by_depth=dict(lengths),
                eligibility=dict(eligibility))
