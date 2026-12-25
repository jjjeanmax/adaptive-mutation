"""Passive diagnostic at intake. No attack, controller, clock or response features."""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
import sys
from typing import NamedTuple

import capture161 as model
from capture161t import SEAL
import reference_order146 as chronology
from prepare135 import HERE, LAB, read, digest, save, partition, check
from score138 import reference, matching
from phase_request_history import decide
from phase_request_series import advance
from phase_request_series_boundary import FRESH


def identity(call):
    return call.query.method, call.service, call.query.resource


class Stamp(NamedTuple):
    query: tuple
    service: int
    original: int


class Endpoints(NamedTuple):
    first: tuple = ()
    last: tuple = ()
    mask: int = 0

    def append(self, item):
        obj = identity(item)
        return Endpoints(self.first or obj, obj, item.original)


EMPTY = frozenset((Endpoints(),))


def switch(previous, current):
    return (previous != current and previous > 1 and current > 1 and
            previous.bit_count() == current.bit_count() == 1)


class Facts(NamedTuple):
    base: int
    union: int
    possible: bool
    certain: bool
    changed: bool
    solo: bool
    same_key: bool
    previous_equal: bool

    def answers(self, choice):
        return dict(base=self.base, simultaneous=self.union,
                    widen=self.base | choice if self.possible else self.base,
                    replace=choice if self.certain else self.base,
                    no_anchor=self.base | choice if self.changed else self.base)


def inspect(receiver, histories, calls, masks):
    """Only after a complete intake group, strictly before receiving any link."""
    grouped = defaultdict(list)
    for x in calls:
        grouped[x.query.before].append(x)
    out = []
    for call, mask in zip(calls, masks, strict=True):
        key = call.query.before
        obj = identity(call)
        simultaneous = grouped[key]
        combined = mask
        if len(simultaneous) == 2:
            other = next(x for x in simultaneous if x.query.request != call.query.request)
            repeated = ((call.service, call.query.resource) in receiver.objects.get(key, ()) or
                        identity(other)[1:] == obj[1:])
            # Counterfactual order with the other intake first on this same key.
            # No assertion that this is the true order, or that its key was retained.
            for path in receiver.paths.get(key, FRESH):
                combined |= receiver.fitted.infer(path.append(other).append(call), repeated)
        previous = histories.get(key, EMPTY)
        candidates = [switch(h.mask, mask) and h.first == obj != h.last for h in previous]
        out.append(Facts(mask, combined, any(candidates), all(candidates),
                         any(switch(h.mask, mask) for h in previous),
                         len(calls) == 1, len(simultaneous) == 2,
                         all(h.mask == mask for h in previous)))
    return out


def commit(histories, calls, masks, links):
    """Use only accepted links from a closed group. Never feed overrides back."""
    stamped = {x.query.request: Stamp(x.query, x.service, y)
               for x, y in zip(calls, masks, strict=True)}
    groups, targets = defaultdict(list), set()
    for link in links:
        item = stamped[link.request]
        key = item.query.before
        groups[key].append((item, link))
        if link.after != key:
            targets.add(link.after)
    for key in groups.keys() - targets:
        paths = histories.pop(key, EMPTY)
        while key in groups:
            step = advance(paths, tuple(groups[key]))
            check(step is not None)
            after, paths = step
            if after == key:
                break
            key = after
        histories[key] = paths


def replay(fitted, raw, reverse=False):
    receiver = model.Receiver(*fitted)
    histories, results = {}, []
    for tick, items in groupby(model.encoded(raw), lambda row: row[0]):
        g = tuple(items)
        if reverse:
            g = g[::-1]
        calls = tuple(x[1] for x in g)
        masks = receiver.begin(tick, calls, complete=True)
        check(receiver.valid)
        answers = inspect(receiver, histories, calls, masks)
        results.extend(answers[::-1] if reverse else answers)
        links = tuple(x[2] for x in g)
        check(receiver.finish(links) and receiver.valid)
        commit(histories, calls, masks, links)
    return results


def calibration(fitted, folder):
    report, choices = {}, []
    for part in ('train', 'validation'):
        labels, families = Counter(), set()
        lost = used = 0
        for record in partition(folder, part):
            rows, truth, n = model.w.p.assigned(record)
            used += len(rows)
            lost += n
            for facts, q in zip(replay(fitted, rows), truth, strict=True):
                check(not facts.same_key and facts.possible == facts.certain)
                if facts.certain:
                    labels[q] += 1
                    families.add(record['family'])
        counts = tuple(labels[q] for q in range(6))
        choice = decide(counts, fitted[1].cutoff).phases
        check(len(families) >= 2 and choice.bit_count() == 1)
        report[part] = dict(used=used, unbound=lost, labels=counts,
                            families=len(families), choice=choice)
        choices.append(choice)
    check(choices[0] == choices[1])
    return choices[0], report


def add(section, value, base, q):
    target = 1 << q
    for key in ('all', f'q{q}'):
        row = section[key]
        row['total'] += 1
        row['right'] += int(value == target)
        row['excluded'] += int(not value & target)
        row['unknown'] += int(value != target and bool(value & target))
        row['changed'] += int(value != base)
        row['rescued'] += int(not base & target and bool(value & target))
        row['introduced'] += int(bool(base & target) and not value & target)


def cause(out, facts, primary, ordered, edge, tag):
    a = not (facts.base & (1 << primary))
    b = not (facts.base & (1 << ordered))
    kind = ('both' if b else 'primary_only') if a else ('order_only' if b else 'neither')
    for key in ('all', kind):
        row = out[key]
        row['n'] += 1
        row['edge'] += int(edge)
        row['before'] += int(tag == 'before')
        row['after'] += int(tag == 'after')
        row['solo'] += int(facts.solo)
        row['same_key'] += int(facts.same_key)
        row['previous_equal'] += int(facts.previous_equal)
        row['return'] += int(facts.certain)
        row['possible_return'] += int(facts.possible)
        row['exact_order'] += int(facts.base == 1 << ordered)
        row['exact_primary'] += int(facts.base == 1 << primary)
        if a or b:
            row[f'primary_q{primary}'] += 1
            row[f'order_q{ordered}'] += 1


def score(folder, root):
    check(digest(HERE/'sealed161.json') == SEAL)
    seal, scored = read('sealed161'), read('score161')
    check(scored['seal'] == SEAL and tuple(seal['names']) == model.NAMES and
          seal['model'] == digest(HERE/'model161.json'))
    chronology.provenance(root)
    fitted = model.fitted()
    choice, fit = calibration(fitted, folder)
    results = defaultdict(lambda: defaultdict(Counter))
    causes, pairs, missing = defaultdict(Counter), defaultdict(Counter), Counter()
    stable_pairs = defaultdict(Counter)
    for part in ('test', 'r06', 'r08b'):
        runs = model.b.m.source(root) if part == 'r08b' else partition(folder, part)
        for i, record in enumerate(runs):
            if part == 'r08b':
                rows, lost = model.b.m.incoming(record), 0
            else:
                rows, labels, lost = model.w.p.assigned(record)
            missing[part] += lost
            inferred = replay(fitted, rows)
            original = tuple(x.base for x in inferred)
            outputs = [x.answers(choice) for x in inferred]
            n, *entry = seal['entries'].pop(f'{part}/{i}')
            check(n == lost and model.prior.first.recover(entry, len(model.NAMES))[0] == original)
            if part == 'r08b':
                check(inferred == replay(fitted, rows, reverse=True))
                refs = reference(record)
                order = chronology.ordering(record)
                labels = [r[3] for r in refs]
                check(len(labels) == len(order))
                ordered_labels = [r[4] if tag == 'before' else r[3]
                                  for r, tag in zip(refs, order, strict=True)]
                for q, left, right in matching(refs, False):
                    check(labels[left] == 0 and labels[right] == q)
                    same = ordered_labels[left] == 0 and ordered_labels[right] == q
                    for name, mask in outputs[left].items():
                        ok = int(mask == 1 and outputs[right][name] == 1 << q)
                        for k in ('all', f'q{q}'):
                            pairs[name+'/'+k]['n'] += 1
                            pairs[name+'/'+k]['right'] += ok
                            if same:
                                stable_pairs[name+'/'+k]['n'] += 1
                                stable_pairs[name+'/'+k]['right'] += ok
            for j, (facts, answers, q) in enumerate(zip(inferred, outputs, labels, strict=True)):
                views = {part: q}
                if part == 'r08b':
                    edge = refs[j][5]
                    ordered = ordered_labels[j]
                    cause(causes, facts, q, ordered, edge, order[j])
                    views['order'] = ordered
                    if edge:
                        views.update(ties=q, ties_order=ordered)
                    else:
                        check(ordered == q)
                        views['outside'] = q
                for view, label in views.items():
                    for name, value in answers.items():
                        add(results[view+'/'+name], value, facts.base, label)
    check(not seal['entries'] and missing == scored['unknown'])
    for source in ('test', 'r06', 'r08b', 'order'):
        expected = scored['results'][source+'/repeat']
        check(set(results[source+'/base']) == set(expected))
        for phase, counts in results[source+'/base'].items():
            check(all(counts[k] == expected[phase][k] for k in ('right', 'excluded', 'unknown', 'total')))
    for phase, expected in scored['pairs']['repeat'].items():
        check(all(pairs['base/'+phase][k] == expected[k] for k in ('n', 'right')))
    for key, group in results.items():
        view, name = key.split('/')
        for phase, counts in group.items():
            baseline = results[view+'/base'][phase]
            check(counts['total'] == baseline['total'] == sum(counts[k] for k in ('right', 'excluded', 'unknown')))
            check(counts['excluded'] == baseline['excluded'] + counts['introduced'] - counts['rescued'])
            check(name == 'replace' or counts['introduced'] == 0)
    paths = (Path(__file__), HERE/'score161.json', HERE/'reference_order146.py', HERE/'score138.py',
             LAB/'phase_request_recurrence.py', LAB/'phase_request_series.py')
    return dict(pins={p.name:digest(p) for p in paths}, seal=SEAL, training=fit, unbound=missing,
                results=results, primary_pairs=pairs, unchanged_labels_pairs=stable_pairs,
                primary_vs_order=causes)


if __name__ == '__main__':
    save('boundary164', score(*map(Path, sys.argv[1:3])), sys.argv[3:])
