"""Recount the sealed 297 clocks from the 276D masks and original R08B.

No measurement, model, 297 collector or 297 scorer is run. The card for each
label view is reconstructed before an optional comparison with the score file.
"""
from argparse import ArgumentParser
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import zlib

import reference_order146 as order
from score276d import limits as original_limits
from verify277c import (HERE, OLD, MAXIMUM, FULL, BASE, MASKS, MODES, PATHS,
                        read, require, archive, labels, deadlines, masks, clocks, runs)

LOCK277C = 'ced38dbbe06faae86bb49b76259a52d1a528f879022d87f4a346a068cb0a75a5'
LOCK277D = 'e9c91e6a80fe88fa9b562289839fceeb5d139ee655d87d275250f8fb8a07766a'
VIEWS = ('time', 'order')
STAGES = ('correct', 'strict', 'common')


def paired_archive(name, fingerprint=None):
    raw = read(name)
    seal = sha256(raw).hexdigest()
    require(fingerprint is None or seal == fingerprint)
    data = json.loads(zlib.decompress(b64decode(raw.strip(), validate=True)))
    require(data['clock_unit_ns'] == 100)
    require(data['original_delivery'] is data['corporate'] is None)
    arms = data['runs']
    require(set(arms) == set(PATHS))
    expected = {f'{i}/{mode}' for i in FULL for mode in MODES}
    require(len(expected) == 196 and all(set(arm) == expected for arm in arms.values()))
    return seal, arms


def reference_views(root):
    """Keep the original first indices even for tied, retrospectively ordered labels."""
    order.provenance(root)
    out = {}
    seen = 0
    for i, (truth, run) in enumerate(zip(labels(root), order.p.m.source(root), strict=True)):
        seen += 1
        if len({r[0] for r in truth}) != 6:
            continue
        tags = order.ordering(run)
        states = [item['state'] for item in run['truth']]
        # The independent Decimal-clock labels expose the primary phase.
        # The state before a boundary is used only for the tagged agent rows.
        refs = order.ref.reference(run)
        views = []
        first_positions = set()
        intervals = set()
        for pos, ((phase, first, _, agent), r, tag) in enumerate(zip(truth, refs, tags, strict=True)):
            require(phase == r[3] and agent == (r[2] == 'agent'))
            require(tag in ('before', 'after', 'apart'))
            require((tag != 'apart') == (agent and r[5]))
            if agent and r[7] > 0 and not r[5] and r[7] not in intervals:
                first_positions.add(pos)
                intervals.add(r[7])
            require(first == (pos in first_positions))
            ordered = phase
            if tag == 'before':
                require(r[7] > 0)
                ordered = states[r[7] - 1]
                require(ordered == r[4])
            views.append((phase, ordered, first))
        out[i] = views
    require(seen == 12 and tuple(out) == FULL)
    require(sum(map(len, out.values())) == 2311)
    require(sum(v[2] for group in out.values() for v in group) == 48)
    return out


def historic_limits(truth):
    # Rebuild earlier control deadlines from the clocks independently, then
    # compare all 2311 values to the original 276D evaluation limits.
    prior = [archive(name)['runs'] for name in (*OLD, '273b', '276b')]
    extra = archive('272c')['controls']
    recent = archive('276c')['runs']
    rebuilt = {i: deadlines(i, len(truth[i]), prior, extra, recent) for i in FULL}
    del prior, extra, recent
    require(rebuilt == original_limits())
    return rebuilt


def group_data(i, truth, reference, historical, earlier, current):
    common = list(historical)
    cases = {}
    for mode in MODES:
        key = f'{i}/{mode}'
        expected = masks(reference[key], len(truth))
        # Verify every generation against the same primary mask. Both arms
        # of each paired collection must carry identical neighbouring controls.
        base, compact, prior_old, prior_new = [clocks(d.pop(key), expected) for d in earlier]
        old, new = [clocks(current[path].pop(key), expected) for path in PATHS]
        local = []
        for j, (a, b, x, y, u, v) in enumerate(zip(
                base, compact, prior_old, prior_new, old, new, strict=True)):
            require(x[:4] == y[:4] and u[:4] == v[:4])
            require(a[-3] == b[-3] == x[-3] == y[-3] == u[-3] == v[-3])
            bound = min(MAXIMUM, historical[j], *a[:4], *b[:4], *x[:4], *u[:4])
            local.append(bound)
            common[j] = min(common[j], bound)
        cases[mode] = old, new, local
    return cases, common


def assess(row, phase, local, common):
    controls = row[:4]
    _, issue, receive, _, end, ready, _, mask, applied, broken = row[4:]
    require(0 < common <= local <= MAXIMUM)
    expected = 1 << phase
    correct = not broken and mask == expected
    eligible = correct and receive > issue and applied == expected
    strict = eligible and end < local and end < ready
    shared = eligible and end < common and end < ready
    return dict(n=1, correct=int(correct), failed=broken, strict=int(strict), common=int(shared),
                excluded=int(not (expected & mask)), used_excluded=int(not (expected & applied)),
                lost_receipt=int(correct and issue == receive),
                expired=int(correct and receive > issue and applied != expected),
                late=int(eligible and not strict), common_late=int(eligible and not shared),
                slower=int(ready > max(controls)))


class Summary:
    def __init__(self):
        self.by_phase = [Counter() for _ in range(6)]
        self.first = Counter()
        self.first_by_mode = defaultdict(Counter)
        self.by_mode = defaultdict(Counter)
        self.good = defaultdict(Counter)
        self.failures = []
        self.cells = {}
        self.delay = {stage: Counter() for stage in ('strict', 'common')}
        self.order = defaultdict(Counter)

    def delays(self, row, counters, bound, cap, rank):
        for stage, name, limit in (('strict', 'late', bound), ('common', 'common_late', cap)):
            due = min(limit, row[9])
            # A clock tie is the sole barrier only when the applied mask
            # matches and registration finished strictly inside the deadline.
            tie = counters['lost_receipt']
            sole = tie and row[-3] == row[-2] and row[8] < due
            late = counters[name]
            block = dict(n=1, correct=counters['correct'], timely=counters[stage],
                         ties=tie, tie_only=int(sole), tied_late=int(tie and row[8] >= due),
                         tied_expired=int(tie and row[8] < due and row[-3] != row[-2]),
                         expired=counters['expired'], late=late,
                         by_issue=int(late and row[5] >= due),
                         after_issue=int(late and row[5] < due))
            for branch in ('all', rank):
                self.order[stage+'/'+branch].update(block)
            if not late:
                continue
            reached = next(k for k in range(4, 9) if row[k] >= due)
            self.delay[stage][('entry', 'issue', 'receipt', 'start_record', 'end_record')[reached - 4]] += 1

    def record(self, i, mode, cells):
        key = f'{i}/{mode}'
        require(key not in self.cells)
        self.cells[key] = cells
        for phase, cell in enumerate(cells):
            require(cell['n'] > 0)
            self.by_phase[phase].update(cell)
            self.by_mode[mode].update(cell)
        for stage in STAGES:
            passed = True
            for phase, cell in enumerate(cells):
                n = cell['n']
                excluded = max(cell['excluded'], cell['used_excluded'])
                need = n - n // 5
                if cell[stage] < need or 20 * excluded > n:
                    passed = False
                    self.failures.append(dict(i=i, mode=mode, phase=phase, stage=stage, n=n,
                                              actual=cell[stage], need=need, excluded=excluded))
            self.good[mode][stage] += int(passed)

    def totals(self):
        combined = Counter()
        for cell in self.by_phase:
            combined.update(cell)
        require(len(self.cells) == 196 and len(self.good) == 49)
        require(all(c['n'] == 2311 for c in self.by_mode.values()))
        require(combined['n'] == 113239 and self.first['n'] == 2352)
        for cell in [combined, self.first, *self.by_phase]:
            require(cell['common'] <= cell['strict'] <= cell['correct'] <= cell['n'])
            eligible = cell['correct'] - cell['lost_receipt'] - cell['expired']
            require(cell['strict'] + cell['late'] == eligible)
            require(cell['common'] + cell['common_late'] == eligible)
        for stage in ('strict', 'common'):
            total = self.order[stage+'/all']
            require(total == self.order[stage+'/old_first'] + self.order[stage+'/new_first'])
            for branch in ('old_first', 'new_first', 'all'):
                c = self.order[stage+'/'+branch]
                require(c['late'] == c['by_issue'] + c['after_issue'])
                require(c['ties'] == c['tie_only'] + c['tied_late'] + c['tied_expired'])
                require(c['correct'] == c['timely'] + c['ties'] + c['expired'] + c['late'])
            require(total['ties'] == combined['lost_receipt'])
            require(total['timely'] == combined[stage])
        require(sum(self.delay['strict'].values()) == combined['late'])
        require(sum(self.delay['common'].values()) == combined['common_late'])
        return combined

    def gates(self):
        counts = defaultdict(Counter)
        for m, stages in self.good.items():
            for stage, passed in stages.items():
                for kind in ('all', m.split('/')[0]):
                    counts[kind][stage+'_runs'] += passed
                    counts[kind][stage+'_sets'] += int(passed == 4)
        return counts

    def verify(self, external):
        require(self.cells == external['cells'] and self.good == external['passes'])
        require(self.gates() == external['summary'])
        sorter = lambda x: (x['i'], x['mode'], x['phase'], x['stage'])
        require(sorted(self.failures, key=sorter) == sorted(external['errors'], key=sorter))
        first = Counter()
        for m, row in self.by_mode.items():
            require(row == external['modes'][m]['all'])
            require(self.first_by_mode[m] == external['modes'][m]['first'])
            first.update(external['modes'][m]['first'])
        require(first == self.first)


def recount(root, seal=None):
    truth = reference_views(root)
    limits = historic_limits(truth)
    raw = read('forecasts274d.json')
    require(sha256(raw).hexdigest() == MASKS)
    reference = json.loads(raw)['records']
    old = paired_archive('records277d.zb64', LOCK277D)[1]
    history = [runs('records276d.zb64', BASE), runs('records277c.zb64', LOCK277C),
               old['old'], old['new']]
    actual, current = paired_archive('records297.zb64', seal)
    scores = {(v, p): Summary() for v in VIEWS for p in PATHS}
    changes = {v: defaultdict(Counter) for v in VIEWS}
    ticks = defaultdict(list)
    for i in FULL:
        examples, common = group_data(i, truth[i], reference, limits[i], history, current)
        for m, (left, right, cut) in examples.items():
            tables = {k: [Counter() for _ in range(6)] for k in scores}
            for pos, (labels_, a, b, bound, cap) in enumerate(zip(
                    truth[i], left, right, cut, common, strict=True), start=1):
                for idx, field in ((4, 'block'), (5, 'issued'), (6, 'received'),
                                   (8, 'registered'), (9, 'ready')):
                    ticks['old/'+field].append(a[idx])
                    ticks['new/'+field].append(b[idx])
                    ticks['difference/'+field].append(b[idx] - a[idx])
                # Ordered catalogue is clean, single, burst, single, burst, ...
                parity = (i + pos + int(m.startswith('both_single/'))) % 2
                rank = 'new_first' if parity else 'old_first'
                for view, phase in zip(VIEWS, labels_[:2], strict=True):
                    x, y = assess(a, phase, bound, cap), assess(b, phase, bound, cap)
                    for path, c in zip(PATHS, (x, y), strict=True):
                        key = (view, path)
                        tables[key][phase].update(c)
                        scores[key].delays(a if path == 'old' else b, c, bound, cap, rank)
                        if labels_[2]:
                            scores[key].first.update(c)
                            scores[key].first_by_mode[m].update(c)
                    for stage in ('strict', 'common'):
                        l, r = x[stage], y[stage]
                        for category in ('all', 'first' if labels_[2] else 'later', f'q{phase}', rank):
                            changes[view][stage+'/'+category].update(
                                n=1, old=l, new=r, gain=int(l < r), loss=int(l > r))
            for key, cells in tables.items():
                scores[key].record(i, m, cells)
    require(not any(history) and not any(current.values()))
    timing = {k: dict(median=median(v), p95=sorted(v)[(95*len(v)-1)//100])
              for k, v in ticks.items()}
    for view in VIEWS:
        l, r = [scores[view, p].totals() for p in PATHS]
        for stage in ('strict', 'common'):
            t = changes[view][stage+'/all']
            require(t['n'] == 113239 and t['old'] == l[stage] and t['new'] == r[stage])
            require(t['old'] + t['gain'] == t['new'] + t['loss'])
    return actual, scores, changes, timing


def present(scores, changes, timing):
    print('Times ns', json.dumps(timing, sort_keys=True))
    for v in VIEWS:
        for p in PATHS:
            item = scores[v, p]
            print(v, p, 'all', dict(item.totals()), 'first', dict(item.first))
            print(v, p, 'misses by first point beyond limit', json.dumps(item.delay, sort_keys=True))
            print(v, p, 'deadline order n correct timely ties tie_only tied_late tied_expired expired late by_issue after_issue by_issue% after_issue%')
            for name in ('strict', 'common'):
                for rank in ('all', 'old_first', 'new_first'):
                    c = item.order[name+'/'+rank]
                    pct = [round(100*c[k]/c['late'], 3) if c['late'] else None
                           for k in ('by_issue', 'after_issue')]
                    print(v, p, name, rank, c['n'], c['correct'], c['timely'], c['ties'],
                          c['tie_only'], c['tied_late'], c['tied_expired'], c['expired'],
                          c['late'], c['by_issue'], c['after_issue'], *pct)
            print(v, p, 'phase n correct strict common excluded used_excluded late common_late tie strict% common% excluded%')
            for phase, c in enumerate(item.by_phase):
                print(phase, c['n'], c['correct'], c['strict'], c['common'], c['excluded'],
                      c['used_excluded'], c['late'], c['common_late'], c['lost_receipt'],
                      *(round(100*c[k]/c['n'], 4) for k in ('strict', 'common', 'excluded')))
            print(v, p, 'passes', json.dumps(item.gates(), sort_keys=True))
            for stage in STAGES:
                failed = [f"{f['i']}/{f['mode']}/q{f['phase']}={f['actual']}/{f['n']}"
                          f" need {f['need']} excluded {f['excluded']}"
                          for f in item.failures if f['stage'] == stage]
                print(v, p, stage, 'failed cells', len(failed), *failed)
        for stage in ('strict', 'common'):
            for tag in ('all', 'old_first', 'new_first', 'first'):
                print(v, stage, tag, dict(changes[v][stage+'/'+tag]))


def main():
    parser = ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--seal', help='expected SHA-256 of records297.zb64 with LF endings')
    parser.add_argument('--check', action='store_true', help='compare score297.json after recount')
    args = parser.parse_args()
    digest, scores, changes, timing = recount(args.root, args.seal)
    print('records297.zb64', digest)
    present(scores, changes, timing)
    if args.check:
        result = json.loads(read('score297.json'))
        for v in VIEWS:
            for p in PATHS:
                scores[v, p].verify(result[v][p])
            require(result[v]['paired'] == changes[v])
            require(result[v]['clocks_ns'] == timing)
        print('Matched both views in score297.json')


if __name__ == '__main__':
    main()
