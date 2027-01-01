"""434B. Prefix-exact session linkage in a passive, ordered archive.

A stream has at most two persistent serial workers and no skipped calls.
Only operation and input session enter issue. No anonymous worker leaves
this replay. Return codes and session changes can arrive only at finish.
"""
from collections import Counter, defaultdict
from functools import reduce
from itertools import product
import json
from operator import or_
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from channel368 import commit, digest
from r08_425b import (a, safe, require, read_archive, ARCHIVE, TABLES,
                      operation, reference, ARMS, LANES, issue, score)
from verify424c import train
from phase_short_memory424 import ShortMemory

LINKS = ('full', 'first16', 'last16', 'none')
CODES = ('full', 'loss4', 'none')
METHODS = ('reset', 'union', 'restart')
FULL = 'full/full'
MASK = 63


def fit():
    require(a.BASE.drive.upper() == 'F:')
    safe(a.BASE)
    for name in a.PINS:
        safe(a.BASE / name)
    mode, trained = train()
    doc = json.loads(safe(HERE/'results424c.json').read_bytes())
    require(doc['seal']['tables'] == TABLES)
    require(all(v == doc['training']['3'][k] for k, v in trained.items()))
    return ShortMemory(3, {(past, op): 1 << q for (op, past), q in mode.items()})


def next_keys(before, op, code, after):
    # This fixture mints a fresh ID exactly at successful O. An erased
    # ID does not imply a rotation. None in a state means "must be fresh".
    stable = op != 'O' or code != 200
    rotate = op == 'O' and code in (None, 200)
    if after is not None:
        require(stable if after == before else rotate)
        return (after,)
    return ((before,) if stable else ()) + ((None,) if rotate else ())


class Frontier:
    """All reachable assignments to two serial workers, by prefix only."""
    def __init__(self, restart=False):
        self.restart = restart
        self.seen = set()
        self.worlds = {()}
        self.pending = None

    def issue(self, before, op):
        require(self.pending is None and before is not None)
        fresh = before not in self.seen
        paths = set()
        for state in self.worlds:
            for j, (key, history) in enumerate(state):
                if key == before or (fresh and key is None):
                    rest = state[:j] + state[j+1:]
                    paths.add((history, rest))
                    if key is None and self.restart:
                        paths.add(((), rest))
            if fresh and len(state) < 2:
                paths.add(((), state))
        require(paths)
        self.seen.add(before)
        self.pending = (before, op, paths)
        return frozenset(h for h, _ in paths)

    def finish(self, code, after):
        before, op, paths = self.pending
        if after is not None and after != before:
            require(after not in self.seen)
            self.seen.add(after)
        aliases = next_keys(before, op, code, after)
        # Permuting the two workers does not change any observation.
        self.worlds = {rest + ((key, (*h[-2:], (op, code))),)
                       for h, rest in paths for key in aliases}
        self.pending = None
        require(self.worlds)


class Predictor:
    def __init__(self, model):
        self.table = model.table
        self.frontiers = (Frontier(), Frontier(True))
        self.known = {}
        self.pending = None

    def issue(self, before, op):
        require(self.pending is None)
        past = self.known.pop(before, ())
        self.pending = before, op, past
        closed, opened = (f.issue(before, op) for f in self.frontiers)
        require(closed <= opened and past in opened)
        def mask(histories):
            return reduce(or_, (self.table.get((h, op), MASK) for h in histories))
        return (mask((past,)), mask(closed), mask(opened),
                len(closed), len(opened), int(() in closed), int(() in opened))

    def finish(self, code, after):
        before, op, past = self.pending
        # A repeat of the very same key still has a known history.
        # A fresh identifier not announced as 'after' starts empty.
        self.known[after or before] = (*past[-2:], (op, code))
        for f in self.frontiers:
            f.finish(code, after)
        self.pending = None


def exhaustive(prefix, before, restart):
    """Independent tiny oracle: enumerate owners, replay each full prefix.

    For a missing outcome, test compatibility when that worker is seen
    again. No reuse of Frontier, next_keys or state compression.
    """
    histories = set()
    for assignment in product((0, 1), repeat=len(prefix)+1):
        previous, used, tails = {}, set(), {0: {()}, 1: {()}}
        for j, who in enumerate(assignment):
            now = j == len(prefix)
            key = before if now else prefix[j][0]
            if who not in previous:
                if key in used:
                    break
            else:
                old, op, code, known = previous[who]
                if known is not None:
                    if key != known:
                        break
                elif key == old:
                    if op == 'O' and code == 200:
                        break
                else:
                    if key in used or op != 'O' or code not in (None, 200):
                        break
                    if restart:
                        tails[who].add(())
            if now:
                histories.update(h[-3:] for h in tails[who])
                break
            _, action, result, after = prefix[j]
            used.add(key)
            if after is not None:
                if after != key and after in used:
                    break
                used.add(after)
            previous[who] = prefix[j]
            tails[who] = {h+((action, result),) for h in tails[who]}
    return histories


def mini():
    cases = (
        (('a','G',200,'a'), ('a','O',200,'b'), ('b','R',200,'b'),
         ('b','O',401,'b'), ('b','G',200,'b'), ('b','R',200,'b')),
        (('a','O',200,'c'), ('b','O',200,'d'), ('c','G',200,'c'),
         ('d','O',401,'d'), ('d','D',200,'d')),
        (('a','O',401,'a'), ('b','G',200,'b'), ('b','O',200,'c'),
         ('a','R',200,'a'), ('c','O',200,'d'), ('d','G',200,'d')),
    )
    tests = Counter()
    for case in cases:
        opens = [i for i, row in enumerate(case) if row[1] == 'O']
        for fields in product(range(4), repeat=len(opens)):
            missing = dict(zip(opens, fields, strict=True))
            for restart in (False, True):
                f = Frontier(restart)
                prefix = []
                for i, (key, op, code, after) in enumerate(case):
                    expected = exhaustive(prefix, key, restart)
                    got = f.issue(key, op)
                    require(got == expected)
                    tests['prefixes'] += 1
                    tests['many'] += len(got) > 1
                    tests['fresh_or_resume'] += () in got and len(got) > 1
                    if missing.get(i, 0) & 1:
                        code = None
                    if missing.get(i, 0) & 2:
                        after = None
                    f.finish(code, after)
                    prefix.append((key, op, code, after))
    require(min(tests.values()) > 0)
    return dict(tests)


def hide_link(i, link):
    return link == 'none' or link == ('first16' if i % 32 < 16 else 'last16')


def hide_code(i, code):
    return code == 'none' or (code == 'loss4' and i % 32 < 4)


def forecast(model, record):
    streams = {(codes, link): Predictor(model) for codes in CODES for link in LINKS}
    result = {codes+'/'+link: [] for codes, link in streams}
    for i, x in enumerate(record['q']):
        previous, op = x[8], operation(x[1])
        for (codes, link), p in streams.items():
            result[codes+'/'+link].append(p.issue(previous, op))
        for (codes, link), p in streams.items():
            p.finish(None if hide_code(i, codes) else x[6],
                     None if hide_link(i, link) else x[9])
    return result


def verify_full(model, raw, frozen):
    # This is the first use of role or truth in the evaluation archive.
    old = json.loads(safe(HERE/'results_r08_425b.json').read_bytes())
    require(old['source_sha256'] == ARCHIVE and old['tables'] == TABLES)
    separated, _ = issue(model, raw)
    require(digest(separated) == old['forecast_sha256'])
    require(all(old[k] == v for k, v in score(raw, separated).items()))
    for rec, row, expected in zip(raw, frozen, separated, strict=True):
        require([v[1] for v in row[FULL]] == expected)
        for codes in CODES:
            cursors = {tag: model.cursor() for tag in LANES}
            prev = {}
            for i, x in enumerate(rec['q']):
                cursor = cursors[x[3]]
                require(x[8] == prev.get(x[3], x[8]))
                prev[x[3]] = x[9]
                baseline = cursor.issue(cursor.next, operation(x[1]))
                cursor.finish(None if hide_code(i, codes) else x[6])
                require(row[codes+'/full'][i] == (baseline, baseline, baseline, 1, 1,
                                                   int(cursor.next==1), int(cursor.next==1)))
                for link in LINKS:
                    reset, union, restart = row[codes+'/'+link][i][:3]
                    require(union & baseline == baseline and restart & union == union)
                    require(restart & reset == reset)
    return old['forecast_sha256']


FIELDS = ('n', 'correct', 'excluded', 'uncertain', 'added', 'lost',
          'rescued', 'new_exclusion', 'full_set')
RECORD = ('all', 'routine', 'switch', 'agreed', 'disputed')


def counters(masks, bit):
    base = masks[0]
    for m in masks:
        hit, excl = m == bit, not m & bit
        yield (1, hit, excl, not (hit or excl), hit and base != bit,
               not hit and base == bit, bool(m & bit) and not base & bit,
               excl and bool(base & bit), m == MASK)


def summarize(table):
    for group, variants in table.items():
        first = variants[0]
        for n, ok, ex, unc, plus, minus, rescued, new, wide in variants:
            require(n == first[0] and n == ok+ex+unc and wide <= unc)
            require(ok == first[1]+plus-minus and ex == first[2]-rescued+new)
    for prefix, total in (('', 'all'), ('to_', 'switch')):
        for j in range(3):
            require([sum(table[prefix+'q'+str(q)][j][k] for q in range(6))
                     for k in range(len(FIELDS))] == table[total][j])
    for j in range(3):
        require([sum(table[k][j][h] for k in ('agreed','switch_disputed'))
                 for h in range(len(FIELDS))] == table['switch'][j])
    require(table['all'][0][0] == 6088 and table['routine'][0][0] == 4319)


def ahead(t, j):
    def better(k):
        left, right = t[k][j], t[k][0]
        return left[1] >= right[1] and left[2] <= right[2]
    return (t['all'][j][1] > t['all'][0][1] and
            all(better(k) for k in ('all','routine','switch')))


def metrics(raw, frozen, codes, link):
    tag = codes+'/'+link
    groups = {name: defaultdict(lambda: [[0]*len(FIELDS) for _ in METHODS]) for name in ARMS}
    by_record = {name: defaultdict(Counter) for name in ARMS}
    diagnostic, edges = Counter(), Counter()
    for rec, forecasts in zip(raw, frozen, strict=True):
        previous = {}
        local = Counter()
        for i, (x, v, facts) in enumerate(zip(rec['q'], forecasts[tag], reference(rec), strict=True)):
            lane, tied, _, equal, changed = facts
            hidden = hide_link(i, link)
            missing = hide_code(i, codes)
            rotation = x[8] != x[9]
            key = lane in previous
            last = previous.get(lane)
            pair = (x[4], x[5])
            switched = [key and q != last[0][j] for j, q in enumerate(pair)]
            agreed = any(switched) and not changed and last[0][0] == last[0][1]
            edge = ('agreed' if agreed else 'both_disputed' if all(switched)
                    else 'time_only' if switched[0] else 'order_only' if switched[1] else None)
            lost = key and last[1]
            diagnostic.update(n=1, initial=int(not key), rotation=int(rotation),
                              hidden_link=int(hidden), hidden_code=int(missing),
                              hidden_rotation=int(rotation and hidden), successor=int(lost),
                              multiple=int(v[3]>1), restart_multiple=int(v[4]>1),
                              empty_and_prior=int(v[3]>1 and v[5]),
                              differs=int(v[0]!=v[1]), larger=int(v[1]!=forecasts[codes+'/full'][i][1]),
                              restart_larger=int(v[2]!=v[1]))
            if edge:
                edges[edge] += 1
            previous[lane] = (pair, rotation and hidden)
            for j, name in enumerate(ARMS):
                q = pair[j]
                tags = ['all', 'q'+str(q)]
                if lane == 'legit':
                    tags.append('routine')
                if tied:
                    tags.append('tied')
                if changed:
                    tags.append('different')
                if equal:
                    tags.append('adjacent_equal')
                if lost:
                    tags.append('successor')
                if v[3] > 1:
                    tags.append('multiple')
                if switched[j]:
                    tags += ['switch', 'to_q'+str(q)]
                    if not agreed:
                        tags.append('switch_disputed')
                if edge:
                    tags.append('agreed' if agreed else 'disputed')
                values = list(counters(v[:3], 1<<q))
                for label in tags:
                    target = groups[name][label]
                    for m, row in enumerate(values):
                        for h, val in enumerate(row):
                            target[m][h] += val
                    if label in RECORD:
                        for m in (1, 2):
                            local[name, label, m, 'hit'] += values[m][1]-values[0][1]
                            local[name, label, m, 'ex'] += values[m][2]-values[0][2]
        for (name, label, m, metric), diff in local.items():
            key = '/'.join((label, METHODS[m], metric))
            by_record[name][key]['more' if diff>0 else 'less' if diff<0 else 'same'] += 1
    passed = {}
    for name, table in groups.items():
        summarize(table)
        passed[name] = {}
        for j, method in enumerate(METHODS):
            passed[name][method] = {}
            for prefix in ('', 'to_'):
                pairs = [table[prefix+'q'+str(q)][j] for q in range(6)]
                passed[name][method]['switch' if prefix else 'all'] = [
                    q for q, (n, ok, ex, *_) in enumerate(pairs)
                    if n and 5*ok >= 4*n and 20*ex <= n]
    for k in ('routine','agreed'):
        require(groups['time'][k] == groups['order'][k])
    require(diagnostic['initial']==20 and diagnostic['rotation']==1150)
    return dict(observation=diagnostic, transitions=edges, groups=groups,
                by_record=by_record, passes=passed,
                better_than_reset=[METHODS[j] for j in (1, 2)
                                   if all(ahead(t, j) for t in groups.values())])


def run(collect):
    path, target = HERE/'seal434b.json', HERE/'results434b.json'
    if collect:
        require(not path.exists() and not target.exists())
    tests = mini()
    model = fit()
    raw = read_archive()
    frozen = [forecast(model, rec) for rec in raw]
    fingerprints = [digest(row) for row in frozen]
    meta = dict(source=ARCHIVE, model=digest(sorted((repr(k), v) for k,v in model.table.items())),
                methods=list(METHODS), codes=list(CODES), links=list(LINKS), mini=tests)
    if collect:
        seal = commit(fingerprints, meta, path.name)
    else:
        seal = json.loads(safe(path).read_bytes())
        require(seal == dict(program=seal['program'], blocks=len(fingerprints),
                             observations=digest(fingerprints), **meta))
    old = verify_full(model, raw, frozen)
    results = {codes+'/'+link: metrics(raw, frozen, codes, link)
               for codes in CODES for link in LINKS}
    require([digest(row) for row in frozen] == fingerprints)
    doc = dict(seal=seal, baseline425b=old, fields=list(FIELDS), results=results)
    if collect:
        with target.open('x', encoding='utf8', newline='\n') as f:
            json.dump(doc, f, sort_keys=True, separators=(',',':'))
            f.write('\n')
    require(json.loads(safe(target).read_bytes()) == doc)
    for key, result in results.items():
        print(key, result['better_than_reset'],
              [v[1:3] for v in result['groups']['order']['all']])


if __name__ == '__main__':
    require(sys.argv[1:] in (['--collect'], ['--verify'], ['--mini']))
    if sys.argv[1] == '--mini':
        print(mini())
    else:
        run(sys.argv[1] == '--collect')
