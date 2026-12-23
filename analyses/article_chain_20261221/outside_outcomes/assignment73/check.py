"""Paired, strict-prefix binding audit. No outcome field in the query API.

This research was supported by data provided by Meituan.
Use the published archive under CC BY-NC 4.0, locally. See README.md.
"""
import argparse
import csv
import hashlib
import io
import itertools
import json
from collections import Counter, defaultdict
from pathlib import Path
from zipfile import ZipFile

SHA = '38b51431a12dd7e73deb4fc750b1275067fbc29cfce2c4b4492339738c988ce2'
MEMBER = 'all_waybill_info_meituan_0322.csv'
RULES = ('last', 'last_here', 'last_accept', 'first_of_accepted', 'assigned', 'accepted')
GROUPS = ('all', 'multiple_here', 'multiple_accepted', 'same_second')
FIELDS = ('right', 'wrong', 'includes', 'excludes', 'empty')
D, A, F = range(3)


def read(path):
    events = []
    unique = set()
    with Path(path).open('rb') as raw:
        if hashlib.file_digest(raw, 'sha256').hexdigest() != SHA:
            raise ValueError('unexpected source archive')
        with ZipFile(raw) as z, z.open(MEMBER) as f:
            reader = csv.DictReader(io.TextIOWrapper(f, encoding='utf-8-sig', newline=''))
            for row in reader:
                i, actor, place, d, g, t = (int(row[k]) for k in (
                    'waybill_id','courier_id','poi_id','dispatch_time','grab_time','fetch_time'))
                if i in unique or min(i,actor,place,d,g,t) < 0:
                    raise ValueError('duplicate or invalid source row')
                unique.add(i)
                for kind, at in enumerate((d, g, t)):
                    if at:
                        events.append((at, kind, actor, place, i))
    if len(unique) != 654343:
        raise ValueError('incomplete archive')
    return events


def select(items, stamp, extreme=max):
    if len(items) < 2:
        return frozenset(items)
    best = extreme(v[stamp] for v in items.values())
    return frozenset(k for k,v in items.items() if v[stamp] == best)


class History:
    """One-use attempt IDs, event-time replay. Advance only after a full query batch."""

    def __init__(self, horizon):
        self.horizon = horizon
        self.open = defaultdict(dict)
        self.closed = set()
        self.last = -1

    def query(self, t, actor, place):
        if t <= self.last:
            raise ValueError('noncausal query')
        pending = self.open.get(actor, {})
        for i in [i for i,v in pending.items() if v[0] < t - self.horizon]:
            del pending[i]
        here = {i:v for i,v in pending.items() if v[1] == place}
        accepted = {i:v for i,v in here.items() if v[2] is not None}
        return (select(pending, 0), select(here, 0), select(accepted, 2),
                select(accepted, 0, min), frozenset(here), frozenset(accepted))

    def advance(self, t, batch, delay):
        if t <= self.last:
            raise ValueError('time reversal')
        # Sorted by kind, so a simultaneous assignment and acceptance are
        # both visible from the next second. A close always wins.
        for _,kind,actor,place,i in batch:
            book = self.open[actor]
            if kind == F:
                book.pop(i, None)
                self.closed.add(i)
            elif kind == D and i not in self.closed:
                book[i] = (t,place,None)
            elif kind == A and i in book:
                d,r,_ = book[i]
                if r == place and d <= t - delay:
                    book[i] = (d,r,t-delay)
        self.last = t


def score(group, truth, choices):
    group['n'] += 1
    for name, ids in zip(RULES, choices, strict=True):
        field = (4 if not ids else (0 if len(ids) == 1 else 2) + (truth not in ids))
        group[name][field] += 1
    old, new = choices[-2:]
    before, after = old == {truth}, new == {truth}
    excluded = bool(old) and truth not in old
    excluded_now = bool(new) and truth not in new
    group['gain'] += after and not before
    group['loss'] += before and not after
    group['new_excluded'] += excluded_now and not excluded
    group['saved'] += excluded and not excluded_now


def run(events, horizon=3600, delay=0, audit=False):
    if horizon <= 0 or delay < 0:
        raise ValueError('invalid time setting')
    ordered = sorted((t+delay,k,a,r,i) if k == A and delay else (t,k,a,r,i)
                     for t,k,a,r,i in events)
    history = History(horizon)
    lines = {}
    counts = {key:dict(n=0, gain=0, loss=0, new_excluded=0, saved=0,
                       **{rule:[0]*5 for rule in RULES}) for key in GROUPS}
    for t, block in itertools.groupby(ordered, key=lambda x:x[0]):
        batch = list(block)
        observed = [(a,r,i) for _,k,a,r,i in batch if k == F]
        if observed:
            simultaneous = Counter((a,r) for a,r,_ in observed)
            for actor,place,truth in observed:
                choices = history.query(t, actor, place)
                if audit:
                    lines[truth] = (str([truth]+[sorted(c) for c in choices])+'\n').encode('ascii')
                filters = (True, len(choices[-2]) >= 2, len(choices[-1]) >= 2,
                           simultaneous[actor,place] >= 2)
                for key, keep in zip(GROUPS, filters, strict=True):
                    if keep:
                        score(counts[key], truth, choices)
        history.advance(t, batch, delay)
    for group in counts.values():
        for rule in RULES:
            if sum(group[rule]) != group['n']:
                raise ValueError('denominator mismatch')
        group['criterion'] = (group['gain'] > group['loss']
                              and group['new_excluded'] <= group['saved'])
    if audit:
        h = hashlib.sha256()
        for i in sorted(lines):
            h.update(lines[i])
        counts['sha256_choices'] = h.hexdigest()
    return counts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('archive', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    events = read(args.archive)
    result = dict(sha256=SHA, fields=list(FIELDS))
    for window, delay in ((3600,0),(900,0),(7200,0),(3600,30)):
        rows = run(events, window, delay, (window, delay)==(3600,0))
        result[f'{window}_{delay}'] = rows
        print(window, delay, rows['all']['n'], rows['all']['assigned'], rows['all']['accepted'],
              rows['multiple_here']['gain'], rows.get('sha256_choices',''), flush=True)
    path = Path(__file__).with_name('counts.json')
    if args.record:
        with path.open('x', encoding='utf-8', newline='\n') as out:
            json.dump(result, out, indent=2)
            out.write('\n')
    elif json.loads(path.read_text(encoding='utf-8')) != result:
        raise ValueError('recount differs')


if __name__ == '__main__':
    main()
