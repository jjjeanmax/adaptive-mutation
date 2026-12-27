"""Audit only the anonymised timing fields of the pinned Chutes API.

python -B -E -S audit.py          # recompute and compare all stored aggregates
python -B -E -S audit.py --write  # exclusive first creation
No row or pseudonym is written to disk. Standard library only.
"""
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
from itertools import groupby
import json
from pathlib import Path
import sys
import time
from urllib.error import URLError
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
REV = '85722e694bf7bb8a5a5ccdf70424fa5998372467'
URL = ('https://datasets-server.huggingface.co/rows?dataset=harvardMadsys/chutes_metadata'
       '&config=trace&split=train&offset={}&length=100')
TOTAL = 6_122_413_756
KEY = ('user_id', 'rehash_round', 'chute_id', 'function_name')
ACTIVE, DONE, BOTH = 'active', 'done', 'both'
METHODS = ('keep', 'timeout', 'conservative', 'calibrated')


def check(value, msg='invariant failed'):
    if not value:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, separators=(',', ':'), sort_keys=True, allow_nan=False).encode()


def stamp(value):
    dt = datetime.fromisoformat(value)
    check(dt.tzinfo is None)
    return ((dt.toordinal()*86400+dt.hour*3600+dt.minute*60+dt.second)*1_000_000
            + dt.microsecond)


def page(payload, revision, offset):
    check(revision == REV, 'unexpected revision')
    doc = json.loads(payload)
    check(doc['num_rows_total'] == TOTAL and doc['partial'] is False)
    check(len(doc['rows']) == 100)
    for i, record in enumerate(doc['rows']):
        check(record['row_idx'] == offset+i and not record.get('truncated_cells'))
        row = record['row']
        check(isinstance(row['invocation_id'], int))
        check(isinstance(row['rehash_round'], int))
        check(all(isinstance(row[k], str) and row[k] for k in (*KEY, 'instance_id')
                  if k != 'rehash_round'))
        yield row


def windows():
    retries = 4
    ids = set()
    for i in range(12):
        start = 250_000_000+500_000_000*i
        hashes, records = [], []
        for offset in range(start, start+300, 100):
            while True:
                try:
                    with urlopen(URL.format(offset), timeout=30) as resp:
                        rev, payload = resp.headers.get('x-revision'), resp.read(256_001)
                    break
                except (URLError, TimeoutError):
                    if retries == 0:
                        raise
                    retries -= 1
                    print('retry', offset, flush=True)
                    time.sleep(2)
            check(len(payload) <= 256_000)
            hashes.append(sha(payload))
            records.extend(page(payload, rev, offset))
        check(len(records) == 300)
        for row in records:
            check(row['invocation_id'] not in ids, 'duplicate invocation')
            ids.add(row['invocation_id'])
        starts = [(stamp(r['started_at']), tuple(r[k] for k in (*KEY, 'instance_id')))
                  for r in records]
        check(all(a[0] <= b[0] for a, b in zip(starts, starts[1:])), 'order')
        finishes = [None if r['completed_at'] is None else stamp(r['completed_at'])
                    for r in records]
        meta = dict(offset=start, sha256_pages=hashes, span_us=starts[-1][0]-starts[0][0],
                    rows=len(starts), missing=finishes.count(None),
                    reversed=sum(t is not None and t<s[0] for s,t in zip(starts, finishes)),
                    equal=sum(t==s[0] for s,t in zip(starts, finishes)))
        yield i, starts, finishes, meta


def stratify(age):
    check(type(age) is int and age > 0)
    return int(age>=250_000)+int(age>=1_000_000)


def match(starts, instance):
    """No completion times in grouping or matching."""
    lines = defaultdict(list)
    for pos,(tick,key) in enumerate(starts):
        lines[key if instance else key[:-1]].append((tick, pos))
    stats = Counter(keys=len(lines), first_rows=0, simultaneous_rows=0,
                    simultaneous_groups=0, blocked_after_group=0, pairs=0)
    pairs = []
    for line in lines.values():
        previous = None
        for seq,(tick, group) in enumerate(groupby(line, key=lambda x:x[0])):
            group = list(group)
            if len(group) > 1:
                stats.update(simultaneous_rows=len(group), simultaneous_groups=1)
                previous = None
                continue
            if seq == 0:
                stats['first_rows'] += 1
            elif previous is None:
                stats['blocked_after_group'] += 1
            else:
                then, i = previous
                check(tick>then)
                pairs.append((i, group[0][1], tick-then))
            previous = group[0]
    stats['pairs'] = len(pairs)
    check(sum(stats[k] for k in ('first_rows','simultaneous_rows','blocked_after_group',
                                'pairs')) == len(starts))
    return sorted(pairs), stats


def truth(first, last, end):
    check(first < last)
    if end is None:
        return 'missing'
    if end < first:
        return 'reversed'
    if end == last:
        return 'tie'
    return DONE if end < last else ACTIVE


def calibrate(row):
    """One additional wrong record plus worst-case unknowns, no independence assumed."""
    n = sum(row.values())
    a, d = row.get(ACTIVE, 0), row.get(DONE, 0)
    errors = n-max(0, max(a,d)-1)
    if a == d or errors*20 > n:
        return BOTH
    return ACTIVE if a>d else DONE


def predict(age, table):
    base = ACTIVE if age<250_000 else DONE
    return (ACTIVE, base, BOTH, table[stratify(age)])


def count(pred, ref):
    known = ref in (ACTIVE, DONE)
    return Counter(n=1, correct=int(known and pred==ref),
                   stale=int(ref==DONE and pred==ACTIVE),
                   premature=int(ref==ACTIVE and pred==DONE),
                   uncertain=int(pred==BOTH),
                   uncertain_unverified=int(not known and pred==BOTH),
                   unverified_singleton=int(not known and pred!=BOTH))


def report(row):
    row = {k:row[k] for k in ('n','correct','stale','premature','uncertain',
                             'uncertain_unverified','unverified_singleton')}
    n = row['n']
    errors = row['stale']+row['premature']
    worst = errors+row['unverified_singleton']
    check(n==row['correct']+errors+row['uncertain']+row['unverified_singleton'])
    return dict(**row, errors_min=errors, errors_max=worst,
                passed=(5*row['correct']>=4*n and 20*worst<=n) if n else None)


def score(sample, instance, *, freeze=False):
    calibration = [Counter() for _ in range(3)]
    result, sealed = {}, []
    holdout = {}
    for window,(starts, finishes) in enumerate(sample):
        pairs, stats = match(starts, instance)
        result[str(window)] = record = dict(grouping=stats)
        if window<4:
            references = Counter()
            for a,b,age in pairs:
                ref = truth(starts[a][0], starts[b][0], finishes[a])
                calibration[stratify(age)][ref] += 1
                references[ref] += 1
            record['calibration'] = references
            continue
        table = tuple(map(calibrate, calibration))
        guesses = [(a,b,age,predict(age,table)) for a,b,age in pairs]
        sealed.append([window, guesses])
        holdout[window] = guesses
    fingerprint = sha(encode(sealed))
    if freeze:
        return dict(calibration_bins=calibration, answers=table,
                    forecast_digest=fingerprint, windows=result)
    totals = {m:Counter() for m in METHODS}
    labels = Counter()
    for window, guesses in holdout.items():
        starts, finishes = sample[window]
        refs = Counter()
        scores = {m:Counter() for m in METHODS}
        for a,b,age,preds in guesses:
            ref = truth(starts[a][0], starts[b][0], finishes[a])
            refs[ref] += 1
            for m,pred in zip(METHODS,preds,strict=True):
                scores[m].update(count(pred,ref))
        labels.update(refs)
        for m in METHODS:
            totals[m].update(scores[m])
        result[str(window)].update(truth=refs,
            methods={m:report(scores[m]) for m in METHODS})
    return dict(calibration_bins=calibration, answers=table, windows=result,
                forecast_digest=fingerprint, truth=labels,
                methods={m:report(totals[m]) for m in METHODS})


def audit():
    sample, pages = [], []
    for i,starts,finishes,meta in windows():
        check(i==len(sample))
        sample.append((starts,finishes))
        pages.append(meta)
        print('Window', i, 'received', flush=True)
    check(len(sample)==12)
    frozen = dict(revision=REV, pages=[(p['offset'],p['sha256_pages']) for p in pages],
                  model=score(sample,False,freeze=True), instance=score(sample,True,freeze=True))
    snapshot = HERE/'forecasts.json'
    if sys.argv[1:]:
        with snapshot.open('xb') as f:
            f.write(encode(frozen)+b'\n')
        print('Frozen',sha(encode(frozen)+b'\n'),flush=True)
        import subprocess
        repo_path = 'analyses/article_chain_20261221/chutes220/forecasts.json'
        for _ in range(600):
            published = subprocess.run(['git','show','origin/main:'+repo_path],cwd=HERE,
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            if published.returncode == 0 and published.stdout == encode(frozen)+b'\n':
                break
            time.sleep(2)
        else:
            raise TimeoutError('No confirmation')
    check(snapshot.read_bytes().replace(b'\r\n',b'\n') == encode(frozen)+b'\n')
    return dict(revision=REV, plan=sha((HERE/'PLAN.md').read_bytes().replace(b'\r\n',b'\n')),
                pages=pages, model=score(sample,False), instance=score(sample,True))


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    file = HERE/'results.json'
    if sys.argv[1:]:
        check(not file.exists() and not (HERE/'forecasts.json').exists())
    raw = encode(audit())+b'\n'
    if sys.argv[1:]:
        with file.open('xb') as f:
            f.write(raw)
    check(file.read_bytes().replace(b'\r\n',b'\n') == raw, 'aggregates or hashes changed')
    print(sha(raw))
