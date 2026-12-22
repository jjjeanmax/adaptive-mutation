"""Aggregate public event metadata. Never open target URLs or export event content."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from datetime import datetime, timezone
from fractions import Fraction
from hashlib import sha256
import gzip
import json
from pathlib import Path
import sys
from urllib.request import urlopen


PLAN = '8e44ceb3a8b6fd8b1e4a95bac20412499eef256d'
ROOT = 'https://collusion.wiki/explorer/download/'
PINS = {'events.jsonl':'588584295f1c4a7c3d90b04075ab151504f165ff069534d935cda08853ec28b1',
        'manifest.json':'b6d53e16b5d9a6a0a98d4577238835ee7a574d7d10a8f1312330b4e626c6ba2b'}
DAY = 86400
ARMS = {'constant':(), 'prior_delete':(0,), 'two_saves':(1,), 'joint':(0,1)}


def require(ok):
    if not ok:
        raise ValueError('review public event source')


def fetch(name):
    with urlopen(ROOT+name+'.gz',timeout=30) as f, gzip.GzipFile(fileobj=f) as z:
        data = z.read(32_000_001)
    require(len(data)<=32_000_000 and sha256(data).hexdigest()==PINS[name])
    return data


def stamp(value):
    dt = datetime.fromisoformat(value)
    require(dt.tzinfo == timezone.utc and dt.microsecond == 0)
    return int(dt.timestamp())


TRAIN_END, TEST_START, TEST_END = (stamp(day+'T00:00:00Z') for day in
                                 ('2026-06-21','2026-06-23','2026-07-01'))


def history(t, deleted, saved, margin):
    return int(bisect_left(deleted,t-margin)>0), int(bisect_left(saved,t-margin)>=2)


def target(t, deleted, saved, margin):
    following = bisect_right(deleted,t)
    end = min(t+DAY, deleted[following] if following<len(deleted) else t+DAY)
    pos = bisect_right(saved,t+margin)
    return int(pos<len(saved) and saved[pos]<end-margin)


def fit(rows, fields):
    totals = defaultdict(Counter)
    for _,_,x,y in rows:
        totals[tuple(x[i] for i in fields)][y] += 1
    return {k:Fraction(c[1]+1,c.total()+2) for k,c in totals.items()}


def fraction(q):
    return [q.numerator,q.denominator]


def grade(train, test):
    base = fit(train,())[()]
    n = len(test)
    count = Counter(page for page,_,_,_ in test)
    report = dict(n=n, observed=sum(row[-1] for row in test), pages=len(count),
                  largest_page_n=max(count.values(),default=0), methods={})
    for arm,fields in ARMS.items():
        rates = fit(train,fields)
        missing = 0
        by_page = Counter()
        for page,_,x,y in test:
            cell = tuple(x[i] for i in fields)
            missing += cell not in rates
            by_page[page] += (rates.get(cell,base)-y)**2
        total = sum(by_page.values(),Fraction(0))
        without = [(total-v)/(n-count[page]) for page,v in by_page.items() if count[page]<n]
        report['methods'][arm] = dict(
            fit={''.join(map(str,k)) or 'global':fraction(v) for k,v in rates.items()},
            fallback=missing, brier=fraction(total/n) if n else None,
            leave_one_page_out_range=[fraction(f(without)) for f in (min,max)] if without else None)
    return report


def assess(data, margin):
    deletes, saves = defaultdict(list), defaultdict(list)
    for page,t,kind,_ in data:
        (deletes if kind=='delete' else saves)[page].append(t)
    for times in [*deletes.values(),*saves.values()]:
        times.sort()
    site = sorted(t for times in saves.values() for t in times)
    prior = {page for page,seq in deletes.items() if min(seq)<TEST_START}
    train, test = [], []
    tied = 0
    for page,t,kind,confirmed in data:
        if kind!='delete' or not confirmed or not (t<TRAIN_END or TEST_START<=t<TEST_END):
            continue
        d,s = deletes[page],saves.get(page,())
        tied += t in s
        row = page,t,history(t,d,s,margin),target(t,d,s,margin)
        (train if t<TRAIN_END else test).append(row)
    require(train and test and max(r[1] for r in train)+DAY<min(r[1] for r in test))
    require(site and site[-1]>=TEST_END+DAY)
    fresh = [row for row in test if row[0] not in prior]
    common = {r[0] for r in train} & {r[0] for r in test}
    # A site-wide save only shows some activity in the extract, never completeness.
    def active_windows(rows):
        return sum(bisect_right(site,t) < bisect_left(site,t+DAY) for _,t,_,_ in rows)

    return (dict(train=len(train), train_observed=sum(r[3] for r in train), same_second=tied,
                 site_saves=len(site), site_saves_test_through_horizon=sum(
                     TEST_START<=t<TEST_END+DAY for t in site),
                 train_windows_with_site_save=active_windows(train),
                 test_windows_with_site_save=active_windows(test),
                 pages_in_train_and_test=len(common), test=grade(train,test),
                 unseen_before_test=grade(train,fresh)),{(r[0],r[1]):r[3] for r in train+test})


def audit():
    manifest = json.loads(fetch('manifest.json'))
    rows = [json.loads(line) for line in fetch('events.jsonl').splitlines()]
    index = {r['event_id']:r for r in rows}
    require(len(rows)==len(index))
    cut = manifest['recreation_source']['cutoff_unix_ts']
    linked, destinations = set(),set()
    data, grades = [], Counter()
    for r in rows:
        kind = r['event_type']
        if r.get('relation_type')=='first_recreation_of':
            refs = r['related_event_id']
            for rid in refs if type(refs) is list else [refs]:
                d = index[rid]
                require(rid not in linked and d['event_type']=='delete' and r['wiki']==d['wiki']
                        and r['page_key']==d['page_key'] and stamp(d['time'])<stamp(r['time'])<=cut)
                linked.add(rid)
                destinations.add(r['event_id'])
        if r.get('wiki')!='dse' or kind not in ('delete','save'):
            continue
        corroborated = False
        if kind=='delete':
            require(r['success_observed'] is True and r['success_time']==r['time'])
            grades[r['time_grade']] += 1
            if r['time_grade']=='reqlog':
                require(stamp(r['success_time'])-stamp(r['request_time'])==r['clock_delta_seconds']
                        and len(r['source_refs'])==2)
                corroborated = True
        data.append((r['page_key'],stamp(r['time']),kind,corroborated))
    require(len(linked)==manifest['facts']['first_recreation_relations']['value'])
    require(len({(p,t) for p,t,k,_ in data if k=='delete'})==grades.total())
    primary, a = assess(data,0)
    sensitivity, b = assess(data,2)
    require(a.keys()==b.keys())
    return dict(plan=PLAN, sha256=PINS, scope='Published DSE saves only. No task or actor attribution.',
                rows=len(rows), deletion_evidence=dict(grades), deletion_links=len(linked),
                distinct_later_events=len(destinations), relation_cutoff_s=cut,
                deletions_after_relation_cut=sum(k=='delete' and t>cut for _,t,k,_ in data),
                changed_targets=sum(a[k]!=b[k] for k in a),
                primary=primary, margin_two_seconds=sensitivity)


if __name__ == '__main__':
    data = audit()
    if sys.argv[1:]==['--verify']:
        require(data==json.loads(Path(__file__).with_name('result.json').read_text(encoding='utf-8')))
        print('Published DSE event matching and temporal holdout reproduced')
    else:
        print(json.dumps(data,indent=2,sort_keys=True))
