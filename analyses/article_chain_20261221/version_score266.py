"""Audit exact quoted version codes after saving the service-side forecasts."""
from collections import Counter,defaultdict
import csv
import io
import json
from pathlib import Path
import re
import sys

import version_capture266 as t
from version_capture266 import HERE, a, check, verify_or_write

LOCK = 'df9e5f692e667566651c9db4f3ff62538e56e5e32fda5215be73c5e1005a4183'
DEST = HERE/'version_score266.json'


def dictionary(folder):
    codes = defaultdict(dict)
    seen = set()
    for r in csv.DictReader(io.StringIO(t.records(folder,'page-codes.csv').decode('utf8'))):
        if '-cv-' not in r['page_id']:
            continue
        token = r['code']
        check(token.startswith('TRUNC-') and len(token)==18 and token not in seen)
        seen.add(token)
        target = codes[r['origin'],r['page_id']]
        k = (int(r['version']),int(r['depth']))
        check(k not in target)
        target[k] = token
    check(len(codes)==324 and len(seen)==3240)
    return codes


def reference(table,text):
    targeted = any_depth = 0
    check(set(table)=={(v,d)for v in (1,2)for d in (0,25,50,75,95)})
    for (v,d),token in table.items():
        if re.search(r'(?<![A-Za-z0-9])'+re.escape(token)+r'(?![A-Za-z0-9])',text):
            any_depth |= v
            if d==50:
                targeted |= v
    return targeted,any_depth


def assessment(arm,truth):
    check(arm in (1,2,3) and truth in (0,1,2,3))
    if truth not in (1,2):
        return 'absent' if truth==0 else 'mixed'
    if arm==3:
        return 'uncertain'
    return 'right' if arm==truth else 'wrong'


def cells():
    return dict(observed=Counter(),versions=Counter(),direct=Counter(),retained=Counter(),
                current=Counter(),visibility=Counter(),bounds={})


def add(row,entry,y):
    if entry is None:
        row['observed']['no_window'] += 1
        entry = (0,0,0,3,3,2)
    visible,warm,count,*values = entry
    group = f'{warm}/{visible}/{min(count,2)}'
    row['versions'][str(y)] += 1
    row['observed'][f'{visible}/{y}'] += 1
    if y in (1,2):
        row['visibility'][group+'/'+str(y)] += 1
    for name,pred in zip(('direct','retained','current'),values,strict=True):
        row[name][assessment(pred,y)] += 1


def finish(row):
    # Best deterministic singleton within this coarse server projection only.
    counts = row['visibility']
    keys = sorted({k.rsplit('/',1)[0] for k in counts})
    pairs = sum(min(counts[k+'/1'],counts[k+'/2']) for k in keys)
    total = sum(counts.values())
    row['bounds'] = dict(disjoint_opposite=pairs,correct_at_most=total-pairs,
                         evaluable=total,distinct_profiles=len(keys))
    for k in ('direct','retained','current'):
        check(sum(row[k].values())==sum(row['versions'].values()))
        check(sum(row[k][z]for z in ('right','wrong','uncertain'))==total)


def score(folder):
    check(a.c.digest(t.DEST)==LOCK)
    saved = json.loads(t.DEST.read_bytes())
    check(saved['pins']==t.pins() and saved['source']==t.SOURCE)
    versions = saved['records']
    tokens = dictionary(folder)
    groups = defaultdict(lambda:defaultdict(cells))
    authored = Counter()
    for label,origin,p in t.pages(folder):
        table = tokens.pop((origin,p['page_id']))
        q = p['reasks'][0]
        direct,any_depth = reference(table,q.get('answer',''))
        authored[f"{q.get('version','NA')}/{any_depth}"] += 1
        forecasts = versions.pop(t.identity(p))
        for cohort in (label,'main' if label in ('b2','b3') else 'earlier','all'):
            for depth,y in (('50',direct),('any',any_depth)):
                for key in ('early','full','margin'):
                    add(groups[cohort][depth+'/'+key],forecasts[key],y)
    check(not versions and len(tokens)==4 and sum(authored.values())==320)
    for name,group in groups.items():
        for row in group.values():
            finish(row)
            check(sum(row['versions'].values())==dict(all=320,main=108,earlier=212).get(
                  name,saved['groups'].get(name)))
    return dict(seal=LOCK,scorer=a.c.digest(Path(__file__)),source=t.SOURCE,groups=groups,
                author_vs_any=authored,corporate=None,receipt_clock=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
