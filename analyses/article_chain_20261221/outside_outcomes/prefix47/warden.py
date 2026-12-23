"""Passive census of published IDEA timestamps. No actor, address, command or label export."""
import argparse
from collections import Counter
from datetime import datetime, timezone, timedelta
from hashlib import sha256
import json
import lzma
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
XZ = 'f859e18abb1d508f6c13641cc74f633eaa988c9cd3940258aa8e097671004be6'
JSONL = '30a6dc6c109a3f7e812b8191cfa1d493df0b60fe635984e25a520f5c73535b74'
EPS = 250_000  # microseconds
FIELDS = ('EventTime','DetectTime','CreateTime','CeaseTime')
PAIRS = ((0,1),(1,2),(0,2),(3,2),(3,1),(0,3))
STAMP = re.compile(r'\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.(\d{1,6}))?(?:Z|[+-]\d\d:\d\d)')
EPOCH = datetime(1970,1,1,tzinfo=timezone.utc)


def check(test):
    if not test:
        raise ValueError('inconsistent archive')


def clock(stamp):
    match = STAMP.fullmatch(stamp) if isinstance(stamp,str) else None
    if not match:
        raise ValueError('unexpected timestamp representation '+re.sub('[0-9]', '0', str(stamp))[:36])
    d = datetime.fromisoformat(stamp)-EPOCH
    return d//timedelta(microseconds=1),10**(6-len(match.group(1) or ''))


def bucket(value):
    if value<0:
        return 'negative'
    if not value:
        return 'zero'
    if value<EPS:
        return 'under'
    return 'boundary' if value==EPS else 'over'


def assess(left, right):
    delta = right[0]-left[0]
    # Sensitivity only. Suppose each recorded instant can move independently
    # by up to one unit of its displayed precision in either direction.
    lo, hi = delta-left[1]-right[1], delta+left[1]+right[1]
    uncertainty = ('reversed' if hi<0 else 'at_or_after' if lo>=EPS else
                   'in_time' if lo>=0 and hi<EPS else 'open')
    return bucket(delta),uncertainty


def measure(rows):
    fields = {k:Counter() for k in FIELDS}
    tables = {str(i)+str(j):Counter() for i,j in PAIRS}
    keys = Counter()
    coverage = Counter()
    n = 0
    for row in rows:
        n += 1
        check(row['Format']=='IDEA0')
        keys.update(row.keys())
        times = []
        for k in FIELDS:
            pair = clock(row[k]) if k in row else None
            fields[k][str(pair[1]) if pair else 'absent'] += 1
            times.append(pair)
        coverage[''.join('1' if x else '0' for x in times)] += 1
        for i,j in PAIRS:
            cell = tables[str(i)+str(j)]
            if times[i] is None or times[j] is None:
                cell['absent'] += 1
            else:
                point, sensitivity = assess(times[i],times[j])
                cell[point] += 1
                cell[sensitivity] += 1
                if times[i][1]==times[j][1]==1:
                    cell['both_microseconds'] += 1
    return dict(records=n,keys=keys,fields=fields,coverage=coverage,pairs=tables)


def scan(path):
    h = sha256()
    def stream():
        with lzma.open(path,'rb') as raw:
            for line in raw:
                h.update(line)
                yield json.loads(line)
    result = measure(stream())
    check(h.hexdigest()==JSONL)
    with path.open('rb') as src:
        from hashlib import file_digest
        check(file_digest(src,'sha256').hexdigest()==XZ)
    return dict(source=XZ,uncompressed=JSONL,**result)


def validate(result):
    n = result['records']
    check(result['source']==XZ and result['uncompressed']==JSONL and n>0)
    check(result['keys']['ID']==result['keys']['DetectTime']==n)
    coverage = result['coverage']
    check(sum(coverage.values())==n and all(len(k)==4 and set(k)<={'0','1'} for k in coverage))
    check(set(result['fields'])==set(FIELDS))
    for i,k in enumerate(FIELDS):
        counts = result['fields'][k]
        check(sum(counts.values())==n and result['keys'].get(k,0)==
              sum(v for s,v in coverage.items() if s[i]=='1')==n-counts.get('absent',0))
    check(set(result['pairs'])=={str(i)+str(j) for i,j in PAIRS})
    for i,j in PAIRS:
        cell = Counter(result['pairs'][str(i)+str(j)])
        expected = sum(v for s,v in coverage.items() if s[i]==s[j]=='1')
        check(all(type(v) is int and v>=0 for v in cell.values()))
        check(sum(cell[k] for k in ('negative','zero','under','boundary','over'))==expected)
        check(sum(cell[k] for k in ('reversed','at_or_after','in_time','open'))==expected)
        check(cell['absent']==n-expected and cell['both_microseconds']<=expected)
        check(cell['reversed']<=cell['negative'] and cell['in_time']<=cell['under'])
        check(cell['at_or_after']<=cell['over'])


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--xz',type=Path)
    parser.add_argument('--record',action='store_true')
    args = parser.parse_args()
    file = HERE/'warden.json'
    if args.xz:
        observed = scan(args.xz)
        validate(observed)
        if args.record:
            with file.open('x',encoding='utf-8') as out:
                json.dump(observed,out,sort_keys=True,indent=2)
                out.write('\n')
        check(observed==json.loads(file.read_bytes()))
    elif args.record:
        parser.error('record requires source')
    result = json.loads(file.read_bytes())
    validate(result)
    print(result['records'],result['pairs'])
