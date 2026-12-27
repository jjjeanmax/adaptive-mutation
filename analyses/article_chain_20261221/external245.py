"""Audit only structured availability, never free text or attack details."""
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sys

REV = '909db9176f3d7236dcbe8e64f4a338bd8efe0e1f'
BLOB = 'cdf214205eab939cafd567c026ae93a208f4efb7'
OUT = Path(__file__).with_suffix('.json')


def columns(item):
    if isinstance(item,dict):
        for k,v in item.items():
            yield k
            yield from columns(v)
    elif isinstance(item,list):
        for row in item:
            yield from columns(row)


def precision(at):
    if len(at)==7:
        datetime.strptime(at,'%Y-%m')
        return 'month'
    if len(at)==10:
        datetime.strptime(at,'%Y-%m-%d')
        return 'day'
    datetime.strptime(at,'%Y-%m-%dT%H:%M%z')
    return 'minute'


def audit(data):
    items = data['incidents']
    if len(items)!=data['count'] or len({x['incident_id'] for x in items})!=len(items):
        raise ValueError('incomplete or duplicated export')
    by_level,auto = defaultdict(Counter),defaultdict(Counter)
    types = Counter()
    found = set()
    for x in items:
        types[x['incident_type']] += 1
        if x['incident_type']!='incident':
            continue
        found.update(columns(x))
        level = x['system']['autonomy_level']
        sequence = x.get('timeline',[])
        if any(set(row)!={'at','event'} for row in sequence):
            raise ValueError('new timeline field, review required')
        bins = Counter(precision(row['at']) for row in sequence)
        targets = [by_level[level]]
        if level=='fully-autonomous':
            targets.append(auto[x['confidence']])
        for tally in targets:
            tally.update(records=1, with_timeline=int(bool(sequence)),entries=len(sequence))
            tally.update(bins)
    return dict(revision=REV,blob=BLOB,generated_at=data['generated_at'],types=types,
                by_level=by_level,fully_autonomous=auto,field_names=sorted(found))


def verify(raw):
    git = b'blob '+str(len(raw)).encode()+b'\0'+raw
    if hashlib.sha1(git,usedforsecurity=False).hexdigest()!=BLOB:
        raise ValueError('different source revision or line endings')
    return audit(json.loads(raw))


if __name__=='__main__':
    source = sys.stdin.buffer.read() if sys.argv[1]=='-' else Path(sys.argv[1]).read_bytes()
    result = verify(source)
    if sys.argv[2:]==['--write']:
        with OUT.open('x',encoding='utf-8',newline='\n') as stream:
            json.dump(result,stream,indent=2,sort_keys=True)
            stream.write('\n')
    if json.loads(OUT.read_bytes())!=result:
        raise ValueError('aggregate mismatch')
    print(result['types'],result['by_level']['fully-autonomous'])
