"""Only aggregate information survives an offline evaluation of anonymised event times."""
from collections import Counter, defaultdict, deque
from datetime import datetime
from itertools import groupby
import argparse

from cloud_check import (HERE, ROLES, SIZE, SHA256, URL, COUNTS, require,
                         gzip, hashlib, BytesIO, json, urlopen)

MODES = ('constant','operation','history')


def stream(rows):
    """Emit the whole second before installing any events from that second."""
    times = defaultdict(deque)
    def second(event):
        t = datetime.fromisoformat(event['eventTime'].replace('Z','+00:00'))
        require(t.tzinfo is not None and t.microsecond==0,'second-resolution UTC required')
        return int(t.timestamp())
    last = -1
    for stamp,group in groupby(rows,second):
        require(last<stamp,'event order')
        last = stamp
        group = list(group)
        for obj in group:
            key = obj['eventSource'],obj['eventName']
            history = times[key[0]]
            while history and history[0][0]<stamp-60:
                history.popleft()
            feature = key+(bool(history),any(e for _,e in history))
            yield stamp,((),key,feature),obj['label']
        for obj in group:
            times[obj['eventSource']].append((stamp,'errorCode' in obj))


def paired(a,b,window=300):
    """Sorted sequences. An older item outside tolerance has no remaining match."""
    i=j=n=0
    while i<len(a) and j<len(b):
        if a[i]<b[j]-window:
            i+=1
        elif b[j]<a[i]-window:
            j+=1
        else:
            i+=1
            j+=1
            n+=1
    return n


def summarize(rows):
    past = [defaultdict(Counter) for _ in MODES]
    full = [defaultdict(lambda:[[],[]]) for _ in MODES]
    groups = {k:{r:[0,0,0] for r in ROLES} for k in MODES}
    first = None
    labels = Counter()
    for stamp,keys,role in stream(rows):
        if first is None:
            first = stamp//86400
        labels[role]+=1
        if role not in ROLES:
            continue
        i = ROLES.index(role)
        for name,all_rows,train,key in zip(MODES,full,past,keys):
            all_rows[key][i].append(stamp)
            counts = train[key]
            if stamp//86400<first+8:
                counts[i]+=1
            else:
                index = 2 if counts[i]==counts[1-i] else int(counts[i]<counts[1-i])
                groups[name][role][index]+=1
    require(labels==COUNTS,'role counts')
    out = {}
    for name,bins in zip(MODES,full):
        mixed = [(a,b) for a,b in bins.values() if a and b]
        out[name] = dict(cells=len(bins),mixed=len(mixed),
            overlap=[sum(len(x[i]) for x in mixed) for i in [0,1]],
            pairs=sum(min(len(a),len(b)) for a,b in mixed),
            within=sum(paired(a,b) for a,b in mixed),test=groups[name])
    return out


def online():
    with urlopen(URL,timeout=30) as f:
        wire=f.read(SIZE+1)
    require(len(wire)==SIZE and hashlib.sha256(wire).hexdigest()==SHA256,'hash')
    with gzip.GzipFile(fileobj=BytesIO(wire)) as data:
        return summarize(json.loads(line) for line in data)


def audit(results):
    require(set(results)==set(MODES),'comparison')
    totals = None
    previous = None
    for name in MODES:
        row=results[name]
        require(set(row['test'])==set(ROLES),'labels')
        counts=[]
        for r in ROLES:
            nums=row['test'][r]
            require(len(nums)==3 and all(type(n) is int and n>=0 for n in nums)
                    and sum(nums)<=COUNTS[r],'invalid split')
            counts.append(sum(nums))
        require(totals is None or totals==counts,'inconsistent denominator')
        totals=counts
        require(0<=row['within']<=row['pairs']<=min(row['overlap'])
                and row['mixed']<=min(row['cells'],row['pairs']),'pairing')
        if previous:
            require(previous['cells']<=row['cells'] and all(
                    previous[k]>=row[k] for k in ['pairs','within'])
                    and all(x>=y for x,y in zip(previous['overlap'],row['overlap'])),'partition')
        previous=row
    require(results['operation']['pairs']==114,'baseline mismatch')
    return totals


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--online',action='store_true')
    args=parser.parse_args()
    saved=json.loads((HERE/'prefix_totals.json').read_text('utf8'))
    if args.online:
        require(saved==online(),'event replay mismatch')
    print('held out',audit(saved))
    for k in MODES:
        print(k,saved[k])
