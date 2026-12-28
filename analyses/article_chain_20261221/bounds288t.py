"""Post hoc ceilings conditional on observed clocks and unmodified SQL deadlines."""
from collections import Counter, defaultdict
import json

from audit288t import check, digest, read, decode, audit


def count():
    check(digest('timing288t.json')=='5968e5848542f38b82b880d35bc141568a48970abb56dbd8fd9cd00c74b7175e')
    audit()
    raw=json.loads(read('timing288t.json'))
    samples=decode(raw['rows'].encode())
    jobs=decode(read('applications286.zb64'))['ledger']
    tally=defaultdict(Counter)
    for (_,rows),job in zip(samples,jobs,strict=True):
        for method,row in enumerate(rows):
            r=dict(zip(raw['fields'],row,strict=True))
            if r['which']==-1:
                continue
            counter=tally[f"{method}/{job['n']}"]
            t=r['activation']
            limit=min(t+min(r['left'],r['right']),t+250000001,r['end'])
            remaining=limit-t
            # Bound hypothetical improvements only if the other recorded
            # durations and the reader's end are unchanged.
            counter.update(n=1,
                after_view=int(r['snapshot']<limit),
                after_inputs=int(r['parts']<limit),
                after_model=int(r['prepared']<limit),
                after_recheck=int(r['verified']<limit),
                delivered=int(r['received']<limit),
                model_only=int(r['prepared']-r['parts']<remaining),
                downstream_only=int(r['received']-r['prepared']<remaining),
                zero_input=int(r['received']-r['parts']<remaining),
                zero_model=int(r['received']-t-(r['prepared']-r['parts'])<remaining))
    check(all(v['n']==256 for v in tally.values()))
    return tally


if __name__=='__main__':
    print(json.dumps(count(),sort_keys=True,indent=2))
