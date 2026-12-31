"""Join the subsequent registration and report all substituted answers separately."""
from collections import Counter
from hot415 import truth,check
from capture415b import ARMS


def score(rows, docs):
    labels, stats = truth(docs)
    frequency = Counter(label[1] for label,_,_ in labels.values())
    result = {}
    for key, run in rows.items():
        counts = {r:{a:[0]*5 for a in ARMS} for r in frequency}
        seen = set()
        for i,j,proposals,guessed in run['records']:
            if (i,j) not in labels:
                continue
            y,_,_ = labels[i,j]
            check((i,j) not in seen)
            seen.add((i,j))
            for arm,x in zip(ARMS,proposals,strict=True):
                count = counts[y[1]][arm]
                count[2 if x is None else int(x!=y)] += 1
                if arm in guessed:
                    check(x is not None)
                    count[3+int(x!=y)] += 1
        check(seen==set(labels))
        for role,by_arm in counts.items():
            direct = by_arm['revoke']
            for arm,col in by_arm.items():
                check(sum(col[:3])==frequency[role])
                if arm in ('previous','recent','same_role'):
                    check(col[0]==direct[0]+col[3] and col[1]==direct[1]+col[4])
        result[key] = dict(classes=counts, attempts=run['attempted'])
    return dict(reference=dict(stats),roles=dict(frequency),n=len(docs),
                fields=['correct','wrong','uncertain','added_correct','added_wrong'],
                scores=result)
