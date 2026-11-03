"""M8: split by whole independent scenario families to reduce leakage."""
from collections import defaultdict
import random
def split_by_family(records,*,seed=20261103,train=.6,validation=.2):
    if not 0<train<1 or not 0<validation<1 or train+validation>=1: raise ValueError("invalid split fractions")
    groups=defaultdict(list)
    for row in records:
        if not row.get("family_id"): raise ValueError("family_id required")
        groups[str(row["family_id"])].append(row)
    names=sorted(groups)
    if len(names)<5: raise ValueError("at least five families required")
    random.Random(seed).shuffle(names); n=len(names); a=max(1,int(n*train)); b=max(1,int(n*validation))
    if a+b>=n: a=n-2; b=1
    keys={"train":names[:a],"validation":names[a:a+b],"test":names[a+b:]}
    return {"families":keys,"records":{k:[r for f in v for r in groups[f]] for k,v in keys.items()},"seed":seed,"disjoint":len(set(keys["train"])|set(keys["validation"])|set(keys["test"]))==n and not(set(keys["train"])&set(keys["validation"]) or set(keys["train"])&set(keys["test"]) or set(keys["validation"])&set(keys["test"]))}
