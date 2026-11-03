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

def stratified_family_split(records, *, seed=20261107, train=0.6, validation=0.2):
    """Stratify by scenario while keeping every family wholly within one split."""
    from collections import defaultdict
    import random
    if not 0 < train < 1 or not 0 < validation < 1 or train + validation >= 1:
        raise ValueError("invalid split fractions")
    by = defaultdict(set)
    for row in records:
        if not row.get("family_id") or not row.get("scenario"):
            raise ValueError("family_id and scenario are required")
        by[str(row["scenario"])].add(str(row["family_id"]))
    rng = random.Random(seed)
    out = {"train": set(), "validation": set(), "test": set()}
    for scenario, families in sorted(by.items()):
        families = sorted(families)
        if len(families) < 5:
            raise ValueError(f"scenario {scenario} needs at least five families")
        rng.shuffle(families)
        n = len(families); n_train = max(1, int(n * train)); n_val = max(1, int(n * validation))
        if n_train + n_val >= n:
            n_train, n_val = n - 2, 1
        out["train"].update(families[:n_train])
        out["validation"].update(families[n_train:n_train+n_val])
        out["test"].update(families[n_train+n_val:])
    if out["train"] & out["validation"] or out["train"] & out["test"] or out["validation"] & out["test"]:
        raise RuntimeError("family leakage detected")
    return out
