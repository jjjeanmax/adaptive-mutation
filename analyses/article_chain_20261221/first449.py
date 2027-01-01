"""First-receipt collisions on 448. No new predictors. Save only aggregates."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture448c import fit_control
from capture448 import c, sequence, inputs, frames, pair_indices, require, load
from capture447e import contexts
from phase_ordinary448 import added
from routine448 import cases

VIEWS = ("single","both","ordered","full","last_return","previous_other","present","class_other","class_previous")


def histories(events, intern):
    """Normalize return lane to same or other before encoding. No timestamps."""
    prev = [0,0]
    tails = [(),()]
    for kind, code, flag in events:
        if kind is not None:
            yield tuple(zip(tails,prev,strict=True))
        for j in (0,1):
            atom = (kind,code,flag if kind is not None else flag ^ j)
            prev[j] = intern.setdefault((prev[j],atom),len(intern)+1)
            tails[j] = tails[j][-13:] + (atom,)


def features(row,seq,intern):
    events = list(inputs(row,seq))
    for views, before in zip(frames(events), histories(events,intern),strict=True):
        lanes = views[0]
        result = []
        for j in (0,1):
            tail, prefix = before[j]
            one, both = lanes[j], (lanes[j],lanes[1-j])
            current = None if one is None else one[:8]
            last = next((side for op,_,side in reversed(tail) if op is None),None)
            other = lanes[1-j]
            prior = other[16:27] if other else ()
            coarse = (prior[0],prior[5],prior[8]) if prior else ()
            present = (any(current[n] and other[16+11*p+n] for n in range(8) for p in range(7))
                       if current and other else None)
            result.append((one,both,(both,tail),(current,prefix),
                           (one,last),(one,prior),(one,present),(one,coarse),(one,coarse,last)))
        yield views,result


def records(train,intern):
    for src,_,row,rec in c.inputs(train):
        seq = sequence(row)
        labels = [r["time_s"] for r in row["truth"]]
        links = c.ref.compatibility(c.ref.direct(row),row["clients"])
        end = row["observation_end_s"]
        pairs = pair_indices(seq)
        lines = [[r for r in rec["rows"] if r[5] == role] for role in c.ref.ACTORS]
        gaps = {r[7] for (_,_,h,_),r in zip(contexts(row,lines),sum(lines,[]),strict=True)
                if any(op is None for op,_ in h)}
        stream = list(features(row,seq,intern))
        indices = [(p,t,i) for p,(t,i,_) in enumerate(seq) if i is not None]
        batch = []
        for (p,t,i),(v,keys) in zip(indices,stream,strict=True):
            if t >= end:
                continue
            ref = links[i][0]
            z = bisect_right(labels,t)-1
            require(z >= 0)
            unknown = ref == "ambiguous"
            first = unknown and seq[p+1][1] is not None
            if unknown:
                require(i in pairs)
            for j,role in enumerate(c.ref.ACTORS):
                if not (role == ref or (i in pairs if train else unknown)):
                    continue
                require(keys[j][0] is not None)
                q = row["truth"][z]["state"] if j else 0
                batch.append((keys[j],q,first,t in gaps,src,unknown))
        yield stream,batch


def investigate():
    model = fit_control()
    extra = set(added(frames))
    require(len(extra) == 937)
    local = set()
    for tag,_,audit,views in cases():
        for (j,_,_,_),v in zip(audit,views,strict=True):
            local.add(v[0][j])
    intern = {}
    train = [defaultdict(int) for _ in VIEWS]
    for _,batch in records(True,intern):
        for keys,q,*_ in batch:
            for i,k in enumerate(keys):
                train[i][k] |= 1<<q
    focus = []
    counts = Counter()
    unique = [defaultdict(int) for _ in VIEWS]
    seen = [defaultdict(int) for _ in VIEWS]
    labels = [defaultdict(Counter) for _ in VIEWS]
    for stream,batch in records(False,intern):
        model.prepare(v for v,k in stream)
        for keys,q,first,gap,src,disputed in batch:
            a,b,_ = model.table[keys[0]]
            for i,k in enumerate(keys):
                seen[i][k] |= 1<<q
                if not first and not disputed:
                    unique[i][k] |= 1<<q
            counts["expanded"] += 1
            if first:
                for i,k in enumerate(keys):
                    labels[i][k][q] += 1
            if first or gap:
                counts["first" if first else "gap"] += 1
                focus.append((keys,q,first,src,a,b))

    require(counts == {"expanded":207106,"first":2320,"gap":6227})
    totals = defaultdict(Counter)
    strata = defaultdict(Counter)
    details = defaultdict(Counter)
    for keys,q,first,src,a,b in focus:
        truth = 1 << q
        wrong = not a & truth
        wrong_aug = not b & truth
        names = ["first" if first else "gap"]
        if first:
            names.append("first_q"+str(q))
            if wrong:
                names.append("first_error")
                strata["phase"]["q"+str(q)] += 1
                strata["source"][src] += 1
            if wrong_aug:
                names.append("first_aug_error")
        elif q in (0,2):
            names.append("gap_q"+str(q))
            if q==2 and wrong_aug:
                names.append("gap_q2_aug_error")
            if q==2 and wrong:
                names.append("gap_q2_error")
        for name in names:
            r = totals[name]
            r["n"] += 1
            r["paired_e"] += wrong
            r["aug_e"] += wrong_aug
            r["new_e"] += wrong_aug and not wrong
            r["old_only_e"] += wrong and not wrong_aug
            r["local_ordinary_match"] += keys[0] in local
            r["extra_ordinary_match"] += keys[0] in extra
            r["prev_multiple"] += any(sum(keys[0][16+11*p:24+11*p])>1 for p in range(7))
            for i,k in enumerate(keys):
                v = VIEWS[i]
                support = train[i].get(k,0)
                r[v+"_train"] += bool(support)
                r[v+"_train_exact"] += support==truth
                r[v+"_train_excludes"] += bool(support and not support&truth)
                r[v+"_all_collide"] += seen[i][k]!=truth
                r[v+"_linked_conflict"] += bool(unique[i].get(k,0) & ~truth)
                r[v+"_q0_q2"] += seen[i][k] & 5 == 5
                if first:
                    r[v+"_first_collide"] += len(labels[i][k])>1
    for v,z in zip(VIEWS,labels,strict=True):
        for group in z.values():
            n = sum(group.values())
            result = details[v]
            result["distinct"] += 1
            result["singleton"] += n==1
            result["mixed"] += len(group)>1
            result["min_nonhits"] += n-max(group.values())
    require(totals["first"]["paired_e"] == 94 and totals["first"]["aug_e"] == 106)
    require(totals["first"]["n"] == sum(totals["first_q"+str(i)]["n"] for i in range(6)))
    frozen = load("results448c.json")
    for mode in ("paired","aug"):
        first = frozen["position"][mode]
        require(first["first"] + first["both"] == totals["first"][mode+"_e"])
        for section in ("gap","gap_q2","gap_q0"):
            original = frozen["cuts"]["total"][section]
            for k in ("n",mode+"_e"):
                require(original[k] == totals[section][k])
    require(all(totals["first_error"][v+"_train_exact"] <= totals["first_error"][v+"_train"]
                for v in VIEWS))
    require(totals["gap_q2"]["paired_e"] == 4 and totals["gap_q2"]["aug_e"] == 6)
    return dict(counts=counts,groups=totals,errors=strata,first=details)


if __name__ == "__main__":
    require(sys.argv[1:] in (["--verify"],["--collect"]))
    d = investigate()
    if sys.argv[1:] == ["--collect"]:
        with (HERE/"first449.json").open("x",encoding="utf-8",newline="\n") as f:
            json.dump(d,f,sort_keys=True,indent=1)
            f.write("\n")
    require(load("first449.json") == d)
    print(d["errors"],d["first"])
