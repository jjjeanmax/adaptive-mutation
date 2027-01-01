"""448B. Causal union and score margins with no revision of prior outputs."""
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture446e as prior
from capture445 import c, notice, sequence, training, seal_digest, require, commit, load
from capture448 import frames, inputs, fit
from phase_companion448 import POLICIES, Companion, plausible

METHODS = ("backoff", "late") + POLICIES


def predict(seq, feed, forest, ratios):
    import numpy as np
    # Vectorized, pointwise scoring. Immutable before the first replay.
    keys = sorted({x for v in feed for x in v[0] if x is not None} - ratios.keys())
    if keys:
        model = forest.models["paired"]
        probs = model.predict_proba(np.asarray(keys, dtype=np.float32))
        ratios.update((k, plausible(p)) for k, p in zip(keys, probs, strict=True))
    forest.prepare(x for v in feed for x in v[0])
    step = Companion()
    items = iter(feed)
    for _, i, e in seq:
        if i is None:
            step.returned()
            continue
        lanes = next(items)[0]
        a, b = forest.table[lanes[0]], forest.table[lanes[1]]
        close = tuple(ratios[x] for x in lanes)
        yield step.issue((a[1],b[1]), close, (a[4],b[4]))
    require(next(items, None) is None)


def capture(smoke):
    import sklearn
    params, info = training()
    hooks = prior.Cache(prior.Training(prior.labelled()), params[1])
    forest, sizes = fit()
    ratios = {None: 0}
    pins, blocks, checked = [], [], set()
    for src, _, row, rec in c.inputs(False):
        seq = sequence(row)
        feed = list(frames(inputs(row, seq)))
        if src not in checked:
            require(feed == list(frames(inputs(row, seq), 1)))
            checked.add(src)
        issued = predict(seq, feed, forest, ratios)
        old = prior.predict(params, hooks, prior.observations(row))
        outputs = [(*base[:2], *values)
                   for base, values in zip(old, issued, strict=True)]
        bundle = (src, rec["id"], outputs)
        pins.append(seal_digest(bundle))
        blocks.append(zlib.compress(json.dumps(bundle, separators=(",", ":")).encode(), 1))
        if smoke and len(blocks) == 5:
            break
    return blocks, pins, dict(info, methods=list(METHODS), examples=sizes,
                              sklearn=sklearn.__version__)


def mixed(blocks):
    from capture447e import contexts
    from collision447e import PATTERN
    totals = {}
    for packet, (src, _, row, rec) in zip(blocks, c.inputs(False)):
        name, key, answers = json.loads(zlib.decompress(packet))
        require((name, key) == (src, rec["id"]))
        table = {e["received_s"]: v for e, v in zip(
            (e for _, i, e in sequence(row) if i is not None), answers, strict=True)}
        lanes = [[r for r in rec["rows"] if r[5] == role] for role in c.ref.ACTORS]
        for (i, _, h, op), r in zip(contexts(row, lanes), sum(lanes, []), strict=True):
            if (h, op) == PATTERN:
                tag = "q"+str(r[6])
                x = totals.setdefault(tag, Counter())
                x["n"] += 1
                for m, pair in zip(METHODS, table[r[7]], strict=True):
                    x[m+"_h"] += int(pair[i] == 1 << r[6])
                    x[m+"_e"] += int(not pair[i] & (1 << r[6]))
    return totals


def positions(blocks):
    # Only after the seal. Count worst exclusions by the receipt responsible.
    counts = {m:Counter() for m in POLICIES}
    for packet, (src, _, row, rec) in zip(blocks, c.inputs(False), strict=True):
        name, key, answers = json.loads(zlib.decompress(packet))
        require((name, key) == (src, rec["id"]))
        links = c.ref.compatibility(c.ref.direct(row), row["clients"])
        labels = [r["time_s"] for r in row["truth"]]
        seq = sequence(row)
        at = {i:p for (_,i,_),p in zip((u for u in seq if u[1] is not None), answers, strict=True)}
        for (t,i,_),(t2,j,_) in zip(seq,seq[1:]):
            if i is None or j is None or t2 >= row["observation_end_s"] or links[i][0] != "ambiguous":
                continue
            q = row["truth"][bisect_right(labels,t)-1]["state"]
            for k, m in enumerate(METHODS[2:], 2):
                bad = [not (at[b][k][0] & 1 and at[b][k][1] & (1<<q)) for b in (i,j)]
                counts[m][("ok", "first", "second", "both")[bad[0]+2*bad[1]]] += 1
    return counts


if __name__ == "__main__":
    require(sys.argv[1:] in (["--collect"],["--verify"],["--smoke"]))
    smoke = sys.argv[1] == "--smoke"
    blocks, pins, info = capture(smoke)
    seal = None
    if not smoke:
        if sys.argv[1] == "--collect":
            require(not (HERE/"results448b.json").exists())
            seal = commit(pins,info,"seal448b.json")
        else:
            seal = load("seal448b.json")
        require(seal["observations"] == seal_digest(pins) and seal["blocks"] == len(pins)
                and all(seal[k] == v for k,v in info.items()))
    from score446c import score
    doc = dict(seal=seal, **score(blocks,pins,smoke,policies=METHODS,early=True))
    if not smoke:
        doc["mixed"] = mixed(blocks)
        require({k:v["n"] for k,v in doc["mixed"].items()} == {"q0":52, "q2":4})
        doc["position"] = positions(blocks)
        for m, n in doc["position"].items():
            require(sum(n.values()) == 1160 and 1160-n["ok"] == doc["cuts"]["total"]["disputed_pairs"][m+"_e"])
        ctrl = load("results448.json")
        for src, table in doc["archive"].items():
            for m in METHODS[:3]:
                require(ctrl["archive"][src][m] == table[m])
    if sys.argv[1] == "--collect":
        with (HERE/"results448b.json").open("x", encoding="utf8",newline="\n") as f:
            json.dump(doc,f,sort_keys=True, indent=1)
            f.write("\n")
    if not smoke:
        require(load("results448b.json") == doc)
    print({k:(r["unresolved"]["bound"],r["unresolved"]["miss_bound"]) for k,r
           in doc["archive"]["total"].items()})
