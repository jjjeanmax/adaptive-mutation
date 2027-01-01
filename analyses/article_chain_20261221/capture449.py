"""449. Separate conditional phase prediction with two anonymous histories."""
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
from capture448 import frames, inputs, pair_indices
from phase_ordinary448 import added
from phase_joint449 import Joint, MODES, features

METHODS = ("backoff", "late") + MODES


def fit_control():
    x,y = [], []
    for src, _, row, rec in c.inputs(True):
        require(src in ("r04", "r05"))
        seq = sequence(row)
        labels = [r["time_s"] for r in row["truth"]]
        links = c.ref.compatibility(c.ref.direct(row), row["clients"])
        pairs = pair_indices(seq)
        slots = frames(inputs(row, seq))
        for t, i, _ in seq:
            if i is None:
                continue
            views = next(slots)
            if t >= row["observation_end_s"]:
                continue
            z = bisect_right(labels,t)-1
            require(z >= 0)
            for lane, role in enumerate(c.ref.ACTORS):
                if links[i][0] == role or i in pairs:
                    for view in views:
                        if view[lane] is not None:
                            x.append(features(view,lane))
                            y.append(row["truth"][z]["state"] if lane else 0)
        require(next(slots,None) is None)
    require(len(x) == 116742)
    def combined(stream):
        for views in frames(stream):
            yield tuple(tuple(features(v,i) for i in (0,1)) for v in views)
    model = Joint((x,y), list(added(combined)))
    require(model.sizes["single"] == 937)
    return model


def resets(seq):
    clear = True
    for _, i, e in seq:
        if i is None:
            clear = True
        else:
            yield clear
            clear = False


def capture(smoke):
    import sklearn
    params, info = training()
    hooks = prior.Cache(prior.Training(prior.labelled()), params[1])
    forest = fit_control()
    sizes = dict(paired=116742, additional=forest.sizes)
    pins, blocks, checked = [], [], set()
    for src, _, row, rec in c.inputs(False):
        seq = sequence(row)
        feed = list(frames(inputs(row, seq)))
        if src not in checked:
            require(feed == list(frames(inputs(row, seq), 1)))
            forest.prepare(feed)
            reverse = [tuple(v[::-1] for v in views) for views in feed]
            require([tuple(b[::-1] for b in a) for a in forest.issue(reverse,resets(seq))]
                    == list(forest.issue(feed,resets(seq))))
            checked.add(src)
        forest.prepare(feed)
        issued = forest.issue(feed, resets(seq))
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
    counts = {m:Counter() for m in MODES}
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


def ordinary():
    from routine448 import cases
    from phase_lane_target448 import OPS
    frozen = load("routine448.json")["groups"]
    forest = fit_control()
    trials = list(cases())
    numbers = {}
    forest.prepare(v for _,_,_,feed in trials for v in feed)
    for tag, _, audit, views in trials:
        table = numbers.setdefault(tag, {})
        # Tested schedules are serial or simultaneous in pairs. Pending bits
        # are present on at least one free lane exactly on the second receipt.
        resets = [not any(row and any(row[len(OPS):2*len(OPS)]) for row in v[0]) for v in views]
        for (lane,op,status,k),masks in zip(audit,forest.issue(views,resets),strict=True):
            groups = ["other"] if lane else ["changed"]
            if not lane and op in "DC":
                groups.append("read")
            if not lane and op == "O" and not k and status == 200:
                groups.append("first_open")
            for g in groups:
                cell = table.setdefault(g, Counter())
                cell["n"] += 1
                for m, p in zip(MODES,masks,strict=True):
                    for key,v in (("bound",p[lane]),("union",p[0]|p[1])):
                        require(0 < v < 64)
                        cell[key+"_"+m+"_h"] += int(v==1)
                        cell[key+"_"+m+"_e"] += int(not v&1)
    for tag, table in numbers.items():
        for g, cell in table.items():
            for key, value in cell.items():
                if key == "n" or "_paired_" in key:
                    require(value == frozen[tag][g][key])
    return numbers


if __name__ == "__main__":
    require(sys.argv[1:] in (["--collect"],["--verify"],["--smoke"]))
    smoke = sys.argv[1] == "--smoke"
    blocks, pins, info = capture(smoke)
    seal = None
    if not smoke:
        if sys.argv[1] == "--collect":
            require(not (HERE/"results449.json").exists())
            seal = commit(pins,info,"seal449.json")
        else:
            seal = load("seal449.json")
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
        doc["ordinary"] = ordinary()
        ctrl = load("results448c.json")
        for src, table in doc["archive"].items():
            for m in METHODS[:5]:
                require(ctrl["archive"][src][m] == table[m])
    if sys.argv[1] == "--collect":
        with (HERE/"results449.json").open("x", encoding="utf8",newline="\n") as f:
            json.dump(doc,f,sort_keys=True, indent=1)
            f.write("\n")
    if not smoke:
        require(load("results449.json") == doc)
    print({k:(r["unresolved"]["bound"],r["unresolved"]["miss_bound"]) for k,r
           in doc["archive"]["total"].items()})
