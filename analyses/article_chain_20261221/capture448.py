"""448. Train lane-specific forecasts before resolving concurrent requests."""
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
from phase_lane_target448 import Trace, Forest, ARMS, FITS, VIEWS

METHODS = ("backoff", "late") + ARMS


def frames(events, flip=0):
    streams = [Trace() for _ in VIEWS]
    completed = sent = 0

    def codes(code, rank):
        return code, None if rank % 32 < 4 else code, None

    for kind, code, flag in events:
        if kind is None:
            for stream, status in zip(streams, codes(code, completed), strict=True):
                stream.returned(flag ^ flip, status)
            completed += 1
        else:
            features = tuple(stream.issue(kind) for stream in streams)
            yield tuple(view[::-1] for view in features) if flip else features
            for stream, status in zip(streams, codes(code, sent), strict=True):
                stream.registered(status, flag)
            sent += 1
    for stream in streams:
        stream.check_end()


def events(seq):
    for _, i, e in seq:
        if i is None:
            yield None, e["status"], c.ref.ACTORS.index(e["actor"])
        else:
            yield c.operation(e), e["status"], False


def inputs(row, seq):
    for (_, i, e), (op, code, flag) in zip(seq, events(seq), strict=True):
        yield op, code, flag if i is None else notice(row, e)


def pair_indices(seq):
    pending, pairs = [], set()
    for _, i, e in seq:
        if i is not None:
            if pending:
                require(len(pending) == 1)
                # With two anonymous serial clients the first receipt may
                # leave either request live. Use only a fresh double arrival.
                if pending[0] is not None:
                    pairs.update((pending[0], i))
            pending.append(i)
        elif len(pending) == 2:
            pending = [None]
        else:
            require(len(pending) == 1)
            pending.clear()
    require(not pending)
    return pairs


def fit():
    data = {tag: ([], []) for tag in FITS}
    summary = Counter()
    for src, _, row, rec in c.inputs(True):
        require(src in ("r04", "r05"))
        seq = sequence(row)
        labels = [r["time_s"] for r in row["truth"]]
        links = c.ref.compatibility(c.ref.direct(row), row["clients"])
        pairs = pair_indices(seq)
        slots = frames(inputs(row, seq))
        for t, i, e in seq:
            if i is None:
                continue
            views = next(slots)
            if t >= row["observation_end_s"]:
                continue
            ref = links[i][0]
            z = bisect_right(labels, t)-1
            require(z >= 0)
            for lane, role in enumerate(c.ref.ACTORS):
                q = row["truth"][z]["state"] if lane else 0
                for tag, use in zip(FITS, (role == ref, role == ref or i in pairs, True)):
                    if use:
                        for view in views:
                            if view[lane] is not None:
                                data[tag][0].append(view[lane])
                                data[tag][1].append(q)
                                summary[tag] += 1
        require(next(slots, None) is None)
    require(summary["own"] == 37936*3)
    return Forest(data), dict(summary)


def capture(smoke):
    import sklearn
    params, info = training()
    hooks = prior.Cache(prior.Training(prior.labelled()), params[1])
    forest, sizes = fit()
    pins, blocks, checked = [], [], set()
    for src, _, row, rec in c.inputs(False):
        seq = sequence(row)
        feed = list(frames(inputs(row, seq)))
        if src not in checked:
            require(feed == list(frames(inputs(row, seq), 1)))
            checked.add(src)
        forest.prepare(x for entry in feed for lanes in entry for x in lanes)
        old = prior.predict(params, hooks, prior.observations(row))
        outputs = [(*base[:2], *forest.issue(values))
                   for base, values in zip(old, feed, strict=True)]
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


if __name__ == "__main__":
    require(sys.argv[1:] in (["--collect"],["--verify"],["--smoke"]))
    smoke = sys.argv[1] == "--smoke"
    blocks, pins, info = capture(smoke)
    seal = None
    if not smoke:
        if sys.argv[1] == "--collect":
            require(not (HERE/"results448.json").exists())
            seal = commit(pins,info,"seal448.json")
        else:
            seal = load("seal448.json")
        require(seal["observations"] == seal_digest(pins) and seal["blocks"] == len(pins)
                and all(seal[k] == v for k,v in info.items()))
    from score446c import score
    doc = dict(seal=seal, **score(blocks,pins,smoke,policies=METHODS,early=True))
    if not smoke:
        doc["mixed"] = mixed(blocks)
        require({k:v["n"] for k,v in doc["mixed"].items()} == {"q0":52, "q2":4})
        ctrl = load("results446e.json")
        for src, table in doc["archive"].items():
            for m in METHODS[:2]:
                require(ctrl["archive"][src][m] == table[m])
    if sys.argv[1] == "--collect":
        with (HERE/"results448.json").open("x", encoding="utf8",newline="\n") as f:
            json.dump(doc,f,sort_keys=True, indent=1)
            f.write("\n")
    if not smoke:
        require(load("results448.json") == doc)
    print({k:(r["unresolved"]["bound"],r["unresolved"]["miss_bound"]) for k,r
           in doc["archive"]["total"].items()})
