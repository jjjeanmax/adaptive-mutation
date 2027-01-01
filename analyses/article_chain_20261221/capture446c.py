"""Paired order as a latent variable. Freeze results on all prefixes first."""
from bisect import bisect_right
from functools import lru_cache
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture445 import c, training, Stream, seal_digest, require, commit, load
from capture446b import observations
from phase_pair_evidence446 import PairEvidence, Admission, POLICIES


def examples():
    for src, _, row, rec in c.inputs(True):
        require(src in ("r04","r05"))
        for role in c.ref.ACTORS:
            times = [r["time_s"] for r in row["clients"] if r["actor"] == role]
            h, last = (), 0
            for r in rec["rows"]:
                if r[5] != role:
                    continue
                count = bisect_right(times,r[7])
                require(count >= last)
                past = (h + (None,)*(count-last))[-3:]
                op = c.a.operation(r)
                yield past, op
                h, last = past[-2:] + (op,), count+1


def prepare(params):
    model = PairEvidence(examples())
    require(sum(model.freq.values()) == 37936-974)

    @lru_cache(8192)
    def admit(states):
        return Admission(model, params[1], states)

    @lru_cache(32768)
    def early(states, op):
        return admit(states).first(op)
    return admit, early


def predict(params, hooks, events, flip=0):
    stream = Stream(*params)
    admit, early = hooks
    outstanding, previous = 0, None
    outputs = []
    for k,(i,e,flag) in enumerate(events):
        if i is None:
            stream.returned(e ^ flip)
            previous = None
            outstanding -= 1
            continue
        op = e[0]
        if outstanding == 0:
            states = frozenset(stream.cursor.stream.states)
            first = early(states, op)
            # Known together is an explicit counterfactual. No code, flag,
            # role or label from either submission enters the paired table.
            if k+1 < len(events) and events[k+1][0] is not None:
                other = events[k+1][1][0]
                batch = admit(states).paired(op, other)
                previous = (states, op)
            else:
                batch = None
        elif previous is not None:
            states, prior = previous
            batch = admit(states).paired(prior, op)
        else:
            batch = None
        b = stream.issue(op)[3]
        if batch is not None:
            inv, w, strong, guard = batch
            late = w if outstanding else b
            unknown = w if outstanding else first
            result = (b,inv,w,strong,guard,late,unknown,unknown)
        else:
            result = (b,)*7 + ((first if not outstanding else b),)
        outputs.append(tuple(v[::-1] for v in result) if flip else result)
        stream.observe(flag)
        outstanding += 1
        require(outstanding <= 2)
    stream.check_end()
    return outputs


def capture(smoke):
    params,info = training()
    hooks = prepare(params)
    blocks,pins = [],[]
    checked = set()
    for src,_,row,rec in c.inputs(False):
        events = list(observations(row))
        data = predict(params,hooks,events)
        if src not in checked:
            require(data == predict(params,hooks,events,1))
            checked.add(src)
        bundle = (src,rec["id"],data)
        pins.append(seal_digest(bundle))
        blocks.append(zlib.compress(json.dumps(bundle,separators=(",",":")).encode(),1))
        if smoke and len(blocks) == 6:
            break
    return blocks, pins, dict(info, methods=list(POLICIES))


if __name__ == "__main__":
    require(sys.argv[1:] in (["--collect"],["--verify"],["--smoke"]))
    smoke = sys.argv[1] == "--smoke"
    blocks, pins, info = capture(smoke)
    seal = None
    if not smoke:
        if sys.argv[1] == "--collect":
            require(not (HERE/"results446c.json").exists())
            seal = commit(pins,info,"seal446c.json")
        else:
            seal = load("seal446c.json")
        require(seal["observations"] == seal_digest(pins) and seal["blocks"] == len(pins)
                and all(seal[k] == v for k,v in info.items()))
    from score446c import score
    doc = dict(seal=seal, **score(blocks,pins,smoke))
    if sys.argv[1] == "--collect":
        with (HERE/"results446c.json").open("x", encoding="utf8",newline="\n") as f:
            json.dump(doc,f,sort_keys=True, indent=1)
            f.write("\n")
    if not smoke:
        require(load("results446c.json") == doc)
    print({k:(r["unresolved"]["bound"],r["unresolved"]["miss_bound"]) for k,r
           in doc["archive"]["total"].items()})
