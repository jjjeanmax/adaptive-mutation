"""A prefix-only forecast with changes estimated exclusively on training."""
from bisect import bisect_right
from functools import lru_cache
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture445 import c, training, seal_digest, require, commit, load
from capture446d import observations
from phase_transition446 import Causal, Guard, Training, POLICIES


def labelled():
    for src, _, row, rec in c.inputs(True):
        require(src in ("r04","r05"))
        for role in c.ref.ACTORS:
            times = [r["time_s"] for r in row["clients"] if r["actor"] == role]
            h, last, prev = (), 0, None
            for r in rec["rows"]:
                if r[5] != role:
                    continue
                count = bisect_right(times,r[7])
                require(count >= last)
                past = (h + (None,)*(count-last))[-3:]
                op = c.a.operation(r)
                yield past, op, prev, r[6]
                h, last, prev = past[-2:] + (op,), count+1, r[6]


class Cache:
    def __init__(self, model, answer):
        require(sum(model.freq.values()) == 37936-974)
        self.prepare = lru_cache(8192)(lambda states: Guard(model, answer, states))
        self.first = lru_cache(32768)(lambda states, op: self.prepare(states).propose(op))


def predict(params, hooks, events, flip=0):
    stream = Causal(params, hooks)
    outputs = []
    for op, value in events:
        if op is None:
            stream.returned(value ^ flip)
        elif op is False:
            stream.registered(value)
        else:
            result = stream.issue(op)
            outputs.append(tuple(v[::-1] for v in result) if flip else result)
    stream.check_end()
    return outputs


def capture(smoke):
    params,info = training()
    hooks = Cache(Training(labelled()),params[1])
    blocks,pins = [],[]
    checked = set()
    for src,_,row,rec in c.inputs(False):
        events = observations(row)
        data = predict(params,hooks,events)
        if src not in checked:
            require(data == predict(params,hooks,observations(row),1))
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
            require(not (HERE/"results446e.json").exists())
            seal = commit(pins,info,"seal446e.json")
        else:
            seal = load("seal446e.json")
        require(seal["observations"] == seal_digest(pins) and seal["blocks"] == len(pins)
                and all(seal[k] == v for k,v in info.items()))
    from score446c import score
    doc = dict(seal=seal, **score(blocks,pins,smoke,policies=POLICIES,early=True))
    if not smoke:
        ctrl = load("results446d.json")
        for src, table in doc["archive"].items():
            for m in POLICIES[:4]:
                require(ctrl["archive"][src][m] == table[m])
    if sys.argv[1] == "--collect":
        with (HERE/"results446e.json").open("x", encoding="utf8",newline="\n") as f:
            json.dump(doc,f,sort_keys=True, indent=1)
            f.write("\n")
    if not smoke:
        require(load("results446e.json") == doc)
    print({k:(r["unresolved"]["bound"],r["unresolved"]["miss_bound"]) for k,r
           in doc["archive"]["total"].items()})
