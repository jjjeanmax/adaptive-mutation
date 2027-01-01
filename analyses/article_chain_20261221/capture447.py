"""Marginalization over continuation orders, with previous completion codes only."""
from bisect import bisect_right
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture445 import c, training, seal_digest, require, commit, load
from capture446e import Training, Cache, labelled
from capture445 import sequence, notice
from phase_marginal447 import Estimates, Counts, cached, POLICIES


def rows():
    for src, _, row, rec in c.inputs(True):
        require(src in ("r04","r05"))
        for role in c.ref.ACTORS:
            events = [r for r in row["clients"] if r["actor"] == role]
            times = [r["time_s"] for r in events]
            h, last = (), 0
            for r in rec["rows"]:
                if r[5] != role:
                    continue
                count = bisect_right(times,r[7])
                require(count >= last and r[4] == events[count]["status"])
                past = (h + (None,)*(count-last))[-3:]
                op = c.a.operation(r)
                yield past, events[count-1]["status"] if count else None, op, r[6]
                h, last = past[-2:] + (op,), count+1


def setup():
    params,info = training()
    model = Training(labelled())
    counts = Counts(rows())
    require(all(sum(counts.table[u,None][a]) == n for (u,a),n in model.freq.items()))
    return (params, Cache(model,params[1]),cached(counts)),info


def observations(row):
    for _,i,e in sequence(row):
        if i is None:
            yield None, (c.ref.ACTORS.index(e["actor"]),e["status"])
        else:
            yield c.operation(e), None
            yield False, notice(row,e)


def predict(params, events, flip=0):
    stream = Estimates(*params)
    outputs = []
    for op, value in events:
        if op is None:
            stream.returned(value[0] ^ flip, value[1])
        elif op is False:
            stream.registered(value)
        else:
            result = stream.issue(op)
            outputs.append(tuple(v[::-1] for v in result) if flip else result)
    stream.check_end()
    return outputs


def capture(smoke):
    params,info = setup()
    blocks,pins = [],[]
    checked = set()
    for src,_,row,rec in c.inputs(False):
        events = observations(row)
        data = predict(params,events)
        if src not in checked:
            require(data == predict(params,observations(row),1))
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
            require(not (HERE/"results447.json").exists())
            seal = commit(pins,info,"seal447.json")
        else:
            seal = load("seal447.json")
        require(seal["observations"] == seal_digest(pins) and seal["blocks"] == len(pins)
                and all(seal[k] == v for k,v in info.items()))
    from score446c import score
    doc = dict(seal=seal, **score(blocks,pins,smoke,policies=POLICIES,early=True))
    if not smoke:
        ctrl = load("results446e.json")
        for src, table in doc["archive"].items():
            for m in POLICIES[:3]:
                require(ctrl["archive"][src][m] == table[m])
    if sys.argv[1] == "--collect":
        with (HERE/"results447.json").open("x", encoding="utf8",newline="\n") as f:
            json.dump(doc,f,sort_keys=True, indent=1)
            f.write("\n")
    if not smoke:
        require(load("results447.json") == doc)
    print({k:(r["unresolved"]["bound"],r["unresolved"]["miss_bound"]) for k,r
           in doc["archive"]["total"].items()})
