"""One-pass evaluation. The predictor receives just one operation per call."""
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture445 import c, training, seal_digest, require, commit, load, sequence, notice
from capture446c import examples
from phase_pair_evidence446 import PairEvidence
from phase_first_evidence446 import Cache, Online, POLICIES


def observations(row):
    for _,i,e in sequence(row):
        if i is None:
            yield None, c.ref.ACTORS.index(e["actor"])
        else:
            yield c.operation(e), None
            yield False, notice(row,e)


def predict(params, hooks, events, flip=0):
    stream = Online(params, hooks)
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
    hooks = Cache(PairEvidence(examples()),params[1])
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
            require(not (HERE/"results446d.json").exists())
            seal = commit(pins,info,"seal446d.json")
        else:
            seal = load("seal446d.json")
        require(seal["observations"] == seal_digest(pins) and seal["blocks"] == len(pins)
                and all(seal[k] == v for k,v in info.items()))
    from score446c import score
    doc = dict(seal=seal, **score(blocks,pins,smoke,policies=POLICIES,early=True))
    if sys.argv[1] == "--collect":
        with (HERE/"results446d.json").open("x", encoding="utf8",newline="\n") as f:
            json.dump(doc,f,sort_keys=True, indent=1)
            f.write("\n")
    if not smoke:
        require(load("results446d.json") == doc)
    print({k:(r["unresolved"]["bound"],r["unresolved"]["miss_bound"]) for k,r
           in doc["archive"]["total"].items()})
