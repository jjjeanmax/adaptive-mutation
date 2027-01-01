"""Known-line counterfactual. Freeze all code-free paths before matching returns.

No assignment oracle reaches predictor code. Each state stores only recent
operations, previous retirement flags and outstanding requests. A trusted
request binding selects one branch and keeps its history on later requests.
Only aggregate hashes are persisted.
"""
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from capture445 import c, notice, require, sequence, training, seal_digest, load, RULES

ARMS = ("reference", "forecast", "backoff")
COLUMNS = tuple(RULES.index(m) for m in ARMS)


def freeze(events, answer, swap=0):
    """Enumerate every possible branch before consulting the reference.

    An event is (operation, retirement mark) or (None, anonymous return lane).
    The mark of this call has no influence on the prediction for this call.
    """
    states = (((), (), None, None),)
    frames, merged = [], []
    for op, value in events:
        edges, following = [], {}
        if op is None:
            lane = value ^ swap
            for src, state in enumerate(states):
                if state[2+lane] is None:
                    continue
                new = list(state)
                new[lane] = state[lane][-2:] + ((state[2+lane], None),)
                new[2+lane] = None
                dst = following.setdefault(tuple(new), len(following))
                edges.append((src, value, dst))
            frames.append((None, edges))
        else:
            masks = [[0, 0] for _ in RULES]
            for src, state in enumerate(states):
                for visible in (0, 1):
                    lane = visible ^ swap
                    if state[2+lane] is not None:
                        continue
                    outputs = answer(state[lane], op)
                    for key, mask in enumerate(outputs):
                        masks[key][visible] |= mask
                    new = list(state)
                    new[2+lane] = (op, value)
                    dst = following.setdefault(tuple(new), len(following))
                    edges.append((src, visible, dst, tuple(outputs[i] for i in COLUMNS)))
            merged.append(masks)
            frames.append((tuple(masks[i] for i in COLUMNS), edges))
        require(following)
        states = tuple(following)
    require(all(a is b is None for _, _, a, b in states))
    return frames, merged


def capture(smoke=False):
    (_, answer), info = training()
    blocks, pins, projected = [], [], []
    for src, _, row, rec in c.inputs(False):
        events = [(None, c.ref.ACTORS.index(e["actor"])) if i is None
                  else (c.operation(e), notice(row, e))
                  for _, i, e in sequence(row)]
        frames, merged = freeze(events, answer)
        # Flip physical lane names, including the state histories, then
        # project to original coordinates. Every branch must be identical.
        require((frames, merged) == freeze(events, answer, 1))
        projected.append(seal_digest((src, rec["id"], merged)))
        bundle = (src, rec["id"], frames)
        pins.append(seal_digest(bundle))
        blocks.append(zlib.compress(json.dumps(bundle, separators=(",", ":")).encode(), 1))
        if smoke and len(blocks) == 5:
            break
    seal = dict(methods=list(ARMS), blocks=len(pins), observations=seal_digest(pins),
                projected445=seal_digest(projected), training=info)
    if not smoke:
        old = load("seal445.json")
        require(seal["projected445"] == old["observations"] and len(pins) == old["blocks"])
    return blocks, pins, seal


def save(name, value):
    with (HERE/name).open("x", encoding="utf8", newline="\n") as f:
        json.dump(value, f, sort_keys=True, indent=1)
        f.write("\n")


if __name__ == "__main__":
    require(sys.argv[1:] in (["--freeze"], ["--score"], ["--verify"], ["--smoke"]))
    arg = sys.argv[1]
    blocks, pins, seal = capture(arg == "--smoke")
    print(seal, flush=True)
    if arg == "--freeze":
        save("known446seal.json", seal)
    else:
        if arg != "--smoke":
            require(load("known446seal.json") == seal)
        from known446score import score
        doc = dict(seal=seal, **score(blocks, pins, arg == "--smoke"))
        if arg == "--score":
            save("known446.json", doc)
        if arg != "--smoke":
            require(doc == load("known446.json"))
        print(doc["groups"]["total"]["unresolved"])
