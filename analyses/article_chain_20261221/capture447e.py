"""Score known-lane positions on old records only after sealing outputs."""
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import file_digest
import json
from pathlib import Path
import sys
import tarfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from capture447 import c, training, require, commit, seal_digest, load
from capture447d import inputs
from phase_explicit_gap447 import ReturnVotes, METHODS


def validation():
    subset = {(src, key): lines for src, key, lines in inputs()}
    require(len(subset) == 48)
    for src in ("r04", "r05"):
        fname, pin, size = c.PINS[src]
        seen = set()
        with c.safe(c.ROOT/fname).open("rb") as f:
            require(file_digest(f, "sha256").hexdigest() == pin)
            f.seek(0)
            with tarfile.open(fileobj=f, mode="r|gz") as arc:
                for m in arc:
                    if not (m.isfile() and "/runs/" in m.name and m.name.endswith(".json")):
                        continue
                    key = Path(m.name).stem
                    require(key not in seen)
                    seen.add(key)
                    if (src, key) in subset:
                        row = json.load(arc.extractfile(m))
                        require(row["run_id"] == key and row["split"] == "validation")
                        yield src, key, row, subset.pop((src, key))
        require(len(seen) == size)
    require(not subset)


def split(train):
    for src, _, row, rec in c.inputs(train):
        lines = [[r for r in rec["rows"] if r[5] == role] for role in c.ref.ACTORS]
        yield src, rec["id"], row, lines


def contexts(row, lines):
    for idx, (role, line) in enumerate(zip(c.ref.ACTORS, lines, strict=True)):
        events = [e for e in row["clients"] if e["actor"] == role]
        times = [e["time_s"] for e in events]
        require(times == sorted(times))
        short, history, prev = (), (), 0
        for r in line:
            count = bisect_right(times, r[7])
            require(prev <= count < len(times))
            history = (history + tuple((None, e["status"]) for e in events[prev:count]))[-3:]
            op = c.a.operation(r)
            yield idx, short, history, op
            # Close only after the estimate. The current code checks alignment.
            require(events[count]["status"] == r[4])
            turn = (op, events[count]["status"])
            history = history[-2:] + (turn,)
            short = short[-2:] + (turn,)
            prev = count+1


def examples():
    for src, _, row, lines in split(True):
        require(src in ("r04", "r05"))
        for (_, _, h, op), r in zip(contexts(row, lines), sum(lines, []), strict=True):
            yield h, op, r[6]


def capture():
    params, info = training()
    data = list(examples())
    require(len(data) == info["training"] and
            sum(any(k is None for k, _ in h) for h, _, _ in data) == info["partial"])
    model = ReturnVotes(data, params[1])
    blocks, pins = [], []
    for group, records in (("validation", validation()), ("test", split(False))):
        for src, key, row, lines in records:
            out = [[], []]
            for i, short, history, op in contexts(row, lines):
                values = model.issue(short, history, op)
                out[i].append((any(a is None for a, _ in history), values))
            record = (group, src, key, out)
            pins.append(seal_digest(record))
            blocks.append((record, lines))
    require(len(blocks) == 324)
    return blocks, pins, dict(info, methods=list(METHODS))


def score(blocks, pins):
    result = defaultdict(lambda: defaultdict(lambda: defaultdict(Counter)))
    for (record, lines), pin in zip(blocks, pins, strict=True):
        require(seal_digest(record) == pin)
        group, src, _, out = record
        for i, line in enumerate(lines):
            prev = None
            for (gap, masks), r in zip(out[i], line, strict=True):
                q = r[6]
                phase = "q"+str(q)
                tags = ["all", phase]
                if not i:
                    tags.append("routine")
                if prev is not None and prev != q:
                    tags.extend(("change", "change_"+phase))
                prev = q
                if gap:
                    tags += ["gap" if k == "all" else "gap_"+k for k in tags]
                for method, v in zip(METHODS, masks, strict=True):
                    require(1 <= v <= 63)
                    stats = dict(n=1, h=int(v == 1 << q), e=int(not v & (1 << q)))
                    for part in (group, group+"_"+src):
                        for tag in tags:
                            result[part][tag][method].update(stats)
    reference = load("results447d.json")["metrics"]["joint"]
    for tag in ("all", "change", "routine", *("q"+str(i) for i in range(6)),
                *("change_q"+str(i) for i in range(6))):
        for k in ("n", "h", "e"):
            require(result["validation"][tag]["bound"][k] == reference[tag]["bound"][k])
    require(result["test"]["all"]["bound"]["n"] == 202466)
    require(result["test"]["gap"]["bound"]["n"] == 6227)
    return dict(result)


def main():
    require(sys.argv[1:] in (["--collect"], ["--verify"]))
    create = sys.argv[1] == "--collect"
    path = HERE/"results447e.json"
    require(not create or not path.exists())
    blocks, pins, info = capture()
    seal = commit(pins, info, "seal447e.json") if create else load("seal447e.json")
    require(seal["observations"] == seal_digest(pins) and seal["blocks"] == len(pins)
            and all(seal[k] == v for k, v in info.items()))
    doc = dict(seal=seal, metrics=score(blocks, pins))
    if create:
        with path.open("x", encoding="utf8", newline="\n") as f:
            json.dump(doc, f, sort_keys=True, indent=1)
            f.write("\n")
    require(doc == load("results447e.json"))
    for group in ("validation", "test"):
        print(group, doc["metrics"][group]["gap_q2"])


if __name__ == "__main__":
    main()
