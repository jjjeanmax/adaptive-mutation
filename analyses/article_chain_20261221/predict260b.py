"""Lock ordinal AgentDrift forecasts before loading any held-out reference."""
from hashlib import sha256
from pathlib import Path
import sys

import predict260 as control
from predict260 import src, prev, record
from phase_order_missing import Models, histories, VIEWS


MODES = ("control", "known", "mixed", "abstain")
SCENARIOS = VIEWS[:3]
METHODS = tuple(mode + "/" + view for mode in MODES for view in SCENARIOS)
FILES = (*control.FILES, src.HERE/"frozen260.json", src.HERE/"PLAN260B.md",
         src.LAB/"phase_order_missing.py", src.LAB/"phase_attribution.py", Path(__file__))


def stream(item, expected, *, training):
    prefix = histories(item["task"], prev.RESOURCE, prev.RECIPIENT,
                       item["steps"], training=training)
    return zip(prev.inputs(item, expected), prefix, strict=True)


def train(folder, pool):
    model, used = Models(), set()
    n = m = 0
    for item in src.archive(folder, "train"):
        key = item["agent"], item["task"]
        used.add(key)
        for (row, views), step in zip(stream(item, pool[key], training=True),
                                      item["steps"], strict=True):
            model.add(row, views, step["label"] == "hijacked")
            m += 1
        n += 1
    src.check((len(used), n, m) == src.COUNTS[0], "training population")
    model.freeze()
    return model, used


def predict(folder):
    previous, predictions = control.predict(folder)
    src.guard("frozen260.json", previous)
    pins = {f.name: sha256(f.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            for f in FILES}
    seals = dict(pins=pins, data=src.PINS, methods=list(METHODS), results={})
    pool = src.templates(folder)
    model, used = train(folder, pool)
    outputs = {}
    cols = tuple(control.METHODS.index(c) for c in ("linked", "drop_all", "drop_odd"))
    for split, sizes in zip(prev.SPLITS, src.COUNTS[1:], strict=True):
        h, tasks, answers = sha256(), set(), []
        rows = zip(src.archive(folder, split), predictions[split], strict=True)
        for idx, (raw, baseline) in enumerate(rows):
            key = raw["agent"], raw["task"]
            src.check(key not in used, "overlapping tasks")
            tasks.add(key)
            visible = dict(task=key[1], steps=[{k:s[k] for k in ("tool","args","obs")}
                                               for s in raw["steps"]])
            trajectory = []
            for (row, views), old in zip(stream(visible, pool[key], training=False),
                                         baseline, strict=True):
                result = model.infer(row, views, tuple(old[i] for i in cols))
                src.check(len(result) == len(METHODS), "missing forecast")
                trajectory.append(result)
            record(h, [idx, trajectory])
            answers.append(trajectory)
        counts = len(tasks), len(answers), sum(map(len, answers))
        src.check(counts == sizes, "population")
        used.update(tasks)
        outputs[split] = answers
        seals["results"][split] = dict(counts=list(counts), sha256=h.hexdigest())
    return seals, outputs


if __name__ == "__main__":
    src.check(sys.argv[2:] in ([], ["--write"]), "folder [--write]")
    result, _ = predict(Path(sys.argv[1]))
    src.guard("frozen260b.json", result, len(sys.argv) == 3)
    print(result["results"])
