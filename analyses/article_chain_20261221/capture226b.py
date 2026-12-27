"""Prediction pass for 226B. Use the paired population of 217B and 226."""
from collections import Counter
import csv
from hashlib import sha256
import json
from operator import itemgetter
from pathlib import Path
import sys
from typing import NamedTuple

import capture226 as c
from capture226 import check, ref, HERE
from phase_case_cross_signal import CrossSignal
from phase_case_resolution import ResolvedHistory, Vote

LOCK = HERE / "sealed226b.json"


class Record(NamedTuple):
    local: Vote
    detailed: Vote
    local_counts: tuple
    matched_counts: tuple
    fields: tuple
    status: str


def reference_contexts(path, keep):
    """Use only the first published rows, never a later occurrence in a case."""
    with path.open(encoding="utf-8-sig", newline="") as src:
        header = next(csv.reader(src))
    take = itemgetter(*(header.index(k) for k in c.DETAIL))
    more = itemgetter(*(header.index(k) for k in c.EXTRA))
    first = {}
    for key, stamp, fields, _, _, row in ref.rows(path, reference=True):
        if key not in keep:
            continue
        slot = first.get(key)
        if slot is None or stamp < slot[0]:
            first[key] = slot = (stamp, set())
        if stamp == slot[0]:
            slot[1].add(((fields, take(row)), more(row), ""))
    check(first.keys() == keep, "context source")
    return {key:tuple(sorted(values)) for key, (_, values) in first.items()}


def predict(history, old, data, contexts, lag):
    model = ResolvedHistory()
    cross = CrossSignal()
    cursor = 0
    gap = lag * ref.DAY
    for at, key in sorted((card[0], k) for k, card in data.items()):
        while cursor < len(history) and history[cursor][0] + gap < at:
            end, other, sig, _, positive = history[cursor]
            model.receive(end + gap, other[0], sig, (), positive)
            cross.receive(end + gap, other[0], sig, old[other], positive)
            cursor += 1
        signal = data[key][2]
        local = model.observe(at, key[0], signal, (), complete=True)[1]
        local_counts = tuple(model._local.get((key[0], signal), (0, 0)))
        v = cross.observe(at, key[0], signal, contexts[key][1], local, complete=True)
        lost = cross.observe(at, key[0], signal, (), local, complete=False)
        check(lost.answer == local and lost.status == "incomplete", "dropout")
        yield key, Record(local, v.answer, local_counts, v.counts, v.fields, v.status)


def freeze(source, target):
    base = json.loads(c.LOCK.read_bytes())
    for name in ("capture226.py", "capture217b.py", "phase_case_resolution.py",
                 "phase_case_context.py"):
        path = (c.LAB if name.startswith("phase") else HERE) / name
        check(base["code"][name] == sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
              "changed population code")
    history, data, contexts = c.population(source, target)
    pairs, _, _ = ref.matched(data)
    grouping = sha256()
    for pair in pairs:
        ref.update(grouping, pair)
    check(grouping.hexdigest() == base["matching"], "pair matching")
    samples = sha256()
    for key in sorted(data):
        ref.update(samples, (key, data[key], contexts[key]))
    check(samples.hexdigest() == base["inputs"], "changed observations")
    prior = reference_contexts(source, {k for _, k, _, _, _ in history})
    stamps = {}
    forecasts = {}
    for lag in ref.DELAYS:
        state = sha256()
        results = {}
        for key, answer in predict(history, prior, data, contexts, lag):
            ref.update(state, (key, answer))
            results[key] = answer
        check(len(results) == base["cases"], "coverage")
        forecasts[lag] = results
        stamps[str(lag)] = state.hexdigest()
        print("Predictions", lag, len(results), Counter(x.status for x in results.values()),
              flush=True)
    files = (HERE / "PLAN226B.md", c.LOCK, Path(__file__), c.LAB / "phase_case_cross_signal.py")
    code = {p.name:sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest() for p in files}
    return dict(code=code, predictions=stamps, cases=len(data),
                matching=grouping.hexdigest(), inputs=samples.hexdigest()), forecasts, pairs


if __name__ == "__main__":
    check(sys.argv[3:] in ([], ["--write"]), "reference target [--write]")
    ref.save(LOCK, freeze(Path(sys.argv[1]), Path(sys.argv[2]))[0], bool(sys.argv[3:]))
