"""Capture unlabeled receiver comparisons. Publish aggregate hashes only."""
from collections import Counter
import csv
from hashlib import sha256
import json
from operator import itemgetter
from pathlib import Path
import sys

import capture217b as ref
from capture217b import HERE, LAB, check, update
from phase_case_receiver import ReceiverHistory

LOCK = HERE / "sealed226.json"
DETAIL = ("ApplicationId", "OAuthApplicationId", "ResourceIdName", "ResourceType",
          "AntispamDirection")
EXTRA = ("Url", "IpAddress", "FolderPath", "FileName", "EmailClusterId",
         "OSFamily", "OSVersion", "CountryCode")
OLD = json.loads(ref.LOCK.read_bytes())


def extract(path, orgs=None, fillers=None):
    """As in 217B, but retain two additional views of the earliest tied rows."""
    first = {}
    reference = orgs is None
    with path.open(encoding="utf-8-sig", newline="") as src:
        header = next(csv.reader(src))
    take = itemgetter(*(header.index(k) for k in DETAIL))
    more = itemgetter(*(header.index(k) for k in EXTRA))
    pool = {}

    def add_context():
        for record in ref.rows(path, reference=reference):
            key, stamp, fields, _, by_type, row = record
            if reference or key[0] in orgs:
                slot = first.get(key)
                if slot is None or stamp < slot[0]:
                    first[key] = slot = (stamp, set(), set())
                if stamp == slot[0]:
                    token = (fields, take(row))
                    token = pool.setdefault(token, token)
                    slot[1].add(token)
                    if not reference:
                        obj = row[by_type[fields[4]]] if fields[4] in by_type else ""
                        slot[2].add((token, more(row), obj))
            yield record

    cards, labels, blocked, other = ref.collect(add_context(), included_orgs=orgs,
                                                fillers=fillers)
    check(cards.keys() == first.keys(), "case coverage")
    for key, (stamp, small, full) in first.items():
        check(ref.stamp_of(stamp) == cards[key][0], "first time")
        first[key] = tuple(sorted(small)), tuple(sorted(full))
    return cards, labels, blocked, other, first


def population(source, target):
    base, labels, blocked, _, contexts = extract(source)
    orgs = {k[0] for k in base}
    check(len(base) == 303220 and len(orgs) == 4400 and
          Counter(labels.values()) == {ref.TP:62540, ref.BP:148215, ref.FP:92465},
          "reference")
    history = sorted((end, k, sig, contexts[k][0], labels[k] == ref.TP)
                     for k, (_, end, sig, _) in base.items() if labels[k] in (ref.TP, ref.BP))
    keys = set(base)
    del labels, base, contexts
    print("Reference", len(history), flush=True)
    data, _, _, other, contexts = extract(target, orgs, blocked)
    check(not keys.intersection(data) and len(data) == OLD["cases"] and other == 7230
          and len({k[0] for k in data}) == OLD["orgs"], "target")
    print("Target", len(data), flush=True)
    return history, data, contexts


def predict(history, data, contexts, lag):
    model = ReceiverHistory()
    cursor = 0
    gap = lag * ref.DAY
    for at, key in sorted((card[0], k) for k, card in data.items()):
        while cursor < len(history) and history[cursor][0] + gap < at:
            end, old, signal, detail, positive = history[cursor]
            model.receive(end + gap, old[0], signal, detail, positive)
            cursor += 1
        signal = data[key][2]
        answer = model.observe(at, key[0], signal, contexts[key][0], complete=True)
        yield key, answer


def freeze(source, target):
    files = (HERE / "PLAN226.md", Path(__file__), LAB / "phase_case_receiver.py",
             LAB / "phase_case_resolution.py", LAB / "phase_case_context.py",
             HERE / "capture217b.py", ref.LOCK, HERE / "sealed208.json",
             HERE / "outside_outcomes" / "soc65" / "guide.py")
    code = {p.name:sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            for p in files}
    for name in set(code).intersection(OLD["code"]):
        check(OLD["code"][name] == code[name], "reference code changed")
    history, data, contexts = population(source, target)
    pairs, ties, odds = ref.matched(data)
    grouping = sha256()
    for pair in pairs:
        update(grouping, pair)
    check(grouping.hexdigest() == OLD["matching"] and len(pairs) == OLD["pairs"]
          and ties == OLD["ties"] and odds == OLD["unpaired"], "pair matching")
    samples = sha256()
    for key in sorted(data):
        update(samples, (key, data[key], contexts[key]))
    forecasts = {}
    stamps = {}
    for lag in ref.DELAYS:
        state = sha256()
        results = {}
        for key, answer in predict(history, data, contexts, lag):
            update(state, (key, answer))
            results[key] = answer
        check(len(results) == OLD["cases"], "incomplete answers")
        forecasts[lag] = results
        stamps[str(lag)] = state.hexdigest()
        print("Predictions", lag, len(results), flush=True)
    lock = dict(code=code, predictions=stamps, inputs=samples.hexdigest(),
                matching=grouping.hexdigest(), pairs=len(pairs), target=OLD["target"],
                reference=OLD["source"], cases=len(data))
    return lock, forecasts, pairs, contexts


if __name__ == "__main__":
    check(sys.argv[3:] in ([], ["--write"]), "reference target [--write]")
    ref.save(LOCK, freeze(Path(sys.argv[1]), Path(sys.argv[2]))[0], bool(sys.argv[3:]))
