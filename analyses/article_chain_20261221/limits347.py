"""Post-hoc bounds on the labels compatible with identical database snapshots."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import random
import zlib

HERE = Path(__file__).resolve().parent
ROOT = Path("G:/dissertation/Lab02/series347")


def require(ok):
    if not ok:
        raise ValueError("unexpected archive or case structure")


def rows(name):
    raw = (ROOT / name).read_bytes()
    seal = json.loads((HERE / "seal347p.json").read_bytes())
    require(sha256(raw).hexdigest() == seal["files"][name])
    result = {}
    for case, mode, *row in json.loads(zlib.decompress(raw))["rows"]:
        if mode == "full":
            require(case not in result)
            result[case] = row
    require(set(result) == set(range(512)))
    return result


def estimate():
    before, after = rows("sink_before.z"), rows("sink_after.z")
    # Recover the private experimental role only to count labels, never in the key.
    rng = random.Random(277391)
    cases = []
    for _ in range(32):
        doc = rng.sample(range(100, 99999), 4)
        for changed in (False, True):
            for field in (3, 5):
                for allowed, additional in ((0, 1), (1, 0), (0, 0), (1, 1)):
                    cases.append((doc, changed, field, allowed, additional))
    rng.shuffle(cases)
    groups = defaultdict(Counter)
    seq = [Counter(), Counter()]
    for i, (doc, changed, field, allowed, additional) in enumerate(cases):
        rights, pair = before[i]
        recipient, db = after[i]
        version, initial, pre, post, source = db
        require([x for _, x in source] == doc and (initial != pre) == changed)
        require(rights == (list(range(5)) if allowed else [0]))
        require(sorted(x[0] for x in pair) == [0, 1])
        for pos, (client, _, begin, issued, first, received, done) in enumerate(pair):
            require(begin <= issued <= first <= received <= done)
            seq[pos].update(n=1, missing=client == recipient, early=issued < first)
            # Even allow the evaluator all values and both recipients' final rows.
            # Exclude scheduling, run index and hidden role.
            key = json.dumps([client, rights, version, initial, pre, post, source])
            label = field if client == recipient and additional else 0
            groups[key][label] += 1
    counts, conflicts = Counter(), Counter()
    for c in groups.values():
        counts.update(c)
        if len(c) > 1:
            require(c[0] == 1 and c[3] + c[5] == 1)
            conflicts.update(c)
        else:
            require(set(c) == {0})
    require(counts == {0: 768, 3: 128, 5: 128} and conflicts[0] == 256)
    budget = counts[0] // 20
    needed = sum((4 * counts[q] + 4) // 5 for q in (3, 5))
    return dict(groups=len(groups), counts=counts, ambiguous_pairs=conflicts[0],
                exact_ceiling=sum(max(c.values()) for c in groups.values()),
                q0_budget=budget, needed=needed, min_pairs_to_separate=needed-budget,
                balanced_per_phase=budget // 2, order=seq)


if __name__ == "__main__":
    print(json.dumps(estimate(), sort_keys=True))
