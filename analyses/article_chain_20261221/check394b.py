"""Synthetic-only tests for retrospective cross-organization counts."""
from datetime import datetime, timedelta
from itertools import product
from random import Random

from capture394b import (GRADE, KEY, LABELS, Model, History, Counter, ambiguity,
                         grades, inputs, metrics, observations, np, pl, to_hour,
                         training_history)
from phase_case_profile import Alert


def check_history():
    a = Alert("A", "B", (("one", "two"),))
    memory = History(0)
    for h in (0, 23, 24, 25, 26):
        for org in (4, 8, 11):
            memory.add(org, "A", "B", h)
            memory.add(org, "A", "B", h)
    assert memory.lookup(4, a, 24) is None
    assert memory.counts(4, "A", "B", 25) == (2, 4)
    assert memory.counts(4, "A", "B", 26) == (2, 4)
    assert memory.counts(99, "A", "B", 25) == (3, 6)
    assert memory.lookup(4, a, 25) == (2, True)
    assert memory.lookup(4, Alert("A", None, ()), 25) is None
    rng = Random(394)
    for _ in range(1200):
        memory.add(rng.randrange(10), "A", "B", rng.randrange(100))
    count = 0
    for org, h in product(range(12), range(25, 131)):
        memory.lookup(org, a, h, verify=True)
        count += 1
    print("history windows", count)


def smoke():
    start = datetime(2026, 1, 1, 0, 0, 1)
    events = []
    for case in range(100):
        timestamp = (start + timedelta(hours=case)).isoformat() + "Z"
        for alert in range(1 + int(case == 20)):
            events.append(dict(OrgId=case % 7, IncidentId=case, AlertId=2*case+alert,
                               Timestamp=timestamp, Category="A", DetectorId="B",
                               EntityType="C", EvidenceRole="D", IncidentGrade=LABELS[case % 3]))
    df = pl.DataFrame(events)
    h, audit = training_history(df.drop(GRADE))
    assert h.start == to_hour(start.isoformat()) + 1 and audit["votes"] == 100
    grouped, meta, _ = observations(df)
    training = meta.join(grades(df), on=KEY).sort(KEY)
    batches = list(inputs(h, grouped, training))
    assert sum(len(batch) == 2 for _, batch in batches) == 1
    model = Model()
    for row, batch in batches:
        model.fit(batch, row[-1])
    model.freeze()
    audit = Counter()
    x = np.asarray([model.predict(batch, audit) for _, batch in batches])
    assert np.allclose(x.sum(axis=2), 1.0, atol=1e-12, rtol=0)
    assert audit["no_context"] == 27 and audit["eligible"] == 74
    y = np.array([LABELS.index(row[-1]) for row, _ in batches])
    idx = np.arange(len(y))
    org = meta["OrgId"].to_numpy()
    signatures = [((a.category, a.detector, a.profile), signal)
                  for _, batch in batches for a, signal in batch[:1]]
    summary = ambiguity(idx, signatures, y, org)
    assert summary["full"]["disjoint_pairs"] == 33
    assert summary["burst"]["disjoint_pairs"] <= summary["breadth"]["disjoint_pairs"]
    baseline = metrics(idx, x, y, org)
    assert baseline["n"] == 100 and baseline["organizations"] == 7
    print("synthetic cases", len(batches))


if __name__ == "__main__":
    check_history()
    smoke()
