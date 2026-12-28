"""Replay the three Cline publication contexts offline with the unchanged 296 model."""
import json
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"))
from phase_release_snapshot import Branch


def ms(stamp):
    return int(round(datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp() * 1000))


def replay(data, lag, guard, missing=None):
    name = data["package"]
    updates = data["activity"]
    registrations = sorted((ms(t), v) for v, t in data["npm"].items())
    answers = []
    for when, version in registrations:
        cut = when - guard
        branch = Branch()
        observed = [a for a in updates if ms(a["timestamp"]) + lag < cut]
        if missing == "last":
            observed = observed[:-1]  # No later notice reveals the lost tail.
        if missing == "middle":
            del observed[1]
        events = []
        for update in observed:
            src = ms(update["timestamp"])
            events.append((src + lag, "update", (src, update["before"], update["after"])))
        if observed and missing != "manifest":
            last = observed[-1]
            head = last["after"]
            declared = data["cli/package.json"].get(head)
            if declared:
                events.append((ms(last["timestamp"]) + lag, "file", (head, name, declared)))
        if missing != "registry":
            events.extend((t, "publication", (t, name, v)) for t, v in registrations if t < cut)
        for arrival, method, args in sorted(events, key=lambda event: event[0]):
            getattr(branch, method)(arrival, *args)
        tied = any(ms(u["timestamp"]) + lag == cut for u in updates)
        answers.append("unknown" if tied else branch.decide(cut, name, version).context.value)
    return answers


def check():
    data = json.loads((HERE / "cline296.json").read_text(encoding="utf-8"))
    updates = data["activity"]
    if data["ref"] != "refs/heads/main" or data["package"] != "cline" or len(updates) != 11:
        raise ValueError("Unexpected source")
    if not all(a["after"] == b["before"] and ms(a["timestamp"]) < ms(b["timestamp"])
               for a, b in zip(updates, updates[1:])):
        raise ValueError("Discontinuous source")
    for v, t in sorted(data["npm"].items(), key=lambda pair: pair[1]):
        head = [u for u in updates if ms(u["timestamp"]) < ms(t)][-1]
        review_sha = data["npm_gitHead_for_review_only"][v]
        if review_sha is not None and review_sha != head["after"]:
            raise ValueError("Unexpected revision in retrospective check")
        print(v, head["after"][:8], data["cli/package.json"][head["after"]],
              "age_ms", ms(t) - ms(head["timestamp"]))
    expected = {
        None: ["declared", "conflict", "declared"],
        "last": ["declared", "conflict", "conflict"],
        "middle": ["unknown"] * 3,
        "manifest": ["unknown"] * 3,
        "registry": ["declared", "unknown", "declared"],
    }
    del data["npm_gitHead_for_review_only"]
    for missing, answers in expected.items():
        for lag in (0, 250, 1000, 5000, 10000, 30000, 60000):
            for guard in (0, 1000):
                result = replay(data, lag, guard, missing)
                if result != answers:
                    raise AssertionError((missing, lag, guard, result))
        print(missing or "complete", *answers)


if __name__ == "__main__":
    check()
