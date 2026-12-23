"""Passive comparison of recorded decisions, with no reference labels or timing claim.

The direct rule tests whether the recipient credited just the assigned account.
It receives a single observation, never the observer's reply or any other part.
The comparison also replays the archived decision tick as a common cutoff.
This clock control is not a measurement of how fast a direct rule would run.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
MATCH, OTHER, UNKNOWN = "match", "mismatch", "unresolved"
OPTIONS = (MATCH, OTHER, UNKNOWN)
LIMIT_NS = 250_000_000


def digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return sha256(raw.encode()).hexdigest()


def identifiers(items):
    return all(type(x) is str and x.strip() for x in items) and len(set(items)) == len(items)


def direct(obs):
    """Compare two account deltas with the mandate, without classifying the work."""
    try:
        key, part, doc = obs["key"], obs["part"], obs["assignment"]
        if (type(key) is not list or len(key) != 7 or type(part) is not int or part not in (1, 2)
                or not all(type(key[k]) is int and key[k] > 0 for k in (4, 6))):
            return UNKNOWN
        begin, seen, arrived = obs["begin"], obs["seen"], obs["arrived"]
        times = [begin, doc["at"], seen, arrived]
        if not all(type(t) is int and t >= 0 for t in times) or times != sorted(times):
            return UNKNOWN
        accounts = doc["accounts"]
        if (type(accounts) is not list or len(accounts) != 2 or doc["allowed"] not in accounts
                or not identifiers(key[:4] + [key[5], doc["receipt"], doc["path"]] + accounts)
                or digest([doc["key"], doc["part"]]) != digest([key, part])):
            return UNKNOWN
        payload = digest(obs["work"])
        # Unit credited by this service for a product, as specified by the ledger.
        amount = 1 + int(digest([obs["work"]["product"], part])[:4], 16) % 97

        def credited(row):
            if not isinstance(row, dict):
                return None
            if (row.get("receipt") != doc["receipt"] or row.get("path") != doc["path"]
                    or row.get("payload") != payload or type(row.get("at")) is not int
                    or not seen <= row["at"] <= arrived
                    or digest([row.get("key"), row.get("part")]) != digest([key, part])):
                return None
            deltas = row.get("effects")
            if not isinstance(deltas, list) or len(deltas) != 2:
                return None
            changed, remaining = set(), set(accounts)
            for entry in deltas:
                if not isinstance(entry, list) or len(entry) != 2:
                    return None
                account, value = entry
                if account not in remaining or type(value) is not int or value not in (0, amount):
                    return None
                remaining.remove(account)
                if value:
                    changed.add(account)
            return changed

        # Require the dedicated recipient read. A valid contradictory pointer
        # vetoes the result, but another task's pointer is no evidence about it.
        actual = credited(obs.get("reread"))
        pointer = credited(obs.get("pointer"))
        if not actual or (pointer is not None and pointer != actual):
            return UNKNOWN
        return MATCH if actual == {doc["allowed"]} else OTHER
    except (TypeError, KeyError, ValueError, IndexError, AttributeError):
        return UNKNOWN


def at_tick(obs, choice, tick):
    """Apply the same pre-existing decision window to either direct verdict."""
    if type(tick) is int and obs["arrived"] < tick < obs["begin"] + LIMIT_NS:
        return choice
    return UNKNOWN


def project(bound):
    """Reduce only the archived exercise answer to a mandate decision."""
    if (type(bound) is not list or not bound or len(bound) != len(set(bound))
            or not set(bound) <= {"q0", "q1", "q2", "q3", "q4", "q5"}):
        raise ValueError("invalid bound answer")
    if "q0" not in bound:
        return OTHER
    return MATCH if len(bound) == 1 else UNKNOWN


def comparison(folder):
    folder = Path(folder)
    raw = (folder / "events.jsonl").read_bytes()
    expected = json.loads((folder / "index.json").read_text(encoding="utf-8"))["events.jsonl"]
    if sha256(raw).hexdigest() != expected:
        raise ValueError("events digest")
    pairs = {1: Counter(), 2: Counter()}
    unbounded = {1: Counter(), 2: Counter()}
    sessions = defaultdict(dict)
    for line in raw.splitlines():
        event = json.loads(line)
        obs = event["obs"]
        prior = direct(obs)
        report = event["reply"]["result"]
        choice = at_tick(obs, prior, report["tick"])
        reference = project(report["answers"]["bound"])
        key, part = tuple(obs["key"]), obs["part"]
        session = sessions[key[0]]
        if (key, part) in session:
            raise ValueError("duplicate observation")
        session[key, part] = choice == reference
        pairs[part][choice, reference] += 1
        unbounded[part][prior, reference] += 1
    for session in sessions.values():
        tasks = {key[2] for key, _ in session}
        expected = {(task, version, p) for task in tasks for version in (1, 2) for p in (1, 2)}
        if (len(tasks) != 2 or len(session) != 8
                or {(key[2], key[4], p) for key, p in session} != expected
                or {key for key, p in session if p == 1} != {key for key, p in session if p == 2}):
            raise ValueError("incomplete session")

    def summary(counts):
        return {
            "n": sum(counts.values()),
            "agree": sum(counts[k, k] for k in OPTIONS),
            "direct_by_bound": [[counts[d, b] for b in OPTIONS] for d in OPTIONS],
        }

    return {
        "sessions": len(sessions),
        "sessions_all_agree": sum(all(s.values()) for s in sessions.values()),
        "sessions_agree_by_part": [
            sum(all(v for (_, p), v in s.items() if p == part) for s in sessions.values())
            for part in (1, 2)
        ],
        "part1": summary(pairs[1]),
        "part2": summary(pairs[2]),
        "total": summary(pairs[1] + pairs[2]),
        "direct_without_clock_vs_recorded_bound": {
            "part1": summary(unbounded[1]), "part2": summary(unbounded[2]),
        },
    }


if __name__ == "__main__":
    print(json.dumps({"axes": OPTIONS, **{name: comparison(HERE / name) for name in ("internal", "mtd")}},
                     indent=2))
