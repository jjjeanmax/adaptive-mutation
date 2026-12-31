"""396Б. Ретроспективная проверка по метаданным попыток TanStack Router."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import NamedTuple
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener


MARKED = ((25613093674, 4), (25691781302, 1))
DELAYS = (0, 1, 30, 60, 300)


class Attempt(NamedTuple):
    key: tuple
    start: int
    intervals: tuple


class Actors(NamedTuple):
    actor: int | None
    trigger: int | None


MISSING = Actors(None, None)


def seconds(value):
    return int(datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc).timestamp())


def positive(x):
    return type(x) is int and x > 0


def attempts(rows):
    """Deduplicate identical job records, retaining all jobs of each attempt."""
    seen, signatures = {}, {}
    intervals = defaultdict(list)
    for row in rows:
        key = row["run"], row["attempt"]
        job = row["job"]
        if not all(map(positive, (*key, job))):
            raise ValueError("invalid identifiers")
        start = seconds(row["started"])
        signature = start, row["created"], row["revision"]
        if signatures.setdefault(key, signature) != signature:
            raise ValueError("inconsistent attempt")
        active, closed = seconds(row["active"]), seconds(row["closed"])
        if not seconds(row["created"]) <= start <= active <= closed:
            raise ValueError("inconsistent times")
        record = key, active, closed
        if job in seen:
            if seen[job] != record:
                raise ValueError("inconsistent job")
            continue
        seen[job] = record
        intervals[key].append((active, closed))
    return sorted((Attempt(key, signatures[key][0], tuple(span))
                   for key, span in intervals.items()), key=lambda x: (x.start, x.key))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def metadata(item, opener):
    run, number = item.key
    path = f"https://api.github.com/repos/TanStack/router/actions/runs/{run}/attempts/{number}"
    try:
        req = Request(path, headers={"Accept": "application/vnd.github+json"})
        with opener.open(req, timeout=20) as reply:
            data = json.loads(reply.read(1_000_000))
        if (data["id"] != run or data["run_attempt"] != number
                or seconds(data["run_started_at"]) != item.start):
            return MISSING, "mismatch"
        ids = [(data.get(field) or {}).get("id") for field in ("actor", "triggering_actor")]
        result = Actors(*(x if positive(x) else None for x in ids))
        return result, "complete" if None not in result else "partial"
    except HTTPError as exc:
        return MISSING, f"http_{exc.code}"
    except (URLError, OSError):
        return MISSING, "connection_error"
    except (AttributeError, ValueError, TypeError, KeyError):
        return MISSING, "invalid"


def any_true(values):
    unknown = False
    for value in values:
        if value is True:
            return True
        if value is None:
            unknown = True
    return None if unknown else False


def activity(intervals, at):
    # A future close has no effect on a present decision.
    def state(begin, end):
        if begin > at or end < at:
            return False
        if begin == at or end == at:
            return None
        return True
    return any_true(state(*span) for span in intervals)


def signals(item, items, cards):
    """Use only the strict prefix, except for the current attempt's own metadata."""
    t = item.start
    history = [a for a in items if a.start < t]
    prior = {cards[a.key].trigger for a in history}
    trigger = cards[item.key].trigger
    novel = None
    if trigger is not None:
        if trigger in prior:
            novel = False
        elif None not in prior:
            novel = True
    peers = [(a, activity(a.intervals, t)) for a in items
             if a.key[0] != item.key[0] and a.start <= t]

    def change(a, delta):
        if a.start + delta >= t + 1:
            return None
        actor, initiator = cards[a.key]
        return None if actor is None or initiator is None else actor != initiator

    result = dict(repeat=item.key[1] > 1, new_trigger=novel, changed=change(item, 0),
                  other_active=any_true(state for _, state in peers))
    for delay in DELAYS:
        # (active AND changed) with explicit unknown on either missing witness.
        def evidence():
            yield change(item, delay)
            for other, state in peers:
                if state is not False:
                    changed = change(other, delay)
                    yield changed if state is True or changed is False else None
        result[f"either_{delay}s"] = any_true(evidence())
    return result


def summarize(items, cards, marked=MARKED):
    if set(cards) != {item.key for item in items} or not set(marked) <= set(cards):
        raise ValueError("incomplete or extraneous attempt set")
    # Classification is independent of the late incident membership.
    forecasts = {item.key: signals(item, items, cards) for item in items}
    result = {}
    for group in ("all", "marked", "background"):
        keys = [k for k in forecasts if group == "all" or (k in marked) == (group == "marked")]
        out = {"n": len(keys), "missing_actor_fields": sum(None in cards[k] for k in keys)}
        for rule in next(iter(forecasts.values())):
            counts = Counter(forecasts[k][rule] for k in keys)
            out[rule] = dict(signal=counts[True], no_signal=counts[False], unknown=counts[None])
        result[group] = out
    triggers = [cards[k].trigger for k in marked]
    result["same_marked_trigger"] = None if None in triggers else triggers[0] == triggers[1]
    return result


def main():
    base = Path(__file__).parent
    rows = json.loads((base / "jobs296.json").read_text(encoding="utf-8"))["jobs"]
    items = attempts(rows)
    opener = build_opener(NoRedirect())
    cards, statuses = {}, Counter()
    for item in items:
        cards[item.key], status = metadata(item, opener)
        statuses[status] += 1
    result = summarize(items, cards)
    result["metadata"] = dict(statuses)
    result["source_rows"] = len(rows)
    result["unique_jobs"] = sum(len(a.intervals) for a in items)
    Path("actor396b.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                                      encoding="utf-8")


if __name__ == "__main__":
    main()
