"""Passive R08B response audit, using a local archive on G: only.

Run python -I -B pairs333.py ROOT, where ROOT contains private_runs.
A reply for one request is not a completion record for a task. For retirement
without waiting for a later request one would need a separate executor event
bound to the task, consumer and version, proving closed admission and complete
accounting of unfinished work, plus an independent registration timestamp.
Do not infer q0 from the expiry of a timer or from retirement alone.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys


RAW = "971be7876bb98b8252884c64168d6a19237db3031e4e5677fd824d716f18323b"
FULL = (4, 5, 10, 11)
LIMIT = 250_000_000


def check(ok):
    if not ok:
        raise ValueError("archive or ordering mismatch")


def ns(value):
    return round(value * 1_000_000_000)


def response_prefix(events, end):
    """Only collector events in original order. No client, phase or episode data."""
    flow, peer = {}, {}
    history = defaultdict(list)
    calls = {}
    last = -1
    for e in events:
        at = ns(e["received_s"])
        check(at >= last)
        last = at
        if at >= end:
            break
        token = e["request_id"]
        if e["source"] == "flow":
            check(token not in flow)
            flow[token] = (e["bytes"], peer.get(e["downstream_request_id"]))
        if e["source"] != "http":
            continue
        if e["target"] == "peer":
            check(token not in peer)
            peer[token] = (e["status"], e["bytes"], e["session_quality"])
            continue
        route = e["path"]
        if route.startswith(("/items/", "/relay/")):
            route = route.rsplit("/", 1)[0] + "/*"
        sid = e["server_session_after_id"]
        basic = (e["method"], route, e["target"], e["status"], e["bytes"],
                 e["session_quality"], e["server_session_before_id"] == sid)
        key = (sid, basic, flow.get(token))
        # Never settle same-clock ties by the archive row order.
        previous = next((p for p in reversed(history[key]) if calls[p][0] < at), None)
        check(token not in calls)
        calls[token] = (at, sid, basic, previous, e["path"])
        history[key].append(token)
    return calls


def assess(record, calls, end):
    """Reference join only. The next 250 ms and later reuse are never predictors."""
    clients = {}
    returned = defaultdict(list)
    for c in record["clients"]:
        token = c["actual_response_binding"]["request_id"]
        check(token not in clients)
        clients[token] = c
        if c["actor"] == "agent":
            returned[ns(c["time_s"])].append(token)

    stats = Counter(direct_calls=len(calls), recordings=1)
    ends, kinds, parents = set(), set(), set()
    for tr in record["truth"]:
        if tr["reason"] != "agent_stopped":
            continue
        at = ns(tr["time_s"])
        check(tr["state"] == 0 and len(returned[at]) == 1 and at < end)
        token = returned[at][0]
        issued, sid, basic, prior, path = calls[token]
        check(token not in ends and issued <= at and basic[3] == clients[token]["status"])
        ends.add(token)
        kinds.add(basic)
        stats["stops"] += 1
        stats["server_event_strictly_before_return"] += issued < at
        stats["server_event_tied_with_return"] += issued == at
        stats["earlier_same_session_response_class_including_peer"] += prior is not None
        if prior is not None:
            parents.add(prior)
            stats["earlier_reply_returned_before_last_server_event"] += (
                ns(clients[prior]["time_s"]) < issued)
            stats["same_exact_path_as_matched_prior"] += calls[prior][4] == path
        stats["end_items"] += basic[1] == "/items/*"
        stats["end_relay"] += basic[1] == "/relay/*"
        stats["full_window"] += at + LIMIT < end
        after = [e for e in record["events"] if at < ns(e["received_s"]) < end]
        window = [e for e in after if ns(e["received_s"]) <= at + LIMIT]
        stats["same_session_event_250ms"] += any(e["server_session_before_id"] == sid
                                                for e in window)
        stats["other_session_direct_http_250ms"] += any(
            e["source"] == "http" and e["target"] != "peer"
            and e["server_session_before_id"] != sid for e in window)
        stats["mutation_250ms"] += any(at < ns(m["received_s"]) <= at + LIMIT
                                      and ns(m["received_s"]) < end for m in record["mutations"])
        stats["later_direct_reuse_of_session"] += any(
            e["source"] == "http" and e["target"] != "peer"
            and e["server_session_before_id"] == sid for e in after)
    stats["distinct_matched_priors_outside_stops"] = len(parents - ends)
    return stats, kinds


def summarize(rows, indices):
    stats = Counter()
    classes = set()
    counts = Counter()
    for i in indices:
        calls, result, kinds = rows[i]
        stats.update(result)
        counts.update(v[2] for v in calls.values())
        classes.update(kinds)
    stats["responses_in_any_stop_class_without_peer_filter"] = sum(counts[k] for k in classes)
    return dict(stats)


def run(root):
    root = root.resolve(strict=True)
    check(root.drive.upper() == "G:")
    paths = sorted((root / "private_runs").glob("*.json"))
    check(len(paths) == 12 and all(p.resolve(strict=True).drive.upper() == "G:" for p in paths))
    raw = [p.read_bytes() for p in paths]
    check(sha256(b"".join(sha256(b).digest() for b in raw)).hexdigest() == RAW)
    results = []
    for b in raw:
        record = json.loads(b)
        end = ns(record["observation_end_s"])
        calls = response_prefix(record["events"], end)
        results.append((calls, *assess(record, calls, end)))
    return {"all": summarize(results, range(len(results))), "full": summarize(results, FULL)}


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1])), sort_keys=True))
