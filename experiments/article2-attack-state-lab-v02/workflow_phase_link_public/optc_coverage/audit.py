"""Aggregate the pinned OpTC annotation archive. Never export event contents."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from urllib.request import urlopen
from zipfile import ZipFile


REV = "64c9f9b2e1a15bf3c2789d89d93dc0724cb0d4fa"
URL = f"https://raw.githubusercontent.com/AT03380/optc-labels/{REV}/tasks/tasks.zip"
SIZE = 12_293_620
PIN = "b8ddd6d2d82ebbdc637f158cb7e7537c808ddd6968079653405844e1efc83c77"
PREFIX = "3095fd347e6e3b40fe4e7fc0570be2de58f01cf89ccbd956b7e2e4f8da87ba72"
KINDS = {
    "FILE/CREATE", "FILE/DELETE", "FILE/MODIFY", "FILE/READ", "FILE/RENAME", "FILE/WRITE",
    "FLOW/MESSAGE", "FLOW/START", "PROCESS/CREATE", "PROCESS/OPEN", "PROCESS/TERMINATE",
    "REGISTRY/ADD", "REGISTRY/REMOVE", "SHELL/COMMAND", "THREAD/REMOTE_CREATE",
}
# Field-name checks only. An opaque string in a payload cannot be a verified field.
FIELDS = {
    "task": {"taskid", "taskuuid", "jobid", "jobuuid", "assignmentid"},
    "session": {"sessionid", "sessionuuid", "session", "logonid", "loginsessionid"},
    "sid_unspecified": {"sid"},
    "transaction": {"transactionid", "transactionuuid", "traceid", "requestid", "txid"},
    "zones": {"sourcezone", "destinationzone", "srczone", "destzone", "dstzone", "zone", "zoneid"},
    "auth_or_session_result": {"authresult", "authstatus", "logonresult", "loginsuccess",
                               "sessionresult", "sessionsuccess", "success", "outcome", "status"},
    "start_and_end": {"starttime", "endtime"},
    "delivery_time": {"availableat", "availablens", "receivedat", "receivedns", "ingestiontime"},
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def archive(source=None):
    stream = source.open("rb") if source else urlopen(URL, timeout=90)
    with stream:
        raw = stream.read(SIZE + 1)
    require(len(raw) == SIZE and sha256(raw).hexdigest() == PIN
            and sha256(raw[:65536]).hexdigest() == PREFIX, "archive pin mismatch")
    with ZipFile(BytesIO(raw)) as z:
        require(z.namelist() == ["tasks.json"] and z.infolist()[0].file_size == 136_569_900,
                "unexpected archive structure")
        return json.loads(z.read("tasks.json"))


def utc(stamp):
    dt = datetime.fromisoformat(stamp)
    require(dt.tzinfo is not None, "event timestamp needs an explicit offset")
    return dt.astimezone(timezone.utc)


def kind(event):
    value = event["object"] + "/" + event["action"]
    require(value in KINDS, "unrecognized event kind")
    return value


def check_binding(card, events):
    """Reconstruct labeler/tasks.go, lines 305-344. First event, last process reference."""
    first, last = events[0], events[-1]
    process_key = last["objectID"] if kind(last) == "PROCESS/CREATE" else last["actorID"]
    require(first["id"] and card["event_id"] == first["id"]
            and card["timestamp"] == first["timestamp"] and card["object_id"] == process_key,
            "card and source reference disagree")
    require(all(e["actorID"] == card["actor_id"] and e["hostname"] == card["hostname"]
                for e in events), "mixed actor or host")


def date_counts(events):
    times = [utc(e["timestamp"]) for e in events]
    return {
        "distinct_timestamps": len(set(times)),
        "utc_dates": dict(sorted(Counter(t.date().isoformat() for t in times).items())),
    }


def field_counts(events):
    counts = dict.fromkeys(FIELDS, 0)
    for event in events:
        keys = {k.lower().replace("_", "").replace("-", "")
                for fields in (event, event.get("properties") or {}) for k in fields}
        for name, candidates in FIELDS.items():
            present = candidates <= keys if name == "start_and_end" else bool(keys & candidates)
            counts[name] += int(present)
    return counts


def verdict_counts(tagsets):
    """Deduplicate per event, keep conflicting and non-event labels separate."""
    counts = dict.fromkeys(("benign", "malicious", "conflict", "process_only", "unspecified"), 0)
    for tags in tagsets:
        votes = {v for s, v in tags if s == "event"}
        if votes:
            category = next(iter(votes)) if len(votes) == 1 else "conflict"
        else:
            category = "process_only" if tags else "unspecified"
        counts[category] += 1
    return counts


def type_only(classes):
    """Empirical upper bound for consistent event verdicts given only object/action."""
    count = correct = mixed_count = mixed_correct = 0
    mixed = []
    for name, row in classes.items():
        benign, malicious = (row["direct_verdicts"][v] for v in ("benign", "malicious"))
        count += benign + malicious
        correct += max(benign, malicious)
        if benign and malicious:
            mixed.append(name)
            mixed_count += benign + malicious
            mixed_correct += max(benign, malicious)
    return {"mixed_types": mixed, "all_labeled": count, "max_correct": correct,
            "mixed_labeled": mixed_count, "mixed_max_correct": mixed_correct}


def audit(cards):
    task_ids = set()
    card_ids = Counter()
    kinds = Counter()
    raw_counts = Counter()
    links = Counter()
    by_id, tags = {}, defaultdict(set)
    strict, ground_notes, event_ground_notes = set(), set(), set()
    event_scopes = Counter()
    for c in cards:
        require(c["task_id"] and c["task_id"] not in task_ids, "duplicate annotation id")
        task_ids.add(c["task_id"])
        if c.get("event_id"):
            card_ids[c["event_id"]] += 1
            utc(c["timestamp"])
        labels = set(c.get("labels") or ())
        scope = labels & {"event", "process"}
        require(len(scope) <= 1, "conflicting scope within a card")
        event_scopes[next(iter(scope), "unspecified")] += 1
        events = [json.loads(e) if isinstance(e, str) else e for e in (c.get("raw") or ())]
        if not events:
            if not c.get("event_id"):
                links["no_event"] += 1
                continue
            p = c["proces_table"]["process"]
            require((c["object"], c["action"]) == ("PROCESS", "CREATE")
                    and all(c[a] == p[b] for a, b in (
                        ("event_id", "event_id"), ("object_id", "object_id"),
                        ("actor_id", "parent_object_id"), ("timestamp", "create"),
                        ("hostname", "hostname"))), "invalid process summary")
            links["summary_only"] += 1
            continue

        check_binding(c, events)
        links["embedded"] += 1
        links["multiple_embedded"] += int(len(events) > 1)
        first = events[0]
        event_id = first["id"]
        kinds[kind(first)] += 1
        # Scope and analyst verdict stay together on the same card.
        attached = tags[event_id]  # retain unclassified references in the denominator
        if scope:
            for verdict in labels & {"malicious", "benign"}:
                attached.add((next(iter(scope)), verdict))
        if "ground" in labels and c.get("log"):
            ground_notes.add(event_id)
            if "event" in scope and labels & {"malicious", "benign"}:
                event_ground_notes.add(event_id)
        is_strict = any(e["id"] == event_id and e["objectID"] == c["object_id"] for e in events)
        if is_strict:
            strict.add(event_id)
            links["literal_three_ids"] += 1
        links["task_id_in_raw_values"] += int(any(c["task_id"] in e.values() for e in events))
        for e in events:
            require(e["id"] and by_id.setdefault(e["id"], e) == e, "one id has conflicting events")
            raw_counts[kind(e)] += 1

    direct = {eid: by_id[eid] for eid in tags}
    classes = {}
    for name in sorted(raw_counts):
        members = {eid for eid, e in by_id.items() if kind(e) == name}
        linked = members & direct.keys()
        classes[name] = {
            "embedded_occurrences": raw_counts[name], "distinct_embedded": len(members),
            "direct_cards": kinds[name], "distinct_direct": len(linked),
            "literal_three_ids": len(linked & strict),
            "ground_with_log": len(linked & ground_notes),
            "direct_verdicts": verdict_counts(tags[e] for e in linked),
            "event_verdict_ground_with_log": len(linked & event_ground_notes),
            "embedded_with_start_and_end": field_counts(by_id[e] for e in members)["start_and_end"],
            "direct_utc_days": len({utc(by_id[e]["timestamp"]).date() for e in linked}),
        }
    return {
        "cards": len(cards), "cards_with_event_and_time": card_ids.total(),
        "distinct_card_events": len(card_ids), "scope_by_card": dict(event_scopes),
        "links": dict(links),
        "embedded_occurrences": raw_counts.total(), "distinct_embedded": len(by_id),
        "distinct_direct": len(direct), "distinct_context_only": len(by_id.keys() - direct.keys()),
        "distinct_literal_three_ids": len(strict), "direct_ground_with_log": len(ground_notes),
        "direct_verdicts": verdict_counts(tags.values()),
        "event_verdict_ground_with_log": len(event_ground_notes),
        "type_only_in_sample": type_only(classes),
        "by_operation": classes,
        "all_embedded_event_time": date_counts(by_id.values()),
        "direct_event_time": date_counts(direct.values()),
        "field_counts_distinct_embedded": field_counts(by_id.values()),
        "field_counts_distinct_direct": field_counts(direct.values()),
        "field_name_sets_normalized": {k: sorted(v) for k, v in FIELDS.items()},
        "scope": "Exercise annotation cards only. Direct means a linked primary event, not an independent phase.",
        "independently_verified_task_phase_intervals": 0, "phase_accuracy": None,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="already available pinned tasks.zip")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    result = {"source": URL, "bytes": SIZE, "sha256": PIN, "prefix_sha256": PREFIX,
              "counts": audit(archive(args.source))}
    if args.verify:
        require(json.loads(Path(__file__).with_name("result.json").read_bytes()) == result,
                "OpTC recount differs")
        print("OK: full OpTC task archive and aggregate counts")
    else:
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
