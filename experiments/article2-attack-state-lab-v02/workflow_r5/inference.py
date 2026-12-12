"""Apply the sealed two-code R5 model to one independently bound observation prefix."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path

from . import engine


ROOT = Path(__file__).resolve().parent
BOOT = "b43f4649-1224-443f-a107-013c06933f12"
HOST = "b05507e8f8692de854e688567543944a000b73b4f319b541a4fdeb9409cb6d3c"
CLOCK = "linux-CLOCK_MONOTONIC"
PINS = {
    "model.json": "15949c1c2b6ab7e34ac935e171d995ef9185397580892bd811fbc85a8ec65766",
    "v021.json": "02238875d7d495464ca91dbaf1de961bda9b061b1a4e57c79fa5879e9a88c52e",
    "design.json": "01bb7bf3b26221b6f1c97e2702be872b9a3b6784ba2819359aad66bb16a821d3",
    "engine.py": "ad99b49170db27726f7cc6020f85a5220a0f507cf05f95f45a7412fc096b7c48",
    "results.json": "859caef3bf68f7b49ec0be84ea1bf76c367e5e1b5c81096642533cf3ef1e6fe6",
}


def load_models():
    for name, digest in PINS.items():
        if sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"release digest mismatch: {name}")
    return json.loads((ROOT / "model.json").read_bytes()), engine.load_old()


def output(reason, result=None, *, mode="as_of_replay", issue=None):
    return {
        "qualification": "NOT_QUALIFIED",
        "model_sha256": PINS["model.json"],
        "mode": mode,
        "issued_ns": issue,
        "reason": reason,
        "decision": [None, None] if result is None else result["methods"]["dual_policy"],
        "probabilities": None if result is None else result["p"]["dual"],
    }


def stamp(value):
    return type(value) is int and value >= 0


def visible_before(records, time_key, tick):
    if not isinstance(records, list):
        raise ValueError("unavailable_stream")
    valid = []
    for item in records:
        if not isinstance(item, dict) or not stamp(item.get(time_key)):
            raise ValueError("availability_time_unknown")
        if item[time_key] < tick:
            valid.append(item)
    return valid


def check_stream(polls, events):
    watermark = 0
    previous_slot = previous_install = None
    for poll in polls:
        slot = poll.get("slot")
        if not stamp(slot) or not stamp(poll.get("watermark")):
            return "invalid_poll"
        if previous_slot is not None and (slot != previous_slot + 50*engine.MS or
                                          poll["installed"] < previous_install):
            return "poll_history_incomplete"
        if poll["kind"] == "ok":
            clocks = [poll.get(k) for k in ("send", "returned", "installed")]
            if not all(map(stamp, clocks)) or clocks != sorted(clocks):
                return "invalid_poll"
            end = poll["watermark"]
            if poll.get("prior") != watermark or not watermark <= end <= len(events):
                return "invalid_watermark"
            if poll.get("empty") is not (end == watermark):
                return "invalid_empty_poll"
            if any(e["received_ns"] != poll["installed"] for e in events[watermark:end]):
                return "receipt_time_mismatch"
            watermark = end
        elif poll["kind"] not in ("missed", "error") or poll["watermark"] != watermark:
            return "invalid_poll"
        previous_slot, previous_install = slot, poll["installed"]
    if watermark != len(events):
        return "event_sequence_incomplete"
    ids = set()
    for seq, event in enumerate(events, 1):
        rid, sid = event.get("rid"), event.get("sid")
        if event.get("seq") != seq or not isinstance(rid, str) or not rid or rid in ids:
            return "event_sequence_invalid"
        if not isinstance(sid, str) or not sid or event.get("route") not in engine.ROUTES:
            return "invalid_event"
        if not stamp(event.get("server_journal_ns")) or event["server_journal_ns"] > event["received_ns"]:
            return "event_clock_invalid"
        ids.add(rid)
    return None


def predict(models, prefix, session, issue=None):
    """The trusted session binding is separate from the observed prefix; an archival replay has no issue time."""
    if not isinstance(prefix, dict) or prefix.get("kind") != "R5-qualified-observation-prefix":
        return output("unsupported_input")
    if prefix.get("qualified") is not True:
        return output("prefix_not_qualified")
    if not isinstance(session, dict) or not session.get("sid") or session.get("sid") != prefix.get("sid"):
        return output("unknown_session")
    if not stamp(session.get("origin")) or session["origin"] != prefix.get("origin"):
        return output("unknown_session_epoch")
    for key, value in (("clock", CLOCK), ("boot", BOOT), ("hostkey", HOST), ("profile_hash", PINS["design.json"])):
        if session.get(key) != value or prefix.get(key) != value:
            return output("unresolved_clock" if key in ("clock","boot") else "unresolved_source")
    tick = prefix.get("tick")
    if not stamp(tick) or tick - session["origin"] not in range(25*engine.MS, 1000*engine.MS, 50*engine.MS):
        return output("unregistered_tick")
    mode = "as_of_replay"
    if issue is not None:
        mode = "recorded_decision"
        if not isinstance(issue, dict) or "issued_ns" not in issue or issue.get("tick") != tick or issue.get("sid") != session["sid"] or issue.get("boot") != BOOT:
            return output("issue_identity_unresolved", mode=mode)
        actual = issue["issued_ns"]
        if actual is None:
            return output("decision_missing", mode=mode)
        if not stamp(actual) or actual < tick:
            return output("issue_clock_invalid", mode=mode)
        if actual > tick + 25*engine.MS:
            return output("decision_late", mode=mode, issue=actual)
    else:
        actual = None
    try:
        polls = visible_before(prefix.get("polls"), "installed", tick)
        events = visible_before(prefix.get("events"), "received_ns", tick)
        reason = check_stream(polls, events)
        if reason:
            return output(reason, mode=mode, issue=actual)
        snapshot = engine.extract(polls, events, session["sid"], tick)
        if snapshot["reason"]:
            return output(snapshot["reason"], mode=mode, issue=actual)
        model, old = models
        return output(None, engine.evaluate(snapshot, old, model), mode=mode, issue=actual)
    except (ValueError, KeyError, TypeError) as exc:
        reason = str(exc) if isinstance(exc, ValueError) and str(exc) in ("unavailable_stream", "availability_time_unknown") else "invalid_source"
        return output(reason, mode=mode, issue=actual)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, default=ROOT/"example-prefix.json")
    parser.add_argument("--session", type=Path, default=ROOT/"example-session.json")
    parser.add_argument("--issue", type=Path, help="Record of the actual decision on the original guest clock")
    args = parser.parse_args()
    try:
        result = predict(load_models(), json.loads(args.prefix.read_bytes()), json.loads(args.session.read_bytes()),
                         json.loads(args.issue.read_bytes()) if args.issue else None)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"{exc}\n")
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
