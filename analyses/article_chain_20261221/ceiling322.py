"""Diagnostic only. python -I -B ceiling322.py ROOT [--write].

Replay prepaid q0 forecasts from the frozen 321T receiver. This is not a
measurement of a pre-authorization tap. All occurrences are kept, regardless
of success. No raw identifiers or individual decisions leave the process.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify321t as v
from verify321t import ns, require

OUT = HERE / "ceiling322.json"
LAGS = (0, 25, 50)
MODES = v.old.MODES
RECS = v.old.FULL


def timeline(rec, rows):
    """Use a simulated attempt edge BEFORE looking up the HTTP result.

    Only previously issued registry tickets survive. Any subsequent use of
    the same key consumes the ticket even when the operation is not an open.
    Real attempts have no recorded start. Their post-authorization auth time
    is the latest optimistic reference for availability, never a feature.
    """
    tickets = {}
    pending = {}
    outcomes, candidates = [], Counter()
    end = ns(rec["observation_end_s"])
    position = 0

    def claim(key, at):
        ticket = tickets.pop(key, None)
        if ticket is None:
            return ("other",) * len(LAGS)
        candidates["claimed"] += 1
        stamp, done = ticket
        require(stamp <= at, "time reversal")
        if done is None:
            return ("not_q0",) * len(LAGS)
        elapsed = at - stamp
        if elapsed == 0:
            return ("tie",) * len(LAGS)
        if elapsed >= v.LIMIT:
            return ("expired",) * len(LAGS)
        return tuple("ready" if done + lag*1_000_000 < elapsed else "late" for lag in LAGS)

    for event in rec["events"]:
        source = event["source"]
        at = ns(event["received_s"])
        if at >= end or source not in ("auth", "http") or event["target_scope_id"] == "peer":
            continue
        key = event["server_session_before_id"]
        token = event["request_id"]
        require(event["session_binding_status"] == "actual_server_request_session", "unbound")
        if source == "auth":
            # Use neither success, successor, quality, status, actor nor phase.
            require(token not in pending, "duplicate attempt")
            pending[token] = key, claim(key, at)
            continue

        attempt = token in pending
        if attempt:
            original, decision = pending.pop(token)
            require(original == key, "wrong attempt")
        else:
            decision = claim(key, at)
        # Now reveal the outcome only for historical alignment and scoring.
        require(attempt == (event["method"] == "POST" and event["path"] == "/session"),
                "marker missing or spurious")
        hidden = attempt and event["status"] == 200
        row = None if hidden else rows[position]
        outcomes.append((attempt, hidden, decision, row))
        if not hidden:
            position += 1
        if event["target_scope_id"] == "registry":
            require(key == event["server_session_after_id"] and not attempt, "registry")
            candidates["registry"] += 1
            done = None
            if row[11] == row[12] == 1 and row[5] < row[6] and row[8] < v.LIMIT:
                candidates["issued"] += 1
                done = row[8]
            tickets[key] = at, done
    require(not pending and position == len(rows), "stream length")
    candidates["no_next"] = len(tickets)
    candidates["issued_no_next"] = sum(done is not None for _, done in tickets.values())
    require(candidates["claimed"] + len(tickets) == candidates["registry"], "reuse")
    return outcomes, candidates


def freeze(root):
    v.order.provenance(root)
    table = v.decode()
    frozen, issued = {}, Counter()
    h = sha256()
    for i, rec in enumerate(v.m.source(root)):
        if i not in RECS:
            continue
        for mode in MODES:
            flow, counts = timeline(rec, table.pop((i, mode)))
            frozen[i, mode] = flow
            issued.update(counts)
            # Only the marker and claim list are hashed, before opening labels.
            h.update(json.dumps([i, mode, [(a, d) for a, _, d, _ in flow]],
                                separators=(",", ":")).encode())
    require(not table, "unprocessed")
    return frozen, issued, h.hexdigest()


def passes(cell):
    return 5*cell["hit"] >= 4*cell["n"] and 20*cell["excluded"] <= cell["n"]


def score(root):
    flows, issued, commit = freeze(root)
    counts, cells = defaultdict(Counter), defaultdict(Counter)
    labels = Counter()
    for i, rec in enumerate(v.m.source(root)):
        if i not in RECS:
            continue
        _, refs, _ = v.labels(rec)
        for mode in MODES:
            for (attempt, hidden, claims, row), phases in zip(flows.pop((i, mode)), refs, strict=True):
                group = "opened" if hidden else ("denied" if attempt else "non_open")
                labels[group] += 1
                for view, q in zip(("primary", "ordered"), phases, strict=True):
                    for lag, reason in zip(LAGS, claims, strict=True):
                        ready = reason == "ready"
                        counts[f"{view}/{lag}/{group}/{q}"][reason] += 1
                        counts[f"{view}/{lag}/{group}"][reason] += 1
                        # fill: leave every visible 321T decision unchanged.
                        # marker: replace all attempts, abstain without a ticket.
                        # blind: apply available tickets also to non-attempts.
                        # baseline: treat every hidden entry as a miss.
                        prior = row[11] if row is not None else 63
                        prior_used = row[12] if row is not None else 63
                        for kind, replace in (("baseline", False), ("fill", hidden),
                                              ("marker", attempt), ("blind", attempt or ready)):
                            key = (view, lag, kind, i, mode, q)
                            mask, used = (prior, prior_used)
                            if replace:
                                mask = used = 1 if ready else 63
                            stat = cells[key]
                            stat["n"] += 1
                            stat["hit"] += mask == 1 << q
                            stat["excluded"] += not (mask & used & (1 << q))
    require(not flows and labels == {"opened": 386*49, "denied": 168*49, "non_open": 1757*49},
            "attempt count")
    result = {}
    for view in ("primary", "ordered"):
        for lag in LAGS:
            for kind in ("baseline", "fill", "marker", "blind"):
                by_phase, records = defaultdict(Counter), defaultdict(Counter)
                passed = Counter()
                for mode in MODES:
                    for i in RECS:
                        all_ok = True
                        for q in range(6):
                            cell = cells[view, lag, kind, i, mode, q]
                            require(cell["n"] > 0, "empty")
                            by_phase[q].update(cell)
                            by_phase[q]["cells_pass"] += passes(cell)
                            if q == 0:
                                records[i].update(cell)
                                records[i]["cells_pass"] += passes(cell)
                                passed[mode, "q0"] += passes(cell)
                            all_ok &= passes(cell)
                        passed[mode, "all"] += all_ok
                summary = {"q0_by_record": records, "phase": by_phase}
                for tag in ("q0", "all"):
                    summary[tag+"_modes"] = sum(passed[m, tag] == len(RECS) for m in MODES)
                    summary[tag+"_cells"] = sum(passed[m, tag] for m in MODES)
                result[f"{view}/{lag}/{kind}"] = summary
    require(len(RECS) == 4 and len(MODES) == 49, "grid")
    for view in ("primary", "ordered"):
        for lag in LAGS:
            for group in ("opened", "denied", "non_open"):
                base = f"{view}/{lag}/{group}"
                require(sum(counts[base].values()) == labels[group], "denominator")
                for reason, n in counts[base].items():
                    require(sum(counts.get(f"{base}/{q}", {}).get(reason, 0)
                                for q in range(6)) == n, "partition")
            for kind in ("baseline", "fill", "marker", "blind"):
                summary = result[f"{view}/{lag}/{kind}"]
                require(sum(x["n"] for x in summary["phase"].values()) == 2311*49, "total")
    return dict(capture=v.SEAL, source=v.m.PUBLIC_SHA, claims_sha256=commit,
                lag_ms=LAGS, registry=issued, coverage=labels, claims=counts, estimates=result)


if __name__ == "__main__":
    require(sys.argv[2:] in ([], ["--write"]), "arguments")
    report = score(Path(sys.argv[1]))
    data = json.dumps(report, sort_keys=True, indent=2) + "\n"
    if sys.argv[2:]:
        OUT.write_bytes(data.encode())
    else:
        require(data == OUT.read_text(encoding="utf-8"), "summary mismatch")
    print("verified", report["claims_sha256"], report["registry"])
    for lag in LAGS:
        for kind in ("fill", "marker", "blind"):
            x = report["estimates"][f"primary/{lag}/{kind}"]
            print(lag, kind, x["phase"][0], x["q0_modes"], x["all_modes"])
