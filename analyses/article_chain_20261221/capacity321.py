"""Oracle ceiling on 320F, restricted to later requests on the same tied key.

python -I -B capacity321.py ROOT [--write]
Read only the pinned archive and existing predictions. No refit or new masks.
Classification and grouping by truth happen only in the evaluation.
"""
from base64 import b64decode
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import reference_order146 as order
from score138 import reference, m

PIN = "def9ad5851c8e2c2a68854e0d4cfca567579c26fffbf80030f4b5af2ec6bc4bf"
OUT = HERE / "capacity321.json"
VIEWS = ("primary", "ordered")
CATEGORIES = ("first", "same_tick", "later", "other")


def check(ok):
    if not ok:
        raise ValueError("archive or forecast disagreement")


def decode(entry):
    size, code, pin = entry
    data = zlib.decompress(b64decode(code, validate=True))
    check(len(data) == 3*size and sha256(data).hexdigest() == pin and 1 <= min(data) <= max(data) <= 63)
    return data[1::3]  # widen


def opportunity(record, predictions):
    raw = [e for e in record["events"] if e["source"] == "http" and e["target"] != "peer"
           and e["received_s"] < record["observation_end_s"]]
    authorizations = [e for e in record["events"] if e["source"] == "auth" and e["success"]
                      and e["session_binding_status"] == "actual_server_request_session"]
    opened = {e["server_session_after_id"]: e for e in authorizations}
    clients = {c["actual_response_binding"]["request_id"]: c for c in record["clients"]}
    check(len(clients) == len(record["clients"]) and len(opened) == len(authorizations))
    masks = [decode(predictions[mode + "/both"]["unknown"]) for mode in ("strict", "ties")]
    first, tied, later = {}, {}, set()
    rows = []
    for index, event in enumerate(raw):
        if event["method"] == "POST" and event["path"] == "/session" and event["status"] == 200:
            continue
        key = event["server_session_before_id"]
        at = event["received_s"]
        category = "other"
        if key not in first:
            first[key] = at
            if key in opened:
                auth = opened[key]
                client = clients[auth["request_id"]]
                binding = client["actual_response_binding"]
                check(auth["server_session_before_id"] == binding["prior_session_id"] != key
                      and binding["server_session_id"] == key and 200 <= client["status"] < 300
                      and auth["received_s"] <= client["time_s"])
                if client["time_s"] == at and auth["target_scope_id"] == event["target_scope_id"]:
                    tied[key] = at
                    category = "first"
        elif key in tied:
            check(at >= tied[key])
            category = "same_tick" if at == tied[key] else "later"
            if category == "later":
                later.add(key)
        j = len(rows)
        rows.append((index, category, masks[0][j] | masks[1][j]))
    check(len(rows) == len(masks[0]) == len(masks[1]))
    return rows, Counter(visible=len(rows), tied_keys=len(tied), with_later=len(later))


def summarize(counts, baseline):
    result = {}
    for part in (*CATEGORIES, "all"):
        tally = {name: counts[part, name] for name in ("n", "correct", "excluded", "uncertain",
                                                       "n_pos", "correct_pos", "excl_pos")}
        check(tally["correct"] + tally["excluded"] + tally["uncertain"] == tally["n"])
        result[part] = tally
    allq, later = result["all"], result["later"]
    check(all(value == baseline[k] for k, value in allq.items()))
    needed = (4*allq["n"] + 4)//5
    permitted = allq["n"]//20
    gain = later["n"] - later["correct"]
    ceiling = allq["correct"] + gain
    minimum = allq["excluded"] - later["excluded"]
    check(sum(result[k]["n"] for k in CATEGORIES) == allq["n"])
    result["oracle"] = dict(max_gain=gain, max_correct=ceiling, min_excluded=minimum,
                            required_correct=needed, allowed_exclusions=permitted,
                            max_gain_positive_window=later["n_pos"] - later["correct_pos"],
                            meets_both=ceiling >= needed and minimum <= permitted)
    return result


def audit(root):
    order.provenance(root)
    raw = (HERE / "forecasts320e.json").read_bytes().replace(b"\r\n", b"\n")
    check(sha256(raw).hexdigest() == PIN)
    doc = json.loads(raw)
    check(doc["columns"] == ["base", "widen", "combined"])
    published = json.loads((HERE / "scores320f.json").read_bytes())
    check(published["capture"] == PIN)
    totals, groups = {v: Counter() for v in VIEWS}, {v: [] for v in VIEWS}
    support = Counter()
    for i, (rec, preds) in enumerate(zip(m.source(root), doc["results"], strict=True)):
        rows, sizes = opportunity(rec, preds)
        support.update(sizes)
        refs = reference(rec)
        tags = order.ordering(rec)
        for v in VIEWS:
            ct = Counter()
            for j, part, mask in rows:
                r = refs[j]
                q = r[4] if v == "ordered" and tags[j] == "before" else r[3]
                if q != 0:
                    continue
                verdict = "correct" if mask == 1 else "uncertain" if mask & 1 else "excluded"
                for k in ("all", part):
                    ct[k, "n"] += 1
                    ct[k, verdict] += 1
                    if r[0] < r[1]:
                        ct[k, "n_pos"] += 1
                        ct[k, "correct_pos"] += mask == 1
                        ct[k, "excl_pos"] += not (mask & 1)
            totals[v].update(ct)
            groups[v].append(summarize(ct, published["by_record"][f"unknown/{v}/both/{i}/0"]))
    check(len(groups["primary"]) == 12)
    out = {"source": PIN, "support": dict(support)}
    for v in VIEWS:
        summary = summarize(totals[v], published["scores"][f"unknown/{v}/both/0"])
        out[v] = dict(total=summary, by_record=groups[v])
    return out


if __name__ == "__main__":
    check(len(sys.argv) in (2, 3) and sys.argv[2:] in ([], ["--write"]))
    report = audit(Path(sys.argv[1]))
    if len(sys.argv) == 3:
        with OUT.open("x", encoding="utf-8", newline="\n") as f:
            json.dump(report, f, sort_keys=True, separators=(",", ":"))
            f.write("\n")
    else:
        check(report == json.loads(OUT.read_bytes()))
    print(report["support"])
    for view in VIEWS:
        print(view, report[view]["total"]["oracle"])
        print("Records below target at oracle ceiling:",
              [j for j, x in enumerate(report[view]["by_record"]) if not x["oracle"]["meets_both"]])
