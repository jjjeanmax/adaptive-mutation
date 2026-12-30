"""Published aggregate BGP incident labels. No packet data or network probes."""
import csv
import hashlib
import io
import json
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.request import urlopen


REV = "0ba8db1f1f15a26c1034b1fce4c8ced873993dc8"
BASE = "https://raw.githubusercontent.com/li-ch/bgp-incidents/" + REV + "/"
REGIMES = ("observed_peer", "message_collected")
KEYS = ("contaminated", "observed_clean", "rib_derived_clean")


def read(name):
    with urlopen(BASE + name, timeout=30) as f:
        return f.read()


def record(row):
    ident = row["id"]
    if not ident.replace("-", "").isalnum():
        raise ValueError("invalid record id")
    raw = read("incidents/" + ident + ".json")
    doc = json.loads(raw)
    if doc["id"] != ident or doc["labeling_regime"] != row["labeling_regime"]:
        raise ValueError("index mismatch")
    sizes = [len(set(doc["labels"][k])) for k in KEYS]
    if sizes != [int(row[k]) for k in ("n_contaminated", "n_observed_clean", "n_rib_clean")]:
        raise ValueError("label count mismatch")
    return doc, hashlib.sha256(raw).hexdigest()


def interval(pair):
    a, b = [datetime.fromisoformat(t.replace("Z", "+00:00")) for t in pair]
    if b < a:
        raise ValueError("inverted time interval")
    return a, b


def seconds(pair):
    a, b = interval(pair)
    return int((b - a).total_seconds())


def compare(doc):
    old = doc["labels_message_collected"]
    now = doc["labels"]
    a, b = set(old[KEYS[0]]), set(old[KEYS[1]])
    c, d = set(now[KEYS[0]]), set(now[KEYS[1]])
    if a & b or c & d:
        raise ValueError("conflicting labels in one regime")
    return dict(old_positive=len(a), old_negative=len(b),
                new_positive=len(c), new_negative=len(d),
                kept_positive=len(a & c), kept_negative=len(b & d),
                positive_to_negative=len(a & d), negative_to_positive=len(b & c),
                dropped=len((a | b) - (c | d)), added=len((c | d) - (a | b)))


def regime(rows):
    counts = Counter()
    for r in rows:
        a, b, rib = (set(r["labels"][key]) for key in KEYS)
        if a & b:
            raise ValueError("conflicting labels")
        flags = r.get("flags") or {}
        counts.update(dict(
            incidents=1, with_sources=bool(r.get("sources")),
            with_no_sources=not r.get("sources"),
            both_labels=bool(a and b), no_positive=not a,
            no_observed_clean=not b, snapshot_negatives_present=bool(rib),
            negative_evidence=bool(flags.get("negative_evidence")),
            with_subwindows=bool(r["sub_windows_utc"]),
            zero_length=seconds(r["window_utc"]) == 0,
            with_prior_labels=bool(r.get("labels_message_collected")),
            both_labels_and_sources_and_duration=bool(
                a and b and r.get("sources") and seconds(r["window_utc"]) > 0)))
    return dict(counts)


def compare_window(pair, begin, end):
    a, b = interval(pair)
    day = pair[0][:11]
    c, d = interval([day + h + "Z" for h in (begin, end)])
    return dict(other_start=begin, other_end=end,
                card_start_minus_other_s=int((a - c).total_seconds()),
                card_end_minus_other_s=int((b - d).total_seconds()),
                other_duration_s=int((d - c).total_seconds()),
                intersection_s=int(max(0, (min(b, d) - max(a, c)).total_seconds())))


def example(doc):
    blocks = doc["sub_windows_utc"] or []
    summary = dict(window=doc["window_utc"], duration_s=seconds(doc["window_utc"]),
                   regime=doc["labeling_regime"], n_messages=doc["n_messages"],
                   labels={k: len(doc["labels"][k]) for k in KEYS})
    if blocks:
        a, b = interval(doc["window_utc"])
        for start, end in sorted(map(interval, blocks)):
            if not a <= start <= end <= b:
                raise ValueError("overlapping or unbounded subwindows")
            a = end
        summary.update(subwindows=len(blocks), labeled_seconds=sum(map(seconds, blocks)))
    if doc.get("labels_message_collected"):
        summary["revision"] = compare(doc)
    # Published UTC times manually transcribed from the two operator reports
    # linked in EXTERNAL359.md. The April 2018 bounds are approximate.
    times = {"201804-BH-AS10297": ("11:05:00", "12:55:00"),
             "201906-RL-AS396531": ("10:34:25", "12:38:54")}
    if doc["id"] in times:
        summary["operator_window"] = compare_window(doc["window_utc"], *times[doc["id"]])
    return summary


def main():
    index = read("index.csv")
    rows = list(csv.DictReader(io.StringIO(index.decode("utf8"))))
    with ThreadPoolExecutor(max_workers=3) as pool:
        full = list(pool.map(record, rows))
    docs = {r["id"]: r for r, _ in full}
    if len(docs) != len(rows) or set(d["labeling_regime"] for d in docs.values()) != set(REGIMES):
        raise ValueError("unexpected index")
    revisions = Counter()
    for doc in docs.values():
        if doc["labeling_regime"] == "observed_peer" and doc.get("labels_message_collected"):
            change = compare(doc)
            flips = change["negative_to_positive"] + change["positive_to_negative"]
            common = flips + change["kept_positive"] + change["kept_negative"]
            if (change["old_positive"] + change["old_negative"] != common + change["dropped"]
                    or change["new_positive"] + change["new_negative"] != common + change["added"]):
                raise ValueError("unbalanced transition counts")
            revisions.update(change)
            revisions.update(dict(compared_incidents=1, flips=flips, common=common,
                                  incidents_with_flips=bool(flips),
                                  incidents_with_common_peers=bool(common)))
    summary = dict(
        revision=REV, n_incidents=len(rows),
        index_sha256=hashlib.sha256(index).hexdigest(),
        ordered_records_sha256=hashlib.sha256(
            "".join(dig for _, dig in full).encode("ascii")).hexdigest(),
        regimes={k: regime([d for d in docs.values() if d["labeling_regime"] == k])
                 for k in REGIMES},
        incident_peer_changes=dict(revisions),
        examples={k: example(docs[k]) for k in (
            "201804-BH-AS10297", "201906-RL-AS396531", "202512-RL-AS8048")})
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
