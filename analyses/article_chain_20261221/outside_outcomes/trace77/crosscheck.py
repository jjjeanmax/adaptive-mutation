"""Direct metadata-only audit. Use python -B -I -S crosscheck.py INPUT.gz.

Work by call, then assemble packets. The held comparison file is read only after
the calculation. The additional whole_pairs comparison does not require the
original metadata to agree. No raw fields are exported.
"""
from collections import Counter, defaultdict
from datetime import datetime
import gzip
from hashlib import file_digest
from itertools import combinations
import json
from pathlib import Path
import sys

PIN = "9d265eae69a31cae203848bea936f018148eed7ca8bf56050c5abe96da0b4e6b"


def stamp(value):
    if value is None:
        return None
    t = datetime.fromisoformat(value)
    if t.utcoffset().total_seconds() or t.microsecond % 1000:
        raise ValueError("unexpected time scale")
    return ((t.toordinal()*24+t.hour)*3600 + t.minute*60+t.second)*1000+t.microsecond//1000


def attrs(row):
    x = row.get("is_error")
    if x is not None and type(x) is not bool:
        raise ValueError("unexpected error flag")
    return row.get("result_chars"), str(x)


def read(path):
    with open(path,"rb") as raw:
        if file_digest(raw,"sha256").hexdigest() != PIN:
            raise ValueError("archive identifier")
    sessions = defaultdict(lambda: defaultdict(lambda: ([], [], [])))
    with gzip.open(path) as source:
        for line in source:
            row = json.loads(line)
            data = sessions[row["provider"], row["user"], row["session_id"]]
            for ev in row["timing_events"]:
                typ = ev["event_type"]
                if typ == "tool_call":
                    data[ev["tool_call_id"]][0].append(stamp(ev["timestamp"]))
                elif typ == "tool_result":
                    data[ev["tool_call_id"]][1].append((stamp(ev["timestamp"]),attrs(ev)))
            for ev in row["tools"]:
                data[ev["tool_call_id"]][2].append((stamp(ev["emitted_at"]),stamp(ev["result_at"]),attrs(ev)))
    return sessions


def compare(counts, measured, stored):
    counts["compared"] += 1
    counts["different_length"] += measured[0] != stored[0]
    if measured[1] != stored[1]:
        counts["different_flag"] += 1
        counts["event_"+measured[1]+"_tools_"+stored[1]] += 1
    counts["different_either"] += measured != stored


def pairs(counts, available):
    def contradicts(x,y):
        return x[0] != y[0] or ("None" not in (x[1],y[1]) and x[1] != y[1])

    counts["sessions_with_pairs"] += any(len(x) >= 2 for x in available.values())
    for frame in available.values():
        counts["timestamps"] += 1
        counts["records"] += len(frame)
        counts["largest_packet"] = max(counts["largest_packet"],len(frame))
        if len(frame) < 2:
            continue
        counts["concurrent_packets"] += 1
        counts["concurrent_results"] += len(frame)
        properties = Counter(ref for _,ref in frame)
        for actual, ref in frame:
            counts["always_unique"] += properties[actual] == 1
            counts["correct_unique"] += properties[actual] == 1 and actual == ref
            counts["without_candidate"] += properties[actual] == 0
            counts["raw_alerts"] += actual != ref
        for (u,a),(v,b) in combinations(frame,2):
            counts["pairs"] += 1
            counts["before"] += u != a or v != b
            counts["after_length"] += u[0] != b[0] or v[0] != a[0]
            counts["after_flag"] += u[1] != b[1] or v[1] != a[1]
            counts["both_error_known"] += "None" not in (u[1],v[1])
            counts["missing_error_as_only_difference"] += (
                u[0] == v[0] and u[1] != v[1] and "None" in (u[1],v[1]))
            counts["after"] += u != b or v != a
            counts["new"] += u == a and v == b and u != v
            counts["hidden"] += u == b and v == a
            counts["cleaned_by_swap"] += (u != a or v != b) and u == b and v == a
            counts["both_after"] += u != b and v != a
            counts["one_after"] += (u != b) ^ (v != a)
            counts["known_before"] += contradicts(u,a) or contradicts(v,b)
            counts["known_after"] += contradicts(u,b) or contradicts(v,a)


def summarize(path):
    totals = defaultdict(lambda: defaultdict(Counter))
    for (provider,user,session), ids in read(path).items():
        result = totals[provider]
        strict, broad = defaultdict(list), defaultdict(list)
        counts = result["events"]
        counts["sessions"] += 1
        for key,(starts,ends,tools) in ids.items():
            for t, actual in ends:
                counts["total"] += 1
                prior = [s for s in starts if s < t]
                known = sum(when < t for when,_ in ends)
                same = sum(when == t for when,_ in ends)
                if not prior:
                    counts["no_prior_start"] += 1
                elif len(prior)>1:
                    counts["reused"] += 1
                elif known:
                    counts["prior_reply"] += 1
                elif same > 1:
                    counts["simultaneous_duplicates"] += 1
                elif t in starts:
                    counts["simultaneous_start"] += 1
                prefix = len(prior)==1 and t not in starts and known==0 and same==1
                counts["prefix"] += prefix
                if not prefix:
                    continue
                stored = [x for s,r,x in tools if s == prior[0] and r == t]
                counts["tool_pairs"] += len(stored)==1
                if len(stored)!=1:
                    continue
                compare(result["prefix_check"],actual,stored[0])
                if len(starts)!=1 or len(ends)!=1:
                    continue
                compare(result["whole_check"],actual,stored[0])
                broad[t].append((actual,stored[0]))
                if actual == stored[0]:
                    strict[t].append((actual,stored[0]))
        pairs(result["whole_pairs"],broad)
        pairs(result["strict_pairs"],strict)
    return totals


def check(totals):
    expected = json.loads(Path(__file__).with_name("counts.json").read_bytes())
    combined = defaultdict(Counter)
    for stats in totals.values():
        for name,c in stats.items():
            if name in ("strict_pairs","whole_pairs"):
                c = c.copy()
                del c["largest_packet"]
            combined[name].update(c)
    totals["total"] = combined
    for provider, record in totals.items():
        c, p, a = record["events"],record["strict_pairs"],record["prefix_check"]
        keys = ("no_prior_start","reused","prior_reply","simultaneous_duplicates","simultaneous_start")
        observed = {k:c[k] for k in keys}
        observed.update(sessions=c["sessions"],results=c["total"],candidate=c["prefix"],
                        no_unique_tool_row=c["prefix"]-c["tool_pairs"],
                        size_mismatch=a["different_length"],flag_mismatch=a["different_flag"],
                        feature_mismatch=a["different_either"],eligible=p["records"],
                        eligible_in_groups=p["concurrent_results"],groups=p["concurrent_packets"],
                        sessions_with_pairs=p["sessions_with_pairs"],pairs=p["pairs"],
                        size=p["after_length"],error=p["after_flag"],detected=p["after"],
                        original_mismatch=p["before"],indistinguishable=p["hidden"],
                        singleton_features=p["correct_unique"],both_error_known=p["both_error_known"],
                        missing_error_as_only_difference=p["missing_error_as_only_difference"])
        if Counter(observed) != Counter(expected[provider]):
            raise ValueError("published aggregate mismatch for "+provider)


if __name__=="__main__":
    data = summarize(Path(sys.argv[1]))
    check(data)
    if data != json.loads(Path(__file__).with_name("supplementary.json").read_bytes()):
        raise ValueError("additional counts changed")
    print(json.dumps(data,sort_keys=True,indent=2))
