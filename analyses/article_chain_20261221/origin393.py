"""Compare historical AS13335 permissions with the 24 June 2019 RIPEstat archive.

Only two pinned public metadata files are read, in memory. The later route-path
indicator is reserved for evaluation. This retrospective comparison has no
per-task attack labels. A prefix outside the indicated path is just background.
"""
import bz2
from collections import Counter, defaultdict
import csv
from functools import lru_cache
import io
from ipaddress import ip_network
import json
import lzma
from pathlib import Path
from urllib.request import urlopen
from zlib import crc32


ORIGIN = 13335
AREA = ip_network("104.16.0.0/12")
# The boundary comes from the operator report, not a real-time detector.
START = "2019-06-24T10:34:25"
POLICY = "https://ftp.ripe.net/rpki/arin.tal/2019/06/23/roas.csv.xz"
UPDATES = ("https://raw.githubusercontent.com/cloudflare/the-deep-dive-into-how-verizon-"
           "and-a-bgp-optimizer-knocked-large-parts-of-the-internet-offline-monda/"
           "7796dfa5875416df191ccea2dd78b3db8aed24cc/13335-routes.json.bz2")
# The 13 /21 entries explicitly compared with /20 parents in the published table.
EXAMPLES = {ip_network(f"104.{second}.{third}.0/21") for second, third in (
    (16, 80), (17, 168), (18, 32), (19, 168), (20, 64), (22, 8), (23, 128),
    (24, 112), (25, 144), (26, 0), (27, 160), (28, 16), (31, 0))}
PARENTS = {p.supernet() for p in EXAMPLES}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def download(url, size, crc):
    with urlopen(url, timeout=60) as f:
        blob = f.read(size + 1)
    check(len(blob) == size and crc32(blob) == crc, "Unexpected archive contents")
    return io.BytesIO(blob)


def permissions():
    raw = download(POLICY, 137940, 869645414)
    with lzma.open(raw, "rt", encoding="utf-8") as rows:
        result = []
        for record in csv.DictReader(rows):
            net = ip_network(record["IP Prefix"])
            if net.version != 4 or not net.overlaps(AREA):
                continue
            if record["ASN"] == f"AS{ORIGIN}":
                limit = int(record["Max Length"])
                check(net.prefixlen <= limit <= 32, "Invalid prefix limit")
                result.append((net, limit))
        return result


def entries():
    # The pinned 339 MB JSON is pretty printed. Split only on the exact
    # indentation used between updates. Never load the full uncompressed file.
    raw = download(UPDATES, 5775971, 4019592532)
    boundary = b"\n      },\n      {"
    with bz2.BZ2File(raw) as stream:
        buffer = b""
        count = 0
        for chunk in iter(lambda: stream.read(1024*1024), b""):
            if not buffer:
                header, chunk = chunk.split(b'"updates": [\n      {', 1)
                check(b'"resource": "13335"' in header, "Unexpected source")
                buffer = b"{"
            parts = (buffer + chunk).split(boundary)
            tail = parts.pop()
            buffer = b"{" + tail if parts else tail
            for index, part in enumerate(parts):
                count += 1
                if b'"target_prefix": "104.' in part:
                    yield json.loads((b"{" if index else b"") + part + b"}")
        last, footer = buffer.split(b"\n    ],", 1)
        if b'"target_prefix": "104.' in last:
            yield json.loads(last)
        check(b'"nr_updates": 691318' in footer and count + 1 == 691318, "Truncated data")


def evidence(policy):
    @lru_cache(maxsize=2048)
    def classify(prefix):
        limits = [limit for net, limit in policy if prefix.subnet_of(net)]
        if not limits:
            return "uncovered"
        return "allowed" if max(limits) >= prefix.prefixlen else "too_specific"

    # Retain only counts and first observations for each prefix and path class.
    seen_source, seen_prefix = set(), set()
    counts, after = Counter(), Counter()
    earliest = {}
    first_sources = defaultdict(set)
    before = 0
    for event in entries():
        a = event["attrs"]
        path = a.get("path", [])
        if event["type"] != "A" or not path or path[-1] != ORIGIN:
            continue
        p = ip_network(a["target_prefix"])
        if not p.subnet_of(AREA):
            continue
        when, source = event["timestamp"], a["source_id"]
        check(when.startswith("2019-06-24T"), "Date mismatch")
        flag = (701, 396531) in zip(path, path[1:])
        if when < START:
            check(not flag, "Event predates reported start")
            before += 1
            seen_source.add(source)
            seen_prefix.add(p)
        key = p, flag
        counts[key] += 1
        after[key] += int(when >= START)
        if key not in earliest or when < earliest[key]:
            earliest[key] = when
            first_sources[key].clear()
        if earliest[key] == when:
            first_sources[key].add(source)

    rows = []
    for key, n in counts.items():
        p, flag = key
        rows.append((p, flag, classify(p), n, after[key], p in seen_prefix,
                     first_sources[key] <= seen_source, bool(first_sources[key] & seen_source)))
    check(before and sum(after.values()) + before == sum(counts.values()), "Missing history")
    return rows, dict(before=before, origins_before=1, sources_before=len(seen_source),
                      prefixes_before=len(seen_prefix),
                      lengths_before=sorted({p.prefixlen for p in seen_prefix}))


def summarize(rows):
    by_length = defaultdict(Counter)
    rule = defaultdict(Counter)
    seen = defaultdict(set)
    for p, marked, permission, n, after, seen_before, all_seen, any_seen in rows:
        side = "marked" if marked else "other"
        seen[side].add(p)
        key = f"/{p.prefixlen}"
        by_length[key][side] += 1
        by_length[key][side + "_updates"] += n
        if after:
            rule["after_cutoff"][side] += 1
            rule["after_cutoff"][side + "_new_prefix"] += not seen_before
            rule["after_cutoff"][side + "_too_specific"] += permission == "too_specific"
            rule["after_cutoff"][side + "_mismatch"] += (permission == "too_specific") != (not seen_before)
        if marked:
            rule["first_second_collectors"]["all_seen"] += all_seen
            rule["first_second_collectors"]["any_seen"] += any_seen
        for name, result in (
            ("origin_only", "known"),
            ("limit_20", "alert" if p.prefixlen > 20 else "no_alert"),
            ("exact_21", "alert" if p.prefixlen == 21 else "no_alert"),
            ("with_policy", permission),
        ):
            rule[name][side + "_" + result] += 1
            if name == "with_policy":
                rule[name][side + "_" + result + "_updates"] += n
    return dict(unique=len(seen["marked"] | seen["other"]),
                both=len(seen["marked"] & seen["other"]),
                groups=len(rows), updates=sum(r[3] for r in rows),
                lengths=by_length, rules=rule)


def main():
    policy = permissions()
    rows, history = evidence(policy)
    check(len(EXAMPLES) == len(PARENTS) == 13, "Example counts")
    check(EXAMPLES <= {net for net, m, *_ in rows if m}, "Missing example")
    check(PARENTS <= {net for net, m, *_ in rows if not m}, "Missing control")
    known = EXAMPLES | PARENTS
    rest = [r for r in rows if r[0] not in known]
    # A stronger exclusion drops *all* more specifics of the 13 known parents.
    outside = [r for r in rows if not any(r[0].overlaps(net) for net in PARENTS)]
    out = dict(retrospective=True, input=dict(policy=POLICY, updates=UPDATES),
               origin=ORIGIN, area=str(AREA), before_cutoff=START, history=history,
               permissions=Counter(f"/{net.prefixlen} max {n}" for net, n in policy),
               all=summarize(rows), named=summarize([r for r in rows if r[0] in known]),
               other=summarize(rest), disjoint=summarize(outside))
    text = json.dumps(out, indent=2, sort_keys=True) + "\n"
    dest = Path(__file__).with_suffix(".json")
    if dest.exists():
        check(json.loads(dest.read_text(encoding="utf-8")) == json.loads(text), "Result mismatch")
    else:
        with dest.open("x", encoding="utf-8", newline="\n") as f:
            f.write(text)
    print("verified", out["all"]["updates"], "updates,", len(rows), "groups")


if __name__ == "__main__":
    main()
