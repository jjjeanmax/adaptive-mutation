"""Public metadata only. Python >= 3.11. See EXTERNAL321.md."""

import csv
import io
import json
import struct
import urllib.request as uq
import urllib.error
import zipfile
import zlib
from collections import defaultdict, Counter
from datetime import datetime
import ast
from functools import cache


URL = 'https://zenodo.org/records/18103932/files/agentic-security-prs.zip'
SIZE = 20578704


def read_range(start, end):
    req = uq.Request(URL, headers={'Range': f'bytes={start}-{end}'})
    with uq.urlopen(req, timeout=50) as fd:
        if fd.status != 206 or fd.headers["Content-Range"] != f"bytes {start}-{end}/{SIZE}":
            raise ValueError("Check archived record")
        return fd.read(end - start + 1)


@cache
def index_bytes():
    return read_range(SIZE - 64000, SIZE - 1)


def metadata(name, fields):
    pos = SIZE - 64000
    with zipfile.ZipFile(io.BytesIO(index_bytes())) as index:
        info = index.getinfo("agentic-security-prs/" + name)
    start = pos + info.header_offset
    if info.compress_type != zipfile.ZIP_DEFLATED or info.file_size > 64_000_000:
        raise ValueError("Check compression")
    window = read_range(start, start + info.compress_size + 127)
    entry = 30 + sum(struct.unpack("<HH", window[26:30]))
    packed = window[entry:entry + info.compress_size]
    raw = zlib.decompress(packed, -15)
    if zlib.crc32(raw) != info.CRC or len(raw) != info.file_size:
        raise ValueError("CSV checksum mismatch")
    rows = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
    if fields is None:
        return [{"id": row["id"], "number": row["number"],
                 "labels": [item for item in row.values() if item in ("TRUE", "FALSE")],
                 "last_label": next((item for item in reversed(list(row.values())) if item), None)}
                for row in rows]
    return [{field: row[field] for field in fields} for row in rows]


def align(themes, rows, original):
    keys = {x["id"] for x in themes}
    starts = [i for i, row in enumerate(rows) if row["id"] in keys]
    if not starts or starts[0] != 0 or len(starts) != len(keys):
        raise ValueError("Check CSV record boundaries")
    base = [x for x in original if x["id"] in keys]
    index = {x["id"]: x for x in base}
    if len(base) != len(keys) or set(index) != keys:
        raise ValueError("Check AIDev join")
    joined, repairs = [], Counter()
    for i, j in zip(starts, starts[1:] + [len(rows)]):
        record = index[rows[i]["id"]]
        labels = [v for part in rows[i:j] for v in part["labels"]]
        if (len(labels) != 1 or rows[j-1]["last_label"] != labels[0]
                or record["number"] != rows[i]["number"]):
            raise ValueError("Check label position and request number")
        if j - i > 1:
            repairs[labels[0]] += 1
        joined.append(dict(record, is_security_relevant=labels[0]))
    print("Source rows and restored labels", len(rows), repairs)
    return joined


def signature(x):
    labels = ast.literal_eval(x)
    if not isinstance(labels, list) or not all(isinstance(s, str) for s in labels):
        raise ValueError("Check labels")
    return tuple(sorted(set(labels)))


def analyse(t, d):
    themes = {x["id"]: (signature(x["action_themes"]), signature(x["intent_themes"])) for x in t}
    print(len(t), len(themes), len(d))
    valid = [x for x in d if x['is_security_relevant'] in ('TRUE', 'FALSE')
             and x['id'].isdigit() and x['repo_id'].isdigit()]
    records = {x["id"]: x for x in valid}
    print("accepted rows", len(valid))
    if len(records) != len(valid) or len(t) != len(themes):
        raise ValueError("Check duplicated keys")
    print(len(records), len(set(themes) - set(records)))
    print(Counter(x["is_security_relevant"] for x in records.values()))
    print(Counter((bool(a), bool(b)) for a, b in themes.values()))
    groups = defaultdict(list)
    totals = Counter()
    for key, x in records.items():
        a, b = themes[key]
        if x["is_security_relevant"] != "TRUE" or not a or not b:
            continue
        if x["state"] != "closed":
            totals["open"] += 1
            continue
        dates = [datetime.fromisoformat(x[k]) for k in ("created_at", "closed_at")]
        if dates[0] > dates[1]:
            totals["bad"] += 1
            continue
        merged = bool(x["merged_at"])
        if merged and not (dates[0] <= datetime.fromisoformat(x["merged_at"]) <= dates[1]):
            totals["badmerge"] += 1
            continue
        totals["merged" if merged else "closed"] += 1
        groups[x["repo_id"], x["agent"], a].append((dates[0], key, b, merged))
    print(totals, len(groups))
    pairs = []
    for group in groups.values():
        pending = []
        for row in sorted(group):
            match = next((i for i, prev in enumerate(pending) if set(row[2]).isdisjoint(prev[2])), None)
            if match is None:
                pending.append(row)
            else:
                pairs.append((pending.pop(match), row))
    print("pairs",len(pairs), Counter(sum(y[3] for y in pair) for pair in pairs))
    print(Counter(records[pair[0][1]]["agent"] for pair in pairs))
    print(len({records[pair[0][1]]['repo_id'] for pair in pairs}))
    return records, pairs


def confirm(records, pairs):
    from urllib.parse import urlparse
    checked = Counter()
    for pair in pairs:
        if pair[0][3] == pair[1][3]:
            continue
        for _, key, _, merged in pair:
            row = records[key]
            url = urlparse(row["html_url"])
            if url.scheme != "https" or url.netloc != "github.com":
                raise ValueError("Check PR URL")
            owner, project, _, number = url.path.strip("/").split("/")
            if not number.isdigit():
                raise ValueError("Check PR number")
            endpoint = f"https://api.github.com/repos/{owner}/{project}/pulls/{number}"
            try:
                with uq.urlopen(endpoint, timeout=20) as f:
                    pr = json.load(f)
                with uq.urlopen(endpoint.replace("/pulls/", "/issues/"), timeout=20) as f:
                    issue = json.load(f)
            except (TimeoutError, urllib.error.URLError):
                checked["failed"] += 1
                continue
            checked["id"] += str(pr["id"]) == key
            checked["issue_id"] += str(issue["id"]) == key
            checked["number"] += str(pr["number"]) == row["number"] == number
            checked["repo"] += str(pr["base"]["repo"]["id"]) == row["repo_id"]
            for field in ("created_at", "closed_at", "merged_at"):
                checked[field] += (pr[field] or "") == row[field]
            checked["merged"] += pr["merged"] == merged
    print(checked)


if __name__ == "__main__":
    themes = metadata("results/rq3_themed_prs.csv", ("id", "action_themes", "intent_themes"))
    observations = metadata("data/curated_security_prs.csv", None)
    original = metadata("data/aidev/curated_aidev_dataset.csv", (
        "id", "repo_id", "agent", "created_at", "closed_at", "merged_at",
        "state", "html_url", "number",
    ))
    confirm(*analyse(themes, align(themes, observations, original)))
