"""Audit one pair of real publication events using only public metadata."""
import hashlib
import json
import re
from collections import Counter
from datetime import datetime
from urllib.request import Request, urlopen

PACKAGE = "append-only-vec"
VERSION = "0.1.9"
RUST = "https://blog.rust-lang.org/2026/08/20/supply-chain-attack-on-arrayref/"
PR = "https://api.github.com/repos/droundy/append-only-vec/pulls/"
ISSUE = "https://api.github.com/repos/rustsec/advisory-db/issues/3406"
INDEX = "https://raw.githubusercontent.com/rust-lang/crates.io-index-archive/"
SNAPSHOTS = (
    ("156bffa3dbbc3748e84822b9adf7f440b4d013d9",
     "ee329e6b9148c76432b7e92a74cd2a2232af8bafa8799506f919139d81c879cd"),
    ("189d50adbfcae8f855f07afba44930eb97a262e0",
     "34e0ca93466a2c372267614a4b1710b104de7646950369da85e61dd54cf6ec0b"),
    ("9f3412daab60c455796e37da2a9f627da538618c",
     "d3c3145031d2cca0f98729dc2d6df9786c9d977e80e9332ee2c597839525491b"),
)


def read(url):
    request = Request(url, headers={"User-Agent": "Lab02 academic historical event metadata"})
    with urlopen(request, timeout=20) as response:
        return response.read()


def snapshot(revision, expected):
    raw = read(f"{INDEX}{revision}/ap/pe/{PACKAGE}")
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError(f"Index snapshot changed at {revision}")
    return [r for r in map(json.loads, raw.splitlines())
            if r["name"] == PACKAGE and r["vers"] == VERSION]


def utc(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")


def seconds(later, earlier):
    return int((utc(later) - utc(earlier)).total_seconds())


def main():
    first, removed, second = [snapshot(*pair) for pair in SNAPSHOTS]
    if list(map(len, (first, removed, second))) != [1, 0, 1]:
        raise ValueError("Unexpected publication history")
    a, b = first[0], second[0]
    bulletin = re.sub("<[^>]+>", "", read(RUST).decode())
    deleted = "2026-08-20T09:25:24Z"
    event = f"{PACKAGE}@{VERSION}: published at {a['pubtime']}, deleted at {deleted}"
    if event not in bulletin or a["cksum"] == b["cksum"]:
        raise ValueError("Review bulletin or artifact identity")
    plan, correction = (json.loads(read(PR + n)) for n in ("19", "20"))
    notice = json.loads(read(ISSUE))
    if (plan["title"] != "Bump version to 0.1.9"
            or "legitimate v0.1.9 version" not in correction["body"]
            or notice["html_url"] not in correction["body"]
            or "wrongly identifies append-only-vec v0.1.9" not in notice["title"]
            or not (utc(plan["merged_at"]) < utc(b["pubtime"])
                    < utc(notice["created_at"]) < utc(correction["merged_at"]))):
        raise ValueError("Review the project release records")
    # Retrospective labels from the two sources described in EXTERNAL191.md.
    groups = {}
    for record, label in ((a, "incident"), (b, "routine")):
        key = ("publish", record["name"], record["vers"])
        groups.setdefault(key, Counter())[label] += 1
        print(label, record["pubtime"], record["cksum"])
    best = sum(max(counts.values()) for counts in groups.values())
    print("best by operation, package, version:", best, "/", len(first + second))
    print("seconds until removal:", seconds(deleted, a["pubtime"]))
    print("seconds after PR19 merge:", seconds(b["pubtime"], plan["merged_at"]))
    print("seconds until issue #3406:", seconds(notice["created_at"], b["pubtime"]))


if __name__ == "__main__":
    main()
