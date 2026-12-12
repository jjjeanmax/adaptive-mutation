"""Audit LANL's event annotations and a bounded authentication prefix, without exporting identifiers."""

from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import re
import time
from urllib.request import Request, urlopen
import zlib


SOURCE = "https://csr.lanl.gov/data/cyber1/"
MIRROR = "https://lanl.ma.ic.ac.uk/data/cyber1/"
RED_DIGEST = "e8ffba5383035389b0de67ccbe8ec61ba10d3cb4467e754cb9f5188b3d7a4aff"
PREFIX_DIGEST = "865629bb33632bac3f586bef6c6314dd2933f83a1a1bf02d15cbd54a02a932ca"
PREFIX_SIZE = 2 * 1024 * 1024
BLOCK = 1024 * 1024
BYTE_BUDGET = 256 * BLOCK
DEADLINE_S = 480
AFTER_FIRST_S = 600


def fetch(name, limit, digest):
    headers = {"Accept-Encoding": "identity", "Range": f"bytes=0-{limit - 1}"}
    with urlopen(Request(MIRROR + name, headers=headers), timeout=30) as reply:
        span = re.fullmatch(r"bytes 0-(\d+)/(\d+)", reply.headers.get("Content-Range", ""))
        if reply.status != 206 or not span:
            raise ValueError("requested byte range not confirmed")
        end, size = map(int, span.groups())
        if end + 1 != min(limit, size):
            raise ValueError("unexpected byte range")
        data = reply.read(end + 2)
    if len(data) != end + 1 or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("download differs from pinned archive bytes")
    return data, size


def audit_auth(keys):
    start = min(key[0] for key in keys)
    stop = start + AFTER_FIRST_S
    expected = {key: n for key, n in keys.items() if start <= key[0] <= stop}
    marked_seconds = {key[0] for key in expected}
    matches = Counter()
    request = Request(MIRROR + "auth.txt.gz", headers={
        "Range": f"bytes=0-{BYTE_BUDGET - 1}", "Accept-Encoding": "identity",
    })
    digest = hashlib.sha256()
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    tail = b""
    first = last = None
    bytes_read = rows_read = 0
    deadline = time.monotonic() + DEADLINE_S
    with urlopen(request, timeout=30) as reply:
        span = re.fullmatch(r"bytes 0-(\d+)/(\d+)", reply.headers.get("Content-Range", ""))
        if reply.status != 206 or not span or int(span[1]) + 1 != BYTE_BUDGET:
            raise ValueError("server did not confirm the requested byte range")
        full_size = int(span[2])
        while bytes_read < BYTE_BUDGET:
            if time.monotonic() >= deadline:
                raise TimeoutError("audit time limit reached")
            block = reply.read(BLOCK)
            if len(block) != BLOCK:
                raise ValueError("incomplete input block")
            digest.update(block)
            bytes_read += len(block)
            if bytes_read == PREFIX_SIZE and digest.hexdigest() != PREFIX_DIGEST:
                raise ValueError("first two MiB disagree with the original audit")
            lines = (tail + decoder.decompress(block)).split(b"\n")
            tail = lines.pop()
            for row in lines:
                time_bytes, separator, remaining = row.partition(b",")
                if not separator:
                    raise ValueError("invalid auth record")
                second = int(time_bytes)
                if last is not None and second < last:
                    raise ValueError("auth prefix is not chronological; second closure unproven")
                if first is None:
                    first = second
                last = second
                if second in marked_seconds:
                    fields = remaining.split(b",")
                    if len(fields) != 8:
                        raise ValueError("unexpected authentication schema")
                    key = (second, fields[0], fields[2], fields[3])
                    if key in expected:
                        matches[key] += 1
            rows_read += len(lines)
            if last is not None and last > stop:
                break
    # A later complete row delimits a second in this ordered source. The last second is open.
    closed = {key: n for key, n in expected.items() if last is not None and key[0] < last}
    distribution = Counter((key[0] - start, n, matches[key]) for key, n in closed.items())
    return {
        "file": "auth.txt.gz", "file_gzip_bytes": full_size, "prefix_gzip_bytes": bytes_read,
        "prefix_sha256": digest.hexdigest(), "complete_rows": rows_read,
        "minimum_second": first, "maximum_second": last, "chronological_prefix_verified": True,
        "window_seconds_inclusive": [start, stop],
        "stop_rule": "First 1 MiB boundary with a complete row later than earliest annotation + 600 seconds. Maximum 256 MiB.",
        "window_closed": last is not None and last > stop,
        "join_auth_fields_one_based": [1, 2, 4, 5],
        "annotation_rows_in_window": sum(expected.values()), "distinct_keys_in_window": len(expected),
        "closed_annotation_rows": sum(closed.values()), "closed_distinct_keys": len(closed),
        "unscored_distinct_keys": len(expected) - len(closed),
        "closed_keys_with_no_candidate": sum(matches[k] == 0 for k in closed),
        "closed_keys_with_one_candidate": sum(matches[k] == 1 for k in closed),
        "closed_keys_with_multiple_candidates": sum(matches[k] > 1 for k in closed),
        "matching_auth_rows": sum(matches[k] for k in closed),
        "counts_by_offset_and_multiplicity": [
            {"seconds_from_first_annotation": offset, "annotation_rows_per_key": n,
             "auth_candidates_per_key": candidates, "distinct_keys": count}
            for (offset, n, candidates), count in sorted(distribution.items())
        ],
    }


def audit():
    red, size = fetch("redteam.txt.gz", 65536, RED_DIGEST)
    if len(red) != size:
        raise ValueError("incomplete red-team archive")
    keys = Counter()
    for row in gzip.decompress(red).splitlines():
        second, account, src, dest = row.split(b",")
        if any(value in (b"", b"?") for value in (account, src, dest)) or int(second) < 1:
            raise ValueError("missing red-team key field")
        keys[int(second), account, src, dest] += 1
    labels = [key[0] for key in keys]

    repeated = [count for count in keys.values() if count > 1]
    return {
        "schema": "lab02.lanl-event-audit/2",
        "source": SOURCE, "doi": "10.17021/1179829", "download_mirror": MIRROR,
        "population": "58 days of real corporate telemetry; marked activity comes from a red-team exercise.",
        "author_clock": "De-identified seconds starting at 1; absolute calendar times withheld.",
        "author_coverage": "Failed authentication is included only for users with a successful authentication somewhere in the dataset.",
        "redteam": {
            "file": "redteam.txt.gz", "gzip_bytes": size, "gzip_sha256": RED_DIGEST,
            "key": ["second", "user_at_domain", "source_computer", "destination_computer"],
            "rows": sum(keys.values()), "distinct_keys": len(keys),
            "repeated_keys": len(repeated), "rows_in_repeated_keys": sum(repeated),
            "excess_duplicate_rows": sum(count - 1 for count in repeated),
            "minimum_second": min(labels), "maximum_second": max(labels),
        },
        "auth_prefix": audit_auth(keys),
        "interpretation": "Red-team rows mark authentication events. Missing labels do not establish benign activity. Session/task phases, execution intervals and q0 controls cannot be scored from this audit.",
    }


if __name__ == "__main__":
    result = (json.dumps(audit(), ensure_ascii=False, indent=2) + "\n").encode()
    Path(__file__).with_suffix(".json").write_bytes(result)
