"""Limited Globus Compute v1 slice. Store no task records or identifiers."""
import bisect
import csv
import hashlib
import json
import sys
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

URL = "https://zenodo.org/records/10044780/files/GlobusComputeDataset-v1-tasks.csv?download=1"
SIZE = 546_826_387
BLOCK = 512 * 1024
MS = 1_000_000  # All time fields are integer nanoseconds.
HEADER = ("task_uuid,function_uuid,endpoint_uuid,anonymized_user_uuid,argument_size,"
          "received,waiting_for_nodes,waiting_for_launch,execution_start,execution_end,result_received")


def idle():
    if sys.platform == "win32":
        import ctypes
        kernel = ctypes.windll.kernel32
        kernel.GetCurrentProcess.restype = ctypes.c_void_p
        handle = ctypes.c_void_p(kernel.GetCurrentProcess())
        if not kernel.SetPriorityClass(handle, 64) or kernel.GetPriorityClass(handle) != 64:
            raise ctypes.WinError()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def fetch(offset):
    region = f"{offset}-{offset + BLOCK - 1}"
    request = urllib.request.Request(URL, headers={"Range": "bytes=" + region,
                                                   "Accept-Encoding": "identity"})
    with urllib.request.build_opener(NoRedirect).open(request, timeout=20) as response:
        if response.status != 206 or response.headers.get("Content-Range") != f"bytes {region}/{SIZE}":
            raise ValueError("Wrong response range")
        data = response.read(BLOCK + 1)
    if len(data) != BLOCK:
        raise ValueError("Wrong byte count")
    return data


def other_active(rows, begin, end, margin=0):
    """For each start, at least one OTHER interval [begin+margin, end-margin)."""
    intervals = [(r[begin] + margin, r[end] - margin) for r in rows]
    valid = [(a, b) for a, b in intervals if a < b]
    left = sorted(a for a, _ in valid)
    right = sorted(b for _, b in valid)
    hits = []
    for row, (a, b) in zip(rows, intervals):
        t = row[1]
        n = bisect.bisect_right(left, t) - bisect.bisect_right(right, t)
        hits.append(n > int(a <= t < b))
    return hits


def count(groups):
    counts = Counter()
    for rows in groups.values():
        nominal = other_active(rows, 0, 3)
        certain = other_active(rows, 0, 3, 2 * MS)
        possible = other_active(rows, 0, 3, -2 * MS)
        queued = other_active(rows, 0, 1)
        running = other_active(rows, 1, 2)
        lag = other_active(rows, 2, 3)
        lag_certain = other_active(rows, 2, 3, 2 * MS)
        for i in range(len(rows)):
            assert certain[i] <= nominal[i] <= possible[i]
            assert nominal[i] == (queued[i] or running[i] or lag[i])
            counts["starts"] += 1
            counts["other_pending_result"] += nominal[i]
            counts["certain_at_1ms"] += certain[i]
            counts["possible_at_1ms"] += possible[i]
            counts["other_queued"] += queued[i]
            counts["other_executing"] += running[i]
            counts["other_ended_waiting_for_result"] += lag[i]
            counts["other_ended_waiting_for_result_certain_at_1ms"] += lag_certain[i]
            counts["only_ended_others"] += lag[i] and not (queued[i] or running[i])
    return dict(counts)


def analyze(data, offset):
    part = {"offset": offset, "length": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    lines = data.decode("ascii").splitlines()
    if offset == 0:
        if lines.pop(0) != HEADER:
            raise ValueError("CSV schema changed")
        if not data.endswith(b"\n"):
            part["cut_tail_bytes"] = len(lines.pop())
    else:
        # Fixed v1 schema. Require evidence that the first line is a fragment.
        if lines[0].count(",") == 10 and len(lines[0].split(",")[0]) == 36:
            raise ValueError("Recheck boundary before discarding a complete line")
        part["cut_head_bytes"] = len(lines.pop(0))
    records = list(csv.reader(lines))
    ids = Counter(r[0] for r in records if r)
    misses = Counter()
    skipped = Counter(malformed=0, duplicate_id=0, incomplete=0, nonmonotone=0)
    groups = defaultdict(list)
    by_size = defaultdict(list)
    core = [5, 8, 9, 10]
    headers = HEADER.split(",")
    for row in records:
        if len(row) != 11:
            skipped["malformed"] += 1
            continue
        misses.update(field for field, cell in zip(headers, row) if not cell)
        if not all(row[i] for i in [0, 1, 2, 3] + core):
            skipped["incomplete"] += 1
            continue
        if ids[row[0]] != 1:
            skipped["duplicate_id"] += 1
            continue
        if any(not row[i].isdigit() for i in core):
            skipped["malformed"] += 1
            continue
        times = tuple(int(row[i]) for i in core)
        if times != tuple(sorted(times)):
            skipped["nonmonotone"] += 1
            continue
        key = tuple(row[1:4])
        groups[key].append(times)
        if row[4].isdigit():
            by_size[key + (int(row[4]),)].append(times)
    part.update(records=len(records), missing_by_field=dict(misses), excluded=dict(skipped),
                key_fields=count(groups), key_and_argument_size=count(by_size))
    assert len(records) == sum(skipped.values()) + part["key_fields"]["starts"]
    return part


if __name__ == "__main__":
    idle()
    output = {"url": URL, "file_bytes": SIZE, "error_per_timestamp_ns": MS,
              "first": analyze(fetch(0), 0), "last": analyze(fetch(SIZE - BLOCK), SIZE - BLOCK)}
    target = Path(__file__).with_suffix(".json")
    if target.exists():
        if json.loads(target.read_bytes()) != output:
            raise ValueError("Source or aggregate changed")
    else:
        target.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
