"""Aggregate field coverage only, first 100,000 records of CLUE-LDS v1."""

import argparse
import hashlib
import json
import struct
import urllib.request
import zlib
from collections import Counter
from datetime import datetime
from io import BytesIO
from pathlib import Path


URL = "https://zenodo.org/records/7119953/files/clue.zip"
ARCHIVE_BYTES = 635_105_552
PREFIX_BYTES = 4 * 1024**2
PREFIX_SHA256 = "52dab342aa8dfe4b5d7ec35691ec0b046234e333206cde7c39a75682c333e096"
ROWS = 100_000
RESULT = Path(__file__).with_name("clue107_result.json")
ROOT = {"id", "uid", "uidType", "role", "isLocalIP", "type", "time", "params"}
HTTP = {"method", "status", "bytes"}
INTERVAL = {"task_start_ns", "task_end_ns"}
JOIN = {"session", "task"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def read_prefix(response):
    headers = response.headers
    if not (
        response.status == 206
        and response.geturl() == URL
        and headers.get("Content-Range") == f"bytes 0-{PREFIX_BYTES - 1}/{ARCHIVE_BYTES}"
        and headers.get("Content-Length") == str(PREFIX_BYTES)
        and headers.get("Content-Encoding", "identity") == "identity"
    ):
        raise ValueError("Unexpected response")
    data = response.read(PREFIX_BYTES)
    if len(data) != PREFIX_BYTES or hashlib.sha256(data).hexdigest() != PREFIX_SHA256:
        raise ValueError("Unexpected archive prefix")
    return data


def inflate(prefix):
    header = struct.unpack_from("<4s5H3I2H", prefix)
    if header[0] != b"PK\x03\x04" or header[2:4] != (0, 8) or header[7:11] != (
        0xFFFFFFFF, 0xFFFFFFFF, 9, 20
    ):
        raise ValueError("Unexpected first member")
    offset = 30 + header[9]
    if struct.unpack_from("<HHQQ", prefix, offset) != (1, 16, 14_862_210_499, 635_105_368):
        raise ValueError("Unexpected ZIP64 sizes")
    # Only inflate a bounded prefix. Do not extract any files or use ZIP member names.
    return zlib.decompressobj(-15).decompress(prefix[offset + header[10]:], 32 * 1024**2)


def unique_fields(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("Duplicate field")
    return record


def aggregate(data, count=ROWS):
    totals = Counter()
    stream = BytesIO(data)
    for _ in range(count):
        line = stream.readline(1024**2)
        if not line.endswith(b"\n"):
            raise ValueError("Incomplete record")
        row = json.loads(line.decode("utf-8"), object_pairs_hook=unique_fields)
        if not isinstance(row, dict) or not isinstance(row.get("type"), str):
            raise ValueError("Missing event type")
        if row["type"] != "file_accessed":
            continue
        totals["access"] += 1
        params = row.get("params")
        if not isinstance(params, dict):
            raise ValueError("Invalid params")
        totals["known_root_only"] += row.keys() <= ROOT
        totals["scalar_root_except_params"] += all(
            type(value) in (str, int, bool) for key, value in row.items() if key != "params"
        )
        totals["path_only_params"] += params.keys() == {"path"} and isinstance(params["path"], str)
        if isinstance(row.get("time"), str):
            totals["event_time_iso"] += datetime.fromisoformat(row["time"]).tzinfo is not None
        # Presence is necessary but does not certify value validity or label independence.
        fields = {k for obj in (row, params) for k, v in obj.items() if v is not None}
        for field in HTTP | INTERVAL | JOIN | {"received_ns"}:
            totals["has_" + field] += field in fields
        totals["http_triple"] += HTTP <= fields
        totals["task_interval"] += INTERVAL <= fields
        totals["session_task"] += JOIN <= fields
        required = HTTP | INTERVAL | {"received_ns"}
        totals["http_interval_receipt"] += required <= fields
        totals["http_interval_receipt_with_key"] += required | JOIN <= fields
    return {"records": count, "file_accessed": dict(totals)}


def run():
    request = urllib.request.Request(URL, headers={
        "Range": f"bytes=0-{PREFIX_BYTES - 1}", "Accept-Encoding": "identity"
    })
    with urllib.request.build_opener(NoRedirect).open(request, timeout=60) as response:
        prefix = read_prefix(response)
    return {
        "source": URL, "archive_bytes": ARCHIVE_BYTES,
        "prefix_bytes": PREFIX_BYTES, "prefix_sha256": PREFIX_SHA256,
        **aggregate(inflate(prefix)),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="fetch and compare counts")
    mode.add_argument("--create", action="store_true", help="fetch and create aggregate once")
    args = parser.parse_args()
    try:
        result = run()
        if args.create:
            with RESULT.open("x", encoding="utf-8", newline="\n") as out:
                out.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
        elif result != json.loads(RESULT.read_text(encoding="utf-8")):
            raise ValueError("Aggregate differs")
    except Exception as exc:
        raise SystemExit("CLUE107 failed: " + type(exc).__name__) from None
    print("CLUE107 OK", result["records"], result["file_accessed"]["access"])
