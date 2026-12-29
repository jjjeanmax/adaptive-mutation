"""Metadata-only adapter for the Copilot subset of askancv/agents_activity.

Requires requests and pyarrow (local PYTHONPATH=.venv/arena254/deps).
rows() returns PRs, linked issues and reviews. Timestamps are UTC epoch
seconds. Author handles are available in memory for equality checks only.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import struct

import pyarrow as pa
import pyarrow.parquet as pq
import requests


REVISION = "cf03df9fb4252a5b390cf14b6268f75933084b11"
BASE = f"https://huggingface.co/datasets/askancv/agents_activity/resolve/{REVISION}/data/Copilot"
TABLES = (
    ("PullRequests", 35017107, 18563, (
        "id", "url", "number", "created_at", "published_at", "closed_at",
        "merged_at", "head_ref_oid", "author.login",
    )),
    ("Issues", 7358053, 9744, (
        "id", "pr_id", "created_at", "published_at", "url",
    )),
    ("Reviews", 4235301, 20665, (
        "id", "pr_id", "submitted_at", "published_at", "state", "author.login",
    )),
)


def _seconds(value):
    if value is None:
        return None
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None or stamp.microsecond:
        raise ValueError("Expected timestamps with timezone and whole seconds")
    return int(stamp.timestamp())


def _read(spec):
    name, size, expected_rows, columns = spec
    url = f"{BASE}/{name}/train-00000-of-00001.parquet"

    def fetch(start, stop):
        bounds = f"{start}-{stop - 1}"
        headers = {"Range": f"bytes={bounds}", "Accept-Encoding": "identity"}
        with requests.get(url, headers=headers, stream=True, timeout=(10, 45)) as response:
            if (response.status_code != 206 or
                    response.headers.get("Content-Range") != f"bytes {bounds}/{size}"):
                raise ValueError(f"{name} requires exact partial responses, HTTP {response.status_code}")
            data = response.content
        if len(data) != stop - start:
            raise ValueError(f"Incomplete range for {name}")
        return data

    # Load the footer first. Unrequested column chunks stay zero-filled locally.
    length, magic = struct.unpack("<I4s", fetch(size - 8, size))
    footer = size - 8 - length
    if magic != b"PAR1" or not 4 <= footer < size - 8:
        raise ValueError(f"Invalid Parquet footer for {name}")
    buf = bytearray(size)
    buf[:4] = magic
    buf[footer:] = fetch(footer, size)
    metadata = pq.read_metadata(pa.BufferReader(buf))
    if metadata.num_row_groups != 1 or metadata.num_rows != expected_rows:
        raise ValueError(f"Unexpected shape of {name}")
    group = metadata.row_group(0)
    chunks = [group.column(i) for i in range(group.num_columns)]
    selected = [chunk for chunk in chunks if chunk.path_in_schema in columns]
    if sorted(c.path_in_schema for c in selected) != sorted(columns):
        raise ValueError(f"Missing or duplicate columns in {name}")

    spans = []
    for chunk in selected:
        start = chunk.dictionary_page_offset or chunk.data_page_offset
        end = start + chunk.total_compressed_size
        if not 4 <= start < end <= footer:
            raise ValueError(f"Invalid column range in {name}")
        if spans and spans[-1][1] == start:
            spans[-1] = (spans[-1][0], end)
        else:
            spans.append((start, end))
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [(a, b, pool.submit(fetch, a, b)) for a, b in spans]
        for a, b, job in jobs:
            buf[a:b] = job.result()
    result = pq.ParquetFile(pa.BufferReader(buf)).read(columns=list(columns)).to_pylist()
    dates = [column for column in columns if column.endswith("_at")]
    for row in result:
        for column in dates:
            row[column] = _seconds(row[column])
        if "author.login" in columns:
            row["author"] = (row["author"] or {}).get("login")
    return result


def rows() -> tuple[list[dict], list[dict], list[dict]]:
    """Keep all issue links, including multiple PRs associated with one issue."""
    with ThreadPoolExecutor(max_workers=3) as pool:
        return tuple(pool.map(_read, TABLES))
