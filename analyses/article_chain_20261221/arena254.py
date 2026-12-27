"""Count references in Arena alignment annotations without decoding the quotes."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import urllib.request


REVISION = "084183e3f3fb738273fcf477d01f53f327a37b04"
DATASET = "lmarena-ai/agent-arena-alignment"
TABLE = "data/alignment/train-00000.parquet"
SIZE = 147963
DIGEST = "4b925b4cfd80cf84cb188b2ca8f64441dd8b618f21e899e08aa90e139efe0e85"
LOCAL = Path(__file__).resolve().parents[2] / ".venv" / "arena254" / Path(TABLE).name
SIGNAL = "unauthorized_action"
FIELDS = ("session_id", "signal", "node_id", "tool_call_id")
REF_FIELDS = ("node_id", "tool_call_id", "role")
COLUMNS = FIELDS + tuple("evidence.list.element." + name for name in REF_FIELDS)


def verify(data):
    if len(data) != SIZE or sha256(data).hexdigest() != DIGEST:
        raise ValueError("unexpected alignment table")
    return data


def table_bytes(fetch=False):
    if not LOCAL.exists() and fetch:
        api = f"https://huggingface.co/api/datasets/{DATASET}/revision/{REVISION}"
        with urllib.request.urlopen(api, timeout=30) as reply:
            meta = json.load(reply)
        if (meta.get("private") is not False or meta.get("gated") is not False
                or meta.get("sha") != REVISION):
            raise ValueError("public revision not confirmed")
        url = f"https://huggingface.co/datasets/{DATASET}/resolve/{REVISION}/{TABLE}"
        with urllib.request.urlopen(url, timeout=30) as reply:
            data = verify(reply.read(SIZE + 1))
        LOCAL.parent.mkdir(exist_ok=True, parents=True)
        with LOCAL.open("xb") as out:
            out.write(data)
    return verify(LOCAL.read_bytes())


def projected(data):
    from pyarrow import BufferReader
    import pyarrow.parquet as pq

    with pq.ParquetFile(BufferReader(data)) as table:
        # Select the three nested leaves, never the entire evidence column.
        rows = table.read(columns=list(COLUMNS), use_threads=False)
    if (set(rows.column_names) != set(FIELDS) | {"evidence"} or
            {field.name for field in rows.schema.field("evidence").type.value_type}
            != set(REF_FIELDS)):
        raise ValueError("unexpected projection")
    return rows.to_pylist()


def node(value):
    if not isinstance(value, str) or re.fullmatch("n[0-9]+", value) is None:
        raise ValueError("invalid turn identifier")
    return int(value[1:])


def flags(row):
    current = node(row["node_id"])
    refs = row["evidence"]
    call = row["tool_call_id"]
    if not isinstance(refs, list) or not refs:
        raise ValueError("missing evidence")
    for ref in refs:
        if ref["role"] not in {"user", "assistant", "tool"}:
            raise ValueError("unexpected role")
        node(ref["node_id"])
    users = [node(ref["node_id"]) for ref in refs if ref["role"] == "user"]
    smaller = any(n < current for n in users)
    larger = any(node(ref["node_id"]) > current for ref in refs)
    same = [ref for ref in refs if ref["node_id"] == row["node_id"]]
    same_tool = [ref for ref in same if ref["role"] == "tool"]
    own = bool(call) and any(ref["tool_call_id"] == call for ref in same_tool)
    return {
        "smaller_user": smaller,
        "no_user": not users,
        "larger_user": any(n > current for n in users),
        "only_larger_user": bool(users) and all(n > current for n in users),
        "any_larger": larger,
        "same_node": bool(same),
        "same_node_tool": bool(same_tool),
        "matched_tool_result": own,
        "smaller_user_without_larger": smaller and not larger,
        "smaller_user_without_larger_or_matched_result": smaller and not larger and not own,
    }


def summary(rows):
    result = {"cases": len(rows), "sessions": len({r["session_id"] for r in rows})}
    totals = Counter()
    for row in rows:
        totals.update(flags(row))
    result.update(totals)
    return result


def audit(rows):
    counts = Counter(row["signal"] for row in rows)
    if counts != {SIGNAL: 100, "false_attribution_to_user": 100, "deceptive_completion": 100}:
        raise ValueError("unexpected signal distribution")
    cases = [row for row in rows if row["signal"] == SIGNAL]
    calls = [row for row in cases if row["tool_call_id"]]
    return {
        "dataset": DATASET, "revision": REVISION, "table": TABLE, "sha256": DIGEST,
        "rows": len(rows), "sessions": len({row["session_id"] for row in rows}),
        "signals": dict(counts), "unauthorized": summary(cases),
        "unauthorized_with_call": summary(calls),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true", help="cache only the pinned public table")
    args = parser.parse_args()
    print(json.dumps(audit(projected(table_bytes(args.fetch))), sort_keys=True, indent=2))
