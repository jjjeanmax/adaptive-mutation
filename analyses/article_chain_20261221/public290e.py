"""Recount the licensed Tang et al. release locally. Emit aggregate JSON only."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re


GIT_BLOB = "a09707338c3a9769dc376791e05da3a8e1142686"
TURN = re.compile(r"Turn\s+(\d+).*?(USER|ASSISTANT|AGENT)", re.IGNORECASE)


def load_release(path):
    data = path.read_bytes()
    header = f"blob {len(data)}\0".encode("ascii")
    digest = hashlib.sha1(header, usedforsecurity=False)
    digest.update(data)
    if digest.hexdigest() != GIT_BLOB:
        raise ValueError("Unexpected Git blob. Use the original release bytes.")
    return json.loads(data)


def summarize(rows):
    sessions = {
        (r["source"], r["repository_id"], r["session_count_id"]) for r in rows
    }
    return {
        "episodes": len(rows),
        "sessions": len(sessions),
        "repositories": len({r["repository_id"] for r in rows}),
        "source": dict(Counter(r["source"] for r in rows)),
        "severity": dict(Counter(r["damage_severity"] for r in rows)),
        "locus": dict(Counter(r["damage_locus"] or "not_applicable" for r in rows)),
        "resolution": dict(Counter(r["resolution_status"] for r in rows)),
    }


def audit(rows):
    roles = Counter()
    strict = []
    ordered = []
    for row in rows:
        turns = []
        for item in row["evidence"]:
            match = TURN.search(item["turn"])
            if not match:
                raise ValueError("Unrecognized evidence marker.")
            role = match[2].upper()
            roles[role] += 1
            turns.append((int(match[1]), role))

        # Order by turn number within one episode, never by JSON array order.
        users = [i for i, role in turns if role == "USER"]
        if len(users) < 2:
            continue
        start, end = min(users), max(users)
        middle = {role for i, role in turns if start < i < end}
        if "ASSISTANT" in middle:
            strict.append(row)
        if middle.intersection({"ASSISTANT", "AGENT"}):
            ordered.append(row)

    changed = [r for r in ordered if r["damage_severity"] in {"DS2", "DS3"}]
    external = [r for r in changed if r["damage_locus"] == "DL4"]
    return {
        "git_blob_sha1": GIT_BLOB,
        "evidence_markers": sum(roles.values()),
        "markers_by_role": dict(roles),
        "licensed": summarize(rows),
        "assistant_only_middle_role": summarize(strict),
        "ordered": summarize(ordered),
        "ordered_changed": summarize(changed),
        "ordered_changed_external": summarize(external),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=Path, help="Local copy of misalignments.json")
    args = parser.parse_args()
    try:
        result = audit(load_release(args.release))
    except OSError:
        parser.error("Cannot read the local release.")
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
