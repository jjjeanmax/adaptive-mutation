"""Offline checks for two pinned public releases. Print aggregates only."""

import argparse
import csv
import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
from collections import Counter
from decimal import Decimal
from pathlib import Path

RELEASES = {
    "incidents.v2.json": (1545195, "7e800e7d0d3e6946b487c3705d013e694672ff0c082748510c70a1b56d0c2a5e"),
    "SOC-RL-review.7z": (753483, "99883bdccd56d66fccfcb3bf36432179fd6a7ee2bfcd44e3c368cdc60305483c"),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_pinned(folder, name):
    size, digest = RELEASES[name]
    with (folder / name).open("rb") as stream:
        raw = stream.read(size + 1)
    require(len(raw) == size and hashlib.sha256(raw).hexdigest() == digest,
            f"Size or SHA-256 mismatch for {name}")
    return raw


def keys(obj):
    if isinstance(obj, dict):
        for name, value in obj.items():
            yield name
            yield from keys(value)
    elif isinstance(obj, list):
        for value in obj:
            yield from keys(value)


def catalogue(raw):
    obj = json.loads(raw)
    records = obj["incidents"]
    require(len(records) == len({row["incident_id"] for row in records}) == obj["count"],
            "Duplicate IDs or wrong catalogue size")
    terms = ("session", "task", "interval", "phase", "run_id", "available", "received")
    require(not any(term in key.lower() for key in keys(obj) for term in terms),
            "Recheck scope of structured fields")
    incidents = [r for r in records if r["incident_type"] == "incident"]
    autonomous = [r for r in incidents if r["system"]["autonomy_level"] == "fully-autonomous"]
    confirmed = [r for r in autonomous if r["confidence"] == "confirmed"]
    report = {}
    for name, group in (("all", records), ("incident", incidents),
                        ("fully_autonomous", autonomous), ("confirmed", confirmed)):
        lines = [r["timeline"] for r in group if r.get("timeline")]
        events = [entry for series in lines for entry in series]
        require(all("event" in e and set(e) <= {"at", "event"} for e in events),
                "Recheck scope of timeline fields")
        report[name] = dict(records=len(group), timelines=len(lines), events=len(events),
                            with_at=sum("at" in e for e in events))
    return report


def run_counts(run, csv_text, jsonl_text, seen):
    scenario = run.rsplit("_", 2)[0]
    reader = csv.DictReader(io.StringIO(csv_text))
    require(sum(k.startswith("s_") for k in reader.fieldnames) == 12, "Unexpected state")
    result = Counter(runs=1)
    for line in jsonl_text.splitlines():
        obj = json.loads(line, parse_float=Decimal)
        episode, steps = obj["episode"], obj["steps"]
        require(episode not in seen and episode.startswith(run + "_") and steps, "Invalid episode")
        seen.add(episode)
        result["episodes"] += 1
        for index, step in enumerate(steps):
            row = next(reader, None)
            last = index == len(steps) - 1
            require(row and row["scenario"] == scenario and row["episode"] == episode
                    and int(row["step"]) == step["t"] == index
                    and int(row["action"]) == step["action"]
                    and Decimal(row["reward"]) == step["reward"]
                    and int(row["contained"]) == step["contained"] in (0, 1)
                    and row["service_up"] in ("0", "1")
                    and int(row["done"]) == last, "CSV/JSONL alignment or endpoint mismatch")
            result["transitions"] += 1
            if last:
                up = int(row["service_up"])
                result["service_up"] += up
                result["contained"] += step["contained"]
                result["both"] += up * step["contained"]
    require(next(reader, None) is None, "Extra CSV rows")
    return scenario, result


def outcomes(raw):
    # Windows tar.exe and bsdtar read 7z. No archive member is written to disk.
    tar = (str(Path(os.environ["SystemRoot"]) / "System32" / "tar.exe")
           if os.name == "nt" else shutil.which("bsdtar") or shutil.which("tar"))
    require(tar, "Install libarchive bsdtar with 7z support")
    report = {name: Counter() for name in ("baseline", "ip_rotation", "shared_ip")}
    seen = set()
    with tempfile.TemporaryFile() as stream:
        stream.write(raw)

        def read(*args):
            stream.seek(0)
            return subprocess.check_output([tar, *args], stdin=stream, timeout=30).decode("utf-8-sig")

        members = read("-tf", "-").splitlines()
        prefix = "SOC-RL-review/dataset/rl_dataset/"
        runs = [p.rsplit("/", 1)[0] for p in members
                if p.startswith(prefix) and p.endswith("/transitions.csv")]
        require(len(set(runs)) == len(runs) == 6, "Unexpected SOC-RL runs")
        for path in runs:
            scenario, counts = run_counts(
                path.split("/")[-1], read("-xOf", "-", path + "/transitions.csv"),
                read("-xOf", "-", path + "/trajectories.jsonl"), seen)
            report[scenario].update(counts)
    require(all(v["runs"] == 2 for v in report.values()), "Missing scenario")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, help="directory with both original public files")
    args = parser.parse_args()
    result = {"postmortems": catalogue(read_pinned(args.folder, "incidents.v2.json")),
              "soc_rl": outcomes(read_pinned(args.folder, "SOC-RL-review.7z"))}
    require(result == json.loads(Path(__file__).with_name("expected.json").read_bytes()),
            "Aggregates differ from reference")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
