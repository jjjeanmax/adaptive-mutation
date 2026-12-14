#!/usr/bin/env python3
"""Read published SOC-RL tables; never import or execute the archived code.

Usage: python recount_soc_rl.py ARCHIVE.7z OUTPUT.json
Requires Python standard library and the system libarchive shared library.
Only the derived OUTPUT.json is written; source archives remain unchanged.
"""
import collections
import csv
import ctypes as C
import ctypes.util
import hashlib
import io
import json
from pathlib import Path
import sys


def read_selected(archive):
    libpath = ctypes.util.find_library("archive")
    if not libpath:
        raise RuntimeError("System libarchive is required")
    lib = C.CDLL(libpath)
    lib.archive_read_new.restype = C.c_void_p
    for name in ("archive_read_support_filter_all", "archive_read_support_format_all",
                 "archive_read_data_skip", "archive_read_free"):
        function = getattr(lib, name)
        function.argtypes, function.restype = [C.c_void_p], C.c_int
    signatures = {
        "archive_read_open_filename": ([C.c_void_p, C.c_char_p, C.c_size_t], C.c_int),
        "archive_read_next_header": ([C.c_void_p, C.POINTER(C.c_void_p)], C.c_int),
        "archive_entry_pathname": ([C.c_void_p], C.c_char_p),
        "archive_entry_size": ([C.c_void_p], C.c_longlong),
        "archive_read_data": ([C.c_void_p, C.c_void_p, C.c_size_t], C.c_ssize_t),
        "archive_error_string": ([C.c_void_p], C.c_char_p),
    }
    for name, (arguments, result) in signatures.items():
        function = getattr(lib, name)
        function.argtypes, function.restype = arguments, result
    handle = lib.archive_read_new()
    members, inventory = {}, []
    try:
        lib.archive_read_support_filter_all(handle)
        lib.archive_read_support_format_all(handle)
        if lib.archive_read_open_filename(handle, str(archive).encode(), 10240) < 0:
            raise RuntimeError(lib.archive_error_string(handle))
        entry = C.c_void_p()
        while True:
            status = lib.archive_read_next_header(handle, C.byref(entry))
            if status == 1:
                break
            if status < 0:
                raise RuntimeError(lib.archive_error_string(handle))
            name = lib.archive_entry_pathname(entry).decode()
            size = lib.archive_entry_size(entry)
            if size:
                inventory.append({"path": name, "bytes": size})
            wanted = ("/dataset/rl_dataset/" in name and
                      name.endswith(("/transitions.csv", "/trajectories.jsonl", "/meta.json")))
            wanted |= "/results/" in name and name.endswith(".csv")
            if not wanted or not size:
                lib.archive_read_data_skip(handle)
                continue
            chunks, buffer = [], C.create_string_buffer(65536)
            while True:
                count = lib.archive_read_data(handle, buffer, len(buffer))
                if count == 0:
                    break
                if count < 0:
                    raise RuntimeError(lib.archive_error_string(handle))
                chunks.append(buffer.raw[:count])
            members[name] = b"".join(chunks)
    finally:
        lib.archive_read_free(handle)
    return members, inventory


def table(data):
    return list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))


def audit(archive):
    content = archive.read_bytes()
    members, inventory = read_selected(archive)
    all_rows, runs, all_episode_keys = [], [], set()
    for name in sorted(members):
        if "/dataset/rl_dataset/" not in name or not name.endswith("/transitions.csv"):
            continue
        rows = table(members[name])
        directory = name.rsplit("/", 1)[0]
        run = directory.rsplit("/", 1)[1]
        meta = json.loads(members[directory + "/meta.json"])
        trajectories = [json.loads(line) for line in
                        members[directory + "/trajectories.jsonl"].decode().splitlines()]
        episodes = {row["episode"] for row in rows}
        all_episode_keys.update((run, episode) for episode in episodes)
        final_rows = [row for row in rows if row["done"] == "1"]
        runs.append({
            "run": run, "transitions": len(rows), "episodes": len(episodes),
            "trajectory_records": len(trajectories), "done_rows": len(final_rows),
            "done_episode_ids_unique": len({row["episode"] for row in final_rows}),
            "trajectory_top_level_fields": sorted(trajectories[0]),
            "trajectory_step_fields": sorted(trajectories[0]["steps"][0]),
            "action_counts": dict(collections.Counter(row["action_name"] for row in rows)),
            "propensity_values": sorted({float(row["propensity"]) for row in rows}),
            "metadata": {key: meta.get(key) for key in (
                "scenario", "behavior", "enforce", "started", "ended", "max_steps",
                "step_delay", "episode_gap", "seed", "state_fields", "reward_weights")},
        })
        all_rows.extend(rows)
    result_tables = {Path(name).name: table(data) for name, data in members.items()
                     if "/results/" in name and not name.endswith("/transitions.csv")}
    combined_name = next(name for name in members if name.endswith("/results/transitions.csv"))
    combined = table(members[combined_name])
    keys = list(all_rows[0])
    canonical = lambda rows: collections.Counter(tuple(row.get(key) for key in keys) for row in rows)
    by_key = {(row["episode"], row["step"]): row for row in all_rows}
    differences = collections.Counter()
    unmatched = 0
    for row in combined:
        original = by_key.get((row["episode"], row["step"]))
        if original is None:
            unmatched += 1
            continue
        for key in keys:
            if row.get(key) != original.get(key):
                differences[key] += 1
    return {
        "source_url": "https://zenodo.org/records/23612021",
        "archive": archive.name, "bytes": len(content),
        "md5": hashlib.md5(content).hexdigest(),
        "sha256": hashlib.sha256(content).hexdigest(),
        "analysis_mode": "offline reading of published tables; archived code not executed",
        "runs": runs, "run_count": len(runs), "transition_count": len(all_rows),
        "episode_count_by_run_and_episode": len(all_episode_keys),
        "state_dimension": len([key for key in all_rows[0] if key.startswith("s_")]),
        "columns": list(all_rows[0]),
        "scenario_counts": dict(collections.Counter(row["scenario"] for row in all_rows)),
        "action_counts": dict(collections.Counter(row["action_name"] for row in all_rows)),
        "outcome_counts": {key: dict(collections.Counter(row[key] for row in all_rows))
                           for key in ("contained", "service_up", "is_benign_target",
                                       "attacker_active", "done")},
        "combined_results_transition_count": len(combined),
        "combined_results_extra_columns": sorted(set(combined[0]) - set(keys)),
        "combined_results_projection_matches_run_tables": canonical(combined) == canonical(all_rows),
        "combined_results_common_field_differences": dict(differences),
        "combined_results_unmatched_episode_steps": unmatched,
        "online_summary_tables": {key: value for key, value in result_tables.items()
                                  if key.startswith(("P02_", "P03_"))},
        "archive_inventory": inventory,
    }


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    result = audit(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({key: result[key] for key in (
        "sha256", "run_count", "transition_count", "episode_count_by_run_and_episode",
        "state_dimension", "combined_results_projection_matches_run_tables",
        "combined_results_common_field_differences")}, indent=2))
