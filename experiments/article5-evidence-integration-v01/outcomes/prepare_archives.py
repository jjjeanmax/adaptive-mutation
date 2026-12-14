"""Materialize only the 146 retained primary evidence files required by the audit.

Reads a fixed local ZIP and FROZEN_INPUTS_MANIFEST.json. Existing input files
must already match the manifest; they are never overwritten. Other ZIP members
are ignored. No source code, service, network request, or experiment is executed.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import zipfile

ARCHIVE_SHA256 = "94cf1ceb8682e9b0f6ba75c60fd35ffef3ea0d1bc2ded54ff009eee7abccb01a"
ARCHIVE_GIT_BLOB_SHA1 = "966c491339d1f00debc9b46574ad2fb0b3cce03e"
ARCHIVE_ENTRY_COUNT = 189
PRIMARY_PREFIX = "article5_primary_01/"
PRIMARY_FILES = {PRIMARY_PREFIX + name for name in ("attempt.json", "completion.json")}
PRIMARY_FILES.update(PRIMARY_PREFIX + f"episode-{i:03d}.json" for i in range(144))


class PreparationError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise PreparationError(message)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "Duplicate manifest key: " + key)
        out[key] = value
    return out


def load_manifest(path):
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    require(type(data) is dict and data.get("schema") == "article5.frozen-passive-inputs/1",
            "Unsupported frozen-input manifest")
    entries = data.get("entries")
    require(type(entries) is list and len(entries) == data.get("files") == 158,
            "Expected exactly 158 registered audit inputs")
    indexed = {}
    for item in entries:
        require(type(item) is dict, "Invalid manifest entry")
        relative = item.get("frozen_relative_path")
        require(type(relative) is str and bool(relative), "Missing frozen input path")
        pure = PurePosixPath(relative)
        require(not pure.is_absolute() and pure.as_posix() == relative and
                all(part not in {".", ".."} and ":" not in part and "\\" not in part for part in pure.parts),
                "Unsafe or noncanonical frozen input path: " + relative)
        require(relative not in indexed, "Duplicate frozen input path: " + relative)
        require(item.get("source_relative_path") == relative, "Source/path identity mismatch: " + relative)
        require(type(item.get("bytes")) is int and item["bytes"] >= 0,
                "Invalid registered input size: " + relative)
        require(type(item.get("sha256")) is str and re.fullmatch(r"[0-9a-f]{64}", item["sha256"]),
                "Invalid registered input SHA-256: " + relative)
        indexed[relative] = item
    primary = {name for name in indexed if name.startswith(PRIMARY_PREFIX)}
    require(primary == PRIMARY_FILES, "Manifest primary filenames differ from the retained series")
    return indexed


def checked_target(root, relative):
    target = root
    require(not target.is_symlink(), "Symlink input root is not permitted")
    for part in PurePosixPath(relative).parts:
        target = target / part
        require(not target.is_symlink(), "Symlink input path is not permitted: " + relative)
    require(target.resolve().is_relative_to(root.resolve()), "Input path escapes its root: " + relative)
    return target


def bytes_match(raw, entry):
    return len(raw) == entry["bytes"] and sha256(raw) == entry["sha256"]


def prepare(inputs_dir: Path, archive: Path, manifest: Path):
    entries = load_manifest(manifest)
    root = inputs_dir.absolute()
    missing, already_present = [], []
    # Validate every existing file and every required non-archived input before
    # creating directories or writing any missing primary file.
    for relative, entry in entries.items():
        target = checked_target(root, relative)
        if target.exists():
            require(target.is_file(), "Existing input is not a regular file: " + relative)
            require(bytes_match(target.read_bytes(), entry),
                    "Existing input mismatches manifest; refusing to overwrite: " + relative)
            already_present.append(relative)
        else:
            require(relative in PRIMARY_FILES,
                    "Required non-archived input is missing: " + relative)
            missing.append(relative)

    archive_raw = archive.read_bytes()
    require(sha256(archive_raw) == ARCHIVE_SHA256, "Retained ZIP SHA-256 mismatch")
    blob = hashlib.sha1(b"blob " + str(len(archive_raw)).encode() + b"\x00" + archive_raw).hexdigest()
    require(blob == ARCHIVE_GIT_BLOB_SHA1, "Retained ZIP Git blob hash mismatch")
    staged = {}
    with zipfile.ZipFile(io.BytesIO(archive_raw)) as bundle:
        members = bundle.infolist()
        require(len(members) == ARCHIVE_ENTRY_COUNT, "Unexpected retained ZIP entry count")
        indexed = {}
        for info in members:
            require(info.filename not in indexed, "Duplicate ZIP member name: " + info.filename)
            indexed[info.filename] = info
        for relative in missing:
            require(relative in indexed, "Required exact ZIP member is missing: " + relative)
            info = indexed[relative]
            require(not info.is_dir() and not stat.S_ISLNK(info.external_attr >> 16),
                    "ZIP member is not a data file: " + relative)
            require(info.file_size == entries[relative]["bytes"], "ZIP member size mismatch: " + relative)
            raw = bundle.read(info)
            require(bytes_match(raw, entries[relative]), "ZIP member SHA-256 mismatch: " + relative)
            staged[relative] = raw

    # All selected ZIP bytes have been checked. Exclusive creation also rejects
    # a file introduced after preflight; it cannot overwrite an existing input.
    for relative, raw in staged.items():
        target = checked_target(root, relative)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as handle:
            handle.write(raw)
    for relative, entry in entries.items():
        require(bytes_match(checked_target(root, relative).read_bytes(), entry),
                "Final input verification failed: " + relative)
    return {
        "schema": "article5.retained-evidence-preparation/1",
        "verified_inputs": len(entries), "already_present": len(already_present),
        "created_missing_inputs": len(staged), "selected_primary_inputs": len(PRIMARY_FILES),
        "archive_entries": ARCHIVE_ENTRY_COUNT,
        "unselected_archive_entries_not_materialized": ARCHIVE_ENTRY_COUNT - len(PRIMARY_FILES),
        "archive_sha256": ARCHIVE_SHA256, "archive_git_blob_sha1": ARCHIVE_GIT_BLOB_SHA1,
        "all_158_input_sizes_and_sha256_verified": True,
        "existing_files_overwritten": 0, "experiments_executed": 0, "network_requests": 0,
    }


def main():
    package = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs-dir", type=Path, default=package / "frozen_inputs")
    parser.add_argument("--archive", type=Path, default=package / "retained_series1_evidence.zip")
    parser.add_argument("--manifest", type=Path, default=package / "FROZEN_INPUTS_MANIFEST.json")
    args = parser.parse_args()
    try:
        report = prepare(args.inputs_dir, args.archive, args.manifest)
    except (PreparationError, OSError, ValueError, zipfile.BadZipFile) as exc:
        print(json.dumps({"status": "refused", "reason": str(exc), "existing_files_overwritten": 0},
                         ensure_ascii=False))
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
