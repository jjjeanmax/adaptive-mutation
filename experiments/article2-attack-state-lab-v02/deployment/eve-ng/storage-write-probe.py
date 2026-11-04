"""Limited Windows storage diagnostic in a new owned folder; retains every artifact.

Run only while the EVE VM is off. This uses normal OS caching, not direct disk
I/O, and cannot establish long-term device health or repair a filesystem.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import random
import secrets
import shutil
import stat
import sys
import time
from datetime import datetime, timezone


ROOT = Path(r"F:\Recherche\EVE-NG\storage-check")
FILE_BYTES = 512 * 1024**2
BLOCK_BYTES = 4 * 1024**2
UPDATE_BYTES = 4096
UPDATE_COUNT = 32
MIN_FREE_BYTES = 20 * 1024**3
REPARSE_POINT = 0x400


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def reject_reparse(path: Path) -> None:
    for item in (*reversed(path.parents), path):
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & REPARSE_POINT:
            raise RuntimeError(f"Refusing symlink/reparse point: {item}")


def ensure_owned_file(path: Path, expected_size: int) -> None:
    reject_reparse(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != expected_size:
        raise RuntimeError(f"Unexpected diagnostic file type, link count or size: {path}")


def read_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while block := stream.read(BLOCK_BYTES):
            digest.update(block)
    return digest.hexdigest()


def expected_updated_sha256(seed: int, patches: dict[int, bytes]) -> str:
    generator = random.Random(seed)
    digest = hashlib.sha256()
    for start in range(0, FILE_BYTES, BLOCK_BYTES):
        block = bytearray(generator.randbytes(min(BLOCK_BYTES, FILE_BYTES - start)))
        for offset, patch in patches.items():
            if start <= offset < start + len(block):
                relative = offset - start
                block[relative:relative + len(patch)] = patch
        digest.update(block)
    return digest.hexdigest()


def write_new_json(path: Path, record: dict) -> None:
    reject_reparse(path)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(record, stream, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def main() -> int:
    started = time.monotonic()
    probe: Path | None = None
    record = {
        "status": "not_started", "started_utc": utc_now(),
        "file_bytes": FILE_BYTES, "random_update_count": UPDATE_COUNT,
        "random_update_bytes_each": UPDATE_BYTES, "minimum_free_bytes": MIN_FREE_BYTES,
        "python_version": sys.version, "windows_event_log_checked": False,
        "scope": "Limited write/flush/read hash diagnostic only; no filesystem repair or VM file access.",
        "limitations": "Reads use normal OS caching; successful hashes do not prove hardware repair or long-term health.",
    }
    try:
        if os.name != "nt" or len(sys.argv) != 1:
            raise RuntimeError("Run on Windows without arguments; destination and byte limits are fixed.")
        reject_reparse(ROOT)
        if not ROOT.parent.is_dir():
            raise RuntimeError("Expected existing F:\\Recherche\\EVE-NG directory.")
        free_bytes = shutil.disk_usage(ROOT.parent).free
        record["free_bytes_before"] = free_bytes
        if free_bytes < MIN_FREE_BYTES:
            raise RuntimeError("Less than 20 GiB free; refusing the diagnostic write.")
        ROOT.mkdir(exist_ok=True)
        reject_reparse(ROOT)
        candidate = ROOT / datetime.now(timezone.utc).strftime("probe-%Y%m%dT%H%M%S.%fZ")
        reject_reparse(candidate)
        candidate.mkdir(mode=0o700, exist_ok=False)
        reject_reparse(candidate)
        probe = candidate
        record["directory"] = str(probe)
        data = probe / "random-512MiB.bin"
        journal_path = probe / "events.jsonl"
        seed, update_seed = secrets.randbits(128), secrets.randbits(128)
        record.update(pattern_seed_hex=f"{seed:032x}", update_seed_hex=f"{update_seed:032x}")
        write_new_json(probe / "plan.json", record)
        with journal_path.open("x", encoding="utf-8") as journal:
            def checkpoint(phase: str) -> None:
                record["phase"] = phase
                journal.write(json.dumps({"utc": utc_now(), "phase": phase}) + "\n")
                journal.flush()
                os.fsync(journal.fileno())

            checkpoint("sequential_write_started")
            generator, digest = random.Random(seed), hashlib.sha256()
            with data.open("xb") as stream:
                for start in range(0, FILE_BYTES, BLOCK_BYTES):
                    block = generator.randbytes(min(BLOCK_BYTES, FILE_BYTES - start))
                    if stream.write(block) != len(block):
                        raise OSError("Incomplete sequential write")
                    digest.update(block)
                stream.flush()
                os.fsync(stream.fileno())
            ensure_owned_file(data, FILE_BYTES)
            record["initial_expected_sha256"] = digest.hexdigest()
            checkpoint("sequential_flush_completed")
            record["initial_read_sha256"] = read_sha256(data)
            if record["initial_read_sha256"] != record["initial_expected_sha256"]:
                raise OSError("Sequential full-file SHA256 verification failed")
            checkpoint("sequential_read_verified")
            updates = random.Random(update_seed)
            offsets = updates.sample(range(FILE_BYTES // UPDATE_BYTES), UPDATE_COUNT)
            patches = {index * UPDATE_BYTES: updates.randbytes(UPDATE_BYTES) for index in offsets}
            record["updates"] = [{"offset": offset, "sha256": hashlib.sha256(patch).hexdigest()}
                                 for offset, patch in patches.items()]
            ensure_owned_file(data, FILE_BYTES)
            with data.open("r+b") as stream:
                for offset, patch in patches.items():
                    stream.seek(offset)
                    if stream.write(patch) != UPDATE_BYTES:
                        raise OSError("Incomplete random update")
                    stream.flush()
                    os.fsync(stream.fileno())
                    stream.seek(offset)
                    if stream.read(UPDATE_BYTES) != patch:
                        raise OSError(f"Random update verification failed at {offset}")
            checkpoint("random_updates_flushed_and_read_verified")
            ensure_owned_file(data, FILE_BYTES)
            record["updated_expected_sha256"] = expected_updated_sha256(seed, patches)
            record["updated_read_sha256"] = read_sha256(data)
            if record["updated_read_sha256"] != record["updated_expected_sha256"]:
                raise OSError("Updated full-file SHA256 verification failed")
            checkpoint("updated_full_file_verified")
        record["status"] = "limited_probe_passed"
    except Exception as error:
        record.update(status="failed", error_type=type(error).__name__, error=str(error))
    record.update(finished_utc=utc_now(), elapsed_seconds=round(time.monotonic() - started, 3))
    if probe is not None:
        try:
            write_new_json(probe / "result.json", record)
        except Exception as error:
            record.update(status="failed", result_write_error=f"{type(error).__name__}: {error}")
    print(json.dumps(record, indent=2))
    return 0 if record["status"] == "limited_probe_passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
