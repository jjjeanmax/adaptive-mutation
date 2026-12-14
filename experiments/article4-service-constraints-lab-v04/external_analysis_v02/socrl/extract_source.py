#!/usr/bin/env python3
"""Extract pinned SOC-RL data and selected source text without running it.

Usage: python extract_source.py ARCHIVE.7z OUTPUT_DIR [--download]
--download fetches the fixed source URL only when ARCHIVE.7z is absent.
SHA-256 verification is mandatory before parsing. Selected archived Python
files are saved as .py.txt. Requires Python >=3.9 and system libarchive.
"""
import argparse
import ctypes as C
import ctypes.util
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import tempfile
import urllib.request

SOURCE_URL = "https://zenodo.org/records/23612021/files/SOC-RL-review.7z?download=1"
EXPECTED_SHA256 = "99883bdccd56d66fccfcb3bf36432179fd6a7ee2bfcd44e3c368cdc60305483c"
EXPECTED_BYTES = 753483


def verify(data):
    actual = hashlib.sha256(data).hexdigest()
    if len(data) != EXPECTED_BYTES or actual != EXPECTED_SHA256:
        raise ValueError(f"Pinned archive mismatch: bytes={len(data)}, sha256={actual}")
    return actual


def obtain_archive(path, download=False):
    if path.exists():
        if not path.is_file():
            raise ValueError(f"Archive path is not a regular file: {path}")
        verify(path.read_bytes())
        return
    if not download:
        raise FileNotFoundError(f"Archive absent: {path}; use --download to fetch the pinned source")
    with urllib.request.urlopen(SOURCE_URL, timeout=30) as response:
        data = response.read(EXPECTED_BYTES + 1)
    verify(data)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix="socrl-", delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(data)
        if path.exists():
            raise FileExistsError(f"Archive appeared during download: {path}")
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def safe_relative(name):
    relative = PurePosixPath(name)
    if (relative.is_absolute() or ".." in relative.parts or "\\" in name or "\0" in name
            or not relative.parts or relative.parts[0] != "SOC-RL-review"):
        raise ValueError(f"Unsafe archive member path: {name!r}")
    return Path(*relative.parts)


def read_selected(archive):
    verify(archive.read_bytes())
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
        "archive_entry_filetype": ([C.c_void_p], C.c_uint),
        "archive_entry_symlink": ([C.c_void_p], C.c_char_p),
        "archive_entry_hardlink": ([C.c_void_p], C.c_char_p),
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
            safe_relative(name)
            size = lib.archive_entry_size(entry)
            if size:
                inventory.append({"path": name, "bytes": size})
            wanted = ("/dataset/rl_dataset/" in name and
                      name.endswith(("/transitions.csv", "/trajectories.jsonl", "/meta.json")))
            wanted |= "/results/" in name and name.endswith(".csv")
            wanted |= name.endswith(("/collect_api_v2.py", "/run_scenarios.py", "/rl_evaluate.py", "/soc_api.py", "/soc_defense_env.py", "/scenario_lib.py", "/run_policy_online.py", "/dataset_card.md", "/FINAL_COLLECT.md", "/SCENARIOS.md", "/README.md", "/DATA_DICTIONARY.md"))
            if not wanted or not size:
                lib.archive_read_data_skip(handle)
                continue
            if (lib.archive_entry_filetype(entry) != stat.S_IFREG or
                    lib.archive_entry_symlink(entry) or lib.archive_entry_hardlink(entry)):
                raise ValueError(f"Selected archive member is not a regular data file: {name}")
            if size < 0 or size > 16 * 1024 * 1024:
                raise ValueError(f"Unexpected selected member size: {name}: {size}")
            chunks, buffer = [], C.create_string_buffer(65536)
            while True:
                count = lib.archive_read_data(handle, buffer, len(buffer))
                if count == 0:
                    break
                if count < 0:
                    raise RuntimeError(lib.archive_error_string(handle))
                chunks.append(buffer.raw[:count])
            content = b"".join(chunks)
            if len(content) != size:
                raise ValueError(f"Member size mismatch: {name}")
            if name in members:
                raise ValueError(f"Duplicate selected member: {name}")
            members[name] = content
    finally:
        lib.archive_read_free(handle)
    return members, inventory



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="local path for the pinned SOC-RL-review.7z archive")
    parser.add_argument("output_dir", type=Path, help="directory receiving selected files and extraction_manifest.json")
    parser.add_argument("--download", action="store_true", help="download the fixed source only if archive is missing")
    args = parser.parse_args()
    archive = args.archive.expanduser().resolve()
    root = args.output_dir.expanduser().resolve()
    obtain_archive(archive, args.download)
    members, inventory = read_selected(archive)
    root.mkdir(parents=True, exist_ok=True)
    receipts = []
    for name, data in members.items():
        relative = safe_relative(name)
        out = root / relative
        if out.suffix == ".py":
            out = out.with_suffix(".py.txt")
        if out.is_symlink():
            raise ValueError(f"Destination is a symlink: {out}")
        out.resolve().relative_to(root)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.resolve().relative_to(root)
        out.write_bytes(data)
        out.chmod(0o644)
        receipts.append({"archive_member": name, "relative_path": out.relative_to(root).as_posix(),
                         "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    manifest_path = root / "extraction_manifest.json"
    if manifest_path.is_symlink():
        raise ValueError(f"Manifest destination is a symlink: {manifest_path}")
    manifest_path.resolve().relative_to(root)
    manifest = {"source_url": SOURCE_URL, "archive_name": archive.name,
                "archive_bytes": EXPECTED_BYTES, "archive_sha256": EXPECTED_SHA256,
                "archived_code_executed": False, "members": receipts}
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({"archive_sha256": EXPECTED_SHA256, "extracted_members": len(receipts),
                      "destination": str(root)}, indent=2))


if __name__ == "__main__":
    main()
