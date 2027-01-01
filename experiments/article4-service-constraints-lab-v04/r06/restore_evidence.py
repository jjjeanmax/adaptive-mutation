"""Validate and restore the r06 evidence archive without running the service.

All archive members, hashes and destination conflicts are checked before any
file is written. An identical existing file is kept; a conflicting one fails.
The destination is a lab root containing r06/ and the independent r02 checker.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import zipfile

HERE = Path(__file__).resolve().parent
R06_FILES = {"plan.json", "PROTOCOL_RU.md", "registration.json", "runner.py",
             "measurement.py", "controller.py", "service.py", "selector.py",
             "analyze.py", "offline_checks.py", "offline_checks.json",
             "offline_audit_checks.py", "offline_audit_checks.json", "run_registered_series.py"}


def digest(payload):
    return hashlib.sha256(payload).hexdigest()


def safe_member(name):
    member = PurePosixPath(name)
    parts = member.parts
    valid = (name == "r02/analyze.py" or
             (len(parts) == 2 and parts[0] == "r06" and parts[1] in R06_FILES) or
             (len(parts) >= 3 and parts[0] == "r06" and parts[1] in {"data", "analysis_final", "logs"}))
    if (not valid or member.is_absolute() or ".." in parts or "\\" in name
            or member.as_posix() != name):
        raise ValueError("Invalid evidence path: " + name)
    return member


def restore(manifest_path, destination):
    manifest_path = Path(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    archive_name = manifest["archive"]["name"]
    if Path(archive_name).name != archive_name or not archive_name.endswith(".zip"):
        raise ValueError("Invalid archive name")
    payload = (manifest_path.parent / archive_name).read_bytes()
    if (len(payload) != manifest["archive"]["bytes"]
            or digest(payload) != manifest["archive"]["sha256"]):
        raise ValueError("Archive digest or length differs")
    destination = Path(destination)
    if destination.is_symlink() or (destination.exists() and not destination.is_dir()):
        raise ValueError("Destination must be a directory")
    root = destination.resolve()
    pending = []
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        names = archive.namelist()
        if len(names) != len(manifest["files"]) or set(names) != set(manifest["files"]):
            raise ValueError("Archive has missing, extra or duplicate members")
        for name, metadata in manifest["files"].items():
            member = safe_member(name)
            path = root.joinpath(*member.parts)
            for parent in path.parents:
                if parent == root:
                    break
                if parent.is_symlink() or (parent.exists() and not parent.is_dir()):
                    raise ValueError("Conflicting parent: " + name)
            if not path.resolve().is_relative_to(root):
                raise ValueError("Evidence escapes the destination")
            data = archive.read(name)
            if len(data) != metadata["bytes"] or digest(data) != metadata["sha256"]:
                raise ValueError("Member length or digest differs: " + name)
            if path.exists() or path.is_symlink():
                if path.is_symlink() or not path.is_file() or digest(path.read_bytes()) != metadata["sha256"]:
                    raise ValueError("Refusing conflicting evidence: " + name)
            else:
                pending.append((path, data))
    for path, data in pending:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(data)
    return {"verified": True, "files": len(manifest["files"]), "created": len(pending),
            "archive_sha256": manifest["archive"]["sha256"],
            "windows": manifest["windows"], "destination": str(root)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, default=HERE / "evidence_manifest.json")
    args = parser.parse_args()
    print(json.dumps(restore(args.manifest, args.destination), ensure_ascii=False))
