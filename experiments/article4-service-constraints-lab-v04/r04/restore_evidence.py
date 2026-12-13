"""Verify and restore actual r04 evidence, including registered terminal paths.

This offline utility never runs the service. It checks every archive member and
every existing destination before writing, refuses conflicting files/symlinks,
and skips identical files on a subsequent invocation.
"""
from pathlib import Path, PurePosixPath
import argparse
import hashlib
import io
import json
import zipfile

HERE = Path(__file__).resolve().parent
TOP_FILES = {
    "plan.json", "PROTOCOL_RU.md", "registration.json",
    "lifecycle_registration.json", "LIFECYCLE_CORRECTION_RU.md",
    "FINAL_ANALYSIS_CORRECTION_RU.md", "analyze_calibration_outcomes.py",
}
TOP_DIRECTORIES = {"data", "analysis", "analysis_lifecycle", "analysis_final"}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def safe_member(name):
    member = PurePosixPath(name)
    if (not member.parts or member.is_absolute() or ".." in member.parts
            or "\\" in name or member.as_posix() != name
            or (len(member.parts) == 1 and name not in TOP_FILES)
            or (len(member.parts) > 1 and member.parts[0] not in TOP_DIRECTORIES)):
        raise ValueError("Invalid evidence path: " + name)
    return member


def restore(manifest_path, destination):
    manifest_path = Path(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    archive_name = manifest["archive"]["name"]
    if Path(archive_name).name != archive_name or not archive_name.endswith(".zip"):
        raise ValueError("Invalid archive name in manifest")
    payload = (manifest_path.parent/archive_name).read_bytes()
    if len(payload) != manifest["archive"]["bytes"] or digest(payload) != manifest["archive"]["sha256"]:
        raise ValueError("Evidence archive size/digest mismatch")
    destination = Path(destination)
    if destination.is_symlink() or (destination.exists() and not destination.is_dir()):
        raise ValueError("Destination must be a directory, not a file or symlink")
    root = destination.resolve()
    pending = []
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        names = archive.namelist()
        if set(names) != set(manifest["files"]) or len(names) != len(manifest["files"]):
            raise ValueError("Missing, extra, or duplicate evidence members")
        for name, metadata in manifest["files"].items():
            member = safe_member(name)
            path = root.joinpath(*member.parts)
            for parent in path.parents:
                if parent == root:
                    break
                if parent.is_symlink() or (parent.exists() and not parent.is_dir()):
                    raise ValueError("Conflicting evidence parent: " + name)
            if not path.resolve().is_relative_to(root):
                raise ValueError("Evidence destination escapes the selected directory")
            data = archive.read(name)
            if len(data) != metadata["bytes"] or digest(data) != metadata["sha256"]:
                raise ValueError("Evidence member size/digest mismatch: " + name)
            if path.exists() or path.is_symlink():
                if (path.is_symlink() or not path.is_file()
                        or path.stat().st_size != metadata["bytes"]
                        or digest(path.read_bytes()) != metadata["sha256"]):
                    raise ValueError("Refusing to overwrite changed evidence: " + name)
            else:
                pending.append((path, data))
    # All conflicts and all content hashes are checked before the first write.
    for path, data in pending:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(data)
    return {"status": "verified", "archive_sha256": manifest["archive"]["sha256"],
            "files": len(manifest["files"]), "created": len(pending),
            "planned_windows": manifest["windows"]["planned"],
            "observed_windows": manifest["windows"]["observed"], "destination": str(root)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, default=HERE/"restored_evidence")
    parser.add_argument("--manifest", type=Path, default=HERE/"evidence_manifest.json")
    args = parser.parse_args()
    print(json.dumps(restore(args.manifest, args.destination), ensure_ascii=False))


if __name__ == "__main__":
    main()
