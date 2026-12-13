"""Verify and restore the published r03 evidence without replacing changed files.

Only the standard library is used. This command never starts the HTTP fixture.
The archive and its manifest must be beside this script; the selected destination
receives the original data/ tree. Every archive member is checked before writing.
"""

from pathlib import Path, PurePosixPath
import argparse
import hashlib
import io
import json
import zipfile


HERE = Path(__file__).resolve().parent


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, default=HERE)
    args = parser.parse_args()
    root = args.destination.resolve()
    manifest = json.loads((HERE / "evidence_manifest.json").read_text(encoding="utf-8"))
    archive_name = manifest["archive"]["name"]
    if Path(archive_name).name != archive_name:
        raise SystemExit("Invalid archive name in manifest")
    archive_path = HERE / archive_name
    payload = archive_path.read_bytes()
    if len(payload) != manifest["archive"]["bytes"]:
        raise SystemExit("Evidence archive size mismatch")
    if digest(payload) != manifest["archive"]["sha256"]:
        raise SystemExit("Evidence archive digest mismatch")

    pending = []
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        names = archive.namelist()
        if set(names) != set(manifest["files"]):
            raise SystemExit("Evidence member set differs from manifest")
        if len(names) != len(manifest["files"]):
            raise SystemExit("Duplicate archive names")
        for name, metadata in manifest["files"].items():
            member = PurePosixPath(name)
            if (not member.parts or member.is_absolute() or ".." in member.parts
                    or member.parts[0] != "data" or "\\" in name
                    or member.as_posix() != name):
                raise SystemExit("Invalid evidence path: " + name)
            path = root.joinpath(*member.parts)
            if not path.resolve().is_relative_to(root):
                raise SystemExit("Evidence destination escapes the selected directory")
            data = archive.read(name)
            if len(data) != metadata["bytes"] or digest(data) != metadata["sha256"]:
                raise SystemExit("Evidence member digest mismatch: " + name)
            if path.exists() or path.is_symlink():
                if (path.is_symlink() or not path.is_file()
                        or digest(path.read_bytes()) != metadata["sha256"]):
                    raise SystemExit("Refusing to overwrite changed evidence: " + name)
            else:
                pending.append((path, data))

    for path, data in pending:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(data)
    print(json.dumps({
        "status": "verified",
        "archive_sha256": manifest["archive"]["sha256"],
        "files": len(manifest["files"]),
        "created": len(pending),
        "destination": str(root),
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
