"""Restore the published local-fixture evidence without overwriting changed files."""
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
    parser.add_argument('--destination', type=Path, default=HERE)
    args = parser.parse_args()
    root = args.destination.resolve()
    manifest = json.loads((HERE/'evidence_manifest.json').read_text())
    archive_path = HERE/manifest['archive']['name']
    payload = archive_path.read_bytes()
    if digest(payload) != manifest['archive']['sha256']:
        raise SystemExit('Evidence archive digest mismatch')
    pending = []
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        if set(archive.namelist()) != set(manifest['files']):
            raise SystemExit('Evidence member set differs from manifest')
        if len(archive.namelist()) != len(manifest['files']):
            raise SystemExit('Duplicate archive names')
        for name, metadata in manifest['files'].items():
            member = PurePosixPath(name)
            if member.is_absolute() or '..' in member.parts or member.parts[0] != 'data':
                raise SystemExit('Invalid evidence path')
            path = root.joinpath(*member.parts)
            if not path.resolve().is_relative_to(root):
                raise SystemExit('Evidence destination escapes the selected directory')
            data = archive.read(name)
            if len(data) != metadata['bytes'] or digest(data) != metadata['sha256']:
                raise SystemExit('Evidence member digest mismatch: '+name)
            if path.exists():
                if not path.is_file() or digest(path.read_bytes()) != metadata['sha256']:
                    raise SystemExit('Refusing to overwrite changed evidence: '+name)
            else:
                pending.append((path, data))
    for path, data in pending:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(data)
    print(json.dumps({'status':'verified', 'files':len(manifest['files']),
                      'created':len(pending), 'destination':str(root)},ensure_ascii=False))

if __name__ == '__main__':
    main()
