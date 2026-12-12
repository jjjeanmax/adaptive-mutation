"""Export blinded operation features and a separately ordered PAN-WVC-10 reference."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re


def build_tables(pairs):
    observations, reference = [], []
    seen = set()
    for pair in pairs:
        page = pair['resource']
        if type(page) is not int or page < 1:
            raise ValueError('invalid page pseudonym')
        for label in ('regular', 'vandalism'):
            key = pair[label + '_revision_sha256']
            votes = pair[label + '_votes']
            if not isinstance(key, str) or not re.fullmatch('[0-9a-f]{64}', key) or key in seen:
                raise ValueError('invalid or repeated revision key')
            if type(votes) is not int or votes < 3:
                raise ValueError('invalid number of unanimous votes')
            seen.add(key)
            observations.append({'join_key': key, 'features': {'operation': 'save_edit', 'page': page}})
            reference.append({'join_key': key, 'label': label, 'votes': votes})

    observations.sort(key=lambda row: row['join_key'])
    reference.sort(key=lambda row: sha256(
        b'PAN-WVC-10/3341488/reference-order/v1:' + row['join_key'].encode('ascii')).digest())
    return observations, reference


def export(pairs, destination):
    observations, reference = build_tables(pairs)
    destination.mkdir(exist_ok=False)
    created = []
    try:
        for name, rows in (('observations.jsonl', observations), ('reference.jsonl', reference)):
            path = destination / name
            with path.open('x', encoding='utf-8', newline='\n') as stream:
                created.append(path)
                for row in rows:
                    stream.write(json.dumps(row, sort_keys=True) + '\n')
    except OSError:
        for path in created:
            path.unlink()
        destination.rmdir()
        raise
    return len(observations)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--export-dir', required=True, type=Path, help='new directory inside an existing parent')
    args = parser.parse_args()
    pairs = json.loads(Path(__file__).with_name('result.json').read_bytes())['pairs']
    try:
        count = export(pairs, args.export_dir)
    except FileExistsError:
        parser.exit(2, 'The export directory must be new. No files replaced.\n')
    print(f'{count} observations and {count} reference rows exported.')


if __name__ == '__main__':
    main()
