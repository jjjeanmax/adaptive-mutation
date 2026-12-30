"""Build the local observation cache. The evaluation verdicts are never selected."""
from pathlib import Path
import json
import sys
from hashlib import sha256
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture291 as old
from capture217b import check, matched, update

DEFAULT = Path("G:/dissertation/Lab02/series338")


def folder(path=DEFAULT):
    out = path.resolve(strict=True)
    check(out.drive.upper() == 'G:' and out.is_dir(), 'use dedicated G: storage')
    return out


def rows(prior, ends, data):
    for part, events in enumerate((prior, data)):
        for k, (first, _, signature, objects) in sorted(events.items()):
            yield (part, k, first, signature, objects)
    for last, key, label in ends:
        yield (2, key, last, label, None)


def cache(source, target, out):
    items = old.collect(source, target)
    digest = sha256()
    with (out / 'observations338.jsonl').open('xb') as f:
        for record in rows(*items):
            line = (json.dumps(record, separators=(',', ':')) + '\n').encode()
            digest.update(line)
            f.write(line)
    print(digest.hexdigest(), flush=True)


def restore(out):
    prior, data, ends = {}, {}, []
    atoms, signatures, entities = {}, {}, {}
    digest = sha256()
    with (out / 'observations338.jsonl').open('rb') as f:
        for line in f:
            digest.update(line)
            part, k, t, sig, obs = json.loads(line)
            if part == 2:
                ends.append((t, tuple(k), sig))
                continue
            fields = tuple(atoms.setdefault(x, x) for x in map(tuple, sig))
            objs = tuple(entities.setdefault(x, x) for x in map(tuple, obs))
            (prior, data)[part][tuple(k)] = t, None, signatures.setdefault(fields, fields), objs
    return (prior, ends, data), digest.hexdigest()


def pairs(data):
    groups, _, _ = matched(data)
    h = sha256()
    for pair in groups:
        update(h, pair)
    old_lock = json.loads(old.LOCK.read_bytes())
    check((len(groups), h.hexdigest()) == (old_lock['pairs'], old_lock['matching']), 'pairing')
    return groups


if __name__ == '__main__':
    cache(Path(sys.argv[1]), Path(sys.argv[2]), folder())
