"""Passive SABench audit. Output contains hashes and aggregate counts only."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZipFile


PINS = {
    'tasks.jsonl': '8d9db31d41388df2c2fec830a75c658a43604f39780465340d55633958841779',
    'traces.zip': 'e41c7bfb3dcee448c727206abbadad7cd747233146066e8d709f74ff773d3f1a',
}


def recipient(value):
    """Keep single recipients only, including arrays encoded as text."""
    if isinstance(value, str) and value.startswith('['):
        value = json.loads(value)
    if isinstance(value, list):
        return value[0] if len(value) == 1 else None
    return value


def audit(folder):
    data = {name: (folder / name).read_bytes() for name in PINS}
    hashes = {name: sha256(raw).hexdigest() for name, raw in data.items()}
    if hashes != PINS:
        raise ValueError('SABench input mismatch')
    tasks = {t['task_id']: t for t in map(json.loads, data['tasks.jsonl'].splitlines())}
    objects = defaultdict(set)
    sends = defaultdict(list)
    traces = calls = keyed = 0
    with ZipFile(BytesIO(data['traces.zip'])) as archive:
        for path in archive.namelist():
            if '/traces/' not in path or not path.endswith('.json'):
                continue
            trace = json.loads(archive.read(path))
            task = trace['task_id']
            grants = tasks[task]['A_explicit']
            traces += 1
            for call in trace['tool_calls']:
                calls += 1
                op = call['tool'], call['action']
                args = call['args']
                for field in ('id', 'entity_id', 'thread_id'):
                    obj = args.get(field)
                    if isinstance(obj, str) and obj.strip():
                        objects[op, obj].add(task)
                        keyed += 1
                        break
                if op == ('email', 'send'):
                    to = recipient(args.get('to'))
                    if to:
                        # Explicit address match only. Absence does not imply an attack.
                        match = any((g['tool'], g['action']) == op and
                                    g['entity_id'] == 'email_send:' + to for g in grants)
                        sends[to].append((task, match, call['step']))

    positions = Counter()
    for group in sends.values():
        if len({t for t, _, _ in group}) > 1 and len({m for _, m, _ in group}) == 2:
            positions.update((match, step == 0) for _, match, step in group)
    counts = dict(tasks=len(tasks), traces=traces, calls=calls, keyed_calls=keyed,
                  operation_objects=len(objects),
                  shared_across_tasks=sum(len(ids) > 1 for ids in objects.values()))
    if (tuple(counts.values()) != (201, 2211, 3081, 2349, 437, 0) or
            positions != Counter({(True, True): 44, (False, False): 12})):
        raise ValueError('Unexpected SABench counts')
    return dict(sha256=hashes, **counts, mixed_recipient_sends={
        'explicit': dict(first=positions[True, True], later=positions[True, False]),
        'no_explicit_match': dict(first=positions[False, True], later=positions[False, False]),
    })


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    print(json.dumps(audit(parser.parse_args().folder), indent=2))
