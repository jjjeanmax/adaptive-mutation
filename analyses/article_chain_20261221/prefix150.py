"""Descriptive replay on a completed trial. No timing claims and no actuation."""
from collections import Counter
import json
from pathlib import Path
import sys
import trial150 as trial


def verify(manifest):
    here = Path(__file__).resolve().parent
    content = Path(manifest).read_bytes().replace(b'\r\n', b'\n')
    trial.need(trial.sha(content) == '29d57426671bf1e618fe993ce1836fd432a4aba5d3641be72a7fb89b62d8381a')
    lines = content.decode().splitlines()
    trial.need(len(lines) == 71)
    for record in lines:
        digest, name = record.split('  ')
        raw = (here.parent.parent/name).read_bytes()
        trial.need(digest in (trial.sha(raw), trial.sha(raw.replace(b'\r\n', b'\n'))))
    raw = (here/'pilot132.py').read_bytes().replace(b'\r\n', b'\n')
    trial.need(trial.sha(raw) == '1fcbbaa7dd1a3d600246209e2a0ea18386f9e8d1b1fd6ad2fb40b7055bd2050c')


def packet(until, streams):
    tasks = []
    for i, lines in enumerate(streams):
        events = [{k: line[k] for k in ('occurred_ns', 'received_ns', 'bytes')} for line in lines]
        tasks.append(dict(task=f'stream{i:06d}', complete=True, events=events))
    return dict(session='trialsession', until_ns=until, tasks=tasks)


def predict(rows):
    import live96
    import pilot132 as bridge
    results = []
    with live96.frozen.threadpool_limits(limits=1):
        for row in rows:
            x = packet(row['until'], [events for _, _, events in row['inputs']])
            reply = bridge.estimate(live96.Stream(), x)
            trial.need([r['task'] for r in reply['tasks']] == [t['task'] for t in x['tasks']])
            results.append([(r['label'], r['reason'], r['possible']) for r in reply['tasks']])
    return results


def assess(rows, replies):
    counts = Counter()
    cells = Counter()
    for row, answers in zip(rows, replies, strict=True):
        trial.need(len(answers) == len(row['inputs']) == 2)
        for (role, label, _), (pred, reason, phases) in zip(row['inputs'], answers):
            counts[f'{role}/{label}/{pred}/{reason}/{phases}'] += 1
            cells[f"{row['cell']}/{role}/{label}/{pred}"] += 1
    digest = trial.sha(json.dumps(replies, separators=(',', ':')).encode())
    return dict(trial_list=trial.LIST, answers_sha256=digest, before_delivery=True,
                blocks=len(rows), reference_vs_label=counts, cells=cells)


def replay(archive, manifest, frozen):
    verify(frozen)
    rows = list(trial.read(trial.load_zip(archive, manifest)))
    replies = predict(rows)
    return assess(rows, replies)


if __name__ == '__main__':
    print(json.dumps(replay(*sys.argv[1:]), sort_keys=True, indent=2))
