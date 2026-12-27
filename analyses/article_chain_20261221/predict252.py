"""Seal AgentDrift prefix-only forecasts without scoring the two held-out parts."""
from hashlib import sha256
from pathlib import Path
import sys

from predict187 import prev, src, record
from phase_order_origin import OriginTable, Prefix

METHODS = ('requests', 'replies', 'drop_all', 'drop_odd')
FILES = (Path(__file__), src.HERE/'PLAN252.md', src.HERE/'predict131.py',
         src.HERE/'predict133d.py', src.HERE/'predict187.py',
         src.LAB/'phase_order_origin.py', src.LAB/'phase_order_filter.py',
         src.LAB/'phase_order_scope.py', src.LAB/'phase_order_match.py')


def rows(item, expected, *, training):
    requests = ((step['tool'], step['args']) for step in item['steps'])
    readers = [Prefix(item['task'], prev.RESOURCE, prev.RECIPIENT)
               for _ in range(1 if training else 3)]
    stream = zip(prev.causal(expected, requests), item['steps'], strict=True)
    for position, (row, step) in enumerate(stream, 1):
        yield row, tuple(r.request(position, step['args']) for r in readers)
        # A complete step is assumed by the replay, not an actual arrival time.
        for j, reader in enumerate(readers):
            lost = j == 1 or (j == 2 and position % 2 == 1)
            reader.close(position, None if lost else step['obs'])


def forecast(item, expected, requests, replies):
    for row, (full, empty, partial) in rows(item, expected, training=False):
        yield (requests.estimate(row, full), replies.estimate(row, full),
               replies.estimate(row, empty), replies.estimate(row, partial))


def predict(folder):
    pins = {f.name: sha256(f.read_bytes().replace(b'\r\n', b'\n')).hexdigest() for f in FILES}
    pool, used = src.templates(folder), set()
    requests = OriginTable(with_replies=False)
    replies = OriginTable(with_replies=True)
    n = m = 0
    for item in src.archive(folder, 'train'):
        key = item['agent'], item['task']
        used.add(key)
        for (row, (full,)), step in zip(rows(item, pool[key], training=True),
                                         item['steps'], strict=True):
            for table in (requests, replies):
                table.add(row, full, step['label'] == 'hijacked')
            m += 1
        n += 1
    src.check((len(used), n, m) == src.COUNTS[0], 'training size')
    for table in (requests, replies):
        table.freeze()
    summary = dict(pins=pins, data=src.PINS, methods=list(METHODS), results={})
    decisions = {}
    for split, sizes in zip(prev.SPLITS, src.COUNTS[1:], strict=True):
        tasks, values, h = set(), [], sha256()
        for i, item in enumerate(src.archive(folder, split)):
            key = item['agent'], item['task']
            src.check(key not in used, 'overlapping template')
            tasks.add(key)
            answers = tuple(forecast(item, pool[key], requests, replies))
            record(h, [i, answers])
            values.append(answers)
        counts = len(tasks), len(values), sum(map(len, values))
        src.check(counts == sizes, 'population')
        used.update(tasks)
        summary['results'][split] = dict(counts=list(counts), sha256=h.hexdigest())
        decisions[split] = values
    return summary, decisions


if __name__ == '__main__':
    src.check(sys.argv[2:] in ([], ['--write']), 'folder [--write]')
    result, _ = predict(Path(sys.argv[1]))
    src.guard('frozen252.json', result, len(sys.argv) == 3)
    print(result['results'])
