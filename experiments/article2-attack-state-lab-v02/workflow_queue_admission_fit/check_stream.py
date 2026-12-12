"""Replay the released local command against the independent TEST receiver."""
import gzip
import json
import math
from pathlib import Path

from .stream import FittedStream
from workflow_queue_lineage.stream import PERIOD_NS


def verify(folder):
    seen = set()
    checked = 0
    for path in sorted(folder.glob('g*.json.gz')):
        with gzip.open(path, 'rt', encoding='utf-8') as file:
            data = json.load(file)
        if data['split'] != 'TEST':
            raise ValueError('archive outside TEST')
        for owner, sid in enumerate(data['sid']):
            if sid in seen:
                raise ValueError('duplicate session')
            seen.add(sid)
            rows = []
            service = FittedStream(sid, data['epoch'][owner], 'archive-clock', 0, rows.append)
            for _, actor, rev, source_ns, receipt_ns, _, items in data['reads']:
                if actor == owner:
                    status = service.ingest({'type':'snapshot', 'binding':service.binding,
                                             'revision':rev, 'source_ns':source_ns, 'complete':True,
                                             'items':items}, receipt_ns)
                    if status != 'queued':
                        raise ValueError(f'{path.name}: rejected registered source snapshot')
            service.advance(150 * PERIOD_NS)
            expected = [r for r in data['events'] if r[1] == owner and r[2] == 'fit']
            if len(expected) != 150:
                raise ValueError(f'{path.name}: invalid receiver roster')
            for row, (_, _, _, tick, _, a, b, basis, probability) in zip(rows, expected, strict=True):
                if (row['tick_ns'], row['point'], row['basis']) != (tick, {'A':a, 'B':b}, basis):
                    raise ValueError('point, tick or diagnostic differs from the original output')
                if any(not math.isclose(row['probability'][c], probability[c], abs_tol=1e-12,
                                        rel_tol=0) for c in ('A','B')):
                    raise ValueError('probability differs from the original output')
                checked += 1
            service.advance(301 * PERIOD_NS)
            if len(rows) != 301 or rows[-1]['basis'] != dict.fromkeys(('A','B'), 'no_fresh_census'):
                raise ValueError('point issuance across persistent source loss failed')
    if len(seen) != 24:
        raise ValueError('incomplete test roster')
    return {'sessions':len(seen), 'original_paired_decisions':checked,
            'reproduced_probabilities':2*checked, 'continued_to_tick':301}


if __name__ == '__main__':
    print(json.dumps(verify(Path(__file__).with_name('measured') / 'TEST')))
