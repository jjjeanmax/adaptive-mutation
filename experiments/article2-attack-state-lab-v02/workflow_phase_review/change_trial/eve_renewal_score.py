"""Paired live comparisons when either, both or neither renewal channel arrives."""
import json
from pathlib import Path
import sys

from . import eve_revocation_score as audit, run
from ..evaluate import require

ROOT = Path(__file__).with_name('eve_renewal_measured')
HASHES = {
    'calls': '74dc81ef3621f7a1cc2eecd0db4fe07e2f3e94a9d7adfe73d4b4a1fb7618e5bc',
    'journal': '0d0d04d7f9298429d35914d6555f30f6880f0be04aac310c3fd14b3ec28223ac',
    'grants': 'd1307973cc0e6f806e71111d3eea23601a6b8dc83efe28a2dfd3888a543317ca',
    'mandates': '8ce71e6eab0dca1489e0ea9efb7141f3bacc698372b33f9a19aac1f0eb82622a',
    'ticks': '27ee753e3596f143c60ef04161a26403f3356fde4932339b9d1e80e09db7a272',
}


def score():
    data = audit.load(ROOT, HASHES)
    previous = audit.load()
    for field in ('session', 'task', 'operation'):
        used = {row[field] for row in previous[1] if field in row}
        require(used.isdisjoint(row[field] for row in data[1] if field in row), 'overlap across trials')
    report = audit.score(*data, renewal=True)
    return dict(report, observer_commit='d7242337b769df124cb108e0bd1196e121b44db0', pins=HASHES)


if __name__ == '__main__':
    report = score()
    if sys.argv[1:] == ['--verify']:
        require(report == run.parse((ROOT / 'summary.json').read_bytes()), 'renewal results changed')
        print('renewal trial reproduced')
    else:
        print(json.dumps(report, sort_keys=True, indent=2))
