"""Cross-check each side of the pairs separately, from aggregate counts only."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def review(data):
    checked = {}
    for lag, row in data['lag'].items():
        checks = dict(row['checks'])
        for tag, group in row['paired'].items():
            for kind, other in (('TP','BP'), ('BP','TP')):
                a, b = [group[v]['tables'][kind] for v in ('local', 'recent')]
                if sum(a.values()) != sum(b.values()) or sum(a.values()) != group['joint']['n']:
                    raise ValueError('inconsistent pair counts')
                head = tag+'_'+kind
                checks[head+'_retained'] = b.get(kind,0) >= a.get(kind,0)
                checks[head+'_exclusions'] = b.get(other,0) <= a.get(other,0)
        checked[lag] = checks
    if set(checked) != {'1','7'}:
        raise ValueError('both lags required')
    return dict(checks=checked, retain=all(all(v.values()) for v in checked.values()))


if __name__ == '__main__':
    print(json.dumps(review(json.loads((HERE/'score251.json').read_bytes())), indent=2))
