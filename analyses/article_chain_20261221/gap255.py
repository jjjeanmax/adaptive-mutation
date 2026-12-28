"""Descriptive decomposition after 255C. Neither cutoff nor verdict changes."""
import base64
from collections import Counter
import json
from pathlib import Path
from statistics import median
import zlib


def summarize(path):
    rows = json.loads(zlib.decompress(base64.b64decode(path.read_bytes())))
    summary = {}
    for size in (4, 128):
        items = [r['data'] for r in rows if r['size'] == size]
        assert len(items) == 256
        obs = [d['sequence'] for d in items]
        bounds = [min(d['c1']['use'], d['c2']['use']) for d in items]
        times = {key: median(r[key] for r in obs) for key in
                 ('prepare', 'check', 'issue', 'receipt', 'ready', 'use', 'end')}
        counts = Counter()
        for d, limit in zip(obs, bounds):
            assert d['predict'] == d['applied'] != 63
            assert d['receipt'] <= d['ready'] <= d['use']
            for mode, add in [('local', 0), ('inclusive', d['prepare'])]:
                stage = next((k for k in ('receipt', 'ready', 'use') if d[k] + add >= limit),
                             'passed')
                counts[mode + '_' + stage] += 1
        summary[size] = dict(first_at_or_past_cutoff=counts, median_ns=times,
                             use_minus_control_median_ns=median(
                                 d['use']-limit for d, limit in zip(obs, bounds)))
    return summary


if __name__ == '__main__':
    print(json.dumps(summarize(Path(__file__).with_name('records255c.zb64')),
                     sort_keys=True, indent=2))
