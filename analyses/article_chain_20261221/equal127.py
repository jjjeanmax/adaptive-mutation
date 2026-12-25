"""Post hoc age-matched r04 control, keeping all original measurement times."""
from collections import Counter, defaultdict
from decimal import localcontext
from pathlib import Path
import sys
import old127 as a
from old127 import HERE, o, s, sha, z, require

PINS = {'single':'d46993cb1ad3ee16dac86a4bbf16d7e5eb7de7c65efcedab6aadf69c4e8d13ef',
        'bursts':'4a3070665c36f5f1907a28f8f9b4a37664ea01841ca536e8ce060cd8b651f507'}


def score(root, mode):
    base, meta = a.source(mode)
    name = mode+'127_earlier'
    saved = a.load(name, meta)
    prior = z.read(mode+'127_older_result')
    require(sha(HERE/(name+'.json')) == prior['trace'] == PINS[mode], 'clock binding')
    records = o.earlier.read(root)
    groups = s.counts()
    transitions = defaultdict(Counter)
    dropped = Counter()
    alarms = 0
    families = {k: defaultdict(Counter) for k in ('control', *a.ADDED)}
    for record, old, log, stream in zip(records, base, saved, o.streams(records,mode), strict=True):
        series, _, _ = a.reconstruct(stream, old, log)
        ref = z.stats.reference(record)
        last = -1
        calls = []
        for (cut, at, row), packet in zip(series, stream, strict=True):
            original = row[a.FRESH]
            args, last = a.request(packet, original, last)
            if not args[-1]:
                dropped.update(missing=1, singleton=int(original != 6))
                require(row[-3:] == [6]*3, 'all branches under same loss')
            calls.append((cut, at, original if args[-1] else 6))
        alarms += record['scenario'] == 0 and any(v not in (0, 6) for _,_,v in calls)
        family = record['family']
        families['control'][family].update(s.account(ref, calls, groups, transitions))
        for index, key in enumerate(a.ADDED):
            items = [(t, at, v[index-3]) for t, at, v in series]
            families[key][family].update(s.account(ref, items, s.counts(), defaultdict(Counter)))
    results = s.describe(groups)
    comparisons = {}
    for key in a.ADDED:
        totals = sum(families[key].values(), Counter())
        require(totals == prior['results'][key]['application']['total'], 'application')
        comparisons[key] = s.differences(tuple(families[key][fid][k]-values[k]
                           for k in ('correct','wrong')) for fid, values in families['control'].items())
    return dict(control=results, differences=comparisons, alarms=alarms, trace=PINS[mode],
                missing=dropped, transitions=dict(transitions))


if __name__ == '__main__':
    root, *flags = sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec = 60
        out = {mode: score(Path(root), mode) for mode in o.m.MODES}
        z.stats.write('equal127', out, flags)
    for k, v in out.items():
        print(k, v['control']['application']['total'], v['differences']['boundary'])
