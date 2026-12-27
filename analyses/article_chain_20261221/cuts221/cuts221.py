"""Paired, retrospective r05 TEST replay. Only the global cut set changes."""
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import score211 as frozen
from score220d import count

c = frozen.c
REPORTS = {
    'score198b': 'c58a1f746eaae8263bf3a6bdca7badc8ce29737ce6f5fc9d89ea0582d2a3a65c',
    'score200b': 'b4c56468583d69dc64a65a168f0de54cd27461d2c994fcd614f703d87f7e8879',
    'score204': 'b37c1a36a651636b83f6859ade6fa7e46eeb056138f11a1013d8e1c0708b2c6b',
    'score220f': '255239aa527e34f3efe7b776053be008c7600d0a0a45bdfd4307307d5d13bb93',
}


def paired(models, raw, cuts, hidden, columns):
    """Keep gap expiry, hidden objects and the single-source clock unchanged."""
    data = c.single_source(raw)
    c.check(cuts <= {g[0][0] for _, g in data[1]} | {len(raw)})
    # The optional routine examples affect only non-baseline columns.
    def replay(boundaries):
        return [r.baseline for r in c.replay(models, {}, data, hidden, 'pair', boundaries)]

    original = replay(cuts)
    sealed = [r.baseline for r in frozen.decode(columns, columns[0], len(raw))]
    c.check(original == sealed)
    return original, replay(set()) if cuts else original


def grade(cells, labels, cuts, original, continuous):
    boundary = min(cuts, default=len(labels))
    for j, (q, base, alt) in enumerate(zip(labels, original, continuous, strict=True)):
        if j < boundary:
            c.check(base == alt)
        if q not in (4, 5):
            continue
        for segment in ('all', 'before' if j < boundary else 'after'):
            for name, mask in (('cuts', base), ('continuous', alt)):
                cell = cells[f'q{q}/{segment}/{name}']
                count(cell, mask, base, q)
                cell['all_six'] += int(mask == 63)
                cell['changed'] += int(mask != base)


def references(mode, cells, reports):
    key = f'test/{mode}/'
    archives = {
        '198b': reports['score198b']['counts'][key+'eligible/truthful'],
        '200b': reports['score200b']['counts'][key+'agreed'],
        '204': reports['score204']['counts'][key+'failed'],
    }
    out = {}
    for phase in ('q4', 'q5'):
        current = reports['score220f']['rows'][key+'pair/'+phase]
        base = cells[phase+'/all/cuts']
        alt = cells[phase+'/all/continuous']
        c.check(current['changed'] == 0 and all(base[k] == current[k] for k in current.keys() & base.keys()))
        for name, report in archives.items():
            saved = report[phase]
            c.check(saved['n'] == alt['n'])
            if name in ('200b', '204'):
                c.check(all(alt[k] == saved[k] for k in ('correct', 'excluded')))
            out[name+'/'+phase] = {k: saved[k] for k in ('n', 'correct', 'excluded')}
    return out


def audit(folder):
    pins = dict(REPORTS, sealed211=frozen.PIN)
    for name, pin in pins.items():
        c.check(c.digest(c.HERE/(name+'.json')) == pin)
    sealed = c.ARCH.p.read('sealed211')
    c.check(tuple(sealed['fields']) == c.Comparison._fields)
    reports = {name: c.ARCH.p.read(name) for name in REPORTS}
    models = c.p.build()
    modes = {mode: defaultdict(Counter) for mode in c.v.MODES}
    totals = Counter()
    for i, record in enumerate(c.ARCH.p.partition(folder, 'test')):
        raw, cuts = c.prior.legacy(record)
        answers = {}
        for mode in modes:
            hidden = tuple(c.ARCH.m.losses(len(raw), mode, i))
            answers[mode] = paired(models, raw, cuts, hidden, sealed['jobs'][f'test/{mode}/{i}/pair'])
        # Scenario labels enter only after both arms have been replayed.
        same, labels, missing = c.ARCH.frozen.c.model.w.p.assigned(record)
        c.check(raw == same)
        totals.update(runs=1, assigned=len(raw), omitted=missing, boundaries=len(cuts))
        if {4, 5}.intersection(labels):
            totals.update(affected_phase_runs=1, boundaries_in_phase_runs=len(cuts))
        for mode, pair in answers.items():
            grade(modes[mode], labels, cuts, *pair)
    c.check((totals['runs'], totals['assigned'], totals['omitted']) == (36, 24355, 314))
    old = {mode: references(mode, cells, reports) for mode, cells in modes.items()}
    return dict(pins=pins, r05=c.ARCH.p.ref.ARCHIVES['r05'][1], totals=totals,
                modes=modes, historical=old, delivery=None, corporate_incidents=None)


if __name__ == '__main__':
    c.check(sys.argv[2:] in ([], ['--write']))
    result = audit(Path(sys.argv[1]))
    path = HERE/'summary.json'
    if sys.argv[2:]:
        with path.open('x', encoding='utf-8', newline='\n') as stream:
            json.dump(result, stream, sort_keys=True, separators=(',', ':'))
            stream.write('\n')
    c.check(json.loads(path.read_bytes()) == result)
    print(path.name, c.digest(path))
