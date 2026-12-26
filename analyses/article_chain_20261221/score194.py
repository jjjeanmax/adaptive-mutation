"""Join only fixed predictions to reference labels. Counts never imply timeliness."""
from collections import Counter, defaultdict
from pathlib import Path
import base64
import sys
import zlib

import predict194 as p
from predict194 import HERE, c, saved, check, digest, save

SEAL = '5f8e443aead74a6ad1e5bf6d303ddfea4f5b3a902ee6856c994c241ea8103e21'


def unpack(entry):
    check(set(entry['estimates']) == set(p.ARMS))
    columns = {key:zlib.decompress(base64.b64decode(raw, validate=True))
               for key, raw in entry['estimates'].items()}
    check(all(len(x) == entry['n'] and all(1 <= v <= 63 for v in x)
              for x in columns.values()))
    check(columns['refresh'] == columns['refresh_first'] == columns['refresh_every'])
    return columns


def count(value, truth):
    one = value.bit_count() == 1
    return dict(n=1, correct=int(value == truth), wrong=int(one and value != truth),
                uncertain=int(not one), excluded=int(not value & truth),
                false_quiet=int(value == 1 and truth != 1), size=value.bit_count())


def compare(previous, value, truth):
    return dict(n=1, changed=int(value != previous),
                lost=int(value != truth == previous), gained=int(previous != truth == value),
                newly_excluded=int(bool(previous & truth) and not value & truth),
                restored=int(not previous & truth and bool(value & truth)))


def tally(cells, matches, changes, sizes, runs, mode, i, refs, pairs, missing, entry, full):
    check((len(refs), sum(missing)) == (entry['n'], entry['missing']))
    answers = unpack(entry)
    answers['full'] = full
    for name in ('full', 'trusted', 'ignore', 'union', 'refresh', 'old_first', 'old_every'):
        predictions = answers[name]
        key = mode + '/' + name
        stats = cells[key]
        for j, (row, value) in enumerate(zip(refs, predictions, strict=True)):
            q = row[3]
            truth = 1 << q
            counts = count(value, truth)
            for tag in ('all', 'q'+str(q), 'hidden' if missing[j] else 'visible',
                        'transition' if row[5] else 'interior'):
                stats[tag].update(counts)
            if j >= entry['first_end']:
                stats['after_first_group'].update(counts)
            if name == 'refresh':
                check((value & full[j]) == full[j] if missing[j] else value == full[j])
                sizes[mode][value.bit_count()] += 1
                for other in ('full', 'ignore', 'union', 'trusted', 'old_first', 'old_every'):
                    delta = compare(answers[other][j], value, truth)
                    for tag in ('all', 'q'+str(q)):
                        changes[mode+'/'+other][tag].update(delta)
                    if j >= entry['first_end']:
                        changes[mode+'/'+other]['after_first_group'].update(delta)
            runs[key][str(i)].update(counts)
        for q, a, b in pairs:
            check(refs[a][3] == 0 and refs[b][3] == q)
            for k in ('all', 'q'+str(q), 'transition' if refs[a][5] or refs[b][5] else 'interior'):
                matches[key][k].update(n=1, both=int(predictions[a] == 1 and predictions[b] == 1 << q),
                    missed=int(not predictions[a] & 1 or not predictions[b] & (1 << q)))


def report(root):
    check(digest(HERE/'sealed194.json') == SEAL)
    sealed = c.read('sealed194')
    check(sealed['pins'] == p.pins())
    prior = c.read('replay186')['scores']
    cells, matches, changes, runs = [defaultdict(lambda:defaultdict(Counter)) for _ in range(4)]
    sizes = defaultdict(Counter)
    gates = {}
    records = sealed['records']
    expected = c.read('sealed184c')['entries']
    for i, tag, groups, tape, refs, pairs, missing in saved.verified(root):
        if not tag.endswith('/256'):
            continue
        mode = tag.split('/')[0]
        entry = records.pop(f'{mode}/{i}')
        # Independent service results from 185 are checked against the original
        # operation, including the actual object for every restored field.
        full = bytes(c.recover(expected[f'r08b/clean/{i}'], 3)[2])
        check(unpack(entry)['trusted'] == bytes(c.recover(expected[f'r08b/{mode}/{i}'], 3)[2]))
        tally(cells, matches, changes, sizes, runs, mode, i, refs, list(pairs),
              missing, entry, full)
    check(not records)
    for k, stats in cells.items():
        check(stats['all']['n'] == 6088 and matches[k]['all']['n'] == 328)
        for v in stats.values():
            check(v['n'] == v['correct'] + v['wrong'] + v['uncertain'])
            check(v['wrong'] <= v['excluded'] <= v['n'] - v['correct'])
    for mode in c.MODES:
        for a, b in [('trusted', 'recover_repeat'), ('ignore', 'recover')]:
            key = mode + '/' + a
            old = prior[mode + '/' + b]
            for t in ['all', *('q'+str(j) for j in range(6))]:
                check(cells[key][t]['correct'] == old[t]['right']
                      and cells[key][t]['excluded'] == old[t]['excluded'])
            check(matches[key]['all']['both'] == old['pairs']['right'])
        new, control = mode+'/refresh', mode+'/ignore'
        gates[mode] = dict(phase=[
            s['n'] > 0 and 5*s['correct'] >= 4*s['n'] and 20*s['excluded'] <= s['n']
            for s in (cells[new]['q'+str(j)] for j in range(6))],
            no_new_exclusions=not changes[mode+'/full']['all']['newly_excluded'],
            pairs=matches[new]['all']['both'] >= matches[control]['all']['both'],
            correct=cells[new]['all']['correct'] >= cells[control]['all']['correct'])
    return dict(seal=SEAL, scores=cells, pairs=matches, delta_to_refresh=changes,
                size_distribution=sizes, by_run=runs, gates_before_time=gates,
                timing=None, corporate_validation=None)


if __name__ == '__main__':
    save('score194', report(Path(sys.argv[1])), sys.argv[2:])
