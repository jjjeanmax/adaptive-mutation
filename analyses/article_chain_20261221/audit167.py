"""Additional independent receipt breakdown. Thresholds unchanged after measurement."""
from collections import Counter
from pathlib import Path
import sys

from score167t import check, digest, read, save, HERE, TIME, reference, matching, c


def disposition(obs, ordinary, q):
    if not obs[11]:
        return 'absent'
    if obs[10] != 1 << q:
        return 'incorrect_or_ambiguous'
    if obs[1] >= obs[2]:
        return 'entry'
    if obs[2] >= min(obs[4], obs[7], 250_000_000):
        return 'row_use_or_limit'
    if obs[2] >= ordinary[7]:
        return 'ordinary'
    return 'success'


def verify(root):
    check(digest(HERE / 'times167t.json') == TIME)
    data = read('times167t')
    scores = read('score167t')
    output = {}
    for case in c.MODES:
        for n in c.SIZES:
            for index in (1, 2):
                k = f'{case}/{n}/{c.NAMES[index]}'
                cells = Counter()
                for i, record in enumerate(c.model.b.m.source(root)):
                    refs = reference(record)
                    bits = []
                    archive = data['batches'][f'{case}/{n}/{i}']
                    for _, arms in c.p.p.unpack(archive):
                        for obs, a, b in zip(arms[index][1], arms[0][1], arms[3][1], strict=True):
                            q = refs[len(bits)][3]
                            outcome = disposition(obs, a, q)
                            cells[outcome] += 1
                            ok, other = outcome == 'success', disposition(obs,b,q) == 'success'
                            bits.append((ok, other))
                            cells['second'] += int(other)
                            cells['both'] += int(ok and other)
                            if obs[11] and obs[10] == 1 << q:
                                cells['correct_at_or_after_control'] += int(obs[2] >= a[7])
                                cells['correct_before_control'] += int(obs[2] < a[7])
                    check(len(bits) == len(refs))
                    for _, left, right in matching(refs, False):
                        cells['pair'] += int(bits[left][0] and bits[right][0])
                        cells['pair_both'] += int(all(bits[left]) and all(bits[right]))
                ref = scores['scores'][k+'/all']
                check(sum(cells[v] for v in ('absent','incorrect_or_ambiguous','entry',
                                             'row_use_or_limit','ordinary','success')) == ref['n'])
                check(cells['correct_before_control'] + cells['correct_at_or_after_control'] == ref['correct'])
                check(cells['success'] == ref['primary'] and cells['second'] == ref['second']
                      and cells['both'] == ref['both'] and cells['pair'] == scores['pairs'][k]['primary']
                      and cells['pair_both'] == scores['pairs'][k]['both'])
                output[k] = cells
    return dict(time=TIME, breakdown=output)


if __name__ == '__main__':
    save('audit167', verify(Path(sys.argv[1])), sys.argv[2:])
