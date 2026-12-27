"""First missed milestone. Keep all controls and actual clocks from the sealed run."""
from collections import defaultdict, Counter
import json
from pathlib import Path
import sys
import score253 as test
from score253 import HERE, s, p, prior, MODES, SIZES, ARMS, GAP, check, digest

OUT = HERE/'budget253.json'
STAGES = ('other_prediction', 'unavailable', 'issued_late', 'received_late',
          'ready_late', 'checked_late', 'clock_tie', 'confirmed')


def classify(issued, got, row, limit, bit):
    a, begin, ready, verified, use, end, keep, mask = row[1], *row[5:12]
    check(0 < issued and 0 < begin <= ready <= use <= end and limit > 0)
    check((got == verified == -1 and not keep) or
          (0 < issued <= got <= verified <= use and ready <= verified))
    eligible = keep and mask == bit and 0 < got < use and end < GAP
    check(not eligible or a == bit)
    if a != bit:
        stage = 'other_prediction'
    elif not eligible:
        stage = 'unavailable'
    elif issued >= limit:
        stage = 'issued_late'
    elif got >= limit:
        stage = 'received_late'
    elif ready >= limit:
        stage = 'ready_late'
    elif verified >= limit:
        stage = 'checked_late'
    elif not got < verified < use < end:
        stage = 'clock_tie'
    else:
        stage = 'confirmed'
    c = Counter(n=1, strict=int(eligible and got < limit),
                proposal_before=int(a == bit and issued < limit),
                ready_before=int(a == bit and ready < limit),
                both_before=int(a == bit and max(issued, ready) < limit),
                hit_before_ready=int(got > 0 and got < ready))
    c[stage] += 1
    return c


def audit(root):
    data = test.sealed()['records']
    archived = [s.s.load()['records'], s.sealed()['records'], p.sealed()['records'], prior.sealed()['records']]
    scores = json.loads(test.OUT.read_bytes())
    check(scores['records'] == digest(test.x.OUT))
    rows = defaultdict(lambda: defaultdict(Counter))
    for i, rec in enumerate(s.x.u.h.old.h.f.m.source(root)):
        refs = s.s.r.old.reference(rec)
        for mode in MODES:
            for rev in range(2):
                for size in SIZES:
                    tag = f'{mode}/{rev}/{size}/'
                    key = f'{i}/'+tag
                    control = data[key+'plain'][0]
                    all_times = [s.historical(archived[0], key, [rows for _, _, rows in control])]
                    for record in [*archived[1:], data]:
                        for arm in ('plain', 'split'):
                            all_times.append([r[8] for _, _, group in record[key+arm][0] for r in group])
                    check(len(all_times) == 9)  # 6 original times collapsed to one + 8 newer.
                    limits = list(map(min, zip(*all_times, strict=True)))
                    for arm in ARMS[2:]:
                        output = rows[tag+arm]
                        j = 0
                        for snapshot in data[key+arm][0]:
                            serial = arm == 'serial'
                            issue = snapshot[0 if serial else 1]
                            block = snapshot[-1]
                            for row in block:
                                got = issue if serial else row[15]
                                q = refs[j][3]
                                counts = classify(issue, got, row, limits[j], 1<<q)
                                for slot in ('all', 'solo' if len(block)==1 else 'group', f'q{q}'):
                                    output[slot].update(counts)
                                j += 1
                        check(len(limits)==j==len(refs))
    for tag, cells in rows.items():
        for key, c in cells.items():
            check(sum(c[k] for k in STAGES)==c['n'])
            if key not in ('solo', 'group'):
                base = scores['timing'][tag][key]
                check(all(base[k]==c[k] for k in ('n', 'confirmed', 'strict')))
        check(cells['solo'] + cells['group'] == cells['all'])
    return dict(records=scores['records'], stages=list(STAGES), conditions=rows)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(s.s.r.verify_or_write(OUT, audit(Path(sys.argv[1])), len(sys.argv)==3))
