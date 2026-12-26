"""Count distinct errors across overlapping loss positions. No annotations in output."""
from collections import Counter
from pathlib import Path
import sys
import offsetscore178 as s


def audit(root):
    entries = s.positions()
    totals = s.c.read('offsetscore178')
    s.check(totals['seal'] == s.PIN)
    introduced, changes, events = Counter(), Counter(), {}
    locations = Counter()
    for i, rec in enumerate(s.c.model.b.m.source(root)):
        refs = s.reference(rec)
        for width in (1, 5):
            for j in range(10*width):
                key = f'{width}/{j}'
                trace = entries.pop(f'{i}/{key}')
                _, _, repeat, _, active, _, fill = s.c.recover(trace, 7)
                lost = s.offset.prior.hidden(len(refs), width, j)
                for k, (ref, old, pred) in enumerate(zip(refs, repeat, fill, strict=True)):
                    if pred == old:
                        continue
                    s.check(pred == active[k] and old == 63)
                    q = ref[3]
                    if pred == 1 << q:
                        changes[key] += 1
                        continue
                    introduced[key] += 1
                    category = f'q{q}_to_q{pred.bit_length()-1}'
                    locations[category] += 1
                    locations['edge' if ref[5] else 'interior'] += 1
                    locations['object_hidden' if k in lost else 'object_visible'] += 1
                    events.setdefault((i, k), set()).add(category)
    s.check(not entries and sum(introduced.values()) > 0)
    for w in (1, 5):
        for j in range(10*w):
            key = f'{w}/{j}'
            row = totals['scores'][key+'/fill']['all']
            s.check(row['introduced'] == introduced[key] and row['gain'] == changes[key])
    s.check(all(len(cats) == 1 for cats in events.values()))
    return dict(seal=s.PIN, occurrences=sum(introduced.values()), distinct=len(events),
                runs=len({i for i, k in events}), locations=locations)


if __name__ == '__main__':
    s.save('auditoffset178', audit(Path(sys.argv[1])), sys.argv[2:])
