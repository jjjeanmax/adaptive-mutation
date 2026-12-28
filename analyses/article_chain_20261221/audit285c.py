"""Exploratory controls on the saved masks. No new timing results."""
from collections import Counter
import json

import score285c as s


def controls():
    counts = Counter()
    for sample in s.load(s.x.OBS, s.OBS)['rows']:
        failures = ''
        for row in sample['rows']:
            _, previous, _, guard = row['masks']
            if not guard & 1:
                s.check(sample['client'] and row['q'][2] == 'POST')
                counts[f'{failures}_mask_{guard}'] += 1
            if row['q'][2] == 'GET' and previous != 1 and guard == 1:
                counts[f'gain_{failures}'] += 1
            # Explanatory control only. Bit 0 is retained after ANY past
            # registration error, independent of how that error arose.
            for arm, mask in (('282', previous), ('285c', guard)):
                widened = mask | int(bool(failures))
                counts[f'{arm}_correct'] += int(widened == 1)
                counts[f'{arm}_excluded'] += int(not widened & 1)
            if row['cause'] in ('busy', 'policy'):
                failures += row['cause'][0]
    return counts


if __name__ == '__main__':
    print(json.dumps(controls(), sort_keys=True))
