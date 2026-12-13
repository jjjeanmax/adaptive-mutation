"""Check how a confirmed account-day outcome relates to the enrolled session modes."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from zipfile import ZipFile

from .prefixes import ARCHIVE, MODES, ROOT, references, require, rows


def session_counts(sessions, by_key, days):
    by_day = defaultdict(Counter)
    for key in sessions:
        block = key[0]
        if block in days:
            by_day[block][by_key[key]] += 1
    summary = {}
    for outcome in sorted(set(days.values())):
        blocks = [block for block in days if days[block] == outcome]
        by_mode = {mode: sum(by_day[b][mode] for b in blocks) for mode in MODES}
        summary[outcome] = {
            'days': len(blocks), 'sessions': sum(by_mode.values()), 'sessions_by_mode': by_mode,
            'days_with_multiple_sessions': sum(sum(by_day[b].values()) > 1 for b in blocks),
            'days_with_both_modes': sum(all(by_day[b][mode] for mode in MODES) for b in blocks),
        }
    return summary


def inheritance(sessions, modes, days):
    counts = Counter((days[key[0]] == 'executed', modes[key]) for key in sessions if key[0] in days)
    return {
        label: {mode: counts[positive, mode] for mode in MODES}
        for positive, label in ((True, 'all_sessions_in_executed_days'), (False, 'all_sessions_in_other_labelled_days'))
    }


def day_baseline(observed, days):
    # The number of sessions with service calls is observable only once the archive day is complete.
    by_day = Counter(key[0] for key in observed)
    cells = Counter((by_day[b] >= 2, outcome == 'executed') for b, outcome in days.items())
    return {
        'observable': 'at least two distinct sessions with service calls by end of account-day',
        'positive_reference': 'executed', 'eligible_days': len(days),
        'true_positive': cells[True, True], 'false_positive': cells[True, False],
        'true_negative': cells[False, False], 'false_negative': cells[False, True],
    }


def examine(path):
    with path.open('rb') as raw:
        require(sha256(raw.read()).hexdigest() == ARCHIVE, 'ZIP differs from the studied package')
        with ZipFile(raw) as z:
            seen = {(r['block'], r['sid']) for r in rows(z, 'inputs/mole.csv.gz')}
            modes, days = references(z)
    require(seen <= modes.keys(), 'observed session lacks reference')
    all_counts = session_counts(modes, modes, days)
    observed_counts = session_counts(seen, modes, days)
    return {
        'variant': 'gpt53_single_day', 'archive_sha256': ARCHIVE, 'labelled_account_days': len(days),
        'account_days_with_sessions_but_no_outcome': len({b for b, _ in modes} - days.keys()),
        'registered_sessions_by_day_outcome': all_counts,
        'observed_sessions_by_day_outcome': observed_counts,
        'inherited_day_outcome_vs_assigned_mode': {
            'registered_sessions': inheritance(modes, modes, days),
            'sessions_with_calls': inheritance(seen, modes, days),
        },
        'day_level_diagnostic': day_baseline(seen, days),
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--verify', action='store_true', help='compare aggregates with day_attribution.json')
    args = parser.parse_args()
    result = examine(args.archive)
    if args.verify:
        require(result == json.loads((ROOT / 'day_attribution.json').read_bytes()), 'aggregate mismatch')
    print(json.dumps(result, indent=2))
