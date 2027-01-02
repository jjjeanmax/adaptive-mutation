"""Audit manually transcribed public time and outcome metadata, offline.

The two sections of one inquiry are compared, not two independent trials.
No raw queries, identities, target information or session data are retained.
See EXTERNAL482.md for selection, paragraph numbers and date semantics.
"""
import argparse
from datetime import date, time
import json
from typing import NamedTuple


class Window(NamedTuple):
    finding: int
    notification: int
    event_day: date
    chapter_day: date
    printed_day: date
    channel: str
    clock: time | None
    single_attempt: bool


# One row per paragraph of part IV explicitly mentioning system-generated
# alerts for failed database access, with the corresponding part III finding.
J11, J12, J13, J26, J27 = (date(2018, 6, d) for d in (11, 12, 13, 26, 27))
ROWS = (
    Window(177, 329, J11, J11, J11, 'received', time(15, 10), False),
    Window(179, 359, J12, J12, J12, 'received', None, False),
    Window(183, 387, J13, J13, J13, 'sent', time(15, 50), False),
    Window(184, 390, J13, J13, date(2018, 7, 13), 'sent', time(16, 10), False),
    Window(185, 400, J13, J13, J13, 'sent', time(16, 50), True),
    Window(186, 435, J26, J26, date(2016, 6, 26), 'sent', time(15, 10), True),
)

# 476 records a start and two confirmations for one of two running queries.
ACTIVE = ((time(15, 6), time(15, 27), time(15, 30)), (None, None, time(15, 30)))


def minutes(t):
    return 60*t.hour + t.minute


def aggregate():
    consistent = [r for r in ROWS if r.printed_day == r.chapter_day == r.event_day]
    timed = [r for r in consistent if r.clock is not None]
    early_days = {r.event_day for r in ROWS if r.event_day < J26}
    return {
        'paragraph_pairs': len(ROWS),
        'distinct_event_days': len({r.event_day for r in ROWS}),
        'days_preceding_first_query_date': len(early_days),
        'conflicting_paragraphs': [r.notification for r in ROWS if r not in consistent],
        'consistent_dates': len(consistent),
        'minute_given': sum(r.clock is not None for r in ROWS),
        'consistent_date_and_minute': len(timed),
        'minute_received_consistent': sum(r.channel == 'received' for r in timed),
        'single_attempt_described': sum(r.single_attempt for r in ROWS),
        'single_with_receipt_minute_consistent':
            sum(r.channel == 'received' and r.single_attempt for r in timed),
        'failed_and_queried_same_day': sum(r.event_day == J26 for r in ROWS),
        'calendar_days_to_first_query_from_first_notice': (J26 - min(early_days)).days,
        'calendar_days_to_first_bulk_from_first_notice': (J27 - min(early_days)).days,
        'concurrently_active': len(ACTIVE),
        'start_and_last_confirmation_minutes':
            [minutes(last)-minutes(start) for start, _, last in ACTIVE if start],
        'minutes_between_confirmations':
            [minutes(last)-minutes(first) for _, first, last in ACTIVE if first],
    }


def verify():
    stats = aggregate()
    if stats != {
        'paragraph_pairs': 6, 'distinct_event_days': 4,
        'days_preceding_first_query_date': 3, 'conflicting_paragraphs': [390, 435],
        'consistent_dates': 4, 'minute_given': 5,
        'consistent_date_and_minute': 3, 'minute_received_consistent': 1,
        'single_attempt_described': 2, 'single_with_receipt_minute_consistent': 0,
        'failed_and_queried_same_day': 1,
        'calendar_days_to_first_query_from_first_notice': 15,
        'calendar_days_to_first_bulk_from_first_notice': 16,
        'concurrently_active': 2, 'start_and_last_confirmation_minutes': [24],
        'minutes_between_confirmations': [3],
    }:
        raise ValueError('inconsistent transcription totals')
    return stats


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true', required=True)
    parser.parse_args()
    print(json.dumps(verify(), sort_keys=True))
