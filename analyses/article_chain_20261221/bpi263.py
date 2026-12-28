"""Strictly preceding observations for repeated BPI 2019 actions. Aggregates only."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
from itertools import groupby, pairwise
import json
from pathlib import Path
import re
from typing import NamedTuple

from outside_outcomes.reuse68.reuse68 import EXPECTED, check, tag, traces


HERE = Path(__file__).resolve().parent
FILE = HERE / 'bpi263.json'
INVOICE = 'Record Invoice Receipt'
GOODS = 'Record Goods Receipt'
CANCEL = 'Cancel Goods Receipt'
APPROVAL = 'Change Approval for Purchase Order'
PRICE = 'Change Price'
QUANTITY = 'Change Quantity'
MARKERS = {
    'approval': {APPROVAL}, 'price': {PRICE}, 'quantity': {QUANTITY},
    'terms': {PRICE, QUANTITY}, 'any_revision': {APPROVAL, PRICE, QUANTITY},
    'cancel_goods': {CANCEL},
}


class Event(NamedTuple):
    time: datetime
    kind: str
    actor: str = ''
    amount: str = ''


def personal(user, resource):
    """Keep only matching positive-number user pseudonyms. No identity claim."""
    if user == resource and user and re.fullmatch(r'user_0*[1-9][0-9]*', user):
        return user
    return ''


class Point(NamedTuple):
    event: Event
    single: bool
    goods: int
    cancelled: int
    feasible: bool


def points(events):
    """One block per distinct time with invoice(s), only strict prefix counts."""
    goods = cancelled = invoices = 0
    feasible = True
    for _, batch in groupby(sorted(events, key=lambda e: e.time), key=lambda e: e.time):
        row = list(batch)
        requests = [e for e in row if e.kind == INVOICE]
        invoices += len(requests)
        feasible = feasible and invoices + cancelled <= goods
        if requests:
            yield Point(requests[0], len(requests) == 1, goods, cancelled, feasible)
        cancelled += sum(e.kind == CANCEL for e in row)
        feasible = feasible and invoices + cancelled <= goods
        goods += sum(e.kind == GOODS for e in row)


def pairs(events):
    for a, b in pairwise(points(events)):
        if not (a.single and b.single):
            yield 'tied', a, b
        elif not (a.event.actor and b.event.actor):
            yield 'not_personal', a, b
        elif a.event.actor != b.event.actor:
            yield 'different', a, b
        else:
            yield 'same', a, b


def signals(events, a, b, kinds):
    """An event at either endpoint cannot establish a strict between-event."""
    lo, hi = a.event.time, b.event.time
    changes = [e for e in events if e.kind in kinds and lo < e.time < hi]
    tied = any(e.kind in kinds and e.time in (lo, hi) for e in events)
    if not changes:
        return {'tied_only'} if tied else set()
    result = {'between'}
    if any(e.actor and e.actor != a.event.actor for e in changes):
        result.add('other_user')
    if any(e.kind in kinds and e.time < lo for e in events):
        result.add('marker_already_present')
    latest = max(e.time for e in changes)
    delta = (hi - latest).total_seconds()
    if delta > .250:
        result.add('last_before_250ms')
    if delta > 86400:
        result.add('last_before_one_day')
    return result


def summarize_item(events, required):
    """Trace-local totals and repeated-user strata. No cross-trace assignments."""
    out = Counter()
    rows = []
    regs = [e for e in events if e.kind == INVOICE]
    out['registrations'] = len(regs)
    if len(regs) < 2:
        return out, rows
    out['items_with_repeats'] = 1
    out['adjacent_raw'] = len(regs) - 1
    out['within_tied_times'] = len(regs) - len({e.time for e in regs})
    for reason, a, b in pairs(events):
        out['adjacent_' + reason] += 1
        if reason != 'same':
            continue
        same_amount = bool(a.event.amount and a.event.amount == b.event.amount)
        same_goods = (a.goods, a.cancelled) == (b.goods, b.cancelled)
        assigned = required and a.feasible and b.feasible
        groups = {'all'}
        if same_amount:
            groups.add('same_value')
        if same_goods:
            groups.add('same_goods_history')
        if assigned:
            groups.add('assigned')
        if assigned and same_goods:
            groups.add('assigned_same_goods')
            if same_amount:
                groups.add('assigned_same_goods_value')
        marked = {k: signals(events, a, b, kinds) for k, kinds in MARKERS.items()}
        rows.append((a.event, b.event, groups, marked))
    return out, rows


def collect(rows, counts, users, actions):
    marked_items = defaultdict(set)
    for first, last, groups, marked in rows:
        actor = first.actor
        if all(actions[actor, e.time] == 1 for e in (first, last)):
            groups = groups | {'isolated'}
            if 'assigned_same_goods_value' in groups:
                groups.add('assigned_same_goods_value_isolated')
        for group in groups:
            counts[group]['pairs'] += 1
            users[group][actor] += 1
            marked_items[group].add('items')
            for kind, flags in marked.items():
                counts[group].update(kind + '_' + flag for flag in flags)
                if 'between' in flags:
                    marked_items[group].add(kind + '_items')
    for group, flags in marked_items.items():
        counts[group].update(flags)


def summarize(path):
    totals = Counter()
    counts = defaultdict(Counter)
    users = defaultdict(Counter)
    items = set()
    orders = set()
    actions = Counter()
    selected = []
    for trace in traces(path):
        fields = {e.attrib['key']: e.attrib['value'] for e in trace if tag(e) != 'event'}
        key = fields['Purchasing Document'], fields['Item']
        check(all(key) and key not in items)
        items.add(key)
        orders.add(key[0])
        required = fields['Goods Receipt']
        check(required in ('true', 'false'))
        events = []
        for el in trace:
            if tag(el) != 'event':
                continue
            fields = {e.attrib['key']: e.attrib['value'] for e in el}
            totals['events'] += 1
            kind = fields['concept:name']
            if kind not in (INVOICE, GOODS, CANCEL, APPROVAL, PRICE, QUANTITY):
                continue
            t = datetime.fromisoformat(fields['time:timestamp'])
            check(t.tzinfo is not None)
            actor = personal(fields.get('User'), fields.get('org:resource'))
            if kind == INVOICE:
                totals['kept_actor' if actor else 'excluded_actor'] += 1
                totals['non_integer_seconds'] += int(t.microsecond != 0)
                if actor:
                    actions[actor, t] += 1
            events.append(Event(t, kind, actor, fields.get('Cumulative net worth (EUR)', '')))
        subtotal, rows = summarize_item(events, required == 'true')
        totals.update(subtotal)
        if rows:
            selected.append(rows)
    for rows in selected:
        collect(rows, counts, users, actions)
    totals.update(items=len(items), orders=len(orders))
    check((len(items), len(orders), totals['events'], totals['registrations'])
          == (251734, 76349, 1595923, 228760))
    check(totals['adjacent_raw'] == totals['within_tied_times'] + sum(
        totals['adjacent_' + reason] for reason in ('same', 'different', 'tied', 'not_personal')))
    check(totals['adjacent_same'] == counts['all']['pairs'])
    for group, c in counts.items():
        c.update(users=len(users[group]), largest_user=max(users[group].values()))
        for kind in MARKERS:
            check(c[kind + '_other_user'] <= c[kind + '_between'] <= c['pairs'])
            check(c[kind + '_items'] <= c[kind + '_between'])
    return {'uncompressed_sha256': EXPECTED[1], 'totals': dict(totals),
            'groups': {k: dict(v) for k, v in counts.items()}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result = summarize(args.source)
    if args.write:
        FILE.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='utf8')
    else:
        check(result == json.loads(FILE.read_text(encoding='utf8')))
    print('BPI 263 OK', result['totals'])
