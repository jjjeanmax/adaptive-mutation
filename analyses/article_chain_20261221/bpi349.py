"""Event-time prefixes of offers in the BPI 2017 Application log. No raw export."""
from collections import Counter, defaultdict
from datetime import datetime
import gzip
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET


ROOT = Path('G:/dissertation/Lab02/series349/bpi')
SOURCE = ROOT / 'bpi2017.xes.gz'
OUTPUT = Path(__file__).with_suffix('.json')
PIN = '183c5e5189282779c811c78c33ff936351b3dd201165d612211fc220936f8249'
CREATE, RETURN = 'O_Created', 'O_Returned'
SENT = ('O_Sent (mail and online)', 'O_Sent (online only)')


def check(test):
    if not test:
        raise ValueError('BPI 2017 data, schema or consistency check failed')


def applications():
    check(SOURCE.resolve(strict=True).drive.upper() == 'G:')
    check(SOURCE.stat().st_size == 29658747)
    check(sha256(SOURCE.read_bytes()).hexdigest() == PIN)
    with gzip.open(SOURCE) as f:
        for _, tag in ET.iterparse(f, events=('end',)):
            if tag.tag.rsplit('}', 1)[-1] != 'trace':
                continue
            events = []
            n = 0
            for event in tag:
                if event.tag.rsplit('}', 1)[-1] != 'event':
                    continue
                n += 1
                obj = {a.attrib['key']: a.attrib['value'] for a in event
                       if a.attrib.get('key') in ('concept:name', 'time:timestamp',
                           'org:resource', 'OfferID', 'EventID', 'lifecycle:transition')}
                op = obj['concept:name']
                if not op.startswith('O_'):
                    continue
                check(obj['lifecycle:transition'].lower() == 'complete')
                at = datetime.fromisoformat(obj['time:timestamp'].replace('Z', '+00:00'))
                check(at.utcoffset() is not None)
                ref = obj['EventID'] if op == 'O_Create Offer' else obj.get('OfferID')
                events.append((at, op, obj['org:resource'], ref))
            tag.clear()
            yield n, sorted(events, key=lambda x: x[0])


def one(ids):
    return next(iter(ids)) if len(ids) == 1 else None


def last(rows):
    if rows:
        t = rows[-1][0]
        if len(rows) < 2 or rows[-2][0] != t:
            return rows[-1]
    return None


def stress(prefix, old, target, results):
    events = [(op, ref) for _, op, _, ref in prefix if op in (CREATE, 'O_Create Offer')+SENT]
    # The current mark is used only after producing the answers.
    for arm in ('single', 'both'):
        def forecast(rows):
            pool = {r for action, r in rows if action == CREATE or
                    (arm == 'both' and action == 'O_Create Offer')}
            return one(pool - {r for action, r in rows if action in SENT})
        correct = True
        flaw = False
        for j in range(-1, len(events)):
            guess = forecast(events if j == -1 else events[:j]+events[j+1:])
            if j == -1 and arm == 'single':
                check(guess == old)
            name = 'intact' if j == -1 else ('lost_sent' if events[j][0] in SENT else
                   'lost_created' if events[j][0] == CREATE else 'lost_create_offer')
            miss = guess is not None and guess != target
            results[arm+'/'+name].update(n=1, correct=guess==target,
                                        wrong=miss, unknown=guess is None)
            correct &= guess == target
            flaw |= miss
        results[arm+'/per_case'].update(n=1, always_correct=correct, ever_wrong=flaw)


def evaluate():
    corpus = Counter()
    extra = defaultdict(Counter)
    types = Counter()
    cases, totals, rules = (defaultdict(Counter) for _ in range(3))
    for n, events in applications():
        corpus.update(applications=1, events=n, offer_events=len(events))
        types.update(x[1] for x in events)
        start = Counter(e[3] for e in events if e[1] == 'O_Create Offer')
        complete = Counter(e[3] for e in events if e[1] == CREATE)
        extra['paired'].update(cases=1, equal_cases=start==complete,
                               common=sum((start & complete).values()))
        relevant = []
        for e in events:
            if e[1] == 'O_Create Offer':
                check(e[3])
                continue
            check(e[2] and e[3])
            relevant.append(e)
        created, sent, returned, history = [], [], [], []
        seen = set()
        for stamp, rows in groupby(relevant, key=lambda x: x[0]):
            block = list(rows)
            issued = {v[3] for v in created}
            mailed = {v[3] for v in sent}
            back = {v[3] for v in returned}
            for t, op, who, ref in block:
                if op not in SENT and op != RETURN:
                    continue
                sending = op in SENT
                kind = 'sent' if sending else 'returned'
                current = SENT if sending else (RETURN,)
                before = sent if sending else returned
                prior = last(before)
                options = (issued - mailed) if sending else (mailed - back)
                predicted = dict(single=one(options))
                for label, sequence in [('sent', sent), ('created', created),
                                        ('offer', history), ('same_kind', before)]:
                    item = last(sequence)
                    predicted[label] = item[3] if item else None
                check(t == stamp and (not history or history[-1][0] < t))
                prev_id = prior[3] if prior else None
                same_user = bool(prior and prior[2] == who)
                same_op = bool(prior and prior[1] == op)
                between = bool(prior and any(v[0] > prior[0] and v[3] == prev_id
                                             for v in returned))
                groups = ['all']
                if not before:
                    groups.append('first')
                else:
                    groups.append('prior')
                    if not prior:
                        groups.append('ambiguous')
                    else:
                        groups.append('unique')
                        if same_user:
                            groups.append('same_user')
                        if same_op and same_user:
                            groups.append('matched')
                            if sending:
                                stress([x for x in events if x[0] < t],
                                       predicted['single'], ref, extra)
                        if sending:
                            groups.append('after_return' if prev_id in back else 'no_return')
                            if between:
                                groups.append('returned_between')
                                if same_op and same_user:
                                    groups.append('matched_between')
                same_time = sum(v[1] in current for v in block) > 1
                for group in groups:
                    k = f'{kind}/{group}'
                    seen.add(k)
                    totals[k].update(n=1, same_time=same_time,
                                     same_offer=ref == prev_id,
                                     earlier_send=ref in mailed,
                                     earlier_return=ref in back,
                                     created=ref in issued,
                                     alternatives=len(options) > 1,
                                     no_option=not options,
                                     correct_option=ref in options)
                    for b, guess in predicted.items():
                        rules[k+'/'+b].update(correct=guess == ref, unknown=guess is None,
                                              wrong=guess is not None and guess != ref)
            # Make the complete timestamp available only to later records.
            for e in block:
                history.append(e)
                if e[1] == CREATE:
                    created.append(e)
                elif e[1] in SENT:
                    sent.append(e)
                elif e[1] == RETURN:
                    returned.append(e)
        for k in seen:
            cases[k].update(applications=1)
    for k, row in totals.items():
        row.update(cases[k])
        for method in ('single', 'sent', 'created', 'offer', 'same_kind'):
            check(sum(rules[k+'/'+method].values()) == row['n'])
    for k in ('sent/', 'returned/'):
        check(totals[k+'all']['n'] == totals[k+'first']['n']+totals[k+'prior']['n'])
        check(totals[k+'prior']['n'] == totals[k+'unique']['n']+totals[k+'ambiguous']['n'])
    return dict(extra=extra, corpus=corpus, offer_events=types, totals=totals, rules=rules)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    raw = (json.dumps(evaluate(), sort_keys=True, indent=2)+'\n').encode()
    if sys.argv[1:] == ['--write']:
        with OUTPUT.open('xb') as f:
            f.write(raw)
    check(raw == OUTPUT.read_bytes().replace(b'\r\n', b'\n'))
    print(sha256(raw).hexdigest())
