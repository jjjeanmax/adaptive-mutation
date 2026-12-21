"""Retrospective consumer-clock audit, without comparing host and guest timestamps."""
from collections import Counter
import json

from verify_eve_forecast import LAB, load, require

PINS = {
    'eve_effect': '22cd9af72f80333b3b341e22d8a3ef33c71d4f296daa0f5acaf5266941423c00',
    'eve_use': '5e85179940b1fbb044969d482963d9a36565a659889b87efb503dc9603505212',
    'eve_forecast': 'c72e43fb89f740afa7cc2d4043e8cbc3f049686fa0864d3ecc087e1c4c35a9ae',
}


def expiry(name, pin):
    p = LAB / (name + '_measured')
    frozen, _, _ = load(p, pin)
    rows = (p / 'raw.jsonl').read_bytes().splitlines()
    slack, changed = [], Counter()
    for before, raw in zip(frozen, rows, strict=True):
        row = json.loads(raw)
        if row['policy'] == 'control' or row['hold']:
            continue
        method = 'registered' if row['policy'] == 'registered' else 'latest'
        answer = before['result'][method]
        require(before['result'] == row['result'] and answer['phase'] == 'q0')
        part, final = row['transfers'][1:]
        require(row['received_ns'] <= row['use_ns'] <= final['started_ns'] <=
                final['sent_ns'] <= final['arrived_ns'])
        deadline = row['start_ns'] + 700000000
        if method == 'latest':
            deadline = min(deadline, part['sent_ns'] + 500000000)
        require(deadline == answer['valid_until_ns'])
        slack.append(deadline - final['arrived_ns'])
        if part['sink']['role'] != final['sink']['role']:
            changed[row.get('comparison', row['policy'])] += 1
    return dict(released=len(slack), min_margin_ns=min(slack), expired=sum(x <= 0 for x in slack),
                different_recipient=dict(changed))


if __name__ == '__main__':
    print(json.dumps({s: expiry(s, pin) for s, pin in PINS.items()}, indent=2))
