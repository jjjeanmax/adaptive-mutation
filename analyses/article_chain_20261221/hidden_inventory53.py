"""Identify the affected block and the statements actually visible to policies."""
from collections import Counter
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3

ROOT = Path(__file__).resolve().parent / 'closed_loop' / 'disagreement48' / 'observed'
PIN = '5d29034de944fd3f28e86815cac9baf549a07c69e50d52fce3023c803d805daa'


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation or changed files')


def report():
    index = (ROOT / 'index.json').read_bytes()
    check(sha256(index).hexdigest() == PIN)
    hashes = json.loads(index)

    def contents(filename):
        raw = (ROOT / filename).read_bytes()
        check(sha256(raw).hexdigest() == hashes[filename])
        return raw

    def rows(name):
        return map(json.loads, contents(name+'.jsonl').splitlines())

    contents('initial.sqlite')
    with closing(sqlite3.connect((ROOT/'initial.sqlite').as_uri()+'?mode=ro&immutable=1',
                                 uri=True)) as db:
        affected = {b for b, in db.execute('SELECT box FROM movements WHERE ordinal=2 AND delta>=0')}
    groups = json.loads(contents('allocation.json'))
    which = [(i, g) for i, g in enumerate(groups) if any(
        affected.intersection(pair) for pair in g['pairs'])]
    (number, group), = which
    check(number == 83 and group['link'] == 'missing' and len(affected) == 10)
    check({spare for _, spare in group['pairs']} == affected)
    boxes = {b for pair in group['pairs'] for b in pair}
    ops = {row['identity']['operation'] for row in rows('service')
           if row['kind'] == 'prepare' and row['answer']['target'] in boxes}
    check(len(ops) == 10)
    replies = [row['reply'] for row in rows('calls') if row['peer'] == 'recorder'
               and row['reply']['kind'] == 'reserve'
               and row['reply']['identity']['operation'] in ops]
    check(len(replies) == 10 and {r['identity']['operation'] for r in replies} == ops)
    check(all(r['answer']['ledger'] is None for r in replies))
    outputs = [r for r in rows('issued') if 'answer' in r and r['identity']['operation'] in ops]
    check(len(outputs) == 10 and {r['identity']['operation'] for r in outputs} == ops)
    check(all(r['answer']['valid'] is True for r in outputs))
    arms = Counter(r['answer']['policy'] for r in outputs)
    check(arms == dict.fromkeys(('static','phase','observable','ledger_phase','ledger_direct'), 2))
    return dict(block_index=number, invalid_debits=len(affected),
                withheld_statements=len(replies), decisions=arms)


if __name__ == '__main__':
    print(report())
