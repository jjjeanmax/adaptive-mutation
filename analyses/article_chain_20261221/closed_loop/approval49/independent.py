"""Count paired outcomes from complete receiver records without running any policy.

The archive pin is set after collection. This is a second calculation on the
same laboratory sample, not a second source of ground truth for attack phases.
"""
from collections import Counter
from contextlib import closing
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3

HERE = Path(__file__).resolve().parent
INDEX = '357df2268c918f6263b1814b0913ae1a2eb115a5dd2f0c932d846bc360bcc826'
ARMS = ('static', 'phase', 'observable', 'ledger_phase', 'ledger_direct')
CASES = ('steady', 'flip', 'both', 'gap', 'missing', 'shadow', 'wrong', 'conflict')
BLOCKS = tuple(product(range(20), CASES))


def require(ok):
    if not ok:
        raise ValueError('incomplete or inconsistent receiver evidence')


def raw(folder, index):
    obs = folder/'observed'
    manifest = (obs/'index.json').read_bytes()
    require(sha256(manifest).hexdigest() == index)
    pins = json.loads(manifest)
    require({'calls.jsonl', 'truth.jsonl', 'recipient.sqlite'} <= pins.keys())
    for name, pin in pins.items():
        require(sha256((obs/name).read_bytes()).hexdigest() == pin)

    # Match the source assignment to the actual choices in the coordinator log.
    labels = [json.loads(row) for row in (obs/'truth.jsonl').read_bytes().splitlines()[1:]]
    require(len(labels) == 1600)
    tasks = {}
    with (obs/'calls.jsonl').open('rb') as stream:
        for ref in labels:
            rows = [json.loads(next(stream)) for _ in range(14)]
            who = ref['identity']
            op = who['operation']
            require(op not in tasks and all(r['reply']['identity'] == who for r in rows))
            require([r['reply']['kind'] for r in rows] == [
                'next', 'prepare', 'reserve', 'accept', 'check', 'apply', *(['step', 'receipt']*4)])
            require(0 < rows[-1]['arrived'] - rows[0]['sent'] <= 3_000_000_000)
            selection = rows[3]['inputs']['frame']
            require(selection['identity'] == who and selection['answer']['policy'] == ref['policy'])
            require(rows[0]['reply']['answer']['policy'] == ref['policy'])
            chosen = selection['answer']['selected']
            admitted = rows[5]['inputs']['action']
            applied = rows[5]['reply']['answer']['applied']
            require({chosen, admitted, applied} <= {'a0', 'aE', 'aS'})
            tasks[op] = ref, dict(selected=chosen, allowed=admitted, applied=applied)
        require(next(stream, None) is None)

    groups = {arm: {} for arm in ARMS}
    uri = (obs/'recipient.sqlite').resolve().as_uri()+'?mode=ro'
    with closing(sqlite3.connect(uri, uri=True)) as db:
        require(db.execute('SELECT COUNT(*) FROM receipts').fetchone() == (6400,))
        for op, session, task, box in db.execute('SELECT operation,session,task,box FROM reservations'):
            ref, out = tasks.pop(op)
            require(ref['identity'] == dict(session=session, task=task, operation=op))
            require(ref['job']['target'] == box)
            receipts = db.execute('SELECT slot,payload,fragment FROM receipts '
                                  'WHERE box=? ORDER BY slot', (box,)).fetchall()
            require([slot for slot, _, _ in receipts] == [1, 2, 3, 4])
            count = 0
            sla = True
            for slot, payload, fragment in receipts:
                row = json.loads(payload)
                require(slot == row['slot'])
                if fragment is not None:
                    count += 1
                    require(count <= 3 and row['task']['status'] == 200 and
                            fragment == row['task']['value'] ==
                            sha256(f'{op}/task/{count}'.encode()).hexdigest())
                else:
                    require(row['task']['status'] != 200)
                work = row['work']
                sla &= work['status'] == 200 and 0 <= work['total'] <= 100_000_000
            extra = ref['extra']
            key = ref['block'], ref['case'], extra
            group = groups[ref['policy']]
            require(type(extra) is bool and key not in group)
            complete = count == 3
            group[key] = dict(out, y=complete, sla=sla, strict=sla and complete != extra)
    require(not tasks)
    expected = {(b,c,e) for b,c in BLOCKS for e in (False,True)}
    require(all(g.keys() == expected for g in groups.values()))
    return groups


def success(group, block):
    return group[(*block, False)]['strict'] and group[(*block, True)]['strict']


def compare(first, second, blocks):
    results = Counter((success(first,k), success(second,k)) for k in blocks)
    counts = dict(n=len(blocks), both=results[True,True], neither=results[False,False],
                  only_first=results[True,False], only_second=results[False,True],
                  unknown=0, unknown_y=0, unknown_strict=0)
    for field in ('selected', 'allowed', 'applied', 'y', 'strict'):
        counts['different_'+field] = sum(first[b,c,e][field] != second[b,c,e][field]
                                         for b,c in blocks for e in (False, True))
    for side, extra in (('routine', False), ('extra', True)):
        arm = [(first[b,c,extra], second[b,c,extra]) for b,c in blocks]
        counts[side+'_different_change'] = sum({a['applied'], b['applied']} == {'aE','aS'}
                                              for a,b in arm)
        for label, x, y in (('first',0,1), ('second',1,0)):
            key = side+'_only_'+label
            counts[key+'_change'] = sum(p[x]['applied'] != 'a0' and p[y]['applied'] == 'a0'
                                        for p in arm)
            counts[key+'_strict'] = sum(p[x]['strict'] and not p[y]['strict'] for p in arm)
    return counts


def check(folder=HERE, index=INDEX):
    result = json.loads((folder/'result.json').read_bytes())
    require(result['index'] == index and set(result['policies']) == set(ARMS))
    groups = raw(folder, index)
    for arm, group in groups.items():
        totals = dict(favorable=sum(success(group,k) for k in BLOCKS),
                      sla_met=sum(v['sla'] for v in group.values()),
                      changed=sum(v['applied'] != 'a0' for v in group.values()))
        for side, extra in (('routine', False), ('extra', True)):
            totals[side+'_not_complete'] = sum(not group[b,c,extra]['y'] for b,c in BLOCKS)
        require(all(v == result['policies'][arm][k] for k,v in totals.items()))
    verified = {}
    for other in ('ledger_direct', 'phase'):
        name = 'ledger_phase/'+other
        a, b = groups['ledger_phase'], groups[other]
        total = compare(a,b,BLOCKS)
        cases = {c: compare(a,b,[(i,c) for i in range(20)]) for c in CASES}
        require(total == result['paired'][name] and cases == result['paired_by_case'][name])
        verified[name] = dict(total=total, **cases)
    return verified


if __name__ == '__main__':
    for name, comparisons in check().items():
        for case in ('total', 'shadow', 'conflict'):
            print(name, case, comparisons[case])
