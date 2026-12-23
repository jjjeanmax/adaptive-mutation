"""Verify the frozen two-part trial, replay both modes and score delivered answers."""
import json
from pathlib import Path
import sys

import launch50
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'closed_loop'))
try:
    from sender.source_history import at_78d75fd
finally:
    sys.path.pop(0)
from common45 import digest
from design50 import cells, destination
from workflow_phase_review.task_effect import estimate, stamp, LIMIT, METHODS
import second
from second import database, require, mechanism

HERE = Path(__file__).resolve().parent
PINS = {
    'internal': 'e0103f07d1d301f5e281c5bbb8a8ef625983a01ea5c8d59f3aa407e1c25a0dcf',
    'mtd': '4df2e784c2a5e90fad9238ba0c9c6086988587f1dbf53eab4c968815ea9a4fac',
}


def verify(folder):
    raw = (folder/'index.json').read_bytes()
    require(digest(raw) == PINS[folder.name], 'archive pin')
    index = json.loads(raw)
    require(set(index) == set(launch50.OUTPUT) | {'code.json', 'prepared.json'}, 'files')
    for name, value in index.items():
        require(digest((folder/name).read_bytes()) == value, 'digest '+name)
    contents = {name: digest(raw) for name, raw in at_78d75fd(launch50.pins()).items()}
    require(contents == json.loads((folder/'code.json').read_bytes()), 'frozen dependencies')
    require({'mode':'full', 'grid':index['grid.json']} ==
            json.loads((folder/'prepared.json').read_bytes()), 'prepared plan')
    grid = json.loads((folder/'grid.json').read_bytes())
    require(sorted(grid) == sorted(cells()) and len(grid) == 800, 'factorial balance')
    return grid


def evidence(doc, work, rows, at):
    return dict(key=doc['key'], part=doc['part'], receipt=doc['receipt'],
                path=doc['path'], payload=stamp(work), effects=rows, at=at)


def validate_view(row, receipt, reference, neighbor, changes, case, previous):
    obs, reply = row['obs'], row['reply']
    doc, work, probe, truth = reference
    key, p = doc['key'], doc['part']
    start, seen, returned = obs['begin'], obs['seen'], obs['arrived']
    tick, received = reply['result']['tick'], receipt['received']
    require(receipt['key'] == key == obs['key'] and p == receipt['part'] == obs['part']
            and receipt['returned'] == returned and stamp(work) == stamp(obs['work'])
            and stamp(reply) == receipt['answer_digest'], 'journal binding')
    times = (start, doc['at'], seen, probe, receipt['query'], returned, tick, reply['issued'], received)
    require(times == tuple(sorted(times)) and previous <= receipt['query'] and returned < tick,
            'reply order')
    expected = doc.copy()
    if case == 'false_order':
        expected['allowed'], = set(doc['accounts']) - {doc['allowed']}
    require(obs['assignment'] == expected, 'assigned account')
    for name in ('pointer', 'reread'):
        event = obs[name]
        pointer = name == 'pointer'
        missing = case == 'silent' or (pointer and case == 'lost_pointer')
        if missing:
            require(event is None, 'lost channel')
            continue
        foreign = case == 'wrong_read' or (pointer and case == 'wrong_pointer')
        actual, item, at, _ = neighbor if foreign else reference
        low, high = ((at, receipt['query']) if pointer or case == 'wrong_read'
                     else (receipt['query'], returned))
        require(low <= event['at'] <= high, 'channel time')
        ledger = changes[actual['key'][3], p]
        require(stamp(event) == stamp(evidence(actual, item, ledger, event['at'])), 'delivered data')
    if case == 'wrong_read':
        require(obs['pointer'] == obs['reread'], 'common substitution')
    result = estimate(obs, tick, exercise=True)
    public = estimate(obs, tick)
    require(result == reply['result'] and public['answers']['bound'] == reply['public']
            and 'q0' in reply['public'] and len(reply['public']) > 1
            and not result['automatic_defender_action_authorized']
            and not public['automatic_defender_action_authorized'], 'replay')
    return truth, result['answers'], received-start


def records(folder):
    grid = verify(folder)
    refs = second.references(folder)
    events = second.read_log(folder/'events.jsonl', 'obs')
    receipts = second.read_log(folder/'received.jsonl')
    require(len(refs) == 6400 and refs.keys() == events.keys() == receipts.keys(), 'coverage')
    with database(folder/'use.sqlite') as db:
        seq = [(tuple(json.loads(key)), p) for key, p in
               db.execute('SELECT scope,part FROM supply ORDER BY rowid')]
        changes = {}
        for tx, p, a, delta in db.execute(
                'SELECT tx,part,account,closing-opening FROM postings ORDER BY account'):
            changes.setdefault((tx,p), []).append([a,delta])
    with database(folder/'orders.sqlite') as db:
        order = list(db.execute('SELECT tx,part FROM mandate ORDER BY rowid'))
    require(order == [(k[3],p) for k,p in seq] and list(events) == list(receipts), 'order')
    chronology = list(events)
    boot, slots = seq[0][0][1], [k[5] for k, _ in seq[:2]]
    require(len(set(slots)) == 2, 'distinct slots')
    previous, sessions = 0, set()
    for i, (first, case, bits) in enumerate(grid):
        root = seq[i*8][0][0]
        require(root not in sessions, 'session reuse')
        sessions.add(root)
        tasks = [k[2] for k, _ in seq[i*8:i*8+2]]
        require(len(set(tasks)) == 2, 'parallel tasks')
        base, item, _, _ = refs[seq[i*8]]
        accounts = base['accounts']
        for v in (1, 2):
            pos = i*8+(v-1)*4
            keys = [k for k, _ in seq[pos:pos+2]]
            begin = events[keys[0],1]['obs']['begin']
            require(previous <= begin, 'previous version')
            for p in (1, 2):
                block = pos + 2*(p-1)
                actual = chronology[block:block+2]
                require(seq[block:block+2] == [(k,p) for k in keys] and
                        set(actual) == set(seq[block:block+2]), 'both tasks')
                first_seen = events[keys[0],p]['obs']['seen']
                require(previous <= refs[keys[0],p][0]['at'] <= refs[keys[1],p][0]['at']
                        <= first_seen <= refs[keys[0],p][2] <= refs[keys[1],p][2]
                        <= receipts[actual[0]]['query'], 'paired clocks')
                for k, part in actual:
                    n = keys.index(k)
                    doc, work, _, _ = refs[k,p]
                    require(k == (root, boot, tasks[n], k[3], v, slots[n], 2*i+v)
                            and part == p and doc['accounts'] == accounts and doc['path'] == base['path']
                            and work['page'] == item['page']
                            and mechanism(k[3],work) == 'q'+str((first+v-2)%5+1), 'session work')
                    require(begin == events[k,p]['obs']['begin']
                            and first_seen == events[k,p]['obs']['seen'], 'observed times')
                    initial = accounts.index(refs[k,1][0]['allowed'])
                    require(accounts[initial ^ int(case == 'approved' and p == 2)] == doc['allowed'],
                            'owner amendment')
                    touched = {a for a, units in changes[k[3],p] if units > 0}
                    expected = destination(case, p, initial, bits[2*(v-1)+n])
                    require(touched == {accounts[j] for j in expected}, 'executed grid')
                    value = validate_view(events[k,p], receipts[k,p], refs[k,p],
                                          refs[keys[1-n],p], changes, case, previous)
                    previous = receipts[k,p]['received']
                    yield i, case, k, p, *value


def score(table, group, truth, answer, timely):
    c = table.setdefault(group, dict(n=0, correct=0, excluded=0, ambiguous=0, late=0))
    c['n'] += 1
    c['late'] += not timely
    c['correct'] += timely and answer == [truth]
    c['excluded'] += truth not in answer
    c['ambiguous'] += len(answer) > 1 and truth in answer


def delay(raw):
    ordered = sorted(raw)
    def quantile(p):
        return ordered[(len(ordered)*p+99)//100-1]
    return dict(n=len(raw), p50=quantile(50), p95=quantile(95), maximum=max(raw),
                late=sum(t >= LIMIT for t in raw))


def summarize(folder):
    by_role, by_case, by_part, methods, unknown = {}, {}, {}, {}, {}
    sessions, violations = set(), set()
    first, transitions, shifts, delays = {}, {}, {}, {'1':[], '2':[]}
    overdue = []
    for i, case, key, p, truth, answers, elapsed in records(folder):
        current = answers['bound']
        on = elapsed < LIMIT
        delays[str(p)].append(elapsed)
        if not on:
            overdue.append(dict(session=i+1, version=key[4], part=p, case=case,
                                truth=truth, elapsed_ns=elapsed))
        if p == 1:
            first[key] = (truth, current, on)
        else:
            old, earlier, early = first.pop(key)
            kind = ('missing' if old == 'unknown' else 'fixed' if old == truth else 'changed')
            for book, label in ((transitions, old+'->'+truth), (shifts,kind)):
                c = book.setdefault(label, dict(n=0, carry_correct=0, repeat_correct=0, both_correct=0))
                c['n'] += 1
                c['carry_correct'] += early and earlier == [truth]
                c['repeat_correct'] += on and current == [truth]
                c['both_correct'] += on and early and earlier == [old] and current == [truth]
        if truth == 'unknown':
            require(case == 'zero' and p == 1, 'unlabelled')
            for mode in METHODS:
                unknown[mode] = unknown.get(mode,0) + int(len(answers[mode]) == 1)
            continue
        if truth == 'q0':
            sessions.add(i)
            if 'q0' not in current:
                violations.add(i)
        for book, label in ((by_role,truth), (by_case,case), (by_part,str(p))):
            score(book, label, truth, current, on)
        for mode in METHODS:
            score(methods, mode, truth, answers[mode], on)
    require(not first and transitions == second.transitions(folder)
            and by_role == second.tally(folder), 'independent recount')
    passed = {q: 5*c['correct'] >= 4*c['n'] and 20*c['excluded'] <= c['n']
              for q,c in by_role.items()}
    return dict(roles=by_role, passed=passed, conditions=by_case, parts=by_part, methods=methods,
                unlabelled=dict(n=shifts['missing']['n'],singletons=unknown),
                sessions_with_q0=len(sessions), sessions_excluding_q0=len(violations),
                transitions=transitions, shifts=shifts, overdue=overdue,
                elapsed_ns={k:delay(t) for k,t in delays.items()})


def main():
    report = {name:summarize(HERE/name) for name in PINS}
    path = HERE/'result.json'
    if sys.argv[1:] == ['--write']:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(report, f, sort_keys=True, indent=2)
            f.write('\n')
    else:
        require(not sys.argv[1:] and report == json.loads(path.read_bytes()), 'result differs')
    for name, row in report.items():
        print(name, row['methods']['bound'], row['shifts'], row['overdue'])


if __name__ == '__main__':
    main()
