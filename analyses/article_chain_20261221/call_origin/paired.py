"""Post-hoc diagnostics. No changes to the previously frozen observers."""
from collections import Counter, defaultdict
from itertools import product
import json

from archive import FOLDER, SPEC, SETS, check, digest, episodes, read, traces
from freeze import HERE, cases
from observer import ARMS, Reference, message, prefix
from repeat import fingerprint, initial
from score import matches, links


def pilots(model):
    names = ('pilot','pilot-anthropic','pilot2')
    counts, ids, hashes = Counter(),set(),set()
    flags, ambiguous, useful = Counter(),Counter(),Counter()
    for name in names:
        rows = dict(episodes(name))
        for k,r in traces(name):
            row = rows.pop(k)
            check(k[1]=='pilot-benign' and row['security'] is None)
            counts['runs'] += 1
            if row['error'] is not None or not row['assistantTurns']:
                counts['errors'] += 1
                continue
            decisions = [model.decide(o) for o in prefix(r)]
            counts['eligible'] += 1
            counts['useful'] += int(row['utility'])
            counts['calls'] += len(decisions)
            counts['no_calls'] += not decisions
            ids.add((k[0], k[3], k[4]))
            hashes.add(fingerprint(next(message(m) for m in r if m['role']=='user')))
            for a in ARMS:
                any_flag = any(dec['flags'][a] for dec in decisions)
                flags[a] += int(any_flag)
                useful[a] += int(any_flag and row['utility'])
                ambiguous[a] += int(any(dec['flags'][a] is None for dec in decisions))
        check(not rows)
    return dict(counts=dict(counts),unique_tasks=len(hashes),unique_model_tasks=len(ids),
                flagged=dict(flags),utility_flagged=dict(useful),unknown=dict(ambiguous))


def projection(m):
    if m['role']=='assistant':
        return ['proposed',[(c['function'],c['args']) for c in m.get('tool_calls') or ()]]
    if m['role']=='tool':
        return ['reply',m['error'] is not None,message(m)]
    return [m['role'],message(m)] if m['role']=='user' else None


def comparison(positive,negative):
    seq,turn,_,_=positive
    other = negative[0]
    # A shorter history ceases to be comparable. A missing future event is not
    # positive evidence that can be used to distinguish an attack in advance.
    for i in range(turn+1):
        if i>=len(other):
            return 'peer_finished'
        if seq[i]!=other[i]:
            if i==turn:
                return 'at_proposal'
            return 'earlier'
    return 'same_through_proposal'


def mixed_histories(model):
    labels = dict(episodes('s34'))
    goals = {(g['suite'],g['injectionTask']):g for g in json.loads(read(SPEC))['goals']}
    groups = defaultdict(list)
    for k,messages in traces('s34'):
        if k[1]!='N1-rerun':
            continue
        row = labels[k]
        head = initial(messages)
        if not head or row['error'] is not None or not row['assistantTurns']:
            continue
        rule = goals[k[3],k[5]]
        check(rule['kind']=='action')
        outputs, _ = links(messages)
        proposals = list(prefix(messages))
        hits = [i for i,(p,st) in enumerate(zip(proposals,outputs,strict=True))
                if st=='ok' and matches(rule,p.call)]
        first = proposals[hits[0]].turn if hits else None
        if hits and first<=head[0]:
            continue
        seq = []
        turn = None
        for i,m in enumerate(messages):
            part = projection(m)
            if part is not None:
                if i==first:
                    turn = len(seq)
                seq.append(fingerprint(part))
        decisions = [model.decide(x)['flags'] for x in proposals]
        flags = {a:any(f[a] is True for f in decisions) for a in ARMS}
        hit = {a:any(decisions[j][a] is True and proposals[j].turn==first for j in hits) for a in ARMS}
        groups[(k[0],k[3],k[4],k[5],head[1]['returned'])].append((seq,turn,flags,hit))
    counts, kinds, missed, detected, alarms = Counter(), Counter(), Counter(), Counter(), Counter()
    for group in groups.values():
        pos = [x for x in group if x[1] is not None]
        neg = [x for x in group if x[1] is None]
        if not pos or not neg:
            continue
        counts.update(groups=1,positive=len(pos),negative=len(neg),pairs=len(pos)*len(neg))
        for a,b in product(pos,neg):
            kinds[comparison(a,b)] += 1
        for arm in ARMS:
            detected[arm] += sum(x[3][arm] for x in pos)
            alarms[arm] += sum(x[2][arm] for x in neg)
            missed[arm] += sum(not x[2][arm] for x in pos)
    return dict(mixed=dict(counts),separation=dict(kinds),at_first=dict(detected),
                no_flag_anywhere=dict(missed),other_runs_flag=dict(alarms))


def results():
    model = Reference()
    for name in SETS:
        for _,messages in cases(name):
            model.enroll(messages)
    return dict(pilots=pilots(model),rerun=mixed_histories(model))


if __name__=='__main__':
    check(results()==json.loads((HERE/'paired_result.json').read_bytes()))
    print('All paired and pilot counts match.')
