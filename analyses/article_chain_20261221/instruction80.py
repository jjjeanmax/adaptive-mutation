"""Passive replay of two pinned intake33 series with reduced prior information."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

from frontier80 import frontier

BASE = Path(__file__).resolve().parent
TRIAL = BASE / 'closed_loop' / 'intake33'
sys.path.insert(0, str(TRIAL))
import adapter as a
from workflow_phase_review import task_instruction as prior
from workflow_phase_review.task_delegation import actual

INDEX = {
    'observed': '3a3f551bebaa5111c597e647252049ad741b026d8a66618ba503c72e52f9d8eb',
    'observed_mtd': '16603ee832edbec66b5a1d6823595a78c377887516158e5520011f025be2af87'
}
SERVICES = ('', 'index', 'membership', 'match', 'relationship', 'copy')


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def pinned(folder, expected):
    index = (folder/'index.json').read_bytes()
    check(sha256(index).hexdigest() == expected, 'wrong series')
    hashes = json.loads(index)
    check(set(hashes) == {'issued.jsonl', 'received.jsonl', 'result.sqlite',
                          'reference.jsonl', 'schedule.json', 'code.json'}, 'archive inventory')
    data = {}
    for name, digest in hashes.items():
        raw = (folder/name).read_bytes()
        check(sha256(raw).hexdigest() == digest, 'modified archive: '+name)
        if name in ('issued.jsonl', 'reference.jsonl', 'schedule.json'):
            data[name] = raw
    return data


def limited(frame, tick):
    # Rebuild the recorded envelopes. No original token survives in the
    # reduced order, including its envelope ID. Replace it with a ticket ID.
    for at, wire in a.batch(frame, 'checked', tick):
        e = json.loads(wire)
        if e['source_id'] == a.POLICY.initiator:
            e['body'] = {k: e['body'][k] for k in prior.INSTRUCTION}
            e['evidence_id'] = 'prior-' + e['body']['ticket']
            wire = a.wire(e)
        yield at, wire


def predict(raw):
    # Keep one shared observer for both tasks and both steps within a session.
    # No previous decisions, elapsed replay time, labels or schedule are inputs.
    output = {}
    for line in raw.splitlines():
        logs = json.loads(line)
        check(len(logs) == 2, 'missing invocation')
        first = logs[0]['info']
        keys = [a.key(first, task) for task in first['tasks']]
        check(len(keys) == 2, 'missing task')
        guard = prior.Instructions(keys, a.SOURCES, a.POLICY)
        snapshots = []
        for v, log in enumerate(logs, 1):
            f, tick = log['info'], log['tick']
            check(f['v'] == v and f['cut'] < tick and keys == [a.key(f, t) for t in f['tasks']]
                  and f['tasks'] == [r['task'] for r in f['rows']], 'task or version mismatch')
            answers = guard.cut(tick, keys, guard.events(limited(f, tick)))
            check(len(answers) == 2 and not guard.failure, 'bad observation prefix')
            step = []
            for key, row, r in zip(keys, answers, f['rows']):
                check(row['issued_ns'] is None and not row['automatic_defender_action_authorized']
                      and row['task_id'] == key[-1], 'bad output')
                usage = actual(guard.observers[key].services.latest, key[3])
                check(usage and usage[0] == r['tx'], 'wrong service call')
                mechanism = prior.ti.ACTIONS[usage[3]]
                check(len(r['anchors']) + len(r['orders']) == 1, 'context')
                kind = 'ordered' if r['orders'] else 'linked'
                cell = (mechanism, r['target'] == r['instruction']['target'], kind)
                step.append((tuple(row['phases']), cell, r['target'], key[-1]))
            snapshots.append(step)
        check(first['sid'] not in output, 'repeated session')
        output[first['sid']] = snapshots
    check(len(output) == 1440, 'incomplete sessions')
    return output


def ceiling(cells):
    return dict(frontier({k: tuple(v) for k, v in cells.items()}),
                indistinguishable_pairs=sum(min(v) for v in cells.values()),
                cells=[[*k, *v] for k, v in sorted(cells.items())])


def evaluate(data, answers):
    refs = data['reference.jsonl'].splitlines()
    schedule = json.loads(data['schedule.json'])
    logs = data['issued.jsonl'].splitlines()
    check(len(refs) == len(schedule) == len(logs) == len(answers), 'unmatched series')
    seen = set()
    aggregate = Counter()
    groups = defaultdict(Counter)
    projected = {k: defaultdict(lambda: [0, 0]) for k in ('balanced', 'balanced_first', 'all')}
    phases = defaultdict(Counter)
    for line, plan, raw in zip(refs, schedule, logs):
        ref = json.loads(line)
        sid = ref['session']
        left, right, fault, mode = plan
        check(sid in answers and sid not in seen and len(ref['jobs']) == 2, 'session join')
        seen.add(sid)
        for v, (jobs, step, log) in enumerate(zip(ref['jobs'], answers[sid], json.loads(raw))):
            check(len(jobs) == 2 and log['info']['sid'] == sid, 'missing task label')
            for i, (job, (answer, cell, target, task), design) in enumerate(zip(jobs, step, (left, right))):
                requested = log['info']['rows'][i]['instruction']['action']
                check(cell[0] == prior.ti.ACTIONS[requested], 'original action was different')
                check(job['channel_seen'] == job['mode'] in ('routine', 'case')
                      and job['selected'] == target, 'reference disagreement')
                mechanism = SERVICES.index(job['service'])
                q = mechanism if job['channel_seen'] == 'case' else 0
                check(q == design[v] and cell[0] == 'q'+str(mechanism)
                      and mechanism == (q or design[2]), 'reference mismatch')
                truth = 'q'+str(q)
                old = log['replies'][task]
                aggregate['same_as_original'] += int(answer == tuple(old['checked'][0]))
                aggregate['different_from_ledger'] += int(answer != tuple(old['ledger'][0]))
                metric = ('excluded' if truth not in answer else
                          'correct' if len(answer) == 1 else 'ambiguous')
                for table in (aggregate, groups[fault+'_'+mode], phases[truth]):
                    table[metric] += 1
                    table['n'] += 1
                for name, cells in projected.items():
                    if name != 'all' and (mode != 'balanced' or (name == 'balanced_first' and v)):
                        continue
                    cells[cell][int(q != 0)] += 1
    check(aggregate['n'] == 5760 and len(groups) == 8
          and all(v['n'] == 720 for v in groups.values()), 'incomplete scoring')
    return dict(outcomes=aggregate, by_group=groups, by_truth=phases,
                upper_bounds={k: ceiling(cells) for k, cells in projected.items()})


def run():
    report = {}
    for folder, digest in INDEX.items():
        data = pinned(TRIAL/folder, digest)
        answers = predict(data['issued.jsonl'])
        report[folder] = evaluate(data, answers)
    return report


if __name__ == '__main__':
    result = json.dumps(run(), sort_keys=True, indent=2)
    if sys.argv[1:] == ['--verify']:
        check(result == (BASE/'results80.json').read_text(encoding='utf-8').strip(), 'result changed')
        print('Two archives, 11520 comparisons reproduced.')
    else:
        print(result)
