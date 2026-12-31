"""Paired replay on metadata, before opening STATE_CHANGE outcomes.

Fetch only task metadata. Retain the anonymised event stream in memory,
write only aggregate data. No content or lock durations enter the model.
"""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from phase_work_item415 import Assignment, Change, WorkItem

ROOT = 'https://tasking-manager-tm4-production-api.hotosm.org/api/v2/projects/14455/tasks/'
SEEN = {1, 2, 25, 32, 90}
ROLES = {'MAPPED': 'mapping', 'VALIDATED': 'validation', 'INVALIDATED': 'validation'}


def check(condition):
    if not condition:
        raise ValueError('incompatible metadata or broken control')


def digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def read_only(url):
    p = subprocess.run(['curl.exe', '-q', '--fail', '--silent', '--show-error',
                        '--max-time', '20', '--max-filesize', '2000000',
                        '--retry', '1', '--retry-max-time', '32', '--proto', '=https',
                        url], capture_output=True, timeout=60)
    if p.returncode:
        raise OSError('metadata unavailable')
    return p.stdout


def fetch(i):
    time.sleep(.2)
    try:
        raw = json.loads(read_only(ROOT + str(i) + '/'))
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return None
    check((raw['projectId'], raw['taskId']) == (14455, i))
    history = raw['taskHistory']
    # The API nests events in one validated project/task envelope.
    # History rows can have null taskId. A contradictory ID is an error.
    check(all(h['taskId'] in (None, i) for h in history))
    return [(e['actionDate'], e['action'], e.get('actionBy'),
             e['actionText'] if e['action'] == 'STATE_CHANGE' else None)
            for e in history if e['action'] != 'COMMENT']


def project(stream):
    users, docs = {}, {}
    for i, rows in stream:
        if rows is None:
            continue
        out = []
        for stamp, kind, worker, result in sorted(rows, key=lambda a: a[0]):
            check(isinstance(stamp, str) and stamp.endswith('Z'))
            ident = users.setdefault(worker, len(users)) if worker else None
            out.append((datetime.fromisoformat(stamp), kind, ident, result))
        docs[i] = sorted(out, key=lambda a:a[0])
    return docs


def losses(docs):
    # Simulated loss in the chronological channel, before looking at outcomes.
    order = sorted((t, i, j) for i, seq in docs.items()
                   for j,(t,k,_,_) in enumerate(seq) if k.startswith('LOCKED_FOR_'))
    return {(i, j): pos % 4 for pos, (_, i, j) in enumerate(order)}


@dataclass
class Estimates:
    item: WorkItem
    first: Assignment | None = None
    last: Assignment | None = None

    def apply(self, kind, user):
        if kind.startswith(('LOCKED_FOR_', 'EXTENDED_FOR_')) and user is not None:
            role = kind.split('_FOR_')[-1].lower()
            a = Assignment(user, role)
            if kind.startswith('LOCKED_FOR_'):
                self.first = self.first or a
                self.last = a
                self.item.observe(Change.TAKE, a)
            else:
                self.item.observe(Change.RENEW, a)
        elif kind == 'STATE_CHANGE' or kind.startswith('AUTO_UNLOCKED_FOR_'):
            self.item.observe(Change.RELEASE)
        else:
            self.item.observe(Change.GAP)

    def answer(self):
        return [None if v is None else (v.worker, v.role)
                for v in (self.first, self.last, self.item.prediction)]


def forward(docs, loss, shift, marked):
    saved = {}
    for i, seq in docs.items():
        state = Estimates(WorkItem())
        for _, seq_at in itertools.groupby(enumerate(seq), key=lambda x:x[1][0]):
            group = list(seq_at)
            if len(group) > 1:
                for j, (_, k, _, _) in group:
                    if k == 'STATE_CHANGE':
                        saved[i,j] = [None] * 3
                state.item.observe(Change.GAP)
                continue
            j, (_, k, u, _) = group[0]
            if k == 'STATE_CHANGE':
                saved[i,j] = state.answer()
                state.apply(k, None)
            elif shift is not None and loss.get((i, j)) == shift:
                if marked:
                    state.item.observe(Change.GAP)
            else:
                state.apply(k,u)
    return saved


def truth(docs):
    labels, counts = {}, Counter()
    for i, seq in docs.items():
        same = Counter(e[0] for e in seq)
        workers = set()
        takes = []
        pending = None
        for j,(when, kind, user, result) in enumerate(seq):
            if kind.startswith('LOCKED_FOR_'):
                takes.append((user,kind.split('_FOR_')[-1].lower()))
                if user is not None:
                    workers.add(user)
            if same[when] > 1:
                counts['tied_events'] += 1
                pending = None
                takes = []
            if kind.startswith('AUTO_UNLOCKED_FOR_'):
                counts['expiry'] += 1
                takes = []
            if kind != 'STATE_CHANGE':
                continue
            r = ROLES.get(result)
            if r is None or user is None:
                counts['unclassified_change'] += 1
                pending, takes = None, []
                continue
            match = bool(takes and takes[-1] == (user,r))
            labels[i,j] = ((user,r), len(workers)>1, match)
            counts[result] += 1
            counts['repeat_take'] += int(len(takes)>1)
            counts['no_take'] += int(not takes)
            if r == 'mapping':
                if pending is not None:
                    counts['replaced_before_review'] += 1
                pending = (when, user, match) if same[when]==1 else None
            elif pending is not None:
                start, mapper, bound = pending
                check(start < when)
                counts['review_after_mapping'] += 1
                if mapper != user:
                    counts['different_review_account'] += 1
                    counts['chain_' + result] += int(match and bound)
                pending = None
            else:
                counts['no_adjacent_mapping'] += 1
            takes = []
    return labels, counts


def evaluate(docs):
    loss = losses(docs)
    runs = {'complete': forward(docs, loss, None, False)}
    for shift in range(4):
        for marked in (True, False):
            label = ('gap' if marked else 'silent') + str(shift)
            runs[label] = forward(docs, loss, shift, marked)
    seal = digest({n:sorted(v.items()) for n,v in runs.items()})
    labels, counts = truth(docs)
    scores = {}
    for name, run in runs.items():
        cases = defaultdict(lambda: [[0,0,0] for _ in range(3)])
        for (i,j),(target, multiple, match) in labels.items():
            role = target[1]
            subsets = [role]
            if i not in SEEN:
                subsets.append('new_' + role)
            if multiple:
                subsets.append('multiple')
            if not match:
                subsets.append('no_matching_take')
            if name != 'complete':
                prev = max((k for k in range(j) if (i,k) in loss), default=-1)
                if loss.get((i,prev)) == int(name[-1]):
                    subsets.append('last_take_lost')
            for g in subsets:
                for n, value in enumerate(run[i,j]):
                    cases[g][n][2 if value is None else int(value != target)] += 1
        scores[name] = dict(cases)
    return dict(order=['first','last','active'], fields=['exact','wrong','unknown'],
                tasks=len(docs), new_tasks=len(set(docs)-SEEN), events=sum(map(len,docs.values())),
                taken=len(loss),counts=dict(counts), missing=128-len(docs),
                inputs=digest({i:[(t.isoformat(),k,w,r) for t,k,w,r in seq]
                               for i,seq in docs.items()}), predictions=seal, scores=scores)


def save(filename, result):
    path = HERE / filename
    if path.exists():
        check(json.loads(path.read_bytes()) == result)
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=1,sort_keys=True)
            f.write('\n')


if __name__ == '__main__':
    with ThreadPoolExecutor(max_workers=2) as pool:
        selected = range(1,129)
        docs = project(zip(selected, pool.map(fetch, selected)))
    report = evaluate(docs)
    print(report['tasks'], report['counts'], report['scores']['complete'], flush=True)
    check(report['tasks'] >= 100)
    save('hot415.json',report)
