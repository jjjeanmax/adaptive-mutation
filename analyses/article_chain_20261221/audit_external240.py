"""Audit event linkage on anonymized Alibaba PAI traces. Python 3.11+, no network.

Source: https://github.com/alibaba/clusterdata/tree/master/cluster-trace-gpu-v2020
For research/study. Do not copy raw input into the repository.
"""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import tarfile


FILES = {
    'job': ('5aad7f7caac501136d14ed6a48e40546f825d7b0617a3a4f337e2348fe0a6cb0', 6),
    'task': ('cd1d6dc3215d2a8607ccf6b6dd952b5db776df86926c73259fea7c1499ac40e5', 10),
    'instance': ('1bf1e423a7ce3f8d086699801c362fd56a7182abdb234139e5ebbed97995ca06', 9),
}
OUT = Path(__file__).with_suffix('.json')


def table(folder, name):
    stem = f'pai_{name}_table'
    path = folder / (stem + '.tar.gz')
    expected, width = FILES[name]
    with path.open('rb') as raw:
        if hashlib.file_digest(raw, 'sha256').hexdigest() != expected:
            raise ValueError(f'Wrong SHA-256 for {name} table')
    with tarfile.open(path, 'r|gz', bufsize=262144) as tf:
        m = next(iter(tf))
        if not m.isfile() or m.name != stem + '.csv':
            raise ValueError(f'Expected {name} CSV')
        with tf.extractfile(m) as raw:
            for row in csv.reader(line.decode('utf-8') for line in raw):
                if len(row) != width:
                    raise ValueError(f'Wrong width for {name}')
                yield row


def sec(value):
    if not value:
        return None
    t = float(value)
    if not t.is_integer():
        raise ValueError('Expected seconds')
    return int(t)


def catalog(folder):
    jobs = {}
    seen = set()
    for seq, (job, jid, _, _, begin, end) in enumerate(table(folder, 'job')):
        if not job or not jid or job in jobs or jid in seen:
            raise ValueError('Ambiguous parent')
        jobs[job] = seq, jid, sec(begin), sec(end), {}
        seen.add(jid)
    del seen
    c = Counter(jobs=len(jobs))
    for job, role, _, _, start, end, *_ in table(folder, 'task'):
        tasks = jobs[job][-1]
        if not role or role in tasks:
            raise ValueError('Ambiguous role')
        tasks[role] = (c['tasks'], sec(start), sec(end))
        c['tasks'] += 1
        c['missing_role_start'] += not start
        c['missing_role_end'] += not end
    for _, _, begin, end, tasks in jobs.values():
        c['no_role'] += not tasks
        c['one_role'] += len(tasks) == 1
        c['multiple_roles'] += len(tasks) > 1
        c['missing_job_start'] += begin is None
        c['missing_job_end'] += end is None
        if len(tasks) > 1:
            starts = [s for _, s, _ in tasks.values() if s is not None]
            c['multi_tasks'] += len(tasks)
            c['multi_all_starts'] += len(starts) == len(tasks)
            c['multi_equal_starts'] += len(starts) == len(tasks) and len(set(starts)) == 1
            if (begin is not None and end is not None
                    and all(s is not None and e is not None and begin <= s < e <= end
                            for _, s, e in tasks.values())):
                c['multi_complete_ordered'] += 1
                c['multi_strict_overlap'] += max(starts) < min(e for _, _, e in tasks.values())
    if c['one_role'] + c['multi_tasks'] != c['tasks']:
        raise ValueError('Unbalanced role counts')
    return c, jobs


def candidates(c, tasks, target, time):
    # No end is consulted. For equal timestamps we do not presume event order.
    earlier = [(s, role) for role, (_, s, _) in tasks.items() if s is not None and s < time]
    same = [role for role, (_, s, _) in tasks.items() if s == time]
    actual = tasks[target][1]
    c['target_missing'] += actual is None
    c['target_after'] += actual is not None and actual > time
    c['target_earlier'] += int(any(role == target for _, role in earlier))
    c['target_tied'] += int(target in same)
    for rule, rows in [('strict', earlier), ('inclusive', earlier + [(time, r) for r in same])]:
        if not rows:
            c[rule + '_no_candidate'] += 1
            continue
        last = max(s for s, _ in rows)
        latest = [r for s, r in rows if s == last]
        if len(latest) != 1:
            c[rule + '_ambiguous_latest'] += 1
        else:
            c[rule + ('_right' if latest[0] == target else '_wrong')] += 1


def observe(folder, jobs, task_count):
    c = Counter()
    # Check uniqueness across the whole instance file, before filtering.
    workers = {}
    seen = bytearray(task_count)
    multi_seen = bytearray(task_count)
    selected = bytearray(task_count)
    observed = bytearray(task_count)
    subset = set()
    for job, role, _, worker, jid, _, start, end, machine in table(folder, 'instance'):
        c['rows'] += 1
        duplicate = bool(worker) and worker in workers
        if worker:
            workers[worker] = False if duplicate else None
        if job not in jobs:
            c['absent_job'] += 1
            continue
        seq, expected, begin, _, tasks = jobs[job]
        if jid != expected:
            c['job_key_disagrees'] += 1
            continue
        if role not in tasks:
            c['absent_role'] += 1
            continue
        seen[tasks[role][0]] = 1
        c['linked'] += 1
        c['missing_instance_start'] += not start
        c['missing_instance_end'] += not end
        if len(tasks) < 2:
            continue
        c['linked_multi'] += 1
        multi_seen[tasks[role][0]] = 1
        if not worker or not start or not machine or begin is None:
            c['missing_fields'] += 1
            continue
        t = sec(start)
        if t < begin:
            c['preceding_submit'] += 1
            continue
        c['selected'] += 1
        selected[tasks[role][0]] = 1
        subset.add(seq)
        if not duplicate:
            workers[worker] = job, role, t
    c['selected_jobs'] = len(subset)
    c['linked_tasks'] = sum(seen)
    c['linked_multi_tasks'] = sum(multi_seen)
    c['selected_tasks'] = sum(selected)
    del subset
    u = Counter()
    offline = Counter()
    parents = set()
    combos = {}
    for entry in workers.values():
        if entry is False:
            c['repeated_worker_keys_all'] += 1
        if not entry:
            continue
        job, role, t = entry
        seq, _, _, _, tasks = jobs[job]
        idx = tasks[role][0]
        observed[idx] = 1
        parents.add(seq)
        c['unique_workers'] += 1
        candidates(u, tasks, role, t)
        # Count indistinguishable labels conditional on the parent and launch second.
        key = seq, t
        if key not in combos:
            combos[key] = {idx: 1}
        else:
            hist = combos[key]
            hist[idx] = hist.get(idx, 0) + 1
        # Oracle with complete intervals, always kept separate.
        if all(s is not None and e is not None and s < e for _, s, e in tasks.values()):
            offline['eligible'] += 1
            active = [r for r, (_, s, e) in tasks.items() if s <= t < e]
            if role not in active:
                offline['true_role_outside'] += 1
            elif len(active) == 1:
                offline['one_including_true'] += 1
            else:
                offline['many_including_true'] += 1
    del workers
    c['unique_worker_tasks'] = sum(observed)
    c['unique_worker_jobs'] = len(parents)
    c['unique_worker_all_roles_jobs'] = sum(
        1 for seq, _, _, _, tasks in jobs.values()
        if seq in parents and all(observed[idx] for idx, _, _ in tasks.values()))
    c['excluded_duplicate_rows'] = c['selected'] - c['unique_workers']
    bound = Counter(groups=len(combos))
    mixed = set()
    for (seq, _), hist in combos.items():
        n = sum(hist.values())
        bound['size'] += n
        bound['correct_at_most'] += max(hist.values())
        if len(hist) > 1:
            mixed.add(seq)
            bound['mixed_groups'] += 1
            bound['mixed_rows'] += n
    bound['mixed_jobs'] = len(mixed)
    return c, u, offline, bound


def audit(folder):
    jobs, lookup = catalog(folder)
    c, u, offline, bound = observe(folder, lookup, jobs['tasks'])
    for rule in ['strict', 'inclusive']:
        if sum(u[rule + '_' + k] for k in ('no_candidate', 'ambiguous_latest', 'right', 'wrong')) != c['unique_workers']:
            raise ValueError(f'Unbalanced {rule} outcomes')
    if not (bound['size'] == c['unique_workers']
            and c['unique_worker_tasks'] <= c['selected_tasks'] <= c['linked_tasks'] <= jobs['tasks']
            and c['rows'] == c['linked'] + c['absent_job'] + c['job_key_disagrees'] + c['absent_role']
            and c['linked_multi'] == c['selected'] + c['missing_fields'] + c['preceding_submit']
            and offline['eligible'] == offline['true_role_outside'] + offline['one_including_true']
            + offline['many_including_true'] and c['unique_workers'] >= offline['eligible']
            and u['target_earlier'] + u['target_tied'] + u['target_after'] + u['target_missing'] == c['unique_workers']):
        raise ValueError('Unbalanced linkage counts')
    return dict(sha256={k: v[0] for k, v in FILES.items()}, catalog=jobs, instances=c,
                latest_launch=u, retrospective_intervals=offline, by_parent_and_second=bound)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--write', action='store_true', help='create the aggregate once')
    args = parser.parse_args()
    payload = (json.dumps(audit(args.folder), indent=2, sort_keys=True) + '\n').encode()
    if args.write:
        with OUT.open('xb') as f:
            f.write(payload)
    elif OUT.read_bytes().replace(b'\r\n', b'\n') != payload:
        raise ValueError('Stored audit differs')
    print(hashlib.sha256(payload).hexdigest())
