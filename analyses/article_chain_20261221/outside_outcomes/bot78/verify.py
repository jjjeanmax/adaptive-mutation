"""Reproduce the two-journal linkage audit. Public inputs stay in RAM."""
from collections import Counter, defaultdict
from datetime import datetime
from itertools import combinations
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.request import urlopen
from xml.etree import ElementTree as ET


ROOT = 'https://raw.githubusercontent.com/pandyke/bot-log-mining/f03815b3c675f13369ca8c6b947a22de38287990/data/'
FILES = {'Company_Bot_Log_UiPath.txt': 'eed5be4d5844650de31d995582ddafc182c15db7dbfa380deac8138bd6377560',
         'Company_BusinessProcess_Log.xes': '7dc576097c2d00c7e71d417bee97c1cc826352f8e1319facd11ec71a8ac3e757'}


def get(name, directory=None):
    if directory is not None:
        raw = (directory/name).read_bytes()
    else:
        with urlopen(ROOT+name, timeout=30) as f:
            raw = f.read(6_000_000)
    if hashlib.sha256(raw).hexdigest() != FILES[name]:
        raise ValueError('input differs from the frozen source')
    return raw


def attributes(elem):
    return {a.get('key'):a.get('value') for a in elem if a.get('key')}


def ns(x):
    m=re.fullmatch(r'(.{19})(?:\.(\d{1,9}))?([+-]\d\d:?\d\d|Z)', x)
    if not m: raise ValueError('bad time')
    return int(datetime.fromisoformat(m[1]+m[3]).timestamp())*10**9+int((m[2] or '').ljust(9,'0'))


def relation(keys, source):
    sizes = Counter(len(source[k]) for k in keys)
    return {str(k):v for k,v in sorted(sizes.items())}


def before(t, u):
    return 'earlier' if t < u else 'same' if t == u else 'later'


def audit(bot, process):
    rows = [json.loads(line[line.index('{'):]) for line in bot.decode('utf-8-sig').splitlines() if line.strip()]
    traces = ET.fromstring(process).findall('{*}trace')
    by_case, by_job, jobs, cases = (defaultdict(set) for _ in range(4))
    records, events = defaultdict(list), defaultdict(list)
    for i,r in enumerate(rows):
        value = r.get('Ordnungsbegriff')
        if value is not None and str(value).strip():
            key = str(value)
            if r.get('jobId'):
                by_job[r['jobId']].add(key)
                jobs[key].add(r['jobId'])
            records[key].append((ns(r['timeStamp']),i))
    counts = Counter()
    for tr in traces:
        case = attributes(tr)['concept:name']
        for event in tr.findall('{*}event'):
            e = attributes(event)
            counts['events'] += 1
            if case != e.get('caseId'):
                counts['case_conflict'] += 1
            value = e.get('RPA_Exec_Nr')
            if value is None or not value.strip():
                counts['unset'] += 1
                continue
            events[value].append(e)
            cases[value].add(case)
            by_case[case].add(value)
            counts[e['bot'] + ('_matched' if value in records else '_unmatched')] += 1
    common = set(events) & set(records)
    result = dict(robot_events=len(rows), robot_with_key=sum(map(len,records.values())),
                  robot_matched=sum(len(records[k]) for k in common),
                  process_traces=len(traces), process_events=counts['events'],
                  case_conflicts=counts['case_conflict'], process_unset=counts['unset'],
                  bot_matched=counts['true_matched'], bot_unmatched=counts['true_unmatched'],
                  other_matched=counts['false_matched'], other_unmatched=counts['false_unmatched'],
                  common_keys=len(common), robot_only_keys=len(records.keys()-common),
                  process_only_values=len(events.keys()-common), jobs_per_key=relation(common,jobs),
                  cases_per_key=relation(common,cases), keys_per_job=relation(by_job,by_job),
                  jobs=len(by_job), distinct_case_ids=len(by_case))
    valid = {k for k in common if len(jobs[k])==len(cases[k])==len(events[k])==1
             and all(len(by_case[c] & common)==1 for c in cases[k])}
    result['one_job_and_one_trace_per_key'] = len(valid)
    result['one_to_one_in_reverse'] = sum(len(by_job[next(iter(jobs[k]))])==1 for k in valid)
    order_first, order_last, delta, lifecycle = Counter(), Counter(), Counter(), Counter()
    by_outcome, version_groups, job_groups = defaultdict(Counter), defaultdict(Counter), defaultdict(Counter)
    activity, spans, gaps = set(), {}, []
    for k in sorted(valid):
        e = events[k][0]
        history = sorted(records[k])
        a,b = history[0][0],history[-1][0]
        spans[k] = (a,b)
        ts = ns(e['time:timestamp'])
        order_first[before(ts,a)] += 1
        order_last[before(ts,b)] += 1
        delta[str(a-ts)] += 1
        lifecycle[e['lifecycle:transition']] += 1
        label = e['success']
        r = rows[history[0][1]]
        operational = (e['concept:name'], r['processName'], r['processVersion'])
        activity.add(operational[:2])
        version_groups[operational][label] += 1
        job_groups[r['jobId']][label] += 1
        err = [t for t,i in history if rows[i]['level']=='Error']
        if err:
            gaps.append(b-min(err))
        data = by_outcome[label]
        data['cases'] += 1
        data['rows'] += len(history)
        data['same_first_microsecond'] += (ts//1000 == a//1000)
        data['versions_within_key'] += len({rows[i]['processVersion'] for _,i in history})
        data['errors'] += len(err)
        data['cases_with_error'] += bool(err)
        data['first_error_before_final'] += bool(err and min(err)<b)
        data['first_error_at_open'] += bool(err and min(err)==a)
        data['first_error_by_process_stamp'] += bool(err and min(err)<=ts)
    def splits(groups):
        return sorted([c['true'],c['false']] for c in groups.values())
    overlaps = Counter()
    for k,j in combinations(sorted(valid),2):
        x,y = spans[k],spans[j]
        common_job = jobs[k] == jobs[j]
        shared = max(x[0],y[0]) <= min(x[1],y[1])
        overlaps['pairs'] += 1
        overlaps['intersecting'] += shared
        overlaps['same_job_pairs'] += common_job
        overlaps['same_job_intersecting'] += shared and common_job
    result.update(first_error_to_last_ns=sorted(gaps), observed_spans=overlaps,
                  process_vs_first=order_first, process_vs_last=order_last, first_delta_ns=delta,
                  lifecycle=lifecycle, activity_pairs=len(activity), by_outcome=by_outcome,
                  success_failure_by_version=splits(version_groups), success_failure_by_job=splits(job_groups))
    return result


if __name__ == '__main__':
    directory = Path(sys.argv[1]) if len(sys.argv)>1 else None
    result = audit(*(get(f,directory) for f in FILES))
    print(json.dumps(result, indent=2, sort_keys=True))
    expected = Path(__file__).with_name('aggregate.json')
    if expected.exists() and json.loads(expected.read_bytes()) != result:
        raise ValueError('linkage results changed')
