"""Passive audit of sealed queue estimates and independent external adjudications."""
import argparse
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from workflow_queue_v2.operator_view import MAX_AGE_NS, check, distinct_fields, invalid_number, operator_view, verify_binding
from workflow_queue_v2.stream import MODEL_SHA, PERIOD_NS, POLICY_SHA, VERSION
from workflow_queue_context import fitted


STRATA = ('all', 'incident', 'benign', 'unknown')
ROLES = ('registration', 'predictions', 'work', 'context')
PROFILE = 'W-Q2-passive-context/1'
STREAM_SHA = 'b677723e9a07a4334d5f8399fc56742dbf43f3a3f6f78d8873c2c21e2d58d87b'


def parse(raw):
    return json.loads(raw, object_pairs_hook=distinct_fields, parse_constant=invalid_number)


def pinned(path, pin):
    raw = path.read_bytes()
    check(sha256(raw).hexdigest() == pin, 'digest mismatch for ' + path.name)
    return raw


def anchored(root, name):
    check(isinstance(name, str) and name and not Path(name).is_absolute(), 'relative archive path required')
    path = (root / name).resolve(strict=True)
    check(root in path.parents and path.is_file(), 'file outside archive')
    return path


def fields(row, names):
    check(type(row) is dict and row.keys() == set(names.split()), 'unexpected archive fields')


def identity(row, verify=verify_binding):
    verify(row['binding'])
    values = tuple(row[k] for k in ('entity_id', 'scope_id', 'session_epoch_id'))
    check(all(type(v) is str and v.strip() for v in values), 'unresolved enrolled identity')
    if verify is fitted.verify_binding:
        check(values[-1]==row['binding'][1],'independent enrollment disagrees with fitted stream epoch')
    return (tuple(row['binding']), *values)


def index_evidence(archive, manifest, data_paths):
    evidence = {}
    seen = {tag: set() for tag in ('work', 'context')}
    for ref, row in manifest['evidence'].items():
        fields(row, 'kind file sha256')
        check(type(ref) is str and ref and row['kind'] in
              ('independent_work_review', 'incident_review', 'benign_review'), 'unsupported evidence')
        path = anchored(archive, row['file'])
        check(path not in data_paths and row['sha256'] not in manifest['files_sha256'].values(),
              'decision or derived ledger used as independent evidence')
        pinned(path, row['sha256'])
        seen['work' if row['kind'] == 'independent_work_review' else 'context'].add(row['sha256'])
        evidence[ref] = row['kind']
    check(seen['work'].isdisjoint(seen['context']), 'work and context evidence must have distinct origins')
    return evidence


def collect_intervals(rows, roster, evidence, work, verify=verify_binding):
    intervals = {}
    for row in rows:
        fields(row, 'binding entity_id scope_id session_epoch_id start_ns end_ns value evidence_id'
               + (' code' if work else ''))
        key = identity(row,verify)
        check(key in roster, 'adjudication does not match enrolled identity')
        a, b = row['start_ns'], row['end_ns']
        check(type(a) is int and type(b) is int and key[0][-1] <= a < b <= roster[key]['end_ns'],
              'adjudication interval outside session horizon')
        value = row['value']
        if work:
            check(type(row['code']) is str and row['code'] in ('A','B') and
                  (value is None or type(value) is int and value in (0,1)), 'unsupported work label')
            expected = 'independent_work_review' if value is not None else None
        else:
            check(type(value) is str and value in STRATA[1:], 'unsupported incident context')
            expected = value + '_review' if value != 'unknown' else None
        ref = row['evidence_id']
        check((ref is None if expected is None else isinstance(ref, str) and evidence.get(ref) == expected),
              'missing independent label evidence or incorrect evidence kind')
        index = (key,row['code']) if work else key
        intervals.setdefault(index, []).append((a,b,value))
    for seq in intervals.values():
        seq.sort(key=lambda item:item[:2])
        check(all(x[1] <= y[0] for x,y in zip(seq,seq[1:])), 'duplicate or overlapping adjudications')
    return intervals


class Labels:
    def __init__(self, rows, unknown):
        self.rows = rows
        self.starts = [a for a,_,_ in rows]
        self.unknown = unknown

    def at(self, tick):
        index = bisect_right(self.starts,tick)-1
        if index >= 0 and tick < self.rows[index][1]:
            return self.rows[index][2]
        return self.unknown

    def values(self, start, end):
        result = {v for _,_,v in self.rows}
        covered = sum(b-a for a,b,_ in self.rows)
        if covered != end-start:
            result.add(self.unknown)
        return result


def score(archive, manifest_sha):
    archive = Path(archive).resolve(strict=True)
    m = parse(pinned(archive/'manifest.json',manifest_sha))
    fields(m, 'profile files_sha256 evidence')
    expected = {role + ('.jsonl' if role == 'predictions' else '.json') for role in ROLES}
    is_fitted = m['profile'] == fitted.PROFILE
    verify = fitted.verify_binding if is_fitted else verify_binding
    if is_fitted:
        expected.add(fitted.ARCHIVE_WITNESS)
    check((m['profile']==PROFILE or is_fitted) and set(m['files_sha256'])==expected,'unsupported archive manifest')
    paths = {name:anchored(archive,name) for name in expected}
    raw = {name:pinned(path,m['files_sha256'][name]) for name,path in paths.items()}
    evidence = index_evidence(archive,m,set(paths.values()))

    roster = {}
    by_binding = {}
    enrolled_sessions = set()
    for row in parse(raw['registration.json']):
        fields(row, 'binding entity_id scope_id session_epoch_id end_ns complete_session')
        key = identity(row,verify)
        session = tuple(key[0][:3]) if is_fitted else (key[0][0], key[0][2], *key[1:])
        check(key[0] not in by_binding and session not in enrolled_sessions and type(row['complete_session']) is bool
              and type(row['end_ns']) is int and row['end_ns'] > key[0][-1], 'ambiguous binding or horizon')
        enrolled_sessions.add(session)
        roster[key] = row
        by_binding[key[0]] = key
    check(roster, 'empty session inventory')
    work = collect_intervals(parse(raw['work.json']),roster,evidence,True,verify)
    context = collect_intervals(parse(raw['context.json']),roster,evidence,False,verify)
    if is_fitted:
        decisions = fitted.read_decisions(raw,by_binding,roster,parse,fields,pinned)
    else:
        decisions = read_q2_decisions(raw,by_binding,roster)
    return summarize(roster,work,context,decisions,m['profile'],manifest_sha)


def read_q2_decisions(raw,by_binding,roster):
    measured = Path(__file__).resolve().parents[1]/'workflow_queue_v2'/'measured'
    prevalence = parse(pinned(measured/'wq2-model.json',MODEL_SHA))['train_prevalence']
    thresholds = parse(pinned(measured/'wq2-policy.json',POLICY_SHA))['thresholds']
    decisions = {}
    ready = set()
    closed = set()
    for line in raw['predictions.jsonl'].splitlines():
        row = parse(line)
        check(isinstance(row,dict), 'invalid stream event')
        kind = row.get('type')
        if kind == 'receipt_status':
            check(type(row.get('status')) is str,'invalid receipt status')
            continue
        verify_binding(row.get('binding'))
        binding = tuple(row['binding'])
        check(binding in by_binding and binding not in closed, 'foreign or closed prediction binding')
        if kind == 'ready':
            check(binding not in ready and row.get('stream_version') == VERSION
                  and (row.get('model_sha256'),row.get('policy_sha256')) == (MODEL_SHA,POLICY_SHA)
                  and row.get('stream_sha256') == STREAM_SHA and row.get('max_age_ns') == MAX_AGE_NS
                  and row.get('period_ns') == PERIOD_NS,'unexpected or duplicate W-Q2 ready event')
            ready.add(binding)
        elif kind == 'stopped':
            check(binding in ready, 'unexpected stop')
            closed.add(binding)
        else:
            view = operator_view(row)
            probabilities = row['measured_probability']
            if view['telemetry_unavailable']:
                check(row['assumed_prevalence'] == prevalence, 'unexpected prior on missing telemetry')
                probabilities = prevalence
            check(all(row['point'][c] == int(probabilities[c] >= thresholds[c]) for c in ('A','B')),
                  'binary result differs from the frozen threshold')
            key = by_binding[binding]
            t = row['tick_ns']
            check(binding in ready and t < roster[key]['end_ns'] and (t-binding[-1]) % PERIOD_NS == 0
                  and (key,t) not in decisions, 'duplicate, unregistered or unsealed prediction')
            decisions[key,t] = view
    return decisions


def summarize(roster,work,context,decisions,profile,manifest_sha):
    outcomes = {s:{code:Counter() for code in ('A','B')} for s in STRATA}
    telemetry = {s:Counter() for s in STRATA}
    sessions = {s:{code:Counter() for code in ('A','B')} for s in (*STRATA, 'mixed')}
    for key, row in roster.items():
        start, end = key[0][-1], row['end_ns']
        context_labels = Labels(context.get(key,[]),'unknown')
        contexts = context_labels.values(start,end)
        whole_context = next(iter(contexts)) if len(contexts)==1 else ('unknown' if 'unknown' in contexts else 'mixed')
        labels = {c:Labels(work.get((key,c),[]),None) for c in ('A','B')}
        positives = Counter()
        missing = 0
        for t in range(start+PERIOD_NS,end,PERIOD_NS):
            decision = decisions.get((key,t))
            gap = 'missing_prediction' if decision is None else (decision['reason'] or 'fresh_queue')
            missing += decision is None
            for stratum in ('all',context_labels.at(t)):
                telemetry[stratum][gap] += 1
                for code in labels:
                    truth = labels[code].at(t)
                    answer = decision['point'][code] if decision else None
                    outcomes[stratum][code][truth,answer] += 1
            if decision:
                positives.update(decision['point'])
        for code in labels:
            values = labels[code].values(start,end)
            state = ('whole_negative' if values=={0} and row['complete_session'] else
                     'confirmed_activity' if 1 in values else 'unknown_whole_work')
            for stratum in ('all',whole_context):
                counts = sessions[stratum][code]
                counts[state] += 1
                if state=='whole_negative':
                    counts['with_any_positive_prediction'] += bool(positives[code])
                    counts['with_missing_predictions'] += bool(missing)
                    counts['without_registered_ticks'] += int(end-start <= PERIOD_NS)

    def summary(count):
        denom = sum(count.values())
        positive = sum(count[1,v] for v in (0,1,None))
        return {'ticks':denom,'TP':count[1,1],'FN':count[1,0],'TN':count[0,0],'FP':count[0,1],
                'positive_without_prediction':count[1,None],'negative_without_prediction':count[0,None],
                'unknown_work_by_answer':{k:count[None,v] for k,v in (('0',0),('1',1),('missing',None))},
                'recall_all_known_positive_ticks':count[1,1]/positive if positive else None,
                'precision_known_issued':count[1,1]/(count[1,1]+count[0,1]) if count[1,1]+count[0,1] else None}
    session_fields = ('whole_negative','confirmed_activity','unknown_whole_work','with_any_positive_prediction',
                      'with_missing_predictions','without_registered_ticks')
    provenance = ({'model_sha256':fitted.MODEL_SHA,'test_registration_sha256':fitted.TEST_SEAL_SHA}
                  if profile==fitted.PROFILE else {'model_sha256':MODEL_SHA,'policy_sha256':POLICY_SHA})
    return {'profile':profile,'manifest_sha256':manifest_sha,**provenance,
            'registered_sessions':len(roster),'registered_ticks':sum(telemetry['all'].values()),
            'issued_ticks':len(decisions),'whole_sessions_by_context': {
                s:{c:{k:n[k] for k in session_fields} for c,n in data.items()} for s,data in sessions.items()},
            'ticks_by_context':{s:{'telemetry':dict(telemetry[s]),'work':{c:summary(mat)
                                     for c,mat in data.items()}} for s,data in outcomes.items()}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive',type=Path)
    parser.add_argument('--manifest-sha256',required=True)
    args = parser.parse_args()
    print(json.dumps(score(args.archive,args.manifest_sha256),sort_keys=True,indent=2,allow_nan=False))
