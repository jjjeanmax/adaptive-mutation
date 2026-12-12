"""Verify operator presentation on measured DMZ decisions and the archived W-Q2 TEST."""
import argparse
from collections import Counter
from hashlib import sha256
import io
import json
from pathlib import Path
import sys

from .check_stream import hashed
from .operator_view import VERSION, filter_lines, operator_view
from .stream import MODEL_SHA, POLICY_SHA, Service


HERE=Path(__file__).parent
QUAL_SHA='1281614e6fef934816a1aa53c151324add9a2dffc2a159d38bd0600c0d5d56a9'
TEST_SHA='c2101bd7dfec8be9434af62a9badea3a4b2be103693198c55ac1a53b37497666'


def verify(qualification,test_root):
    summary=hashed(HERE/'measured/stream-qualification-20261212.json',QUAL_SHA)
    observed=hashed(qualification/'observations.json',summary['receiver_log_sha256'])
    events=[observed['ready'],*(item['event'] for item in observed['events'])]
    raw=b''.join((json.dumps(item,allow_nan=False)+'\n').encode() for item in events)
    out=io.BytesIO()
    if filter_lines(io.BytesIO(raw),out)!=0:
        raise ValueError('recorded CLI stream yielded format errors')
    transformed=[json.loads(line) for line in out.getvalue().splitlines()]
    raw_decisions=[r for r in events if r['type']=='decision']
    states=[r for r in transformed if r['type']=='operator_state']
    if len(events)!=len(transformed) or len(states)!=len(raw_decisions) or len(states)!=summary['observed_ticks']:
        raise ValueError('qualification record count differs')
    reasons=Counter()
    def compare(result,original,qualified):
        gap=original['decision_basis']=='train_prevalence'
        if (result['point']!=original['point'] or result['tick_id']!=original['tick_id']
                or result['telemetry_unavailable'] is not gap or result['reason']!=original['reason']
                or (result['activity_evidence']=='unknown') is not gap):
            raise ValueError('operator presentation changes upstream meaning')
        if qualified:
            reasons[result['reason'] if gap else 'fresh_queue']+=1
    for r,s in zip(states,raw_decisions,strict=True):
        compare(r,s,True)
    if dict(reasons)!=summary['reasons']:
        raise ValueError('operator source flags differ from independently measured qualification')

    saved=hashed(test_root/'wq2-test-predictions.json',TEST_SHA)
    reg=hashed(test_root/'registration.json',saved['registration_sha256'])
    if saved['run_id']!=reg['run_id'] or saved['model_sha256']!=MODEL_SHA or saved['policy_sha256']!=POLICY_SHA:
        raise ValueError('wrong TEST archive')
    service=Service(HERE/'measured/wq2-model.json',HERE/'measured/wq2-policy.json')
    ids=set()
    missing=0
    def assess(decision):
        nonlocal missing
        tid=decision['tick_id']
        if tid in ids:
            raise ValueError('duplicated original tick')
        forecast=saved['predictions'][tid]
        for field in ('point','decision_basis','reason','age_ns','measured_probability','assumed_prevalence','history_peak'):
            if decision[field]!=forecast[field]:
                raise ValueError('archive decision mismatch on '+field)
        view=operator_view(decision)
        compare(view,decision,False)
        missing+=view['telemetry_unavailable']
        ids.add(tid)
    for group in (g for g in reg['groups'] if g['split']=='TEST'):
        i=group['group']
        name=f'g{i:03d}'
        src=hashed(test_root/name/'source.json',saved['source_sha256_by_group'][name])
        registered={s['sid']:s['tick_offsets_ns'] for s in group['sessions']}
        if {s['sid'] for s in src['sessions']}!=registered.keys():
            raise ValueError('unexpected source roster')
        for s in src['sessions']:
            b=(reg['run_id'],i,s['sid'],reg['boot'],reg['clock'],s['pid'],s['pid_start'],s['origin_ns'])
            ticks=s['ticks']
            if ticks!=[b[-1]+v for v in registered[b[2]]]:
                raise ValueError('unregistered grid')
            stream=service.enroll(b)
            for sample in s['samples']:
                t=sample['received_ns']
                if t>ticks[-1]:
                    break
                stream.receive(b,sample,t,assess)
            service.close(stream,ticks[-1],assess)
    if ids!=saved['predictions'].keys():
        raise ValueError('incomplete archived test')
    return {'version':VERSION,'check':'presentation_quality_and_binary_estimate_preservation',
            'checker_sha256':sha256(Path(__file__).read_bytes()).hexdigest(),
            'filter_sha256':sha256((HERE/'operator_view.py').read_bytes()).hexdigest(),
            'registration_preserved':True,'decisions_changed':0,'labels_opened':False,
            'qualification':{'summary_sha256':QUAL_SHA,'receiver_log_sha256':summary['receiver_log_sha256'],
                             'decisions':len(states),'binary_estimates_preserved':len(states)*2,
                             'telemetry_unavailable':len(states)-reasons['fresh_queue'],
                             'counts_by_source':dict(reasons)},
            'archived_TEST':{'forecast_sha256':TEST_SHA,'decisions':len(ids),'binary_estimates_preserved':len(ids)*2,
                            'telemetry_unavailable':missing,'fresh_queue':len(ids)-missing}}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('qualification',type=Path)
    parser.add_argument('test_root',type=Path)
    parser.add_argument('--output',type=Path,help='write new JSON exclusively; default is stdout')
    a=parser.parse_args()
    result=(json.dumps(verify(a.qualification,a.test_root),sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    if a.output is None:
        sys.stdout.buffer.write(result)
    else:
        with a.output.open('xb') as f:
            f.write(result)
