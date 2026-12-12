"""Export an offline, pseudonymous stage journal; never start a workload."""
from argparse import ArgumentParser
from collections import Counter
import gzip
from hashlib import sha256
import json
import math
from pathlib import Path

from .score import must, receipts, stage_rows
from .study import ARMS, HERE, MS, PLAN, canonical, registered, schedule


VERSION = 'lab02.linked-stage-journal/1'


def digest(b):
    return sha256(b).hexdigest()


def number_children(sid,parent,epoch,children,already_seen):
    ids=[sid,parent,epoch,*children]
    must(len(children)==PLAN['stages'] and all(isinstance(v,str) and v for v in ids)
         and len(set(ids))==len(ids) and already_seen.isdisjoint(ids),'cross-stage or cross-session identity reuse')
    already_seen.update(ids)
    return {child:index+1 for index,child in enumerate(children)}


def clocks(g):
    clocks=g['clock_attestations']
    must(len(clocks)==4 and {a['role'] for a in clocks}=={'coordinator','worker','observer','receiver'},
         'expected four distinct clock roles')
    domains={(a['implementation'],a['boot_domain_sha256'],a['nominal_resolution_s']) for a in clocks}
    must(len(domains)==1,'mixed clock domains')
    impl,boot,resolution=domains.pop()
    must('QueryPerformanceCounter' in impl and len(boot)==64 and math.isfinite(resolution)
         and 0<resolution<=1e-6 and g['clock_domain']=='QPC/'+boot
         and all(0<a['sample_ns']<=g['origin_ns'] for a in clocks),'unsupported source clock')


def classify_source(events, binding, stages, children):
    enroll={}
    finish={}
    snaps=Counter()
    for event in events:
        token=event['child']
        must(token in children and (event['sid'],event['parent_task'])==tuple(binding[:2]),
             'source event outside enrollment')
        stage=stages[children[token]-1]
        kind=event['kind']
        if kind=='enroll':
            must(token not in enroll,'duplicate enrollment')
            enroll[token]=event
            continue
        must(token in enroll and token not in finish,'source event outside child lifetime')
        if kind=='finish':
            must(stage['worker']['end_ns']==event['source_ns'],'wrong completion source time')
            finish[token]=event
        elif kind=='snapshot':
            code={'shelf':'A','sample':'B'}[stage['resource']]
            worker=stage['worker']
            must(worker['begin_ns']<=event['source_ns']<=worker['end_ns'] and len(event['items'])==1,
                 'foreign or out-of-interval snapshot')
            visibility=event['items'][0]
            revision=event['revision']
            must(visibility==[code,token,4-revision,[binding[0],binding[2],code,token,3,worker['begin_ns'],1]]
                 and revision in (1,2,3),'mismatched child or epoch in admission receipt')
            snaps[token]+=1
        else:
            raise ValueError('unknown source event')
    must(set(enroll)==set(children),'missing source enrollment')
    return enroll,finish,snaps


def export_case(g,ref,case,session,seen,pins):
    origin=g['origin_ns']
    must(g['scope']=='bookings/'+g['parent_task'],'scope differs from parent')
    clocks(g)
    stages=stage_rows(g,ref,case)
    children=number_children(g['sid'],g['parent_task'],g['epoch'],[s['child'] for s in stages],seen)
    all_receipts=[(name,entry['child']) for name,rows in ref['private_receipts'].items() for entry in rows]
    must(Counter(child for _,child in all_receipts)==Counter(children.keys()),'invalid private receipt inventory')
    grid,predictions=receipts(g)
    enroll,finish,snaps=classify_source(g['events'],(g['sid'],g['parent_task'],g['epoch']),stages,children)
    records=[]
    prev=None
    for s in stages:
        child=s['child']
        stamp=s['switched_ns']
        worker=s['worker']
        own_live=worker['begin_ns']-origin
        current=children[child]
        checkpoint=next((t for t in grid if (s['sent_ns']+s['returned_ns']+1)//2<=t<s['returned_ns']),None)
        views={}
        for arm in ARMS:
            pred=predictions.get((arm,checkpoint))
            if pred is None:
                views[arm]=None
                continue
            which=None if pred['child'] is None else children[pred['child']]
            views[arm]={'child_slot':which,'scheduled_ns':pred['tick_ns']-origin,
                        'issued_ns':pred['issued_ns']-origin,'receiver_ns':pred['received_ns']-origin,
                        'phases':pred['phases'],'reason':pred['reasons']}
        transition=None
        if prev is not None:
            must(prev['stop']==stamp and prev['worker']['end_ns']<=worker['begin_ns'],'stage/worker overlap')
            transition={'from':prev['phase'],'to':s['phase'],'changed_phase':prev['phase']!=s['phase'],
                        'coordinator_switch_ns':stamp-origin,
                        'between_worker_calls_ns':[prev['worker']['end_ns']-origin,own_live]}
        records.append({'version':VERSION,'session':session,'parent_task':'t'+str(session),'child_slot':current,
                        'public_facility':case[1],'parent_reference_purpose':ref['private_job'],
                        'stage_reference_purpose':s['private_purpose'],'reference_phase':s['phase'],
                        'reference_operation':{'shelf':'A','sample':'B'}[s['resource']],
                        'private_disposition':s['private_destination'],
                        'coordinator_stage_ns':[stamp-origin,s['stop']-origin],
                        'request_reply_ns':[s['sent_ns']-origin,s['returned_ns']-origin],
                        'worker_operation_ns':[own_live,worker['end_ns']-origin],
                        'enrollment_observed_ns':enroll[child]['available_ns']-origin,
                        'completion_observed_ns':finish[child]['available_ns']-origin if child in finish else None,
                        'worker_snapshots':snaps[child],'incoming_transition':transition,
                        'midpoint_tick_ns':checkpoint-origin if checkpoint is not None else None,
                        'midpoint_predictions':views,
                        'archives_sha256':pins})
        prev=s
    return records


def export(root):
    root=Path(root)
    computed=registered()
    summary=json.loads((root/'result.json').read_bytes())
    must(summary['registration_sha256']==computed,'result registration mismatch')
    result=[]
    seen=set()
    commits=set()
    previous=0
    for idx,case in enumerate(schedule()):
        src=root/'measured'
        start_name=f'start-{idx:02}.json'
        p_name=f'pred-{idx:02}.json.gz'
        r_name=f'ref-{idx:02}.json'
        start_bytes=(src/start_name).read_bytes()
        p=(src/p_name).read_bytes()
        r=(src/r_name).read_bytes()
        pins={'start':digest(start_bytes),'observation_gzip':digest(p),'reference':digest(r),'registration':computed}
        must(pins['observation_gzip']==summary['sha256'][p_name] and pins['reference']==summary['sha256'][r_name],
             'source bytes differ from published result')
        pred=gzip.decompress(p)
        g,ref,started=map(json.loads,(pred,r,start_bytes))
        commits.add(g['commit'])
        must(ref['pred_sha256']==digest(pred) and g['registration_sha256']==computed
             and len(g['commit'])==40 and all(c in '0123456789abcdef' for c in g['commit'])
             and started['index']==idx and previous<started['utc_ns']<=ref['fixed_utc_ns']<=ref['opened_utc_ns'],
             'inconsistent session fixation or reference')
        previous=ref['opened_utc_ns']
        result.extend(export_case(g,ref,case,idx+1,seen,pins))
    must(len(commits)==1,'mixed collection registrations')
    return b''.join(canonical(row)+b'\n' for row in result)


if __name__=='__main__':
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('--save',action='store_true')
    args=parser.parse_args()
    payload=export(HERE)
    out=HERE/'linked-journal-v1.jsonl'
    if args.save:
        with out.open('xb') as f:
            f.write(payload)
    must(out.read_bytes()==payload,'journal bytes differ')
    print(f'{len(payload.splitlines())} rows; SHA-256 {digest(payload)}')
