"""Verify only pinned November metadata and reviewed receipts; export aggregates only."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
VALIDATION = HERE.parent/'deployment'/'eve-ng-operator'/'validation'
R3 = VALIDATION/'post-port-recovery-and-R3-q0-observability-20261108.json'
H = VALIDATION/'H1-H2-native-two-second-source-observability-20261108.json'
FIELDS = ('source_asset','source_boot_id','source_producer_id','actual_server_session_id','target_scope','reference_clock_id')


def verify(condition, message):
    if not condition:
        raise ValueError(message)


def read(path, digest):
    data = path.read_bytes()
    verify(sha256(data).hexdigest()==digest,'manifest digest differs')
    return json.loads(data)


def under(base, path):
    path = Path(path).resolve()
    verify(path.is_relative_to(base),'private pointer outside supplied preservation root')
    return path


def follow(base, pointer):
    return read(under(base,pointer['path']),pointer['sha256_raw'])


def receipts(packet, field):
    result = {}
    for envelope in packet[field]:
        data=envelope['raw_json'].encode()
        pin=envelope['sha256_raw']
        verify(pin==sha256(data).hexdigest() and pin not in result,'duplicate or invalid receipt')
        result[pin]=json.loads(data)
    return result


def entity(record):
    verify(set(record)==set(FIELDS) and all(isinstance(record[k],str) and record[k] for k in FIELDS),
           'unreviewed or incomplete entity schema')
    return tuple(record[k] for k in FIELDS)


def r3(base,index,journal):
    rec=index['retrospective_reviewed_q0_annotations']
    def public_pointer(key):
        p=rec[key]
        return read(under(base,base/p['receipt_basename']),p['sha256_raw'])
    review=public_pointer('rows2_to5_independent_root_review')
    norm=public_pointer('rows2_to5_measured_normalization')
    rows={}
    all_requests=set()
    groups_all=set()
    sids=set()
    totals=Counter()
    session_names={}
    for row,checked in zip(norm['rows'],review['rows'],strict=True):
        verify(row['row']==checked['row'],'original case mismatch')
        facts=follow(base,checked['facts'])
        packet=follow(base,checked['pending_package'])
        annotation=follow(base,row['normalized'])
        verify(annotation['external_root_fact_review_sha256_raw']==rec['rows2_to5_independent_root_review']['sha256_raw']
               and annotation['original_component_id']==facts['original_component_id']
               and annotation['statistical_independence_attested'] is False,'reference authority mismatch')
        groups={entity(e['entity']):e for e in annotation['entities']}
        review_oracle=receipts(packet,'oracle_receipts')
        by_block=defaultdict(list)
        by_session_time=Counter()
        for oracle in review_oracle.values():
            by_block[oracle['source_receipt_sha256']].append(oracle)
            by_session_time[oracle['entity']['actual_server_session_id'],tuple(oracle['occurrence_bracket'])]+=1
        role=receipts(packet,'role_receipts')
        roster=receipts(packet,'benign_roster_receipts')
        verify(len(role)==len(facts['actual_controller_role_payloads'])
               and all(x in facts['actual_controller_role_payloads'] for x in role.values()),'external role mismatch')
        api=follow(base,facts['source_record_projections']['API'])['record']
        count=Counter()
        requests=set()
        endpoints=set()
        start=min(Decimal(str(e['occurred_interval_lower_epoch'])) for e in api['events'])
        for event in api['events']:
            f,claim=event['fact'],event['actual_claim']
            key=(f['asset_id'],api['source_epoch']['boot_id'],api['source_epoch']['producer_id'],
                 f['session_id'],f['target'],api['reference_clock_id'])
            verify(f['request_id']==claim['request_id'] and claim['server_session_id']==key[3]
                   and f['request_id'] and f['request_id'] not in requests,'request binding differs or repeats within row')
            requests.add(f['request_id'])
            candidates=by_block[event['raw_receipt_sha256']]
            if len(candidates)>1:
                count['requests_sharing_raw_receipt_with_other_oracles']+=1
            matches=[o for o in candidates if entity(o['entity'])==key and o['occurrence_bracket']==
                     [event['occurred_interval_lower_epoch'],event['occurred_interval_upper_epoch']]]
            verify(len(matches)==1,'unresolved observation/reference link')
            o=matches[0]
            sid_time=by_session_time[key[3],tuple(o['occurrence_bracket'])]
            same_block_sid=sum(entity(a['entity'])[3]==key[3] for a in candidates)
            verify(sid_time>0 and same_block_sid>0,'unanchored time match')
            count['requests_ambiguous_by_SID_and_occurrence_bracket_only']+=sid_time>1
            count['requests_ambiguous_by_block_and_SID_only']+=same_block_sid>1
            approved=role[o['role_review_sha256']]
            r=roster[o['complete_session_roster_receipt_sha256']]
            verify(o['criterion']=='independently_reviewed_complete_benign_session'
                   and o['reviewed_role']==approved['role']=='benign'
                   and o['actor_id']==r['actor_id']==approved['actor_id']
                   and o['component_id']==r['component_id']==approved['component_id']==row['component_id']
                   and r['actual_controller_receipt_sha256']==approved['actual_controller_receipt_sha256']
                   and r['actual_material_receipt_sha256']==approved['actual_material_receipt_sha256']
                   and f['event_id'] in r['source_event_ids'] and key in {entity(x) for x in r['entities']}
                   and [x['state'] for x in groups[key]['entries']]==['q0'],'incomplete independent benign roster')
            endpoints.add(key)
            count['linked_reviewed_benign_API_requests']+=1
            count['response_delivery_proved_by_API_fact']+=f['response_delivery_proved'] is True
            if key not in session_names:
                session_names[key]=len(session_names)+1
            journal.append({'cohort_row':row['row'],'session':session_names[key],'request':len(journal)+1,
                            'event_lower_ns':int((Decimal(str(o['occurrence_bracket'][0]))-start)*10**9),
                            'event_upper_ns':int((Decimal(str(o['occurrence_bracket'][1]))-start)*10**9),
                            'reviewed_state':'q0','label_basis':'controlled_benign_session_roster',
                            'boundary':'uncertainty_bracket_of_one_API_event_relative_to_case_origin',
                            'current_task_interval':None,'response_delivery_witnessed':f['response_delivery_proved'],
                            'reference_matches_block_plus_SID':same_block_sid,'reference_matches_SID_plus_time':sid_time,
                            'reference_matches_block_plus_entity_plus_time':len(matches)})
        count['row_scoped_API_entity_groups']=len(endpoints)
        count['all_reviewed_entity_groups']=len(groups)
        count['all_same_phase_continuity_receipts']=sum(len(e['continuity_receipt_sha256']) for e in groups.values())
        verify(all_requests.isdisjoint((row['component_id'],r) for r in requests),'component/request overlap')
        all_requests.update((row['component_id'],r) for r in requests)
        groups_all.update(endpoints)
        sids.update(k[3] for k in endpoints)
        rows[str(row['row'])]=dict(count)
        totals.update(count)
    return {'rows':rows,'totals':dict(totals),'distinct_API_entity_keys_across_rows':len(groups_all),
            'distinct_API_SID_values_across_rows':len(sids)}


def attained(base,originals,index):
    matches=list(base.glob('H3-H1-H2-root-reviewed-phase-annotations-*/result.json'))
    pin=index['root_normalized_H1_H2_annotations_sha256_raw']
    matches=[p for p in matches if sha256(p.read_bytes()).hexdigest()==pin]
    verify(len(matches)==1,'provide the original H1/H2 annotation index')
    case_index=read(matches[0],pin)
    fact_pin=index['root_independent_outcome_fact_review_sha256_raw']
    verify(case_index['root_review_sha256_raw']==fact_pin,'authority index differs')
    read(base/'root-independent-H3-H1-H2-pending-fact-review-20261108.json',fact_pin)
    result={}
    for case,manifest in zip(case_index['cases'],index['rows'],strict=True):
        anno=follow(base,case['normalized'])
        pending=follow(originals,case['pending'])
        oracle=receipts(pending,'oracle_receipts')
        verify(case['case']==manifest['case'] and case['normalized']['sha256_raw']==manifest['independent_phase_annotation_sha256_raw']
               and anno['policy_id']=='exact-scope-cumulative-attainment-until-reviewed-end-v4'
               and anno['observation_horizon_is_not_physical_session_end'],'scope/semantics differ')
        changes=Counter()
        states=Counter()
        with_entries=set()
        for e in anno['entities']:
            key=entity(e['entity'])
            entries=e['entries']
            phases=[]
            for entry in entries:
                witness=oracle[entry['oracle_receipt_sha256']]
                verify(entity(entry['entity'])==key==entity(witness['entity']) and
                       entry['actor_id']==witness['actor_id'] and entry['component_id']==witness['component_id']
                       and entry['entry_bracket']==witness['occurrence_bracket'],'historical entry not witnessed')
                phases.append(entry['state'])
            if phases:
                with_entries.add(key)
            states.update(phases)
            changes.update(a+'->'+b for a,b in zip(phases,phases[1:]) if a!=b)
        result[str(case['case'])]={'entity_keys_with_entries':len(with_entries),'phase_entries':dict(states),
                                  'changes_of_highest_attained_state_within_entity':dict(changes),
                                  'independently_labeled_current_task_transitions':0}
    return result


def audit(base,originals,journal):
    base=Path(base).resolve()
    return {'schema':'lab02.archival-scope-and-reference-links/1',
            'public_index_sha256':{p.name:sha256(p.read_bytes()).hexdigest() for p in (R3,H)},
            'R3_reviewed_benign_engineering_API':r3(base,json.loads(R3.read_bytes()),journal),
            'H1_H2_attained_entity_state':attained(base,Path(originals).resolve(),json.loads(H.read_bytes()))}


if __name__=='__main__':
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('--archive-root',required=True,type=Path)
    parser.add_argument('--originals-root',required=True,type=Path)
    parser.add_argument('--local-journal',type=Path)
    parser.add_argument('--record',action='store_true')
    args=parser.parse_args()
    journal=[]
    output=audit(args.archive_root,args.originals_root,journal)
    payload=''.join(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n' for row in journal).encode()
    output['local_deidentified_request_journal_sha256']=sha256(payload).hexdigest()
    if args.local_journal:
        target=args.local_journal.resolve()
        verify(not target.is_relative_to(HERE.parent.parent.parent),'keep row-level data outside the repository')
        if target.exists():
            verify(target.read_bytes()==payload,'existing local journal differs')
        else:
            with target.open('xb') as f:
                f.write(payload)
    dest=HERE/'result.json'
    if args.record:
        with dest.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(output,f,sort_keys=True,indent=2)
            f.write('\n')
    verify(output==json.loads(dest.read_bytes()),'aggregate result differs')
    print(json.dumps(output['R3_reviewed_benign_engineering_API']['totals'],sort_keys=True))
