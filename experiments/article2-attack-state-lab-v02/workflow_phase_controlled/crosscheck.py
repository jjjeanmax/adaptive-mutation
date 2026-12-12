"""Post-collection check of live receipts, separate caller readbacks and paired session outcomes."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import gzip
import json
from pathlib import Path

from workflow_phase_review.delivery_endpoint import tick_outcome


HERE = Path(__file__).resolve().parent
ROOT = HERE/'measured-v2'
ARMS = ('registered','withhold','foreign_token','incorrect_record')
BY_ROUTE = {'index':'q1','indicator':'q2','shelf':'q3','mailbox':'q4','sample':'q5'}
BY_CONTENT = {('blue','green','red'):'q1', ('allowed',)*3:'q2', ('east','north','west'):'q3',
              ('accepted',)*3:'q4', ('base','next','last'):'q5'}


def require(test, reason):
    if not test:
        raise ValueError(reason)


def checked_file(name, summary):
    raw = (ROOT/name).read_bytes()
    require(sha256(raw).hexdigest() == summary['files_sha256'][name], 'archived source differs from result')
    return raw


def session(index, summary, registration_digest):
    first = json.loads(checked_file(f'start-{index:02}.json',summary))
    pred = gzip.decompress(checked_file(f'pred-{index:02}.json.gz',summary))
    reference = json.loads(checked_file(f'ref-{index:02}.json',summary))
    capture = json.loads(pred)
    m = capture['metadata']
    require(capture['registration_sha256'] == registration_digest
            and capture['publication_commit'] == summary['registered_commit']
            and first['index'] == capture['index'] == index
            and reference['prediction_sha256'] == sha256(pred).hexdigest()
            and first['start_utc_ns'] < reference['prediction_fixed_utc_ns'] <= reference['reference_opened_utc_ns'],
            'prediction or reference commitment failed')
    require(set(x['role'] for x in capture['clocks']) == {'caller','service','observer','receiver'}
            and all(m['boot'] == 'QPC/'+x['boot_domain_sha256'] for x in capture['clocks']), 'different clocks')
    caller, service = reference['caller'], reference['execution']
    cards = [event for _,(kind,event) in capture['events'] if kind == 'card']
    require(len(cards)==1,'dispatcher ambiguity')
    card = cards[0]
    require(caller['task'] == service['task'] == card['task'] == m['task']
            and m['scope'] == 'local-booking/'+m['task'] and m['task'] != m['other']
            and caller['ticket'] == card['ticket'] and card['slots']==1, 'source binding differs')
    require(caller['before'] <= service['start'] == card['start'] < service['end'] <= caller['returned']
            and caller['before'] <= caller['after_send'] < caller['returned'], 'call clock mismatch')
    signature = tuple(caller['contents'])
    label = BY_CONTENT.get(signature)
    route = BY_ROUTE.get(card['destination'])
    require(label is not None and label == route,'returned contents and dispatcher route disagree')
    if caller['ticket'] == 'routine':
        require(label in ('q3','q5'),'unexpected routine request')
        label = 'q0'
    else:
        require(caller['ticket']=='exercise','unknown local ticket')
    return capture, reference, label, first['start_utc_ns']


def check():
    summary = json.loads((HERE/'result.json').read_bytes())
    reg = sha256((HERE/'registration.json').read_bytes()).hexdigest()
    protocol = json.loads((HERE/'protocol.json').read_bytes())
    period = protocol['period_ms']*1_000_000
    require(summary['sessions_scheduled']==protocol['sessions']==72 and not summary['sessions_without_complete_source_pair']
            and not summary['failed_files'], 'this complete-cohort check requires all 72 source pairs')
    expected = {f'{base}-{i:02}.{ext}' for i in range(72)
                for base,ext in [('start','json'),('pred','json.gz'),('ref','json')]}
    require({p.name for p in ROOT.iterdir()} == set(summary['files_sha256']) == expected,'unexpected archive inventory')
    identities, bins = set(), Counter()
    score = defaultdict(Counter)
    session_pairs = {arm:Counter(dict.fromkeys(('both','only_full','only_context','neither'),0)) for arm in ARMS}
    risk_sessions = {arm:Counter(context=0,combined=0) for arm in ARMS}
    wrong_sets = {arm:Counter(context=0,combined=0) for arm in ARMS}
    cases = defaultdict(Counter)
    registration_starts = []
    previous_open = -1
    for i in range(72):
        g,r,label,first = session(i,summary,reg)
        require(first > previous_open,'independent session times overlap')
        previous_open = r['reference_opened_utc_ns']
        registration_starts.append(first)
        m = g['metadata']
        own = {m['sid'],m['epoch'],m['task'],m['other']}
        require(len(own)==4 and identities.isdisjoint(own),'nonunique session or work token')
        identities.update(own)
        c = r['caller']
        bins[label] += 1
        ticks = {m['origin']+n*period for n in range(1,protocol['ticks_per_session']+1)}
        first_good = {arm:set() for arm in ARMS}
        excluded = {arm:set() for arm in ARMS}
        receipts = set()
        for arrival,arm,issued,row in g['deliveries']:
            tick = row['tick_ns']
            require(tick in ticks and arm in ARMS and (arm,tick) not in receipts and tick<=issued<=arrival
                    and row['binding'] == ['local-enrolled',m['sid'],m['epoch'],m['scope'],'CLOCK_MONOTONIC/'+m['boot']],
                    'unexpected timed receipt')
            receipts.add((arm,tick))
            if not c['after_send'] <= tick < c['returned']:
                score[arm]['outside_call'] += 1
                continue
            score[arm]['active_ticks'] += 1
            for mode,key in [('combined','phases'),('context','context_only_phases')]:
                yes = tick_outcome(row,mode,issued,arrival,label,tick+period,c['returned'])
                require(yes in (0,1),'missing endpoint')
                if yes:
                    first_good[arm].add(mode)
                score[arm][mode] += yes
                cases[arm,label][mode] += yes
                if label not in row[key]:
                    excluded[arm].add(mode)
                    wrong_sets[arm][mode] += 1
        require(len(receipts)==len(ticks)*len(ARMS),'incomplete grid invalidates exact endpoint counts')
        for arm in ARMS:
            pair = frozenset(first_good[arm])
            names={frozenset():'neither',frozenset(('combined',)):'only_full',frozenset(('context',)):'only_context',
                   frozenset(('combined','context')):'both'}
            session_pairs[arm][names[pair]] += 1
            for mode in excluded[arm]:
                risk_sessions[arm][mode] += 1
    require(bins == summary['phases_by_session'] and sorted(bins.values())==[12]*6,'invalid label composition')
    for arm in ARMS:
        for mode,stored in [('context','context'),('combined','full')]:
            total = summary['results'][arm]['all'][stored]
            require(score[arm]['active_ticks'] == total['known_ticks'] and score[arm][mode] == total['timely_correct_singleton']
                    and wrong_sets[arm][mode] == total['excluded']
                    and total['sessions_any_exclusion_bounds'] == [risk_sessions[arm][mode]]*2,'summary outcomes differ')
            require(sum(session_pairs[arm][name] for name in ('both','only_'+stored))==total['first_timely_before_return_sessions'],
                    'session-wise agreement differs')
            for label in bins:
                require(cases[arm,label][mode]==summary['results'][arm]['phase'][label][stored]['timely_correct_singleton'],
                        'phase-stratified endpoint differs')
    return {'version':'lab02.controlled-phase-analogues/posthoc-source-audit-1', 'registration_sha256':reg,
            'registered_commit':summary['registered_commit'], 'earliest_session_utc_ns':min(registration_starts),
            'checked_prediction_reference_commitments':sum(bins.values()),'unique_task_sid_epoch_and_control_tokens':len(identities),
            'known_analogue_sessions':dict(sorted(bins.items())), 'confirmed_incidents':0,
            'independent_field_phase_labels':0,'matching_reference_and_original_dispatch_categories':sum(bins.values()),
            'all_tick_counts':dict(score), 'session_timely_pairs':session_pairs, 'sessions_with_any_exclusion':risk_sessions,
            'ticks_with_exclusion':wrong_sets}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write-summary',action='store_true',help='write the derived audit summary from the frozen source files')
    args = parser.parse_args()
    result = check()
    target = HERE/'crosscheck.json'
    if args.write_summary:
        with target.open('w',encoding='utf-8',newline='\n') as stream:
            json.dump(result,stream,sort_keys=True,indent=2,allow_nan=False)
            stream.write('\n')
    require(result == json.loads(target.read_bytes()),'saved independent checks differ')
    print(json.dumps(result['session_timely_pairs'],sort_keys=True))
