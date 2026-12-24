"""Synthetic /8 delivery diagnostics. No attack outcome or live latency is measured."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from . import task_lineage as link, test_task_lineage as fixture
from .receipt_work import _origin, _at_receipt, _lost_endpoint, receipt_work_report
from .task_receiver import decision_digest
from .task_replay import TaskPhaseObserver, read_observation
from .task_stream import WORK_VERSION


KEY, SOURCES = fixture.KEY, fixture.SOURCES


def cuts(phase, *, extend=False):
    initial = fixture.sample(phase)
    latest = deepcopy([e for e in initial if e['body']['asof_ns'] == 7])
    for event in latest:
        event['body']['asof_ns'] = 11
        event['evidence_id'] += '-fresh'
    if extend:
        for src in ('audit','returned','sink'):
            fixture.find(initial,src)['items'].pop()
        fixture.find(initial,'queue')['items'][0]['remaining_units'] = 2
        # A new item must become observable after the earlier complete cut.
        fixture.find(latest,'returned')['items'][1]['returned_ns'] = 8
        fixture.find(latest,'sink')['items'][1]['used_ns'] = 9
        fixture.find(latest,'audit')['items'][1]['observed_ns'] = 9
    return initial,latest


def stream(initial, latest):
    observer = TaskPhaseObserver(KEY,SOURCES,measured_work=True)
    facts = {}
    def observe(batch,when):
        fixture.feed(observer,batch,when)
        for e in batch:
            ref = e['evidence_id']
            facts[ref] = read_observation(KEY,SOURCES,True,ref,e['source_id'],e['body'],
                                          when,measured_work=True)
    observe(initial,9)
    row = dict(observer.decide(10),type='decision',observer_profile=WORK_VERSION,issued_ns=10)
    observe(latest,12)
    return row, facts, observer, observer.decide(13)


def audit_report(initial, latest, extra=(), *, check_service_conflicts=False):
    row = dict(fixture.decide(initial),issued_ns=10)
    payload = dict(context=row['context_only_phases'],combined=row['phases'])
    receipt = dict(fixture.IDENTITY,receiver_clock_domain=KEY[4],tick_ns=10,received_ns=13,
                   observed_phase_sets=payload,decision_sha256=decision_digest(row))
    receiver = dict(profile='Lab02-phase-receiver/2',source_id='receiver',receipts=[receipt])
    policy = dict(receiver_source_id='receiver',layout='paired_envelope',deadline_ns=4)
    truth = dict(online_source_ids=list(SOURCES),evidence={})
    roster = {KEY:(0,10,2,30)}
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        observations = {}
        for batch,stamp in [(initial,9),(latest,12),*extra]:
            for event in batch:
                body = event['body']
                key = (*body['binding'],body['task_id'])
                roster[key] = (0,10,2,30)
                name = str(len(observations))+'.json'
                raw = json.dumps(body).encode()
                (folder/name).write_bytes(raw)
                observations[event['evidence_id']] = dict(
                    binding=body['binding'],task_id=body['task_id'],available_ns=stamp,
                    source_id=body['source_id'],observation_file=name,observation_sha256=sha256(raw).hexdigest())
        report = receipt_work_report(folder,roster,SOURCES,observations,[row],
                                     receiver,policy,truth,'live',check_service_conflicts=check_service_conflicts)
        return report['per_phase'][row['phases'][0]]


class LineageReceiptTests(TestCase):
    def test_map_continuity_at_receipt(self):
        for phase in fixture.PHASES:
            initial, latest = cuts(phase)
            call = fixture.find(initial,'client')['items'][0]
            for field in ('src','dst','unrelated'):
                gap = deepcopy(next(e for e in latest if e['source_id']=='map'))
                gap['evidence_id'] += '-gap'
                body = gap['body']
                body['asof_ns'] = 10
                used = {call['src'],call['dst']}
                remove = call.get(field)
                body['items'] = [r for r in body['items'] if
                                 (r['endpoint'] in used if remove is None else r['endpoint']!=remove)]
                for arrival, cut, full in ((11,10,True), (12,10,True), (13,10,True),
                                           (11,10,False), (11,6,True)):
                    with self.subTest(phase=phase,field=field,stamp=arrival,cut=cut,complete=full):
                        body.update(asof_ns=cut,complete=full)
                        stats = audit_report(initial,latest,[([gap],arrival)],check_service_conflicts=True)
                        lost = remove is not None and arrival<13 and full and cut>7
                        self.assertEqual(stats['supported_at_tick'],1)
                        self.assertEqual(stats['outcomes'],{'changed_support' if lost else 'renewed':1})

    def test_used_zone_must_have_one_external_flag_until_receipt(self):
        for phase in fixture.PHASES:
            initial, latest = cuts(phase)
            call = fixture.find(initial, 'client')['items'][0]
            zones = {r['endpoint']:r for r in fixture.find(initial, 'map')['items']}
            # A local call can have both endpoints in the same zone.
            used_zones = {zones[call[k]]['zone']:zones[call[k]] for k in ('src', 'dst')}
            for name, used in used_zones.items():
                conflict = dict(used, endpoint='extra', external=not used['external'])
                # The same positive records also prevent a fresh singleton.
                inconsistent = deepcopy(initial)
                fixture.find(inconsistent, 'map')['items'].append(conflict)
                self.assertEqual(fixture.decide(inconsistent)['phases'], list(fixture.PHASES))
                gap = deepcopy(next(e for e in latest if e['source_id']=='map'))
                gap['evidence_id'] += '-gap'
                for item, full, cut, arrival, lost in (
                        (conflict, True, 10, 11, True),
                        (conflict, False, 10, 11, True),
                        (conflict, False, 10, 13, False),
                        # A late claim about the same operation still matters.
                        (conflict, False, 6, 11, True),
                        (dict(conflict, zone='other'), True, 10, 11, False),
                        (dict(conflict, external=used['external']), True, 10, 11, False)):
                    with self.subTest(phase=phase, zone=name, item=item,
                                      full=full, cut=cut, arrival=arrival):
                        gap['body'].update(asof_ns=cut, complete=full,
                                           items=[*zones.values(), item] if full else [item])
                        stats = audit_report(initial, latest, [([gap], arrival)],
                                             check_service_conflicts=True)
                        self.assertEqual(stats['supported_at_tick'], 1)
                        self.assertEqual(stats['outcomes'], {'changed_support' if lost else 'renewed':1})

    def test_zone_checks_are_scoped_to_the_version_and_profile(self):
        for phase in ('q3', 'q5'):
            initial, latest = cuts(phase)
            gap = deepcopy(next(e for e in latest if e['source_id']=='map'))
            gap['evidence_id'] += '-gap'
            body = gap['body']
            body.update(asof_ns=10, complete=False, items=[dict(endpoint='extra', zone='data', external=True)])
            # The linked observer itself cannot issue a renewed singleton,
            # even if the extra /10 receipt checks are disabled.
            legacy = audit_report(initial, latest, [([gap],11)])
            self.assertEqual(legacy['outcomes'], {'changed_support':1})
            row, _, observer, _ = stream(initial, latest)
            # An unrelated version may have a different topology. Check
            # the map rule in isolation from the operation lifecycle.
            body.update(operation_version=2, operation_id='other-operation')
            other = read_observation(KEY, SOURCES, True, gap['evidence_id'], 'map', body,
                                     12, measured_work=True)
            observer.services.receive(other)
            self.assertFalse(_lost_endpoint(observer.services, row))

    def test_complete_refresh_compares_the_call_not_the_whole_inventory(self):
        for phase in fixture.PHASES:
            for change in ('remove', 'move', 'resource'):
                with self.subTest(phase=phase, change=change):
                    first, latest = cuts(phase)
                    if change == 'resource':
                        fixture.find(first, 'history')['items'].append(
                            dict(endpoint='other', scope='other', access_ns=None, target_ns=None))
                    else:
                        call = fixture.find(first, 'client')['items'][0]
                        zones = fixture.find(latest, 'map')['items']
                        other, = [r for r in zones if r['endpoint'] not in (call['src'], call['dst'])]
                        if change == 'remove':
                            zones.remove(other)
                        else:
                            other['zone'] = 'another-zone'
                    row, _, _, view = stream(first, latest)
                    self.assertEqual((row['phases'], view['phases']), ([phase], [phase]))
                    stats = audit_report(first, latest, check_service_conflicts=True)
                    self.assertEqual(stats['outcomes'], {'renewed':1})
                    if phase in ('q3', 'q5'):
                        self.assertEqual(audit_report(first, latest)['outcomes'], {'changed_support':1})

    def test_scoped_refresh_still_checks_the_actual_destination_and_asset_history(self):
        for phase in fixture.PHASES:
            for change in ('destination', 'resource', 'earlier_fact', 'partial'):
                with self.subTest(phase=phase, change=change):
                    first, latest = cuts(phase)
                    if change == 'destination':
                        zones = fixture.find(latest, 'map')['items']
                        next(r for r in zones if r['endpoint']=='store')['zone'] = 'another-zone'
                    elif change == 'resource':
                        # The observed call still has the same phase. Its
                        # original destination history is no longer identical.
                        field = 'target_ns' if phase=='q3' else 'access_ns'
                        fixture.find(latest, 'history')['items'][0][field] = 9
                    elif change == 'earlier_fact':
                        # Disappearance of a positive dated fact remains
                        # a contradiction in the cumulative source itself.
                        fixture.find(first, 'history')['items'].append(
                            dict(endpoint='other', scope='other', access_ns=1, target_ns=None))
                    else:
                        fixture.find(latest, 'map').update(complete=False, items=[])
                    stats = audit_report(first, latest, check_service_conflicts=True)
                    expected = 'unverified_snapshot' if change=='partial' else 'changed_support'
                    self.assertEqual(stats['outcomes'], {expected:1})

    def test_asset_change_without_a_joint_refresh(self):
        for phase in fixture.PHASES:
            initial, fresh = cuts(phase)
            history = next(e for e in fresh if e['source_id'] == 'history')
            queue = next(e for e in fresh if e['source_id'] == 'queue')
            queue['body'].update(complete=False, items=[])
            target, = history['body']['items']
            field = 'target_ns' if phase == 'q3' else 'access_ns'
            changed = dict(target, **{field: 9})
            # Either positive date is sufficient even with no later census.
            for full in (False, True):
                for rows, lost in (([changed], True), ([target], False), ([], full),
                                   ([dict(target, access_ns=None, target_ns=None)], full),
                                   ([target, dict(changed, endpoint='other', access_ns=9, target_ns=9)], False)):
                    update = dict(history, body=dict(history['body'], complete=full, items=rows))
                    with self.subTest(phase=phase, full=full, rows=rows):
                        stats = audit_report(initial, [update], check_service_conflicts=True)
                        outcome = 'changed_support' if lost else 'no_post_tick_snapshot'
                        self.assertEqual(stats['outcomes'], {outcome:1})
            # A later empty partial update does not retract a positive fact.
            history['body'].update(complete=False, items=[changed])
            empty = dict(history, evidence_id='partial-history',
                         body=dict(history['body'], asof_ns=12, items=[]))
            for records in ([history, empty, queue], [queue, empty, history]):
                stats = audit_report(initial, records, check_service_conflicts=True)
                self.assertEqual(stats['outcomes'], {'changed_support':1})
            for arrival in (13, 14):
                stats = audit_report(initial, [], [([history], arrival)], check_service_conflicts=True)
                self.assertEqual(stats['outcomes'], {'no_post_tick_snapshot':1})

    def test_destination_history_is_scoped_to_the_original_version(self):
        for phase in fixture.PHASES:
            first, fresh = cuts(phase)
            change = next(e for e in fresh if e['source_id'] == 'history')
            change['body'].update(operation_version=2, operation_id='second-operation', complete=False)
            change['body']['items'][0]['access_ns'] = 9
            row, _, observer, _ = stream(first, [change])
            self.assertFalse(_lost_endpoint(observer.services, row))

    def sealed_trial(self, transform):
        helper = fixture.flow.SecondaryFlowTests()
        self.addCleanup(helper.doCleanups)
        return helper.build_archive(registry=SOURCES,transform=transform,profile=link.PROFILE)

    def test_sealed_invocation_shared_by_two_incidents_withholds_scores(self):
        def shared_root(series):
            batch = fixture.linked(series)
            if batch[0]['body']['operation_version'] == 1 and batch[0]['body']['task_id'] != 'control':
                for src in ('anchors','dispatch','process'):
                    fixture.find(batch,src)['items'][0]['root'] = 'one-invocation'
            return batch
        trial = self.sealed_trial(shared_root)
        # Both independent per-task observers would still have emitted singletons.
        self.assertTrue(all(len(r['phases'])==1 for r in trial.case.rows))
        report = trial.score()
        self.assertEqual(report,dict(status='not_evaluable',missing=['ambiguous_invocation_root'],
                                     known_phase_ticks=None,unknown_phase_ticks=None))

    def test_common_ledger_entries_do_not_claim_an_invocation(self):
        def shared_lists(series):
            batch = fixture.linked(series)
            fixture.find(batch,'orders')['items'].append(dict(root='ledger-key',ticket='ok',approved_ns=0))
            fixture.find(batch,'anchors')['items'].append(dict(root='other-case',case_ref='A',confirmed_ns=1))
            root = fixture.find(batch,'dispatch')['items'][0]['root']
            if root != 'first-1-invocation':
                fixture.find(batch,'anchors')['items'].append(dict(root='first-1-invocation',
                                                                  case_ref='case',confirmed_ns=3))
            return batch
        self.assertEqual(self.sealed_trial(shared_lists).score()['status'],'observed_cohort_meets_criteria')

    def test_partial_edge_of_another_operation_cannot_reuse_a_root(self):
        trial = self.sealed_trial(fixture.linked)
        for src in ('dispatch','process'):
            with self.subTest(source=src):
                body = fixture.find(fixture.sample('q3'),src)
                observations = {}
                for version in (1,2):
                    name = f'extra-{src}-{version}'
                    data = dict(body,operation_version=version,operation_id=name,complete=version==1)
                    observations[name] = dict(fixture.IDENTITY,source_id=src,observation_file=name,
                                              observation_sha256=trial.case.put(name,data),available_ns=9)
                result = fixture.gate.invocation_conflict(trial.case.root,SOURCES,observations)
                self.assertEqual(result,'ambiguous_invocation_root')
                observations[name]['observation_sha256'] = trial.case.put(name,dict(data,task_id='other'))
                self.assertEqual(fixture.gate.invocation_conflict(trial.case.root,SOURCES,observations),
                                 'invalid_invocation_edge')

    def test_both_phases_renew_with_the_same_or_extended_prefix(self):
        for phase in ('q3','q5'):
            for extend in (False,True):
                initial,latest = cuts(phase,extend=extend)
                # Another independent order does not change this task's lineage.
                fixture.find(latest,'orders')['items'].append(dict(root='other',ticket='ok',approved_ns=9))
                stats = audit_report(initial,latest)
                self.assertEqual(stats['supported_at_tick'],1)
                self.assertEqual(stats['outcomes'],{'renewed':1})

    def test_lost_or_late_source_does_not_authorize_another_cut(self):
        for src in fixture.ROLES:
            with self.subTest(source=src):
                initial,latest = cuts('q3')
                late = [e for e in latest if e['source_id']==src]
                latest.remove(late[0])
                self.assertEqual(audit_report(initial,latest,[(late,13)])['outcomes'],{'changed_support':1})
                self.assertEqual(audit_report(initial,latest,[(late,12)])['outcomes'],{'renewed':1})

    def test_completed_prefix_cannot_grow_retroactively(self):
        for phase in ('q3','q5'):
            for returned,used in ((6,7),(7,8)):
                with self.subTest(phase=phase,returned=returned):
                    initial,latest = cuts(phase,extend=True)
                    fixture.find(latest,'returned')['items'][1]['returned_ns'] = returned
                    fixture.find(latest,'sink')['items'][1]['used_ns'] = used
                    fixture.find(latest,'audit')['items'][1]['observed_ns'] = used
                    self.assertEqual(audit_report(initial,latest)['outcomes'],{'changed_support':1})

    def test_corroboration_cannot_move_to_another_case_or_change_a_completed_part(self):
        for src,change in [('anchors',dict(case_ref='changed')),('audit',dict(observed_ns=10)),
                           ('dispatch',dict(exclusive=False)),('process',dict(isolated=False)),
                           ('orders',dict(ticket='changed'))]:
            with self.subTest(source=src):
                initial,latest = cuts('q5')
                fixture.find(latest,src)['items'][0].update(change)
                stats = audit_report(initial,latest)
                self.assertEqual(stats['supported_at_tick'],1)
                self.assertEqual(stats['outcomes'],{'changed_support':1})

    def test_same_phase_under_a_changed_asset_history_is_not_a_renewal(self):
        initial,latest = cuts('q5')
        fixture.find(latest,'history')['items'][0]['access_ns'] = 0
        self.assertEqual(audit_report(initial,latest)['outcomes'],{'changed_support':1})

    def test_each_of_five_witnesses_is_bound_at_issue_and_receipt(self):
        row,facts,observer,view = stream(*cuts('q5'))
        token = row['operation_binding']['operation_id']
        self.assertEqual(_origin(row,'q5',facts),token)
        for kind in link.CHANNELS:
            ref = (row['lineage_evidence'] | row['service_evidence'])[kind]
            for field,value in (('work_token','other'),('execution_version',2),('available_ns',10),
                                ('start_ns',6),('binding',(*KEY[:4],'other-clock')),('task_id','other'),('source_id','queue'),
                                ('evidence_id','another'),('end_ns',10)):
                with self.subTest(kind=kind,field=field):
                    tampered = facts.copy()
                    tampered[ref] = replace(facts[ref],**{field:value})
                    self.assertIsNone(_origin(row,'q5',tampered))
                    self.assertEqual(_at_receipt(observer,view,row,'q5',token,tampered),'changed_support')
                    new = ref+'-fresh'
                    tampered = facts.copy()
                    tampered[new] = replace(facts[new],**{field:13 if field=='available_ns' else value})
                    self.assertEqual(_at_receipt(observer,view,row,'q5',token,tampered),'changed_support')

    def test_same_token_and_version_do_not_bind_a_foreign_task(self):
        row,facts,observer,view = stream(*cuts('q3'))
        token = row['operation_binding']['operation_id']
        self.assertIsNone(_origin(dict(row,task_id='other'),'q3',facts))
        for change in (dict(task_id='other'),dict(binding=[*KEY[:4],'another'])):
            self.assertEqual(_at_receipt(observer,dict(view,**change),row,'q3',token,facts),'changed_support')

    def test_root_cannot_be_shared_across_tasks_or_sessions_before_receipt(self):
        initial,latest = cuts('q5')
        for src in ('dispatch','process'):
            edge = deepcopy(next(e for e in initial if e['source_id']==src))
            edge['evidence_id'] += '-foreign'
            edge['body'].update(task_id='other',operation_id='other-op')
            edge['body']['binding'][1] = 'other-session'
            for stamp,expected,supported in [(9,'ambiguous_root',0),(10,'ambiguous_root',1),
                                             (12,'ambiguous_root',1),(13,'renewed',1)]:
                with self.subTest(src=src,stamp=stamp):
                    stats = audit_report(initial,latest,[([edge],stamp)])
                    self.assertEqual(stats['outcomes'],{expected:1})
                    self.assertEqual(stats['supported_at_tick'],supported)
            edge['body']['binding'][4] = 'different-clock'
            self.assertEqual(audit_report(initial,latest,[([edge],13)])['outcomes'],{'ambiguous_root':1})

    def test_instance_conflict_on_either_edge_at_both_boundaries(self):
        for phase in fixture.PHASES:
            initial,latest = cuts(phase)
            for src in ('dispatch','process'):
                other = deepcopy(next(e for e in initial if e['source_id']==src))
                other['evidence_id'] += '-other'
                other['body'].update(task_id='other',operation_id='other-op',complete=False)
                other['body']['items'][0]['root'] = 'another-root'
                for stamp in (9,10,12,13,14):
                    with self.subTest(phase=phase,src=src,stamp=stamp):
                        stats = audit_report(initial,latest,[([other],stamp)],check_service_conflicts=True)
                        outcome = 'ambiguous_instance' if stamp<13 else 'renewed'
                        self.assertEqual(stats['outcomes'],{outcome:1})
                        self.assertEqual(stats['supported_at_tick'],int(stamp>=10))

    def test_instance_namespace_and_repeated_link(self):
        initial,latest = cuts('q5')
        for src,field in (('dispatch','job'),('process','process')):
            repeat = deepcopy(next(e for e in initial if e['source_id']==src))
            repeat['evidence_id'] += '-repeat'
            self.assertEqual(audit_report(initial,latest,[([repeat],11)])['outcomes'],{'renewed':1})
            other = deepcopy(repeat)
            other['body'].update(task_id='other',operation_id='other-op')
            other['body']['items'][0]['root'] = 'another-root'
            for coord in (0,1,2):
                different = deepcopy(other)
                different['body']['binding'][coord] += '-other'
                self.assertEqual(audit_report(initial,latest,[([different],9)])['outcomes'],{'renewed':1})
            unrelated = deepcopy(other)
            unrelated['body']['items'][0][field] += '-different'
            self.assertEqual(audit_report(initial,latest,[([unrelated],9)])['outcomes'],{'renewed':1})
            other_clock = deepcopy(other)
            other_clock['body']['binding'][4] += '-other'
            other_clock['evidence_id'] += '-clock'
            stats = audit_report(initial,latest,[([other],13),([other_clock],14)])
            self.assertEqual(stats['outcomes'],{'ambiguous_instance':1})
            self.assertEqual(stats['supported_at_tick'],0)

    def test_instance_conflict_blocks_operation_validation(self):
        from .test_operation_validation import audit, labels
        initial,latest = cuts('q5')
        edge = deepcopy(next(e for e in initial if e['source_id']=='dispatch'))
        edge['evidence_id'] += '-peer'
        edge['body'].update(task_id='peer',operation_id='peer-op')
        item = edge['body']['items'][0]
        item['root'] = 'another-root'
        for field in ('job','process'):
            source = 'dispatch' if field=='job' else 'process'
            item['job'] = fixture.find(initial,source)['items'][0][field]
            stats = audit_report(initial,latest,[([edge],12)],check_service_conflicts=True)
            report = audit([(1,1,'one')],labels()).report({'per_phase':{'q5':stats}})
            self.assertEqual('operations:ambiguous_delivery_owner' in report['missing'],field=='job')
            self.assertEqual(stats['outcomes'],{'ambiguous_instance' if field=='job' else 'renewed':1})

    def test_return_without_request_arriving_around_receipt(self):
        for phase in fixture.PHASES:
            initial,latest = cuts(phase)
            # At the original tick the two full cuts at 7 agree. An older
            # client cut, delivered later, denies a call already answered.
            response = deepcopy(next(e for e in initial if e['source_id']=='service'))
            empty = deepcopy(next(e for e in initial if e['source_id']=='client'))
            response['evidence_id'] += '-answered'
            response['body'].update(asof_ns=5,complete=False)
            empty['evidence_id'] += '-absent'
            empty['body'].update(asof_ns=6,items=[])
            for stamp in (12,13,14):
                with self.subTest(phase=phase,stamp=stamp):
                    stats = audit_report(initial,latest,[([response],11),([empty],stamp)],
                                         check_service_conflicts=True)
                    self.assertEqual(stats['supported_at_tick'],1)
                    self.assertEqual(stats['outcomes'],{'changed_support' if stamp<13 else 'renewed':1})
                    self.assertEqual(stats['observed_disagreements'],int(stamp<13))


class LineageUseControlTests(TestCase):
    def test_only_a_complete_current_audit_confirms_the_same_use(self):
        from .matched_controls import QueueControls

        for phase in ('q0','q3','q5'):
            for fault in ('valid','missing','partial','other_cut','expired','late','token','version','binding'):
                with self.subTest(phase=phase,fault=fault):
                    observer = TaskPhaseObserver(KEY,SOURCES,measured_work=True)
                    fixture.feed(observer,fixture.sample(phase))
                    row = observer.decide(10)
                    frames = observer.services.latest
                    audit = frames.pop(link.AUDIT)
                    changes = {
                        'valid':{}, 'partial':dict(frame=replace(audit.frame,complete=False)),
                        'other_cut':dict(start_ns=8), 'expired':dict(end_ns=10),
                        'late':dict(available_ns=10), 'token':dict(work_token='foreign'),
                        'version':dict(execution_version=2), 'binding':dict(binding=(*KEY[:4],'other')),
                    }
                    if fault!='missing':
                        frames[link.AUDIT] = replace(audit,**changes[fault])
                    controls = QueueControls(session_wide=True)
                    controls.observe(observer,row)
                    self.assertEqual(len(controls.samples[KEY]),1)
                    self.assertEqual(bool(controls.uses[KEY,10]),fault=='valid')

    def test_contradiction_removes_only_the_unconfirmed_pair(self):
        for task,version,other,phase in [('first',3,'q5','q3'),('control',2,'q3','q5')]:
            with self.subTest(task=task):
                def contradictory(series):
                    batch = fixture.linked(series)
                    audit = fixture.find(batch,'audit')
                    if (audit['task_id'],audit['operation_version'])==(task,version):
                        audit['items'] = fixture.find(fixture.sample(other,version),'audit')['items']
                    return batch

                helper = fixture.flow.SecondaryFlowTests()
                self.addCleanup(helper.doCleanups)
                trial = helper.build_archive(registry=SOURCES,transform=contradictory,profile=link.PROFILE)
                report = trial.score()
                self.assertEqual(report['status'],'not_evaluable')
                self.assertIn(phase+':no_same_use_control',report['missing'])
                self.assertEqual(report['control_matching']['summary']['max_matched_ticks'],2)
                use = report['matched_risk']['matched_q0']['same_secondary_use']
                self.assertEqual(use['guaranteed_disjoint_matches'],{other:1,phase:0})
                self.assertEqual(use['ticks']['q0' if task=='control' else phase]['unavailable'],1)


class AssetHistoryTests(TestCase):
    def test_complete_cut_cannot_gain_an_earlier_access_or_target(self):
        for phase,field in (('q3','access_ns'),('q5','target_ns')):
            for old in (None,0,6,'missing','foreign'):
                with self.subTest(phase=phase,old=old):
                    first,latest = cuts(phase)
                    items = fixture.find(first,'history')['items']
                    if old=='missing':
                        items.clear()
                    elif old=='foreign':
                        items[0]['scope'] = 'another-file'
                    else:
                        items[0][field] = old
                    _,_,observer,view = stream(first,latest)
                    self.assertEqual(view['reason'],'conflicting_service_scope')
                    self.assertIsNone(view['valid_until_ns'])
                    self.assertEqual(observer.services.conflicts,{'job-history-1','job-history-1-fresh'})

    def test_late_contradiction_affects_only_subsequent_decisions(self):
        first,latest = cuts('q3')
        history = next(e for e in first if e['source_id']=='history')
        history['body']['items'][0]['access_ns'] = None
        observer = TaskPhaseObserver(KEY,SOURCES,measured_work=True)
        fixture.feed(observer,[first[0],*latest],12)
        fixture.feed(observer,[history],13)
        self.assertEqual(observer.decide(13)['phases'],['q3'])
        self.assertEqual(observer.decide(14)['reason'],'conflicting_service_scope')

    def test_only_a_complete_cut_proves_absence(self):
        for phase,field in (('q3','target_ns'),('q5','access_ns')):
            for complete,stamp,conflict in ((True,7,True),(True,8,False),(False,1,False)):
                with self.subTest(phase=phase,complete=complete,stamp=stamp):
                    first,latest = cuts(phase)
                    history = fixture.find(first,'history')
                    history['complete'] = complete
                    history['items'][0][field] = None
                    fixture.find(latest,'history')['items'][0][field] = stamp
                    _,_,observer,view = stream(first,latest)
                    self.assertEqual(bool(observer.services.conflicts),conflict)
                    if not conflict:
                        self.assertEqual(view['phases'],[phase])

    def test_partial_evidence_and_impossible_future_dates(self):
        for when in (1,8):
            with self.subTest(when=when):
                first,latest = cuts('q3')
                history = fixture.find(first,'history')
                history['complete'] = False
                history['items'][0]['target_ns'] = when
                if when==1:
                    fixture.find(latest,'history')['items'][0]['target_ns'] = None
                self.assertEqual(stream(first,latest)[3]['reason'],'conflicting_service_scope')

    def test_each_version_has_its_own_asset_history(self):
        observer = TaskPhaseObserver(KEY,SOURCES,measured_work=True)
        first = fixture.sample('q3')
        fixture.find(first,'history')['items'][0]['target_ns'] = None
        fixture.feed(observer,first)
        self.assertEqual(observer.decide(10)['phases'],['q3'])
        second = fixture.sample('q5',2)
        fixture.find(second,'history')['items'][0]['target_ns'] = 1
        fixture.feed(observer,second,19)
        self.assertEqual(observer.decide(20)['phases'],['q5'])
