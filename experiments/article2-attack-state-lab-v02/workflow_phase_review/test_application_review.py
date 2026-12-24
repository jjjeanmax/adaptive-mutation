"""Synthetic tests of owner-side records. No inference about production performance."""
from copy import deepcopy
import json
import unittest

from . import application_review as app, test_autonomy_review as fixtures, test_task_lineage as lineage


def extend_fixture(a):
    """Leave a real integer clock step strictly between receipt and deadline."""
    def extend(row):
        row['end_ns'] += 1
        if row['start_ns'] != 1:
            row['start_ns'] += 1
        if 'onset_ns' in row:
            row['onset_ns'] = row['start_ns']

    roster = a.read('roster.json')
    for task in roster:
        task['end_ns'] = task['tick_count'] * 10 + 2
    truth = a.read('truth.json')
    primary = a.read('primary_records.json')
    for kind in ('context_review', 'phase_review'):
        review = a.read(kind)
        for ref, row in review['assertions'].items():
            extend(row)
            record = primary['records']['raw-' + ref]
            doc = a.read(record['file'])
            extend(doc)
            record['sha256'] = a.put(record['file'], doc)
        pin = a.put(kind, review)
        for ref in review['assertions']:
            truth['evidence'][ref]['sha256'] = pin
    for row in truth['intervals']:
        extend(row)
    for row in a.rows:
        extend(row)
    a.put('primary_records.json', primary)
    manifest = a.read('manifest.json')
    manifest['files_sha256']['truth.json'] = a.put('truth.json', truth)
    a.put('manifest.json', manifest)
    policy = a.read('delivery_policy.json')
    policy['deadline_ns'] = 2
    a.alternate_enrollment(roster, policy, a.read('receiver.json'))


class ApplicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        a = cls.archive = fixtures.AutonomyTests()
        cls.addClassCleanup(a.doCleanups)
        a.prepare()
        extend_fixture(a)
        cls.grids = app.roster_index(a.read('roster.json'), task_bound=True)
        _, _, rows, cls.truth, _ = app.load_archive(a.root, a.seals[1], verify_document_index=True)
        cls.timeline, cls.versions = app._timelines(a.root, cls.truth, cls.grids)
        cls.rows = {app._slot(row): row for row in rows}
        cls.receipts = {app._slot(row): row for row in a.read('receiver.json')['receipts']}
        cls.membership = {app._task(row): row['group_id'] for row in a.read('delivery_policy.json')['groups']}

    def setUp(self):
        a = self.archive
        self.plan = dict(profile=app.PLAN, plan_sha256=a.seals[0], consumer_source_id='consumer',
                         lifetime_source_id='life', fixed_utc_ns=11)
        self.records = []
        for i, (slot, row) in enumerate(self.rows.items()):
            key, tick = slot
            claim = row['operation_binding']
            common = dict(binding=list(key[:5]), task_id=key[5], operation_id=claim['operation_id'],
                          operation_version=claim['operation_version'], clock_domain=key[4])
            self.records.extend([
                dict(common, profile=app.USE, source_id='consumer', record_id='u'+str(i),
                     tick_ns=tick, received_ns=tick, consumer_ns=tick+1,
                     decision_sha256=app.decision_digest(row), phases=row['phases'], outcome='used'),
                dict(common, profile=app.WINDOW, source_id='life', record_id='w'+str(i),
                     start_ns=claim['asof_ns'], end_ns=tick+2)])
        self.index = dict(profile=app.REVIEW, predictions_sha256=a.seals[3], receiver_sha256=a.seals[4],
                          fixed_utc_ns=25)

    def seal(self, **link_changes):
        a = self.archive
        pin = a.put('application_plan.json', self.plan)
        entries = []
        for i, doc in enumerate(self.records):
            name = 'application-record-' + str(i)
            entries.append(dict(file=name, sha256=a.put(name, doc)))
        digest = a.put('application_review.json', dict(self.index, application_plan_sha256=pin,
                                                      records=entries))
        link = dict(profile=app.LINK, archive=dict(zip(app.base.SEALS, a.seals)),
                    review_sha256=a.review_pin, link_sha256=a.link_pin,
                    application_plan_sha256=pin, application_sha256=digest)
        link.update(link_changes)
        return pin, digest, a.put('application_link.json', link)

    def score(self, pins=None):
        a = self.archive
        return app.check(a.root, '1' * 40, a.seals, a.review_pin, a.link_pin, *(pins or self.seal()))

    def test_owner_audit_and_disclosure(self):
        result = self.score()
        self.assertEqual(result['status'], 'observed_application_criteria_met')
        self.assertEqual(result['application']['all']['timely_correct'], 7)
        self.assertEqual(result['application']['per_phase']['q0']['ticks'], 2)
        self.assertEqual(result['application']['first_tick_per_operation_phase']['q0']['ticks'], 2)
        for private in ('external-one', 'nonpublic-actor', 'op-first', 'journal-', 'host', 'epoch'):
            self.assertNotIn(private, json.dumps(result))

    def test_sealed_withdrawal_between_delivery_and_use(self):
        self.check_sealed_change('second-2-dispatch', {'exclusive': False})

    def test_sealed_loss_of_endpoint_map_at_use(self):
        for task, phase in [('first', 'q2'), ('second', 'q5'), ('control', 'q0')]:
            with self.subTest(task=task):
                self.check_sealed_change(f'{task}-map-2', phase=phase)

    def test_sealed_conflicting_zone_at_use(self):
        for task, phase in [('first', 'q2'), ('second', 'q5'), ('control', 'q0')]:
            with self.subTest(task=task):
                self.check_sealed_change(f'{task}-map-2', phase=phase, conflicting_zone=True)

    def test_sealed_asset_change_after_receipt(self):
        for task, phase in [('first', 'q2'), ('second', 'q5'), ('control', 'q0')]:
            with self.subTest(task=task):
                self.check_sealed_change(f'{task}-history-2', {'access_ns': 19}, phase=phase)

    def test_destination_history_applies_to_one_use_only(self):
        for (key,tick), row in self.rows.items():
            ref = row['service_evidence']['task_asset_history']
            prior = self.archive.read(self.truth['online_evidence'][ref]['observation_file'])
            target, = prior['items']
            field = 'target_ns' if row['phases'] == ['q3'] else 'access_ns'
            changed = dict(target, **{field:tick-1})
            for full in (True, False):
                with self.subTest(task=key[-1], tick=tick, complete=full):
                    update = dict(prior, asof_ns=tick, complete=full, items=[changed])
                    self.assertEqual(self.loss((ref,tick,update)), {(key[-1],tick)})
                    self.assertEqual(self.loss((ref,tick+1,update)), set())
                    other = dict(update, items=[target, dict(changed,endpoint='other',
                                                           access_ns=tick-1, target_ns=tick-1)])
                    self.assertEqual(self.loss((ref,tick,other)), set())

    def test_sealed_service_change_between_delivery_and_use(self):
        for channel, change in [('client', {'dst':'another'}),
                                ('service', {'items':['another']}),
                                ('map', {'zone':'another'}),
                                ('history', None), ('queue', None)]:
            with self.subTest(channel=channel):
                self.check_sealed_change('second-'+channel+'-2', change)

    def test_conflicting_token_on_a_known_version_cannot_be_ignored(self):
        ref = 'second-map-2'
        original = self.archive.read(self.truth['online_evidence'][ref]['observation_file'])
        changed = dict(original, asof_ns=19, operation_id='other-id')
        self.assertEqual(self.loss((ref,20,changed)), {('second',20)})
        self.assertEqual(self.loss((ref,21,changed)), set())
        self.assertEqual(self.loss((ref,20,changed),(ref,20,dict(original,asof_ns=20))), {('second',20)})

    def test_sealed_extension_changes_singleton_before_use(self):
        self.check_sealed_change(extension=True)

    def test_sealed_ledger_with_other_version_cannot_keep_same_operation_supported(self):
        for ref, phase in (('control-2-orders','q0'), ('second-2-anchors','q5')):
            with self.subTest(source=ref):
                self.check_sealed_change(ref, version=3, phase=phase)

    def check_sealed_change(self, prior=None, change=None, *, extension=False, version=None,
                            phase='q5', conflicting_zone=False):
        # Generate a separate sealed software fixture. Never amend the shared
        # archive or pass a post-decision fact to the original observer.
        a = self.archive = fixtures.AutonomyTests()
        self.addCleanup(a.doCleanups)
        a.prepare()
        extend_fixture(a)
        self.plan['plan_sha256'] = a.seals[0]
        self.index.update(predictions_sha256=a.seals[3], receiver_sha256=a.seals[4])
        forecast = (a.root / 'predictions.jsonl').read_bytes()
        truth, inputs = a.read('truth.json'), a.read('observations.json')
        index = a.read('primary_records.json')
        if extension:
            updates = self.expanded_calls(different=True)
        else:
            entry = inputs['online_evidence'][prior]
            body = a.read(entry['observation_file'])
            body.update(complete=change is None, asof_ns=19)
            if version is not None:
                body['operation_version'] = version
            if conflicting_zone:
                # The actual endpoints are untouched. A third entry now
                # contradicts the destination zone's internal status.
                zones = {r['endpoint']:r for r in body['items']}
                zones['rim']['zone'] = zones['store']['zone']
                self.assertNotEqual(zones['rim']['external'], zones['store']['external'])
            elif change is None:
                body['items'] = []
            else:
                body['items'][-1].update(change)
            updates = [(prior, 20, body)]
        for source, arrival, body in updates:
            entry = inputs['online_evidence'][source]
            ref = 'amended-at-delivery-'+source
            digest = a.put(ref+'.json', body)
            receipt = dict(a.read(entry['file']), evidence_id=ref, available_ns=arrival,
                           observation_sha256=digest)
            event = dict(entry, file=ref, observation_file=ref+'.json', sha256=a.put(ref, receipt))
            truth['online_evidence'][ref] = inputs['online_evidence'][ref] = event
            index['links'][ref] = ['raw-'+ref]
            index['records']['raw-'+ref] = dict(index['records']['raw-'+source], file=ref+'.json', sha256=digest)
        a.put('primary_records.json', index)
        a.put('observations.json', inputs)
        manifest = a.read('manifest.json')
        manifest['files_sha256']['truth.json'] = a.put('truth.json', truth)
        a.put('manifest.json', manifest)
        a.alternate_enrollment(a.read('roster.json'), a.read('delivery_policy.json'), a.read('receiver.json'))
        result = self.score()
        self.assertEqual(result['prior_status'], 'observed_cohort_meets_criteria')
        self.assertEqual(result['status'], 'criteria_not_met')
        cell = result['application']['all']
        self.assertEqual((cell['ticks'], cell['timely_correct'], cell['unsupported_used']), (7, 6, 1))
        self.assertEqual((cell['prediction_exclusions'], cell['late']), (0, 0))
        phase = 'q1' if extension else phase
        group = result['application']['first_tick_per_operation_phase'][phase]
        self.assertEqual((group['ticks'],group['timely_correct']), (2,1) if phase=='q0' else (1,0))
        self.assertEqual(group['unsupported_used'], 1)
        self.assertEqual((a.root / 'predictions.jsonl').read_bytes(), forecast)

    def loss(self, *changes):
        uses, _ = self.parse(self.records)
        inputs = self.archive.read('observations.json')
        events = dict(self.truth['online_evidence'])
        for i, (prior, stamp, body) in enumerate(changes):
            name = 'amended-event-' + str(i)
            inputs['online_evidence'][name] = {}
            events[name] = dict(events[prior], observation_file=name, available_ns=stamp,
                                observation_sha256=self.archive.put(name, body))
        lost = app._lost_support(self.archive.root, inputs, events, self.rows, uses, self.timeline, self.versions)
        return {(key[-1], tick) for key, tick in lost}

    def expanded_calls(self, *, different, complete=True, arrival=10):
        changes = []
        for ref, entry in self.archive.read('truth.json')['online_evidence'].items():
            body = self.archive.read(entry['observation_file'])
            if body['task_id'] != 'first' or body['asof_ns'] != 7:
                continue
            body['asof_ns'] = 9
            if body['source_id'] in ('client', 'service'):
                other = dict(body['items'][0], id='another-call')
                if different:
                    if body['source_id'] == 'client':
                        other.update(fields=['access'])
                    else:
                        other.update(items=None, access=True)
                body['complete'] = complete
                body['items'] = [*body['items'], other] if complete else [other]
            changes.append((ref, arrival, body))
        return changes

    def test_extended_prefix_must_still_support_the_same_mechanism(self):
        changed = self.expanded_calls(different=True)
        self.assertEqual(self.loss(*changed), {('first', 10)})
        self.assertEqual(self.loss(*reversed(changed)), {('first', 10)})
        self.assertEqual(self.loss(*self.expanded_calls(different=True, arrival=11)), set())
        self.assertEqual(self.loss(*self.expanded_calls(different=False)), set())

    def test_new_call_in_a_partial_frame_is_not_a_repeat(self):
        seen = self.expanded_calls(different=True, complete=False)
        for item in seen:
            ref, arrival, body = item
            if body['source_id'] in ('client', 'service'):
                self.assertEqual(self.loss(item), {('first',10)})
                original = self.archive.read(self.truth['online_evidence'][ref]['observation_file'])
                self.assertEqual(self.loss((ref, arrival, dict(body, items=original['items']))), set())
                self.assertEqual(self.loss((ref, arrival+1, body)), set())

    def test_an_extra_file_call_changes_operation_support_even_for_an_order(self):
        for task, version in (('first',3), ('second',2), ('control',1)):
            ref = f'{task}-client-{version}'
            tick = version*10
            body = self.archive.read(self.truth['online_evidence'][ref]['observation_file'])
            extra = dict(body['items'][0], id='other-call')
            amended = dict(body, asof_ns=tick-1, complete=False, items=[extra])
            self.assertEqual(self.loss((ref, tick, amended)), {(task,tick)})
            self.assertEqual(self.loss((ref, tick+1, amended)), set())

    def test_second_page_requires_matching_use_and_audit(self):
        for original, later in [('q3','q5'), ('q5','q3'), ('q3','q3'), ('q5','q5'), ('q0','q0')]:
            with self.subTest(original=original, later=later):
                initial = lineage.sample(original)
                renewed = deepcopy(initial[1:])
                lineage.find(initial, 'queue')['items'][0]['remaining_units'] = 2
                for src in ('returned', 'sink', 'audit'):
                    lineage.find(initial, src)['items'].pop()
                for src, name, stamp in [('returned','returned_ns',8), ('sink','used_ns',9),
                                         ('audit','observed_ns',9)]:
                    part = deepcopy(lineage.find(lineage.sample(later), src)['items'][1])
                    part[name] = stamp
                    lineage.find(renewed, src)['items'][1] = part
                for item in renewed:
                    item['body']['asof_ns'] = 9
                    item['evidence_id'] += '-next'
                row = lineage.decide(initial)
                self.assertEqual(row['phases'], [original])
                self.assertFalse(app.support_blocks(row))
                slot = (lineage.KEY, 10)
                def check(additional, arrival):
                    events = {}
                    for item, when in ([(e,9) for e in initial]+[(e,arrival) for e in additional]):
                        ref, doc = item['evidence_id'], item['body']
                        events[ref] = dict(source_id=item['source_id'], observation_file=ref,
                                           binding=doc['binding'], task_id=doc['task_id'], available_ns=when,
                                           observation_sha256=self.archive.put(ref, doc))
                    return app._lost_support(self.archive.root, dict(online_evidence=events, sources=lineage.SOURCES),
                                             events, {slot:row}, {slot:dict(outcome='used',consumer_ns=11)},
                                             {lineage.KEY:[2]}, {(lineage.KEY,1):dict(token='op-job-1',end=12)})
                self.assertEqual(check(renewed,10), {slot} if original != later else set())
                self.assertEqual(check(renewed,11), set())
                for src in ('returned', 'sink', 'audit', 'queue'):
                    change = deepcopy(next(item for item in renewed if item['source_id']==src))
                    change['body']['complete'] = False
                    change['body']['items'] = change['body']['items'][-1:]
                    self.assertEqual(check([change],10), {slot})
                    self.assertEqual(check([change],11), set())

    def test_withdrawal_prefix_is_strict_and_bound_to_one_task_and_version(self):
        for task in ('first', 'second', 'control'):
            for version in range(1, 4 if task == 'first' else 3):
                tick = 10 * version
                for src, field in [('dispatch', 'exclusive'), ('process', 'isolated')]:
                    ref = f'{task}-{version}-{src}'
                    body = self.archive.read(self.truth['online_evidence'][ref]['observation_file'])
                    body.update(asof_ns=tick-1, complete=False)
                    body['items'][0][field] = False
                    for when in (tick, tick+1, tick+2, 30):
                        with self.subTest(task=task, tick=tick, src=src, stamp=when):
                            expected = {(task, tick)} if when < tick+1 else set()
                            self.assertEqual(self.loss((ref, when, body)), expected)

    def test_later_restatement_cannot_remove_a_denial_or_transfer_a_page(self):
        for ref, replacement in [('second-2-dispatch', {'exclusive':False}),
                                 ('second-2-process', {'process':'another-run'}),
                                 ('second-2-audit', {'part':2}),
                                 ('second-sink-2', {'part':2}),
                                 ('second-returned-2', {'part':2})]:
            original = self.archive.read(self.truth['online_evidence'][ref]['observation_file'])
            positive = (ref, 20, dict(original, asof_ns=20))
            changed = dict(original, asof_ns=19, complete=False, items=[dict(original['items'][0], **replacement)])
            negative = (ref, 20, changed)
            with self.subTest(ref=ref):
                self.assertEqual(self.loss(positive), set())
                self.assertEqual(self.loss(negative, positive), {('second',20)})
                self.assertEqual(self.loss(positive, negative), {('second',20)})
                self.assertEqual(self.loss((ref, 20, dict(changed, items=[]))), set())

    def test_complete_retraction_of_order_or_incident_anchor(self):
        for task, channel in [('control','orders'), ('second','anchors')]:
            ref = f'{task}-2-{channel}'
            original = self.archive.read(self.truth['online_evidence'][ref]['observation_file'])
            absent = dict(original, asof_ns=19, items=[])
            self.assertEqual(self.loss((ref,20,dict(absent, complete=False))), set())
            self.assertEqual(self.loss((ref,20,absent)), {(task,20)})

    def test_conflicting_version_on_same_token_checks_all_phases_at_use_cut(self):
        for task, count in (('first',3), ('second',2), ('control',2)):
            for version in range(1,count+1):
                tick = 10*version
                ref = f'{task}-{version}-' + ('orders' if task=='control' else 'anchors')
                original = self.archive.read(self.truth['online_evidence'][ref]['observation_file'])
                # Attribution is tied to both coordinates. The other version
                # might belong to an earlier operation or not be registered.
                for other in (version+1, 1 if version>1 else 9):
                    with self.subTest(task=task,version=version,other=other):
                        bad = dict(original, asof_ns=tick-1,operation_version=other,items=[])
                        amended = ref,tick,bad
                        good = ref,tick,dict(original,asof_ns=tick)
                        # The timestamp also precedes use of a later registered
                        # version, but cannot undo the use of an earlier one.
                        later = {(task,10*other)} if version < other <= count else set()
                        self.assertEqual(self.loss(amended,good), later | {(task,tick)})
                        self.assertEqual(self.loss(good,amended), later | {(task,tick)})
                        self.assertEqual(self.loss((ref,tick+1,bad)), later)
                        self.assertEqual(self.loss((ref,tick,dict(bad,operation_id='other',operation_version=9))), set())

    def test_queue_exit_belongs_to_source_version_and_survives_a_later_partial(self):
        for task, version in (('control',1), ('control',2), ('first',3), ('second',2)):
            ref = f'{task}-queue-{version}'
            tick = 10*version
            previous = self.archive.read(self.truth['online_evidence'][ref]['observation_file'])
            empty = dict(previous, asof_ns=tick-1, items=[])
            incomplete = dict(empty, asof_ns=tick, complete=False)
            exit_event = ref, tick, empty
            partial = ref, tick, incomplete
            with self.subTest(task=task, version=version):
                self.assertEqual(self.loss(exit_event, partial), {(task,tick)})
                self.assertEqual(self.loss(partial, exit_event), {(task,tick)})
                self.assertEqual(self.loss(partial), set())
                for late in (tick+1,tick+2,tick+10):
                    self.assertEqual(self.loss((ref,late,empty)), set())

    def test_an_active_nonfile_operation_cannot_gain_a_file_queue_item(self):
        for task, version in (('first',1), ('first',2), ('second',1)):
            ref = f'{task}-queue-{version}'
            tick = 10*version
            previous = self.archive.read(self.truth['online_evidence'][ref]['observation_file'])
            item = dict(operation_id=f'op-{task}-{version}', resource_kind='file',
                        admitted_units=3, remaining_units=1)
            update = dict(previous, asof_ns=tick-1, complete=False, items=[item])
            with self.subTest(task=task, version=version):
                self.assertEqual(self.loss((ref,tick,update)), {(task,tick)})
                self.assertEqual(self.loss((ref,tick+1,update)), set())

    def test_only_used_endpoints_can_change_support_before_consumer_cut(self):
        for task, version, other in (('first',1,'inside'), ('first',2,'rim'), ('first',3,'rim'),
                                     ('second',1,'rim'), ('second',2,'rim'), ('control',1,'rim')):
            ref = f'{task}-map-{version}'
            tick = 10*version
            previous = self.archive.read(self.truth['online_evidence'][ref]['observation_file'])
            for endpoint in (other,'store'):
                zone = next(record for record in previous['items'] if record['endpoint']==endpoint)
                update = dict(previous, asof_ns=tick-1, complete=False, items=[dict(zone, zone='other')])
                with self.subTest(task=task, version=version, endpoint=endpoint):
                    expected = {(task,tick)} if endpoint=='store' else set()
                    self.assertEqual(self.loss((ref,tick,update)), expected)
                    self.assertEqual(self.loss((ref,tick+1,update)), set())

    def test_zone_evidence_is_scoped_to_the_original_use(self):
        for (key,tick), row in self.rows.items():
            ref = row['service_evidence']['task_endpoint_boundaries']
            prior = self.archive.read(self.truth['online_evidence'][ref]['observation_file'])
            target = next(item for item in prior['items'] if item['endpoint']=='store')
            extra = dict(target, endpoint='extra', external=not target['external'])
            partial = dict(prior, asof_ns=tick-1, complete=False, items=[extra])
            with self.subTest(task=key[-1], tick=tick):
                self.assertEqual(self.loss((ref,tick,partial)), {(key[-1],tick)})
                self.assertEqual(self.loss((ref,tick+1,partial)), set())
                unrelated = dict(partial, items=[dict(extra,zone='other')])
                self.assertEqual(self.loss((ref,tick,unrelated)), set())

    def test_inventory_changes_between_receipt_and_use(self):
        for (key,tick), row in self.rows.items():
            ref = row['service_evidence']['task_endpoint_boundaries']
            prior = self.archive.read(self.truth['online_evidence'][ref]['observation_file'])
            other = 'inside' if row['phases']==['q1'] else 'rim'
            used = [r for r in prior['items'] if r['endpoint']!=other]
            free = next(r for r in prior['items'] if r['endpoint']==other)
            for full in (True, False):
                with self.subTest(task=key[-1], tick=tick, complete=full):
                    for changes in ([], [dict(free, zone='another-zone')]):
                        update = dict(prior, asof_ns=tick-1, complete=full, items=used+changes)
                        self.assertEqual(self.loss((ref,tick,update)), set())
                    contradiction = dict(free, zone='data', external=True)
                    update = dict(prior, asof_ns=tick-1, complete=full, items=used+[contradiction])
                    self.assertEqual(self.loss((ref,tick,update)), {(key[-1],tick)})
                    self.assertEqual(self.loss((ref,tick+1,update)), set())
        # A foreign row without any dated fact may disappear. A complete
        # history must still carry the original recorded access and target.
        ref = 'second-history-2'
        history = self.archive.read(self.truth['online_evidence'][ref]['observation_file'])
        other = dict(endpoint='other', scope='other', access_ns=None, target_ns=None)
        first = ref, 20, dict(history, asof_ns=18, items=history['items']+[other])
        self.assertEqual(self.loss(first, (ref,20,dict(history,asof_ns=19))), set())
        empty = dict(history, asof_ns=19, items=[])
        self.assertEqual(self.loss(first, (ref,20,empty)), {('second',20)})
        self.assertEqual(self.loss(first, (ref,20,dict(empty,complete=False))), set())

    def test_map_withdrawal_depends_on_cut_endpoint_and_use_time(self):
        for (key,tick), row in self.rows.items():
            ref = row['service_evidence']['task_endpoint_boundaries']
            prior = self.archive.read(self.truth['online_evidence'][ref]['observation_file'])
            for endpoint in ('store','inside','rim'):
                with self.subTest(task=key[-1], tick=tick, endpoint=endpoint):
                    remaining = [e for e in prior['items'] if e['endpoint'] != endpoint]
                    cut = dict(prior, asof_ns=tick-1, items=remaining)
                    used = {'store','rim' if row['phases']==['q1'] else 'inside'}
                    expected = {(key[-1], tick)} if endpoint in used else set()
                    restore = ref, tick, dict(prior, asof_ns=tick)
                    self.assertEqual(self.loss((ref,tick,cut), restore), expected)
                    self.assertEqual(self.loss(restore, (ref,tick,cut)), expected)
                    self.assertEqual(self.loss((ref,tick,dict(cut,complete=False))),set())
                    self.assertEqual(self.loss((ref,tick,dict(cut,asof_ns=prior['asof_ns']-1))),set())
                    self.assertEqual(self.loss((ref,tick+1,cut)),set())

    def test_partial_change_for_an_unrelated_ledger_root(self):
        for ref, field in [('second-2-orders', 'ticket'), ('control-2-anchors', 'case_ref')]:
            body = self.archive.read(self.truth['online_evidence'][ref]['observation_file'])
            body.update(asof_ns=19, complete=False)
            body['items'][0][field] = 'unrelated-amendment'
            self.assertEqual(self.loss((ref,20,body)), set())

    def test_missing_late_or_ambiguous_dispatch_cannot_support_use(self):
        uses, _ = self.parse(self.records)
        ref = 'second-2-dispatch'
        inputs = self.archive.read('observations.json')
        entry = self.truth['online_evidence'][ref]
        original = self.archive.read(entry['observation_file'])
        other = dict(original['items'][0], root='other-invocation')
        for variant in ('missing', 'empty', 'partial', 'two', 'late'):
            with self.subTest(variant=variant):
                manifest = deepcopy(inputs)
                events = dict(self.truth['online_evidence'])
                body = deepcopy(original)
                if variant == 'missing':
                    del manifest['online_evidence'][ref]
                elif variant == 'empty':
                    body['items'] = []
                elif variant == 'partial':
                    body['complete'] = False
                elif variant == 'two':
                    body['items'].append(other)
                events[ref] = dict(entry, observation_file='changed-origin',
                                   observation_sha256=self.archive.put('changed-origin', body),
                                   available_ns=20 if variant == 'late' else entry['available_ns'])
                lost = app._lost_support(self.archive.root, manifest, events, self.rows, uses,
                                         self.timeline, self.versions)
                self.assertEqual({(key[-1], tick) for key, tick in lost}, {('second',20)})

    def test_sealed_impossible_windows_do_not_rewrite_predictions(self):
        forecasts = self.archive.root / 'predictions.jsonl'
        original = forecasts.read_bytes()
        records = deepcopy(self.records)
        for error, reason in [('after_execution','observed activity'), ('overlap','serial lifetime')]:
            self.records = deepcopy(records)
            for record in self.records:
                if record['profile'] != app.WINDOW:
                    continue
                if error == 'after_execution':
                    # The execution source observed activity three units before the tick.
                    record['start_ns'] = 10 * record['operation_version']
                elif record['operation_version'] == 1:
                    record['end_ns'] += 8
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, reason):
                self.score()
            self.assertEqual(forecasts.read_bytes(), original)
        self.assertEqual(self.archive.score()['status'], 'observed_cohort_meets_criteria')

    def test_return_and_execution_bounds_and_independent_tasks(self):
        # All three tasks overlap, and adjacent versions meet exactly at registration.
        self.records.reverse()
        uses, windows = self.parse(self.records)
        self.assertEqual(len(windows), 7)
        for slot, rec in uses.items():
            op = self.versions[slot[0], rec['operation_version']]
            tick = slot[1]
            row = self.rows[slot]
            # First page was returned at t-6, execution was sampled at t-3.
            earliest = tick - (6 if 'secondary_code' in row else 3)
            self.assertEqual((op['earliest'],op['latest']), (earliest,tick-3))
            window, = [r for r in self.records if r['profile']==app.WINDOW
                       and r['operation_id']==rec['operation_id']]
            self.parse([dict(window,start_ns=earliest,end_ns=tick-2)])
            for update in (dict(start_ns=earliest+1),dict(end_ns=tick-3)):
                with self.assertRaisesRegex(ValueError, 'observed activity'):
                    self.parse([dict(window,**update)])

    def test_registration_and_completion_are_distinct_from_horizon(self):
        # Presence of the next registration suffices even if the next window is absent.
        with self.assertRaisesRegex(ValueError, 'serial lifetime'):
            self.parse([dict(self.records[1], end_ns=13)])
        last = self.records[-1]
        self.parse([dict(last,end_ns=100)])
        stamp = 25
        terminal = dict(binding=last['binding'], task_id=last['task_id'],
                        kind=app.COMPLETION, asof_ns=stamp)
        pin = self.archive.put('terminal-body', terminal)
        entry = dict(observation_file='terminal-body', observation_sha256=pin)
        truth = dict(online_evidence=dict(self.truth['online_evidence'], terminal=entry))
        _, self.versions = app._timelines(self.archive.root, truth, self.grids)
        op = self.versions[app._task(last), last['operation_version']]
        self.assertEqual((op['end'],op['stop']), (22,25))
        self.parse([dict(last,end_ns=stamp)])
        with self.assertRaisesRegex(ValueError, 'serial lifetime'):
            self.parse([dict(last,end_ns=stamp+1)])

    def test_partial_activity_and_delayed_snapshots(self):
        fields = dict(operation_id='op',operation_version=1,asof_ns=20,complete=False)
        for kind,name,active in [(app.RETURN_FIELDS,'returned_ns',True),
                                 (app.SECONDARY_RESULTS,'used_ns',True),(app.AUDIT,'observed_ns',False)]:
            body = dict(fields,kind=kind,items=[{name:5}])
            self.assertEqual(list(app._activity(body)), [('op',1,5,active)])
        for kind in (app.REQUEST,app.RESULT):
            body = dict(fields,kind=kind,items=[dict(id='some-call')])
            self.assertEqual(list(app._activity(body)), [('op',1,20,False)])
            self.assertFalse(list(app._activity(dict(body,items=[]))))
        queue = dict(kind=app.QUEUE,asof_ns=5,complete=False,items=[dict(operation_id='op')])
        self.assertEqual(list(app._activity(queue)), [('op',None,5,True)])
        self.assertFalse(list(app._activity(dict(queue,items=[]))))

    def test_queue_binds_to_token_within_task_even_when_seen_late(self):
        window = self.records[1]
        def append(task, token):
            body = dict(binding=window['binding'], task_id=task, kind=app.QUEUE, asof_ns=12,
                        complete=False, items=[dict(operation_id=token)])
            pin = self.archive.put('partial-queue',body)
            entry = dict(observation_file='partial-queue', observation_sha256=pin, available_ns=14)
            truth = dict(online_evidence=dict(self.truth['online_evidence'], extra=entry))
            _, self.versions = app._timelines(self.archive.root, truth, self.grids)
        append('peer', window['operation_id'])
        self.parse([window])
        append(window['task_id'], 'another-token')
        self.parse([window])
        append(window['task_id'], window['operation_id'])
        with self.assertRaisesRegex(ValueError, 'observed activity'):
            self.parse([window])

    def test_lost_and_late_preserve_denominators(self):
        self.records[0]['consumer_ns'] = 12
        self.records[2]['outcome'] = 'not_used'
        del self.records[7]  # missing window
        del self.records[4]  # missing consumer record
        result = self.score()
        self.assertEqual(result['status'], 'not_evaluable')
        cell = result['application']['all']
        self.assertEqual(cell['ticks'], 7)
        self.assertEqual(cell['timely_correct'], 3)
        for field in ('not_used', 'late', 'deadline_elapsed', 'interval_ended', 'version_changed',
                      'operation_ended', 'missing_consumer_records', 'missing_operation_windows'):
            self.assertEqual(cell[field], 1, field)

    def test_resolved_deadline_failure(self):
        self.records[0]['consumer_ns'] = 12
        result = self.score()
        self.assertEqual(result['status'], 'criteria_not_met')
        self.assertEqual(result['application']['per_phase']['q1']['timely_correct'], 0)

    def test_no_application_inputs(self):
        self.records.clear()
        result = self.score()
        self.assertEqual(result['status'], 'not_evaluable')
        self.assertEqual(result['application']['all']['missing_consumer_records'], 7)

    def test_lost_seal_or_substituted_source(self):
        pins = self.seal()
        self.archive.put('application-record-0', dict(self.records[0], outcome='not_used'))
        with self.assertRaises(ValueError):
            self.score(pins)
        with self.assertRaises(ValueError):
            self.score(self.seal(review_sha256='0'*64))

    def test_roles_and_chronology(self):
        for role in ('receiver', 'controller', ' ADJUDICATOR ', 'LiFe', 'journal-context_review'):
            with self.subTest(role=role), self.assertRaises(ValueError):
                app._sources(self.archive.root, self.archive.read('autonomy_review.json'), self.truth,
                             self.archive.read('delivery_policy.json'), self.archive.read('cohort_attestation.json'),
                             self.archive.read('primary_records.json'), self.membership,
                             dict(self.plan, consumer_source_id=role))
        self.plan['fixed_utc_ns'] = 20
        with self.assertRaises(ValueError):
            self.score()
        self.plan['fixed_utc_ns'] = 11
        self.index['fixed_utc_ns'] = 30
        with self.assertRaises(ValueError):
            self.score()

    def test_receiver_sealed_before_predictions_still_requires_a_prospective_plan_and_later_index(self):
        # Use a private copy of the archive. Predictions are sealed at 20,
        # the receiver at 12 and the independent review is revealed at 30.
        a = self.archive = fixtures.AutonomyTests()
        self.addCleanup(a.doCleanups)
        a.prepare()
        extend_fixture(a)
        owner = a.read('cohort_attestation.json')
        owner['receiver_fixed_utc_ns'] = 12
        a.put('cohort_attestation.json', owner)
        a.reseal(a.read('primary_records.json'))
        self.plan['plan_sha256'] = a.seals[0]
        self.index.update(predictions_sha256=a.seals[3], receiver_sha256=a.seals[4])
        for plan, index in ((19, 13), (12, 21), (11, 13), (11, 20)):
            self.plan['fixed_utc_ns'] = plan
            self.index['fixed_utc_ns'] = index
            with self.subTest(plan=plan, index=index), self.assertRaisesRegex(
                    ValueError, 'sources must be registered|index must be sealed blind'):
                self.score()
        self.plan['fixed_utc_ns'] = 11
        self.index['fixed_utc_ns'] = 21
        self.assertEqual(self.score()['status'], 'observed_application_criteria_met')

    def parse(self, docs):
        entries = []
        for i, doc in enumerate(docs):
            name = 'unit-' + str(i)
            entries.append(dict(file=name, sha256=self.archive.put(name, doc)))
        return app._records(self.archive.root, self.plan, entries, self.versions, self.rows,
                            self.receipts, set())

    def test_receipt_is_not_use_and_cannot_be_substituted(self):
        record = self.records[0]
        for field, value in (('task_id', 'second'), ('tick_ns', 20), ('clock_domain', 'other'),
                             ('received_ns', 9), ('consumer_ns', 10), ('consumer_ns', True),
                             ('operation_id', 'other'), ('operation_version', True),
                             ('decision_sha256', '1'*64), ('outcome', 'received'),
                             ('source_id', 'receiver'), ('phases', ['q0']), ('unknown', 0)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.parse([dict(record, **{field:value})])
        for doc in (dict(record, record_id='new'), dict(self.records[2], record_id=' U0 ')):
            with self.assertRaises(ValueError):
                self.parse([record, doc])
        with self.assertRaises(ValueError):
            self.parse([dict(self.records[1], end_ns=2)])

    def test_disjoint_losses_and_exclusions(self):
        uses, windows = self.parse(self.records)
        predictions, receipts = deepcopy(self.rows), dict(self.receipts)
        slots = list(predictions)
        predictions.pop(slots[0])
        receipts.pop(slots[0])
        receipts.pop(slots[1])
        uses.pop(slots[0])
        uses.pop(slots[1])
        predictions[slots[2]]['phases'] = ['q0']
        summary, complete, meets = app._measure(
            self.grids, self.truth, self.timeline, self.versions, self.membership, predictions,
            receipts, uses, windows, 2)
        self.assertFalse(complete or meets)
        counts = summary['all']
        self.assertEqual(counts['prediction_exclusion_bounds'], [1, 2])
        self.assertEqual(counts['used_exclusions'], 1)
        self.assertEqual(counts['timely_exclusions'], 1)
        self.assertEqual(counts['missing_predictions'], 1)
        self.assertEqual(counts['missing_receipts'], 1)
        self.assertEqual(counts['timely_correct'], 4)

    def test_each_time_limit_is_exclusive(self):
        uses, windows = self.parse(self.records)
        slot = next(iter(uses))
        key, tick = slot
        for limit in ('deadline_elapsed', 'interval_ended', 'next_tick', 'decision_expired',
                      'operation_ended', 'version_changed', 'inactive_at_tick'):
            with self.subTest(limit=limit):
                versions = deepcopy(self.versions)
                rows = deepcopy(self.rows)
                if limit == 'decision_expired':
                    rows[slot]['valid_until_ns'] = tick+1
                if limit == 'version_changed':
                    versions[key, 1]['end'] = tick+1
                windows[key, 1] = (tick+1 if limit == 'inactive_at_tick' else tick-1,
                                   tick+1 if limit == 'operation_ended' else tick+2)
                cell = app._outcome(slot, 'q1', tick+1 if limit == 'interval_ended' else tick+2,
                                    1 if limit == 'next_tick' else 10,
                                    1 if limit == 'deadline_elapsed' else 2, 1, versions,
                                    rows, self.receipts, uses, windows)
                self.assertEqual(cell[limit], 1)
                self.assertEqual(cell['timely_correct'], 0)

    def test_other_valid_operation_never_gets_credit(self):
        self.records[0].update(operation_id='op-first-2', operation_version=2)
        result = self.score()
        self.assertEqual(result['status'], 'criteria_not_met')
        self.assertEqual(result['application']['all']['wrong_operation'], 1)
        self.assertEqual(result['application']['all']['timely_correct'], 6)

    def test_exact_thresholds(self):
        self.assertTrue(app._meets(app.Counter(ticks=20, timely_correct=16, prediction_exclusions=1)))
        self.assertFalse(app._meets(app.Counter(ticks=20, timely_correct=15)))
        self.assertFalse(app._meets(app.Counter(ticks=20, timely_correct=17, prediction_exclusions=2)))
        self.assertFalse(app._meets(app.Counter()))
