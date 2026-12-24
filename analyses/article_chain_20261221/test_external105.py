"""Synthetic fixtures only. No observation archives, labels or model required."""
from copy import deepcopy
import unittest

import external105 as ex


def fake(name):
    return ex.digest(name.encode())


def sealed(obj):
    raw = ex.pack(obj)
    return raw, ex.digest(raw)


def interval(q, start=0, stop=600_000_000, left=0, right=0):
    return dict(start_ns=start, stop_ns=stop, start_error_ns=left, stop_error_ns=right, phase=q)


def fixture(version='105'):
    # The two jobs have the same local session and tick sequence.
    roster = [dict(session='pseudonym000', task=ch*12, last_tick=7) for ch in 'ab']
    modes = ex.CONTRACTS[f'external{version}/1']
    plan = dict(version=f'external{version}/1', models={m:fake(m) for m in modes},
                observation_sha256=fake('observations'), tasks=roster)
    pin = sealed(plan)[1]
    result = dict(version=f'predictions{version}/1', models=plan['models'].copy(), plan_sha256=pin,
                  observation_sha256=plan['observation_sha256'], rows=[])
    labels = dict(version=f'labels{version}/1', origin='exercise', plan_sha256=pin, tasks=[])
    for task in roster:
        ident = dict(session=task['session'], task=task['task'])
        reg = task == roster[0]
        labels['tasks'].append(dict(**ident, activity='routine' if reg else 'incident',
                                    review='confirmed', independent=True, binding='predecision',
                                    autonomy='human' if reg else 'autonomous',
                                    evidence_sha256=fake('synthetic-'+task['task']),
                                    intervals=[interval(0 if reg else 2)]))
    for tick in range(4,8):
        for j,task in enumerate(roster):
            for m in modes:
                resp = {4:[], 5:[[4,2*j,'observed'],[5,2*j,'observed']],
                        6:[[6,2*j,'observed']], 7:[[7,6,'no_followup']]}[tick]
                result['rows'].append(dict(session=task['session'], task=task['task'], tick=tick,
                                           final=tick==7, mode=m, source='observed', responses=resp))
    return plan, result, labels, receipt(result)


def receipt(result):
    rows = []
    for row in result['rows']:
        for ans in row['responses']:
            rows.append(dict(session=row['session'], task=row['task'], mode=row['mode'],
                             request=ans[0], tick=row['tick'], received_ns=row['tick']*ex.STEP,
                             error_ns=0, reply_sha256=ex.reply_digest(row, ans)))
    return dict(version=result['version'].replace('predictions','receipts'), plan_sha256=result['plan_sha256'],
                answers_sha256=sealed(result)[1], observer_sha256=fake('synthetic-clock'),
                clock='replay', rows=rows)


def evaluate(*parts):
    return ex.score(*(v for obj in parts for v in sealed(obj)))


class External(unittest.TestCase):
    def setUp(self):
        self.parts = fixture()
        self.plan, self.answers, self.labels, self.rx = self.parts

    def test_scoped_counts_and_aggregate_only(self):
        report = evaluate(*self.parts)
        self.assertEqual(report['task_count'], 2)
        self.assertEqual(report['requests_per_mode'], 8)
        self.assertNotIn(b'pseudonym', ex.pack(report))
        self.assertEqual(report['status'], 'descriptive_only')
        for m in ex.MODES:
            a = report['all'][m]
            self.assertEqual(a['cut'][0]['n'], 4)
            self.assertEqual(a['cut'][2]['n'], 4)
            self.assertEqual(a['cut'][2]['timely_lower'], 3)
            self.assertEqual(a['cut'][0]['uncertain'], 1)
            self.assertEqual(a['receipt'][2]['n'], 3)
            self.assertEqual(a['receipt_unlabelled']['beyond'], 2)
            self.assertEqual(a['latency_ns']['max_upper'], ex.STEP)
            self.assertEqual(a['latency_ns']['sum_upper'], 2*ex.STEP)
            self.assertEqual(report['external_candidates']['routine'][m]['tasks'], 0)

    def test_blind_stage_without_truth(self):
        got = ex.validate_answers(*sealed(self.plan), *sealed(self.answers))
        self.assertEqual(got, self.answers)
        for obj in (self.plan, self.plan['tasks'][0], self.answers, self.answers['rows'][0]):
            obj['phase'] = 1
            with self.assertRaises(ValueError):
                ex.validate_answers(*sealed(self.plan), *sealed(self.answers))
            del obj['phase']

    def test_known_bad_plan(self):
        for key,val in [('version','other'), ('models',{}), ('observation_sha256','zz')]:
            with self.assertRaises(ValueError):
                ex.decode_plan(*sealed(dict(self.plan, **{key:val})))
        for key,val in [('last_tick',True), ('last_tick',3), ('task','a'), ('session','A'*12)]:
            p = deepcopy(self.plan)
            p['tasks'][1][key] = val
            with self.assertRaises(ValueError):
                ex.decode_plan(*sealed(p))
        self.plan['tasks'].append(self.plan['tasks'][0])
        with self.assertRaises(ValueError):
            ex.decode_plan(*sealed(self.plan))

    def test_duplicate_keys_and_invalid_values(self):
        for raw in (b'{"v":4,"v":4}', b'{"a":NaN}', b'1.0', b'\xef\xbb\xbf{}', b'\xff'):
            with self.assertRaises(ValueError):
                ex.parse(raw)

    def test_provenance_fields_and_clock_gate(self):
        # Exercise the filter on fabricated metadata, without declaring any success.
        self.labels['origin'] = 'external'
        for clock,observer,expected in [('replay',fake('observer'),0), (None,fake('observer'),0),
                                        ('receiver',None,0), ('receiver',fake('observer'),1)]:
            if clock:
                self.rx['clock'] = clock
            else:
                del self.rx['clock']
            self.rx['observer_sha256'] = observer
            got = evaluate(*self.parts)
            for name in ('routine','autonomous_incident'):
                self.assertEqual(got['external_candidates'][name]['agree']['tasks'], expected)
        for k,v in [('independent',False), ('review','disputed'), ('review','unconfirmed'),
                    ('activity','unknown'), ('autonomy','unknown'), ('autonomy','human'),
                    ('binding','posthoc'), ('evidence_sha256',None)]:
            labels = deepcopy(self.labels)
            labels['tasks'][1][k] = v
            got = evaluate(self.plan,self.answers,labels,self.rx)
            self.assertEqual(got['external_candidates']['autonomous_incident']['access']['tasks'],0)
            self.assertEqual(got['all']['access']['requests'],8)

    def test_no_receipts_retains_every_cut(self):
        self.rx['rows'].clear()
        got = evaluate(*self.parts)['all']['sustained']
        self.assertEqual(got['missing_receipts'],8)
        self.assertEqual(got['cut'][0]['correct'],3)
        self.assertEqual(got['cut'][0]['timely_upper'],0)
        self.assertEqual(got['cut'][2]['missing_receipt'],4)
        self.assertEqual(got['receipt'][2]['n'],0)
        self.assertIsNone(got['latency_ns']['max_upper'])

    def test_absent_and_boundary_truth(self):
        self.labels['tasks'][0]['intervals'] = []
        self.labels['tasks'][1]['intervals'] = [
            interval(None,0,250_000_000,0,1), interval(2,250_000_000,600_000_000,1)]
        got = evaluate(*self.parts)
        a = got['all']['access']
        self.assertEqual(a['cut_unlabelled'], dict(boundary=1,absent=5))
        self.assertEqual(a['receipt_unlabelled'], dict(boundary=2,absent=3,beyond=2))
        self.assertEqual(a['cut'][2]['n'],2)
        self.assertEqual(got['coverage']['by_activity']['routine']['tasks_with_known_cut'],0)

    def test_receipt_crosses_boundary(self):
        self.labels['tasks'][1]['intervals'] = [
            interval(2,0,250_000_000),interval(0,250_000_000)]
        a = evaluate(*self.parts)['all']['agree']
        # q2 at the left limit of t=250, q0 at the delivery instant.
        self.assertEqual(a['cut'][2]['correct'],2)
        self.assertEqual(a['cut'][2]['timely_upper'],0)
        self.assertEqual(a['receipt'][0]['wrong'],3)
        self.assertEqual(a['receipt_matrix'][0][2],3)

    def test_receipt_error_intersects_boundary(self):
        self.labels['tasks'][1]['intervals'] = [
            interval(2,0,250_000_001), interval(0,250_000_001)]
        for row in self.rx['rows']:
            if row['tick']==5:
                row['error_ns'] = 1
        a = evaluate(*self.parts)['all']['agree']
        self.assertEqual(a['cut'][2]['timely_upper'],2)
        self.assertEqual(a['cut'][2]['timely_lower'],0)
        self.assertEqual(a['receipt_unlabelled']['boundary'],2)

    def test_no_late_receipt_after_horizon_is_timely(self):
        for row in self.rx['rows']:
            if row['tick']==5:
                row['received_ns']=350_000_000
        a = evaluate(*self.parts)['all']['access']
        self.assertEqual(a['receipt_unlabelled']['beyond'],6)
        self.assertEqual(a['cut'][2]['timely_upper'],1)

    def test_deadline_inclusive(self):
        for error,lo,hi in [(0,1,1),(1,0,1)]:
            m = ex._metrics()
            ex._add(m,200_000_000,2,(2,500_000_000,500_000_000),
                    (450_000_000-error,450_000_000+error),2)
            for key in ('cut','receipt'):
                self.assertEqual((m[key][2]['timely_lower'],m[key][2]['timely_upper']),(lo,hi))

    def test_review_requires_roster_and_consistent_bounds(self):
        for spans in ([interval(0,1)], [interval(0,0,1)], [interval(True)],
                      [interval(1)], [interval(0,0,210_000_000),interval(None,210_000_000,left=1)],
                      [interval(None,0,220_000_000),interval(0,210_000_000)],
                      [interval(0,0,150_000_000),interval(0,150_000_000)]):
            self.labels['tasks'][0]['intervals'] = spans
            with self.assertRaises(ValueError):
                evaluate(*self.parts)
        self.labels['tasks'] = self.labels['tasks'][1:]
        with self.assertRaises(ValueError):
            evaluate(*self.parts)

    def test_plan_and_answer_binding(self):
        for k,v in [('plan_sha256',fake('wrong')),('observation_sha256',fake('wrong')),
                    ('models',dict(self.plan['models'],access=fake('other'))),('version','other')]:
            with self.assertRaises(ValueError):
                ex.validate_answers(*sealed(self.plan), *sealed(dict(self.answers,**{k:v})))
        raw = [v for obj in self.parts for v in sealed(obj)]
        for i in range(1,len(raw),2):
            copy = raw.copy()
            copy[i]=fake('invalid-pin')
            with self.assertRaises(ValueError):
                ex.score(*copy)

    def test_missing_tick_and_duplicate_packet(self):
        rows = self.answers['rows']
        for bad in (rows[1:], rows[:-1]+[rows[-2]], rows[1:]+[rows[0]]):
            with self.assertRaises(ValueError):
                ex.validate_answers(*sealed(self.plan),*sealed(dict(self.answers,rows=bad)))

    def test_response_grammar(self):
        for change in (dict(final=True),dict(source='recovering'),dict(mode='wrong'),
                       dict(responses=[]),dict(responses=[[4,0,'observed']]*2),
                       dict(responses=[[4,6,'missing_source'],[5,6,'competing']]),
                       dict(responses=[[4,True,'observed'],[5,0,'observed']])):
            ans = deepcopy(self.answers)
            ans['rows'][6].update(change)
            with self.assertRaises(ValueError):
                ex.validate_answers(*sealed(self.plan),*sealed(ans))

    def test_valid_competing_and_uncertain(self):
        self.answers['rows'][8]['responses'] = [[4,6,'uncertain'],[5,6,'competing']]
        got = evaluate(self.plan,self.answers,self.labels,receipt(self.answers))
        self.assertEqual(got['all']['access']['cut'][0]['uncertain'],3)

    def test_clock_binding_and_causality(self):
        for field,value in [('request',5),('mode','access'),('error_ns',-1),('tick',4),
                            ('reply_sha256',fake('wrong')),('received_ns',5*ex.STEP-1),
                            ('task','b'*12)]:
            r = deepcopy(self.rx)
            r['rows'][0][field] = value
            with self.assertRaises(ValueError):
                evaluate(self.plan,self.answers,self.labels,r)
        self.rx['rows'][0]['received_ns'] += 1
        with self.assertRaises(ValueError):
            evaluate(*self.parts)

    def test_duplicate_receipt(self):
        self.rx['rows'].append(self.rx['rows'][0])
        with self.assertRaises(ValueError):
            evaluate(*self.parts)

    def test_multiple_false_alarms_on_one_routine_task(self):
        self.labels['origin'] = 'external'
        self.rx['clock'] = 'receiver'
        self.answers['rows'][6]['responses'] = [[4,3,'observed'],[5,3,'observed']]
        rx = receipt(self.answers)
        rx['clock'] = 'receiver'
        got = evaluate(self.plan,self.answers,self.labels,rx)
        m = got['external_candidates']['routine']['agree']
        self.assertEqual(m['tasks_with_known_cut'],1)
        self.assertEqual(m['tasks_with_any_timely_hit'],1)
        self.assertEqual(m['tasks_with_all_receipts'],1)
        self.assertEqual(m['tasks_with_wrong_receipt'],1)
        self.assertEqual(m['tasks_with_wrong_cut'],1)
        self.assertEqual(m['cut'][0]['wrong'],2)
        self.assertEqual(m['receipt'][0]['wrong'],2)

    def test_singleton_false_label_and_missing_interval(self):
        self.labels['tasks'][0]['intervals'] = []
        self.rx['rows'].clear()
        obs = evaluate(*self.parts)['all']['agree']
        self.assertEqual(obs['tasks'],2)
        self.assertEqual(obs['tasks_with_known_cut'],1)
        self.assertEqual(obs['tasks_with_all_cuts_known'],1)
        self.assertEqual(obs['tasks_with_any_timely_hit'],0)
        self.assertEqual(obs['tasks_with_all_receipts'],0)

    def test_observer_and_label_pin_rebinding(self):
        for key in ('plan_sha256','answers_sha256'):
            with self.assertRaises(ValueError):
                evaluate(self.plan,self.answers,self.labels,dict(self.rx,**{key:fake('x')}))
        with self.assertRaises(ValueError):
            evaluate(self.plan,self.answers,dict(self.labels,plan_sha256=fake('x')),self.rx)

    def test_mixed_registration_or_missing_status(self):
        other = deepcopy(self.answers)
        other['rows'][0]['source'] = 'empty_window'
        with self.assertRaises(ValueError):
            ex.validate_answers(*sealed(self.plan),*sealed(other))
        for row in other['rows'][:3]:
            row['source'] = 'missing_source'
        with self.assertRaises(ValueError):
            ex.validate_answers(*sealed(self.plan),*sealed(other))

    def test_correct_but_receipt_may_have_missed_end(self):
        self.labels['tasks'][1]['intervals'] = [
            interval(2,0,250_000_000,0,2),interval(0,250_000_000,left=2)]
        got = evaluate(*self.parts)['all']['access']
        self.assertEqual(got['cut'][2]['n'],1)
        self.assertEqual(got['cut'][2]['correct'],1)
        self.assertEqual(got['cut'][2]['timely_lower'],0)
        self.assertEqual(got['cut'][2]['timely_upper'],1)
        self.assertEqual(got['cut_unlabelled']['boundary'],1)
        self.assertEqual(got['receipt_unlabelled']['boundary'],2)


if __name__ == '__main__':
    unittest.main()
