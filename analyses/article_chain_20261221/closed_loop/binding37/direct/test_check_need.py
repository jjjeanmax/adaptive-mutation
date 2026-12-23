from unittest import TestCase

from check_need import AGE, Decision, SEALS, analyze, evaluate, load, observe, route, witnesses


class NeedTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.archives = {name: load(name) for name in SEALS}
        cls.answers = {name: analyze(rows) for name,rows in cls.archives.items()}

    def test_equal_answers_do_not_prove_correctness(self):
        for j in range(1,6):
            op = 'q' + str(j)
            for code in ('0000','1111','0001','1110'):
                self.assertEqual(route(op, code, 'selective'), Decision(True, ('q0', op)))
            self.assertEqual(route(op, '0000', 'conflict').roles, ('q0',))
            self.assertEqual(route(op, '111?', 'selective').roles, (op,))
            self.assertEqual(route(op, '0011', 'selective').roles, (op,))
            for unknown in ('??01','?011','001?'):
                self.assertTrue(route(op, unknown, 'selective').query)
        with self.assertRaises(ValueError):
            route('q1', '1234', 'all')

    def test_hidden_reference_and_mode_cannot_change_calls(self):
        for rows in self.archives.values():
            masked = [dict(age=r['age'], op=r['op'], applied=r['applied']) for r in rows]
            self.assertEqual(observe(masked,'selective'), observe(rows,'selective'))
            for r, decision in zip(rows,observe(rows,'selective')):
                if r['age'] >= AGE:
                    self.assertFalse(decision.query)
                    self.assertEqual(len(decision.roles), 6)

    def test_necessity_of_each_queried_cell_by_counting_all_three_local_choices(self):
        for name, rows in self.archives.items():
            decisions = observe(rows,'selective')
            forced = witnesses(rows)
            self.assertEqual(len(forced),20)
            # Directly score every choice for each queried group while giving
            # every other query the best possible result. No quota trade-off.
            from bounds import project
            cells = {}
            for i, (r, d) in enumerate(zip(rows, decisions)):
                if d.query:
                    op = 'q'+str(r['op'])
                    cells.setdefault((op,project(r['applied'],op)), []).append(i)
            self.assertEqual({op+'/'+code for op,code in cells},set(forced))
            for (op, code), indices in cells.items():
                for roles in [('q0',),(op,),('q0',op)]:
                    revised = decisions.copy()
                    for i in indices:
                        revised[i] = Decision(False,roles)
                    result = evaluate(rows, revised, 0)
                    self.assertTrue(any('/' in x for x in result['fail']), (name,op,code,roles))
                    self.assertFalse(result['feasible'])

    def test_actual_without_extra_source(self):
        for name, data in self.answers.items():
            first = name == 'observed'
            a = data['rules']['selective']['absent']
            self.assertEqual(a['calls'], 2400 if first else 2388)
            self.assertEqual(a['total'], [3200,0,2400] if first else [3172,0,2428])
            self.assertEqual(a['changes'], [320,560] if first else [311,560])
            self.assertFalse(a['feasible'])
            self.assertEqual(a['min_slack_ns'], 204500887 if first else 1105266)

    def test_no_rescue_on_conflict_only_even_with_perfect_replies(self):
        for name, data in self.answers.items():
            r = data['rules']['conflict']
            self.assertNotIn('max_delay_ns', r)
            self.assertEqual(r['ideal_zero']['total'],
                             [5200,400,0] if name=='observed' else [5162,398,40])
            self.assertFalse(r['ideal_zero']['feasible'])

    def test_boundary_and_constraining_cell(self):
        for name, data in self.answers.items():
            first = name == 'observed'
            result = data['rules']['selective']
            self.assertEqual(result['max_delay_ns'],233688835 if first else 230742830)
            self.assertTrue(result['at_limit']['feasible'])
            self.assertEqual(result['at_limit']['changes'],[504,560] if first else [499,560])
            self.assertFalse(result['next_ns']['feasible'])
            key = 'shared_grant/q5' if first else 'shared_grant/q2'
            self.assertEqual(result['next_ns']['failed_counts'], {key:{'correct':31,'unresolved':9}})

    def test_querying_everything_hits_transition_constraint(self):
        for name,data in self.answers.items():
            r = data['rules']['all']
            self.assertEqual(r['max_delay_ns'],233304296 if name=='observed' else 230563324)
            self.assertEqual(r['at_limit']['changes'],[448,560])
            self.assertEqual(r['next_ns']['changes'],[447,560])
            self.assertEqual(r['next_ns']['fail'],[])
            self.assertFalse(r['next_ns']['feasible'])

    def test_missing_and_invalid_time(self):
        rows = self.archives['observed']
        decisions = observe(rows, 'all')
        for delay in (-1, True, 0.1):
            with self.assertRaises(ValueError):
                evaluate(rows, decisions, delay)
        with self.assertRaises(ValueError):
            evaluate(rows[:-1], decisions, 0)
