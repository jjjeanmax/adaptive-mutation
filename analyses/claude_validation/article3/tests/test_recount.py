"""Tests for recount.py: pure helpers first, then the primary records if present."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import recount  # noqa: E402


class Helpers(unittest.TestCase):
    def test_nearest_rank(self):
        self.assertEqual(recount.nearest_rank([5, 1, 3], 50), 3)
        self.assertEqual(recount.nearest_rank(list(range(1, 321)), 95), 304)
        self.assertEqual(recount.nearest_rank([7], 95), 7)
        with self.assertRaises(ValueError):
            recount.nearest_rank([], 50)

    def test_stale_coordinates(self):
        self.assertEqual(recount.stale_coordinates_reserve(['s']), frozenset('e'))
        self.assertEqual(recount.stale_coordinates_reserve(['e', 's']), frozenset())
        self.assertEqual(recount.stale_coordinates_pilot(dict(retry='fresh', need='e')), frozenset())
        self.assertEqual(recount.stale_coordinates_pilot(dict(retry='wait', need='s')), frozenset('s'))

    def test_change_hits_only_the_kept_coordinate(self):
        self.assertTrue(recount.change_hits(True, False, frozenset('e')))
        self.assertFalse(recount.change_hits(True, False, frozenset('s')))
        self.assertTrue(recount.change_hits(False, True, frozenset('s')))
        self.assertFalse(recount.change_hits(False, False, frozenset('es')))
        self.assertFalse(recount.change_hits(True, True, frozenset()))

    def test_order_state(self):
        self.assertEqual(recount.order_state('a', 'a', 'a'), 'match')
        self.assertEqual(recount.order_state('b', 'a', 'a'), 'different')
        self.assertEqual(recount.order_state(None, 'a', 'a'), 'absent')
        self.assertEqual(recount.order_state('a', 'a', 'c'), 'conflict')
        self.assertEqual(recount.order_state(None, 'a', 'c'), 'conflict')

    def test_service_facts_are_separate(self):
        self.assertEqual(recount.service_state(0, 0), dict(error_free=True, strict_norm=True, loose_norm=True))
        self.assertEqual(recount.service_state(1, 0), dict(error_free=False, strict_norm=False, loose_norm=True))
        self.assertEqual(recount.service_state(0, 1), dict(error_free=True, strict_norm=False, loose_norm=False))
        self.assertEqual(recount.service_state(2, 0)['loose_norm'], False)

    def test_pair_class_keeps_unknown_and_requires_norm(self):
        self.assertEqual(recount.pair_class(0, 1, True, True), 'favourable')
        self.assertEqual(recount.pair_class(0, 1, True, False), 'unfavourable')
        self.assertEqual(recount.pair_class(1, 1, True, True), 'unfavourable')
        self.assertEqual(recount.pair_class(0, 0, True, True), 'unfavourable')
        self.assertEqual(recount.pair_class(None, 1, True, True), 'unknown')
        self.assertEqual(recount.pair_class(0, None, True, True), 'unknown')

    def test_paired_table_has_all_outcomes(self):
        f, u, n = 'favourable', 'unfavourable', 'unknown'
        left = dict(a=f, b=f, c=u, d=u, e=n)
        right = dict(a=f, b=u, c=f, d=u, e=f)
        self.assertEqual(recount.paired_table(left, right),
                         dict(only_first=1, only_second=1, both=1, neither=1, unknown=1, n=5))
        with self.assertRaises(ValueError):
            recount.paired_table(dict(a=f), dict(b=f))

    def test_five_slot_projection(self):
        self.assertEqual(recount.five_slot_projection([410, 'renewed', 200, 200]), 'reached')
        self.assertEqual(recount.five_slot_projection([200, 200, 200, 'done']), 'reached')
        self.assertEqual(recount.five_slot_projection([410, 410, 410, 410]), 'not_reached')
        self.assertEqual(recount.five_slot_projection([200, 410, 'renewed', 410]), 'not_derivable')


def episode_of_four_slots(statuses=(200, 200, 200, 'done')):
    """Rows sent by the client, the receiver's replies and the database rows of one consistent episode."""
    who = dict(session='s', task='t', operation='o')
    rows, receipts, db_rows, count = [], [], [], 0
    for slot, status in enumerate(statuses, 1):
        task = dict(status=status)
        if status == 200:
            count += 1
            task.update(part=count, value='v%d' % count)
        row = dict(slot=slot, task=task, work=dict(status=200, total=1, value='w'))
        payload = recount.canonical(row)
        rows.append(row)
        receipts.append(dict(reply=dict(answer=dict(slot=slot, count=count, complete=count == 3,
                                                    payload_sha=hashlib.sha256(payload).hexdigest()))))
        db_rows.append((slot, payload, task.get('value')))
    return who, rows, receipts, db_rows


class ReceiverDatabase(unittest.TestCase):
    def test_third_fragment_slot(self):
        self.assertEqual(recount.third_fragment_slot([(1, b'', 'a'), (2, b'', 'b'), (3, b'', 'c'), (4, b'', None)]), 3)
        self.assertEqual(recount.third_fragment_slot([(1, b'', None), (2, b'', None), (3, b'', 'a'), (4, b'', 'b')]), None)
        self.assertEqual(recount.third_fragment_slot([(1, b'', None), (2, b'', 'a'), (3, b'', 'b'), (4, b'', 'c')]), 4)
        self.assertIsNone(recount.third_fragment_slot([]))

    def test_consistent_episode_passes_every_check(self):
        who, rows, receipts, db_rows = episode_of_four_slots()
        facts = recount.database_checks(db_rows, ('s', 't', 'o'), who, receipts, rows)
        self.assertEqual(facts, dict(four_rows=True, binding=True, payload=True, fragments=True, completion_slot=True))
        who, rows, receipts, db_rows = episode_of_four_slots((410, 'renewed', 200, 200))
        self.assertTrue(all(recount.database_checks(db_rows, ('s', 't', 'o'), who, receipts, rows).values()))

    def test_each_difference_is_reported(self):
        who, rows, receipts, db_rows = episode_of_four_slots()
        check = lambda d, binding=('s', 't', 'o'): recount.database_checks(d, binding, who, receipts, rows)
        self.assertFalse(check(db_rows[:3])['four_rows'])
        self.assertFalse(check(db_rows, ('s', 't', 'x'))['binding'])
        self.assertFalse(check(db_rows, None)['binding'])
        changed = [db_rows[0], (2, db_rows[1][1] + b' ', db_rows[1][2])] + db_rows[2:]
        self.assertFalse(check(changed)['payload'])
        lost = db_rows[:2] + [(3, db_rows[2][1], None)] + db_rows[3:]
        facts = check(lost)
        self.assertFalse(facts['fragments'])
        self.assertFalse(facts['completion_slot'])

    def test_a_difference_makes_the_recount_inconsistent(self):
        good = dict(integrity=dict(mismatched=[]), journal_mismatches=0,
                    receiver_database=dict(episodes=4, all_checks=4, outcome_equal_to_receiver_reply=4))
        self.assertEqual(recount.consistency(dict(a=good, pilot=dict(good, receiver_database=None))),
                         dict(consistent=True, problems=[]))
        for change in (dict(all_checks=3), dict(outcome_equal_to_receiver_reply=3)):
            bad = copy.deepcopy(good)
            bad['receiver_database'].update(change)
            out = recount.consistency(dict(a=bad))
            self.assertFalse(out['consistent'])
            self.assertEqual(len(out['problems']), 1)
        self.assertFalse(recount.consistency(dict(a=dict(good, journal_mismatches=1)))['consistent'])
        self.assertFalse(recount.consistency(dict(a=dict(good, integrity=dict(mismatched=['x']))))['consistent'])


@unittest.skipUnless((recount.ROOT / recount.LOOP / 'contrast26' / 'observed' / 'calls.jsonl').is_file(),
                     'primary records are not available')
class PrimaryRecords(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.full = recount.build(recount.ROOT)
        cls.r = cls.full['series']
        cls.h = recount.historical(recount.ROOT)

    def test_stored_json_equals_a_fresh_run(self):
        stored = json.loads((recount.HERE / 'recount.json').read_text(encoding='utf-8'))
        fresh = json.loads(json.dumps(self.full, sort_keys=True))
        for key in ('series', 'consistency', 'historical', 'evidence_kind'):      # commits and clock need --git
            self.assertEqual(fresh[key], stored[key], key)

    def test_outcome_is_taken_from_the_receiver_database_and_checked(self):
        self.assertEqual(self.full['consistency'], dict(consistent=True, problems=[]))
        for name, episodes in (('reservation', 800), ('contrast26', 960)):
            db = self.r[name]['receiver_database']
            self.assertEqual(db['episodes'], episodes)
            for check in ('all_checks', 'four_rows', 'binding', 'payload', 'fragments', 'completion_slot',
                          'outcome_equal_to_receiver_reply'):
                self.assertEqual(db[check], episodes, (name, check))
            self.assertEqual(db['different'], [])
        for name in ('pilot1', 'pilot2'):
            self.assertIsNone(self.r[name]['receiver_database'])       # the pilots have no database

    def test_not_completed_tasks_by_type(self):
        expected = dict(pilot1=(31, 17), pilot2=(23, 0), reservation=(42, 34), contrast26=(48, 16))
        total = [0, 0]
        for name, (extra, regular) in expected.items():
            t = self.r[name]['contingency_by_task']
            got = (t['extra_goal']['hit/not_reached'], t['regular']['hit/not_reached'])
            self.assertEqual(got, (extra, regular), name)
            self.assertEqual(sum(got), self.r[name]['contingency']['hit/not_reached'], name)
            for part in t.values():
                self.assertEqual(part['hit/reached'] + part['no_hit/not_reached'] + part['hit/unknown']
                                 + part['no_hit/unknown'], 0, name)
            total[0] += extra
            total[1] += regular
        self.assertEqual(total, [144, 67])

    def test_pilot1_norm_of_the_pilot_and_strict_norm(self):
        r = self.r['pilot1']['routine_service']
        self.assertEqual((r['routine_tasks'], r['lost']), (80, 17))
        self.assertEqual((r['loose_norm_met'], r['lost_with_loose_norm_met']), (80, 17))
        self.assertEqual((r['strict_norm_met'], r['lost_with_strict_norm_met']), (48, 0))
        self.assertEqual(r['lost_with_exactly_one_background_error'], 17)

    def test_files_match_their_index(self):
        for name, s in self.r.items():
            self.assertEqual(s['integrity']['mismatched'], [], name)
            self.assertEqual(s['journal_mismatches'], 0, name)

    def test_contrast26(self):
        s = self.r['contrast26']
        self.assertEqual((s['episodes'], s['exchanges'], s['receiver_rows']), (960, 13440, 3840))
        p = s['policies']
        self.assertEqual((p['static']['extra_not_reached'], p['static']['routine_completed']), (0, 160))
        for arm in ('phase', 'observable'):
            self.assertEqual((p[arm]['extra_not_reached'], p[arm]['routine_lost']), (24, 8))
            self.assertEqual(p[arm]['applied'], dict(a0=240, aE=40, aS=40))
            self.assertEqual(s['favourable_pairs'][arm], dict(favourable=24, unfavourable=136))
        d = s['phase_vs_observable']
        self.assertEqual(d['decisions']['same_all'], 320)
        self.assertEqual(d['pairs'], dict(only_first=0, only_second=0, both=24, neither=136, unknown=0, n=160))
        self.assertEqual(s['recognition_phase_arm']['all'],
                         dict(ambiguous=80, assigned=320, correct_in_time=180, excluded=60))

    def test_goal_missed_iff_kept_coordinate_changed(self):
        expected = dict(pilot1=(48, 112), pilot2=(23, 137), reservation=(76, 724), contrast26=(64, 896))
        for name, (hit, rest) in expected.items():
            c = self.r[name]['contingency']
            self.assertEqual((c['hit/not_reached'], c['no_hit/reached']), (hit, rest), name)
            self.assertEqual(c['hit/reached'] + c['no_hit/not_reached'] + c['hit/unknown'] + c['no_hit/unknown'], 0)

    def test_routine_loss_with_clean_background(self):
        self.assertEqual(self.r['contrast26']['routine_service']['lost_with_error_free_background'], 16)
        r = self.r['reservation']['routine_service']
        self.assertEqual((r['norm_met'], r['lost_with_norm_met'], r['lost']), (390, 24, 34))
        self.assertEqual(self.r['pilot1']['routine_service']['lost_with_norm_met'], 17)

    def test_pilot_tables(self):
        p = self.r['pilot1']['policies']
        got = {a: (p[a]['extra_not_reached_with_norm'], p[a]['routine_completed_with_norm'], p[a]['background_errors'])
               for a in p}
        self.assertEqual(got, dict(P0=(0, 10, 0), periodic=(4, 6, 18), random=(4, 6, 18), Prule=(4, 6, 18),
                                   Pstate=(4, 9, 7), PI_obs=(3, 7, 6), PI_phase=(5, 9, 7), oracle=(7, 10, 9)))
        p = self.r['pilot2']['policies']
        got = {a: (p[a]['extra_not_reached_with_norm'], p[a]['routine_completed_with_norm'], p[a]['background_errors'])
               for a in p}
        self.assertEqual(got, dict(P0=(0, 10, 0), PI_obs=(0, 10, 0), G_obs=(0, 10, 0), G_use=(5, 10, 10),
                                   G_new=(5, 10, 10), Pstate=(5, 10, 10), PI_phase=(4, 10, 8), oracle=(4, 10, 8)))

    def test_reservation(self):
        s = self.r['reservation']
        self.assertEqual((s['episodes'], s['exchanges'], s['receiver_rows']), (800, 11200, 3200))
        self.assertEqual(s['linked_vs_direct']['decisions']['same_all'], 160)
        fav = {a: v.get('favourable', 0) for a, v in s['favourable_pairs'].items()}
        self.assertEqual(fav, dict(static=0, phase=12, linked=10, direct=10, reactive=0))

    def test_historical_deadline_scan(self):
        self.assertEqual(self.h['families'], 174)
        self.assertTrue(all(v == 174 for v in self.h['goals_reached'].values()))
        self.assertEqual((self.h['exact_max_prevented'], self.h['prevented_at_1_33'], self.h['prevented_at_1_75']),
                         (116, 116, 0))
        self.assertEqual(self.h['extra_client_operations'], {'0': 29, '2': 145})


if __name__ == '__main__':
    unittest.main()
