"""Cross-check cached visible forecasts against direct inference on the same streams."""
from itertools import product
from random import Random
import unittest

from phase_request_history import ALL
from phase_request_series import Link
from phase_request_recovery import Missing
from phase_request_visible import Estimate, Receiver
from phase_request_visible_ready import MAX_CELLS, MAX_PAIRS, Prepared
from test_phase_request_recurrence import fitted, item
from test_phase_request_recovery import alternating
from test_phase_request_visible import recurrence_only


def identity(call):
    if type(call) is Missing:
        return call.request, call.before
    return call.query.request, call.query.before


class TestPreparedVisible(unittest.TestCase):
    def pair(self, models=None):
        models = models or recurrence_only()
        self.direct = Receiver(*models)
        self.fast = Prepared(*models)
        self.t = 0

    def send(self, *calls, links=None, rc=False, rl=False):
        if links is None:
            links = tuple(Link(*identity(c)) for c in calls)
        expected = self.direct.begin(self.t, calls, complete=True)
        actual = self.fast.begin(self.t, calls[::-1] if rc else calls, complete=True)
        self.assertEqual(expected, actual[::-1] if rc else actual)
        self.assertTrue(self.direct.finish(links))
        self.assertTrue(self.fast.finish(links[::-1] if rl else links))
        self.assertTrue(self.direct.valid and self.fast.valid)
        self.t += 1
        return expected

    def test_empty_and_all_missing_then_first_visible(self):
        self.pair()
        self.assertFalse(self.fast.ready)
        self.assertEqual(self.send(Missing('sample','a')), (Estimate(),))
        self.assertEqual(self.fast.objects['a'],set())
        self.assertEqual(self.send(Missing('1','a'),Missing('2','a')),
                         (Estimate(), Estimate()))
        self.assertEqual(self.send(item(3)), (Estimate(),))
        self.assertEqual(self.send(item(4,2)), (Estimate(ALL,2,ALL),))
        self.assertEqual(self.send(item(5,3)), (Estimate(ALL,2,2),))

    def test_reserved_names_and_observed_record_on_tied_group(self):
        self.pair()
        self.send(item(1,0))
        self.send(item(2,1))
        self.assertEqual(self.send(Missing('sample','a'), item(3,0), rc=True),
                         (Estimate(), Estimate(1,1,1)))
        # Placeholder 'sample' must never mark *table preparation* as missing.
        self.assertEqual(self.send(item(4,2)), (Estimate(ALL,2,2),))

    def test_new_and_old_objects_after_both_counters_saturate(self):
        self.pair()
        self.send(Missing('lost','a'))
        for i in range(10):
            self.send(item(i,i%5,i))
        self.assertIn(-1,self.fast.ready['a'][0])
        self.assertEqual(self.send(item(10,0,0),item(11,0,10),rc=True),
                         (Estimate(ALL,1,1), Estimate(ALL,2,2)))
        self.assertEqual(self.send(item(12,101,0)), (Estimate(ALL,2,2),))

    def test_freshness_and_removal_of_the_last_copy(self):
        self.pair()
        self.send(Missing('m','a'))
        self.send(item(0,0))
        self.send(item(1,1))
        self.assertEqual(self.send(item(2,2)),(Estimate(ALL,2,2),))
        self.assertEqual(self.send(item(3,2)),(Estimate(ALL,1,ALL),))
        self.assertEqual(self.send(item(4,2)),(Estimate(ALL,1,1),))

    def test_chained_rotation_preserves_only_terminal_and_unrelated_tables(self):
        self.pair()
        self.send(item(0), item(1,3,key='other'))
        untouched = self.fast.ready['other']
        calls = (item(2,2,key='b'), Missing('3','a'), item(4,3,key='c'))
        links = (Link('3','b'),Link('2','c'),Link('4','d'))
        self.send(*calls,links=links,rc=True,rl=True)
        self.assertEqual(set(self.fast.ready), {'other','d'})
        self.assertIs(self.fast.ready['other'],untouched)
        self.assertEqual(self.send(item(5,4,key='d')), (Estimate(ALL,2,2),))
        self.assertEqual(self.fast.begin(self.t,(item(6,key='a'),),complete=True),
                         (Estimate(),))
        self.assertFalse(self.fast.valid or self.fast.ready)

    def test_reject_invalid_group_and_link_without_stale_predictions(self):
        for fault in ('missing_mark','duplicate','bad_link','empty','stale'):
            self.pair()
            self.send(item(0))
            self.send(item(1,2))
            self.assertTrue(self.fast.ready)
            if fault == 'bad_link':
                self.fast.begin(self.t,(item(2),),complete=True)
                self.assertFalse(self.fast.finish((Link('not2','a'),)))
            else:
                calls = {'missing_mark':(item(2),), 'duplicate':(item(1),),
                         'empty':(), 'stale':(item(2),)}[fault]
                actual = self.fast.begin(self.t - int(fault == 'stale'), calls,
                                         complete=fault!='missing_mark')
                self.assertEqual(actual, (Estimate(),)*len(calls))
            self.assertFalse(self.fast.valid or self.fast.ready)
            self.assertEqual(self.fast.begin(self.t+1,(item(3),),complete=True),
                             (Estimate(),))

    def test_pair_capacity_fallback_keeps_the_complete_history(self):
        self.pair()
        for i in range(MAX_PAIRS):
            self.send(item(i,i%2,i))
        self.assertEqual(len(self.fast.objects['a']),MAX_PAIRS)
        self.assertIsNotNone(self.fast.ready['a'])
        self.send(item(MAX_PAIRS,0,MAX_PAIRS))
        self.assertIsNone(self.fast.ready['a'])
        self.assertEqual(self.send(item(MAX_PAIRS+1,0,0),item(MAX_PAIRS+2,1,0)),
                         (Estimate(1,1,1),Estimate(2,2,2)))
        self.assertIsNone(self.fast.ready['a'])

    def test_cell_capacity_fallback_is_local_to_one_lineage(self):
        self.pair()
        self.send(item('other',key='other'))
        # One generic row plus one known and one unseen object per host.
        hosts = (MAX_CELLS-1)//2
        for i in range(hosts):
            self.send(item(i,i))
        if MAX_CELLS % 2 == 0:
            self.send(item('edge',hosts-1,1))
        self.assertEqual(sum(map(len,self.fast.ready['a'].values())),MAX_CELLS)
        self.send(item('over',hosts))
        self.assertIsNone(self.fast.ready['a'])
        self.assertIsNotNone(self.fast.ready['other'])
        self.send(item('repeat',0),item('new',2,key='other'))

    def test_permutation_and_seeded_streams(self):
        for models, rc, rl in product((fitted(), alternating(), recurrence_only()),
                                      (False,True), (False,True)):
            self.pair(models)
            random = Random(167)
            name = 'a'
            predicted = 0
            for t in range(72):
                calls = []
                for i in range(1+int(t%5 == 0)):
                    request = f'{t}/{i}'
                    if random.randrange(6)==0:
                        calls.append(Missing(request,name))
                    else:
                        calls.append(item(request,random.randrange(5),random.randrange(4),
                                          random.choice(('GET','POST')),name))
                links = [Link(*identity(c)) for c in calls]
                if t%13==12:
                    name = f'k{t}'
                    links[-1] = Link(links[-1].request,name)
                out = self.send(*calls,links=tuple(links),rc=rc,rl=rl)
                predicted += sum(e.visible.bit_count()==1 for e in out)
            self.assertGreater(predicted,0)
