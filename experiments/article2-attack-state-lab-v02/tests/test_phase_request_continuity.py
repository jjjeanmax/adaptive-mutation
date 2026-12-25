"""Independence of request lineages, uncertainty, time and closed history."""
from random import Random
import unittest

from phase_request_history import ALL, LIMIT
from phase_request_continuity import Backup, Forecast, Observer, Recent, Record, choose
from phase_request_recovery import Missing
from phase_request_recurrence import Model
from phase_request_series_boundary import History
from phase_request_series import Link
from test_phase_request_recurrence import fitted, item, put, freq, Parent


def tables(primary=None, fallback=None):
    a = History().append(item(0)).append(item(1,2,method='POST'))
    joint, plain, _ = a.inputs()
    first = {} if primary is None else {joint[0]: primary}
    second = {plain[0]: fallback or freq(0,10)}
    base = Parent([first,second,{}],[500000]*3)
    return fitted()[0], Model(base,{},500000), base


def new(**options):
    return Observer(*tables(),(100,)*5,**options)


class TestContinuity(unittest.TestCase):
    def test_only_absent_cells_use_fallback(self):
        for primary, expect in ((None,2), (freq(5,5),ALL), (freq(10,0),1)):
            obs = Observer(*tables(primary),(100,)*5)
            put(obs,0,item(0))
            result, = put(obs,1,item(1,2,method='POST'))
            self.assertEqual(result.reserve, expect if primary else ALL)
            self.assertEqual(obs.votes,{})
            _, model, parent = tables(primary)
            h = History().append(item(0)).append(item(1,2,method='POST'))
            self.assertEqual(Backup(model,parent).infer(h,False),expect)
            h = History().append(item(0)).append(item(1,method='POST'))
            self.assertEqual(Backup(model,parent).infer(h,False),ALL)

    def test_no_override_for_mismatched_training(self):
        with self.assertRaises(ValueError):
            Backup(tables()[1],tables(freq(10,0))[2])
        for limits in ((0,)*5,(True,)*5,(1,)*4,(1,)*6):
            with self.assertRaises(ValueError):
                Observer(*tables(),limits)

    def test_age_strict_and_saturation(self):
        for q in range(1,6):
            mask = 1 << q
            two = (Recent((), 'GET', 8, 33), Recent((), 'GET', 9, 36))
            self.assertEqual(choose(mask,mask,two,107,'GET',(100,)*5).chosen,mask)
            self.assertEqual(choose(mask,mask,two,108,'GET',(100,)*5).chosen,
                             1 | mask | ((mask<<1)&ALL))
            self.assertEqual(choose(mask,mask,two,108,'POST',(100,)*5).chosen,mask)
        self.assertEqual(choose(6,6,two,500,'GET',(100,)*5),Forecast(6,6,6))

    def test_gap_does_not_refresh(self):
        past = Recent((1,), 'GET', 0, 7)
        missing = past.append(Record(item(1).query, 507, ALL, True))
        self.assertEqual(missing, Recent((1,ALL),'GET',0,7))
        self.assertTrue(missing.supports_quiet())
        self.assertEqual(missing.age(7+LIMIT,'GET'),7+LIMIT)
        self.assertEqual(missing.age(8+LIMIT,'GET'),0)
        self.assertEqual(missing.age(8,'POST'),0)
        self.assertFalse(missing.append(Record(item(2).query, 508, ALL, True)).supports_quiet())

    def test_quiet_requires_every_order(self):
        good = Recent((1,ALL))
        for bad in (Recent(),Recent((1,8)),Recent((ALL,ALL)),Recent((2,1))):
            self.assertEqual(choose(1,ALL,(good,bad),90,'GET',(100,)*5),Forecast())
        self.assertEqual(choose(1,ALL,(good,),90,'GET',(100,)*5),Forecast(ALL,1,1))
        self.assertEqual(choose(4,ALL,(good,),90,'GET',(100,)*5),Forecast())

    def test_shadow_invocation_closed_or_rejected(self):
        obs = new()
        put(obs,10,item(0),after='b')
        self.assertNotIn('a',obs.recent)
        self.assertEqual(obs.begin(20,(Missing('1','b'),),complete=True),(Forecast(),))
        self.assertTrue(obs.finish((Link('1','c'),)))
        self.assertEqual(set(obs.recent),{'c'})
        self.assertEqual(next(iter(obs.recent['c'])).end,10)
        self.assertEqual(obs.begin(30,(item(2,key='b'),),complete=True),(Forecast(),))
        self.assertFalse(obs.valid or obs.recent or obs.votes or obs.ready)
        self.assertEqual(obs.begin(40,(item(3,key='c'),),complete=True),(Forecast(),))

    def test_ambiguous_orders_and_chained_rotation(self):
        obs = new()
        put(obs,2,item(0),item(1,2,method='POST'))
        self.assertEqual({h.method for h in obs.recent['a']},{'GET','POST'})
        same = (item(2), Missing('3','b'), item(4,method='POST',key='c'))
        obs.begin(3,same,complete=True)
        self.assertTrue(obs.finish((Link('3','c'), Link('4','d'),Link('2','b'))))
        self.assertEqual(set(obs.recent),{'d'})
        self.assertEqual({h.start for h in obs.recent['d']},{3})

    def test_cached_matches_all_three_masks_and_order(self):
        for seed in range(5):
            direct, fast = new(prepared=False), new()
            rng = Random(seed)
            for i in range(80):
                key = rng.choice('ab')
                calls, links = [], []
                for j in range(1+int(i%4==0)):
                    k = str(2*i+j)
                    call = item(k,rng.randrange(3),rng.randrange(5),rng.choice(('GET','POST')),key)
                    calls.append(Missing(k,key) if rng.random()<0.1 else call)
                    links.append(Link(k,key))
                a = direct.begin(i*39,tuple(calls),complete=True)
                b = fast.begin(i*39+109,tuple(calls[::-1]),complete=True)
                self.assertEqual(a,b[::-1])
                self.assertTrue(direct.finish(tuple(links)))
                self.assertTrue(fast.finish(tuple(links[::-1])))

    def test_failed_closure_discards_state(self):
        obs = new(prepared=False)
        put(obs,10,item(0))
        obs.begin(11,(item(1),),complete=True)
        self.assertFalse(obs.finish(()))
        self.assertFalse(obs.valid or obs.votes or obs.recent)


if __name__ == '__main__':
    unittest.main()
