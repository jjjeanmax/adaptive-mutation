"""Only anonymous intake, binding and private model counters."""
import itertools
import unittest

from phase_request_series import (ALL, Query, State, Intake, Link, Observer, Estimate,
                                  Model, supported_key, advance, FRESH, NAMES)


def call(req, method='GET', obj=0, svc=0, before='old'):
    return Intake(Query(str(req), before, obj, method), svc)


def fitted():
    tables = [{}, {}, {}]
    for seq, phase in [('GP', 2), ('PG', 3), ('GPG', 4), ('PGP', 0)]:
        state = State()
        for i, method in enumerate(seq):
            state = state.append(call(i, 'GET' if method == 'G' else 'POST'))
        for tab, keys in zip(tables, state.inputs()):
            tab[keys[0]] = tuple(10*int(i == phase) for i in range(6))
    return Model(tables, (610000,)*3)


def feed(obs, t, calls, after=None):
    outputs = obs.begin(t, calls, complete=True)
    links = tuple(Link(row.query.request, after or row.query.before) for row in calls)
    if not obs.finish(links):
        raise AssertionError('unexpected rejection')
    return outputs


class SeriesFeatures(unittest.TestCase):
    def test_saturated_counts_and_cross_service_objects(self):
        state = State().append(call(0, 'POST'))
        rows = [call(i, obj=i//3, svc=i%5) for i in range(100)]
        for i, item in enumerate(rows):
            state = state.append(item)
            part = state.inputs()[0][0][-1]
            self.assertEqual(part, (0, min(i+1, 4), min(i+1, 4), min(i+1, 4)))
        self.assertEqual(state.tail[-1].resources, ())
        self.assertEqual(state.tail[-1].hosts, ())

    def test_matches_raw_run_counts(self):
        for bits in itertools.product((0, 1), repeat=7):
            state = State()
            rows = []
            for i, b in enumerate(bits):
                x = call(i, 'POST' if b else 'GET', i%3, i%2)
                rows.append(x)
                state = state.append(x)
            expected = []
            for verb, records in itertools.groupby(rows, key=lambda x:x.query.method):
                g = list(records)
                expected.append((int(verb == 'POST'), min(4,len(g)),
                                 min(4,len({(z.service,z.query.resource) for z in g})),
                                 min(4,len({z.service for z in g}))))
            for width, keys in zip((4,3,2), state.inputs()):
                target = tuple(tuple(a[:width] for a in expected[-n:])
                               for n in (3,2) if len(expected)>=n)
                self.assertEqual(keys, target)

    def test_guards_one_service_only(self):
        m = fitted()
        state = State().append(call(1))
        self.assertEqual(m.infer(state), Estimate())
        self.assertEqual(m.infer(state.append(call(2,'POST'))), Estimate(ALL,4,4,4))
        self.assertEqual(m.infer(state.append(call(2,'POST',svc=3))), Estimate(4,4,4,4))
        a = state.append(call(2,'POST')).append(call(3)).append(call(4,'POST'))
        self.assertEqual(m.infer(a).guarded,1)

    def test_parameter_validation(self):
        for key in [(), ((0,1),), ((1,1),(1,3)), ((0,2),(1,0)), ((0,1),(1,True))]:
            self.assertFalse(supported_key(key, 2))
        self.assertFalse(supported_key(((1,2,1,2),(0,1,1,1)),4))
        with self.assertRaises(ValueError):
            Model([{}, {}, {}], (500000, True, 500000))
        with self.assertRaises(ValueError):
            Model([{}, {}, {((0,1),(1,1)):(0,0,9,0,0,0)}], (500000,)*3)

    def test_rename_and_order(self):
        def replay(offset, delay):
            obs = Observer(fitted())
            return [feed(obs, (i+1)*delay,
                         (call(i+offset,m, obj=i+offset, svc=(i%2)+offset,
                               before=str(offset)),))
                    for i,m in enumerate(['GET','POST','GET','POST'])]
        self.assertEqual(replay(0,1),replay(50,777))

    def test_alternatives_cover_both_orders(self):
        a,b = call(1),call(2,'POST',svc=1)
        c = call(3)
        replies = []
        for x,y in ((a,b),(b,a)):
            obs = Observer(fitted())
            self.assertEqual(feed(obs,1,(x,y)),(Estimate(),Estimate()))
            self.assertEqual(len(obs.histories['old']),2)
            replies.append(feed(obs,2,(c,))[0])
        self.assertEqual(replies[0], replies[1])
        for x,y in ((a,b),(b,a)):
            state = State().append(x).append(y).append(c)
            for m,possible in zip(fitted().infer(state), replies[0]):
                self.assertEqual(possible & m, m)

    def test_binding_chain_and_parallel_views(self):
        items = (call(1), call(2,'POST',before='mid'),call(3,before='new'))
        links = (Link('1','mid'),Link('2','new'),Link('3','new'))
        for order in itertools.permutations(items):
            obs = Observer(fitted())
            self.assertEqual(obs.begin(0,order,complete=True),(Estimate(),)*3)
            self.assertTrue(obs.finish(links[::-1]))
            self.assertEqual(obs.closed,{'old','mid'})
            self.assertEqual(set(obs.histories),{'new'})
            self.assertEqual(feed(obs,1,(call(4,'POST',before='new'),))[0].guarded,1)

    def test_rotation_after_old_key_calls(self):
        group = ((call(1),Link('1','new')),(call(2,'POST'),Link('2','old')))
        after,states = advance(FRESH,group)
        self.assertEqual(after,'new')
        self.assertEqual(states,frozenset({State().append(call(2,'POST')).append(call(1))}))

    def test_gap_or_invalid_stays_uncertain(self):
        for tick, items, good in [(0,(call(1),),False),(True,(call(1),),True),
                                  (0,(call(1),call(1)),True),(0,(call(1,svc=True),),True),
                                  (0,(call(1),call(2),call(3)),True)]:
            obs = Observer(fitted())
            self.assertEqual(obs.begin(tick,items,complete=good),(Estimate(),)*len(items))
            self.assertFalse(obs.valid)
            self.assertEqual(obs.begin(4,(call(8),),complete=True),(Estimate(),))
            self.assertFalse(obs.finish((Link('8','old'),)))

    def test_cycle_fork_merge_duplicate_and_reuse(self):
        a,b,c = call(1),call(2,before='other'),call(2)
        for group, links in [
            ((a,b),(Link('1','other'),Link('2','old'))),
            ((a,b),(Link('1','new'),Link('2','new'))),
            ((a,c),(Link('1','new'),Link('2','other'))),
            ((a,b),(Link('1','old'),Link('1','other'))),
            ((a,b),(Link('1','old'),Link('2',None)))]:
            obs = Observer(fitted())
            obs.begin(1,group,complete=True)
            self.assertFalse(obs.finish(links))
            self.assertFalse(obs.valid)
        for req in (call(1,before='new'),call(2,before='old')):
            obs = Observer(fitted())
            feed(obs,1,(a,),after='new')
            self.assertEqual(obs.begin(2,(req,),complete=True),(Estimate(),))
            self.assertFalse(obs.valid)

    def test_freshness_and_collision_with_an_existing_history(self):
        obs = Observer(fitted())
        feed(obs,1,(call(1), call(2,before='other')))
        obs.begin(2,(call(3),),complete=True)
        self.assertFalse(obs.finish((Link('3','other'),)))
        for tick in (0,1):
            obs = Observer(fitted())
            feed(obs,1,(call(1),))
            obs.begin(tick,(call(2),),complete=True)
            self.assertFalse(obs.valid)

    def test_multiple_lineages_are_not_combined(self):
        obs = Observer(fitted())
        feed(obs,1,(call(1),))
        a,b = feed(obs,2,(call(2,'POST',svc=1),call(3,'POST',svc=1,before='b')))
        self.assertEqual(a.guarded,4)
        self.assertEqual(b,Estimate())
