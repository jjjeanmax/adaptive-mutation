"""Passive prefix tests. No archive or learned model required."""
from copy import deepcopy
import unittest

import pilot132 as old
import pilot286p as pilot

R = 4*old.REQUEST
T = old.STEP


def sample(time, *, until=R+2*T+1, reason='immediate', label=0):
    events = [] if time is None else [dict(occurred_ns=time, received_ns=time, bytes=128)]
    msg = dict(session='trialsession', until_ns=until, tasks=[
        dict(task='routineleft1', complete=True, events=events),
        dict(task='routineright', complete=True, events=[])])
    reply = dict(session=msg['session'], until_ns=until, tasks=[
        dict(task=q['task'], request_ns=R, reason=reason,
             possible=[label], label='quiet' if label==0 else 'active')
        for q in msg['tasks']])
    return msg,reply


class Tests(unittest.TestCase):
    def test_strict_effective_cut(self):
        for reason, offset in (('immediate', 0), ('refreshed', T)):
            for label in range(6):
                for diff in (-1, 0, 1):
                    msg, answer = sample(R+offset+diff, reason=reason, label=label)
                    out = pilot.at_use(msg,answer,0)
                    self.assertEqual(out['routineleft1']['withheld'], diff>=0)
                    self.assertEqual(out['routineleft1']['possible'],
                                     pilot.ALL if diff>=0 else (label,))
                    self.assertEqual(out['routineright']['possible'], (label,))

    def test_late_registration(self):
        msg, answer = sample(R+T)
        msg['tasks'][0]['events'][0]['occurred_ns'] = R-100
        out = pilot.at_use(msg,answer,0)
        self.assertTrue(out['routineleft1']['withheld'])
        self.assertFalse(pilot.at_use(msg,answer,0,last_tick_only=True)['routineleft1']['withheld'])

    def test_last_incomplete_tick(self):
        for n in (-1, 0, 1):
            msg, reply = sample(R+2*T+n, until=R+2*T+2)
            result = pilot.at_use(msg,reply,1,last_tick_only=True)
            self.assertEqual(result['routineleft1']['withheld'], n>=0)
            self.assertTrue(pilot.at_use(msg,reply,1)['routineleft1']['withheld'])

    def test_snapshot_boundary(self):
        for n in (-1,0,1):
            msg, answer = sample(R+2*T+1+n)
            if n<0:
                out = pilot.at_use(msg,answer,0)
                self.assertTrue(out['routineleft1']['withheld'])
            else:
                with self.assertRaises(ValueError):
                    pilot.at_use(msg, answer, 0)

    def test_age_never_resets(self):
        msg, answer = sample(None,reason='refreshed')
        remaining = old.DUE-(msg['until_ns']-R)
        for dt in (-1, 0, 1):
            out = pilot.at_use(msg,answer,remaining+dt)
            for item in out.values():
                self.assertEqual(item['possible'], (0,) if dt<0 else pilot.ALL)
                self.assertEqual(item['age_bound_ns'], old.DUE+dt)
                self.assertEqual(item['reason'], 'refreshed' if dt<0 else 'expired')

    def test_no_singleton_without_evidence(self):
        msg, answer = sample(R)
        msg['tasks'][0]['complete'] = False
        for row, reason in zip(answer['tasks'], ('missing_source','uncertain')):
            row.update(possible=list(pilot.ALL), reason=reason, label=None)
        result = pilot.at_use(msg,answer,0)
        for item in result.values():
            self.assertIsNone(item['label'])
            self.assertFalse(item['withheld'])
            self.assertEqual(item['possible'], pilot.ALL)

    def test_no_advance_or_malformed_reply(self):
        for patch in (dict(reason='refreshed'), dict(possible=[True]),
                      dict(reason='uncertain'), dict(request_ns=R-T), dict(label='active')):
            msg, reply = sample(None, until=R+T-1)
            reply['tasks'][0].update(patch)
            with self.assertRaises(ValueError):
                pilot.at_use(msg, reply, 0)

    def test_order_and_immutable_inputs(self):
        msg, reply = sample(R)
        inputs = deepcopy((msg,reply))
        expected = pilot.at_use(msg,reply,0)
        self.assertEqual((msg,reply),inputs)
        msg['tasks'].reverse()
        self.assertEqual(expected,pilot.at_use(msg,reply,0))
        reply['tasks'].reverse()
        self.assertEqual(expected,pilot.at_use(msg,reply,0))


if __name__ == '__main__':
    unittest.main()
