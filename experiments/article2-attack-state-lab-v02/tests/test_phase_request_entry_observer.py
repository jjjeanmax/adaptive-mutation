import unittest

from phase_request_entry_observer import EntryObserver, UNKNOWN, GAP
from test_phase_request_fixed_session import new, events, Model


def opening():
    state = new()
    seats = [dict(op='seat',session='s',at=1,issued=0,until=10**11,
                  slot=f'w{k}',generation=1,task=f't{k}',version=1,attempt=f'a{k}')
             for k in range(2)]
    obs = EntryObserver(seats, Model(), tuple(f.operand for f in state.frames), 2)
    group,samples,close = events(obs.state)
    obs.begin(group,samples,500)
    assert obs.finish(close,510)
    return obs


def issue(obs, lifetime=GAP):
    group,samples,close = events(obs.state,at=40)
    group[0]['until'] = 40+lifetime
    (reply,) = obs.begin(group,samples,600)
    assert reply.main == 2
    f = samples[0][0]
    return ('tok40', f, f.operand),close


class AtEntry(unittest.TestCase):
    def test_once(self):
        obs = opening()
        args,c = issue(obs)
        self.assertEqual(obs.take(*args,601),(2,2))
        self.assertEqual(obs.take(*args,602),UNKNOWN)
        self.assertTrue(obs.finish(c,603))

    def test_remaining_life(self):
        for elapsed in (0,1,2,GAP):
            obs = opening()
            args,c = issue(obs,2)
            self.assertEqual(obs.take(*args,600+elapsed),(2,2) if elapsed==1 else UNKNOWN)
        obs = opening()
        args,c = issue(obs)
        self.assertEqual(obs.take(*args,600+GAP-7),UNKNOWN)

    def test_wrong_binding(self):
        for how in ('object','other','reissued','cancelled','closed','rollback'):
            obs = opening()
            (token,frame,x),c = issue(obs)
            if how=='object':
                x = object()
            if how=='other':
                frame = obs.state.frames[1]
                x = frame.operand
            if how=='reissued':
                obs.state.registry.open(frame.slot,2,x,41)
            if how=='cancelled':
                obs.revoke(token)
            if how=='closed':
                self.assertTrue(obs.finish(c,620))
            if how=='rollback':
                self.assertEqual(obs.take(token,frame,x,590),UNKNOWN)
            self.assertEqual(obs.take(token,frame,x,621),UNKNOWN,how)

    def test_prior_cancellation(self):
        obs = opening()
        obs.revoke('tok40')
        group,samples,c = events(obs.state,at=40)
        (reply,) = obs.begin(group,samples,600)
        self.assertEqual(reply.main,63)
        f,x,_ = samples[0]
        self.assertFalse(obs.state.usable('tok40',f,x,41))
        self.assertEqual(obs.take('tok40',f,x,620),UNKNOWN)
        self.assertTrue(obs.finish(c,621))

    def test_broken_cancellation(self):
        obs = opening()
        args,c = issue(obs)
        obs.revoke(None)
        self.assertTrue(obs.state.failed)
        self.assertEqual(obs.take(*args,620),UNKNOWN)

    def test_missing_finish(self):
        obs = opening()
        args,c = issue(obs)
        e,x,end = events(obs.state,at=80)
        (reply,) = obs.begin(e,x,650)
        self.assertEqual(reply.main,63)
        self.assertEqual(obs.take(*args,660),UNKNOWN)
        self.assertFalse(obs.finish(end,670))

    def test_missing_observation(self):
        obs = opening()
        group,samples,close = events(obs.state,at=40)
        (reply,) = obs.begin(group,[None],600)
        self.assertEqual(reply.index,-1)
        f,x,_ = samples[0]
        self.assertEqual(obs.take('tok40',f,x,610),UNKNOWN)
        self.assertTrue(obs.finish(close,620))

    def test_malformed(self):
        obs = opening()
        self.assertEqual(obs.begin([],[],600),())
        self.assertTrue(obs.state.failed)
        self.assertFalse(obs.finish(None,700))


if __name__=='__main__':
    unittest.main()
