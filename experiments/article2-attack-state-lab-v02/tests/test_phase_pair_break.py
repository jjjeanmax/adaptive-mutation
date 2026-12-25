"""Synthetic checks of local expiry, with arrival times in nanoseconds."""
import unittest

from phase_boundary import DELAY, LINK, STEP, UNKNOWN
from phase_pair_break import PairBreak, interruption

MS = 1_000_000
PAIRS = (110, 115, 160, 165, 210, 215, 260, 265)
SINGLE = PAIRS + (315,)


def part(series, end):
    if series is None:
        return None
    stamps = [n*MS for n in series if n*MS < end]
    return dict(count=len(stamps), tail=[[t, 200] for t in stamps[-4:]])


def frame(tick, left=SINGLE, right=(), *, swap=False):
    end = tick*STEP-DELAY
    parts = [part(v,end) for v in (left,right)]
    return dict(until=end, parts=parts[::-1] if swap else parts)


def history(phase=1, left=SINGLE, right=(), *, swap=False):
    state = PairBreak()
    for tick in range(4,7):
        state.step(tick, [], frame(tick,left,right,swap=swap), phase, True)
    return state


class PairBreakTests(unittest.TestCase):
    def test_exact_single_boundary_and_minimum_history(self):
        pairs = [(i*50*MS,i*50*MS+5*MS,2,200) for i in range(4)]
        last = (200*MS,200*MS,1,200)
        late = last[1]+LINK
        self.assertEqual(interruption(pairs+[last],late-1), (False,False))
        self.assertEqual(interruption(pairs+[last],late), (True,False))
        for groups in ([],pairs[1:]+[last],pairs+[last,last]):
            self.assertEqual(interruption(groups,late),(False,False))

    def test_silence_ceiling_and_link_floor(self):
        for gap in (LINK,60*MS+1):
            pairs = [(i*(gap+MS),i*(gap+MS)+MS,2,200) for i in range(4)]
            end = pairs[-1][1]+max(LINK,(gap*3+3)//4)
            self.assertEqual(interruption(pairs,end-1),(False,False))
            self.assertEqual(interruption(pairs,end),(False,True))

    def test_only_repeat_of_one_or_four_and_no_tie_break(self):
        for swap in (False,True):
            for phase in range(7):
                state = history(phase,swap=swap)
                row = state.step(7,[],frame(7,swap=swap),phase,True)
                expected = (phase,6,6) if phase in (1,4) else (phase,)*3
                self.assertEqual(row,expected)
            state = history(4,SINGLE,SINGLE,swap=swap)
            self.assertEqual(state.step(7,[],frame(7,SINGLE,SINGLE,swap=swap),4,True),
                             (4,4,4))

    def test_only_guarded_expires_silence(self):
        state = history(4,PAIRS)
        self.assertEqual(state.step(7,[],frame(7,PAIRS),4,True),(4,4,UNKNOWN))
        self.assertEqual(state.step(8,[],frame(8,PAIRS),4,True),(4,4,UNKNOWN))
        resumed = PAIRS+(405,410)
        self.assertEqual(state.step(9,[],frame(9,resumed),4,True),(4,4,4))

    def test_unknown_output_neither_restarts_nor_extends_a_class(self):
        state = history()
        self.assertEqual(state.step(7,[],frame(7),1,True),(1,6,6))
        self.assertEqual(state.step(8,[],frame(8),1,True),(1,6,6))
        self.assertEqual(state.step(9,[],frame(9),6,True),(6,6,6))
        self.assertEqual(state.step(10,[],frame(10),1,True),(1,1,1))
        self.assertEqual(state.step(11,[],frame(11),1,True),(1,6,6))
        self.assertEqual(state.step(12,[],frame(12),1,False),(6,6,6))
        self.assertEqual(state.step(13,[],frame(13),1,True),(1,1,1))

    def test_phase_and_active_line_change(self):
        for swap in (True,False):
            state = history(1,SINGLE,PAIRS,swap=swap)
            self.assertEqual(state.step(7,[],frame(7,SINGLE,PAIRS,swap=swap),1,True),
                             (1,6,6))
            # A third response in the group clears this line. The peer now
            # has the longer series. A new phase is not a repeated answer.
            left = SINGLE+(341,345,350)
            right = PAIRS+(355,)
            self.assertEqual(state.step(8,[],frame(8,left,right,swap=swap),4,True),
                             (4,4,4))
            self.assertEqual(state.step(9,[],frame(9,left,right,swap=swap),4,True),
                             (4,6,6))

    def test_loss_of_one_snapshot_is_not_new_evidence(self):
        for swap in (False,True):
            for left,right,expected in ((None,(),(1,1,1)),(SINGLE,None,(1,6,6))):
                state = history(swap=swap)
                self.assertEqual(state.step(7,[],frame(7,left,right,swap=swap),1,True),
                                 expected)
                self.assertEqual(state.step(8,[],frame(8,swap=swap),1,True),(1,6,6))
            state = history(swap=swap)
            self.assertEqual(state.step(7,[],None,1,True),(1,1,1))

    def test_bad_part_invalidates_scope_even_on_shorter_line(self):
        for lane in (0,1):
            state = history()
            packet = frame(7)
            packet['parts'][lane]['count'] = -1
            self.assertEqual(state.step(7,[],packet,1,True),(6,6,6))
            self.assertEqual(state.step(8,[],frame(8),1,True),(6,6,6))
        state = history()
        packet = frame(7)
        packet['parts'][0]['tail'][0][1] = 404
        self.assertEqual(state.step(7,[],packet,1,True),(6,6,6))
        self.assertFalse(state.pause.base.valid)

    def test_future_event_is_rejected(self):
        with self.assertRaises(ValueError):
            history().step(7,[dict(occurred_s=.31,received_s=.35)],frame(7),1,True)


if __name__ == '__main__':
    unittest.main()
