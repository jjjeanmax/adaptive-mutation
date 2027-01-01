import unittest
from phase_replica_dispatch429 import Dispatch, forecast
from phase_replica_need428 import Need


class TestDispatch(unittest.TestCase):
    sample = Dispatch(Need(2, (1, 1), (2, 3), (2, 3), True), 2, (2, 3), (2, 3))

    def test_loss_of_either_message(self):
        for field in ('grant','receipt'):
            event = self.sample._replace(**{field: None})
            self.assertEqual(forecast(event)[-3:], (True, True, True))
        self.assertEqual(forecast(self.sample._replace(grant=None, receipt=None))[-2:],
                         (None, None))

    def test_stale_transfer_and_absent_grant(self):
        event = self.sample._replace(grant=(1,3), receipt=(2,0))
        self.assertEqual(forecast(event), (True, True, None, None, False, False, False, False))
        self.assertIsNone(forecast(event._replace(receipt=None))[-1])
        self.assertEqual(forecast(event._replace(grant=(2,3)))[-2:], (None, None))

    def test_owner_does_not_imply_need(self):
        for need in [self.sample.need._replace(source=3),
                     self.sample.need._replace(local=None),
                     self.sample.need._replace(replicas=(2,2))]:
            self.assertEqual(forecast(self.sample._replace(need=need))[-3:], (True, False, False))

    def test_all_cell_combinations(self):
        for own in (1,2,3):
            for granted in range(4):
                for copies in [(1,1),(2,1),(1,2),(2,2)]:
                    case = Dispatch(Need(2,copies,(2,own),None,True),1,(1,granted),None)
                    expected = any(copies[k]<2 and own & (1<<k) and granted & (1<<k)
                                   for k in range(2))
                    self.assertIs(forecast(case)[-1], expected)

    def test_invalid_is_unknown(self):
        for bad in [(False,3),(3,3),(1,-1),(2,4),(2,True),[2,1]]:
            self.assertEqual(forecast(self.sample._replace(receipt=bad)), (None,)*8)
