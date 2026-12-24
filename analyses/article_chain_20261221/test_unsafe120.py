"""Hand-computed exposures on invented clocks; aggregate consistency only."""
from decimal import Decimal
import unittest

import unsafe120 as u

STEP, D = u.STEP, u.DUE
T = 4*STEP


def call(i, at, q, off=0):
    return ((i+4)*STEP, at, 6, off, q)


def check(ref, calls, rx, clients=None):
    return u.summarize(ref, calls, rx, rx, clients or {'legit': [], 'agent': []})


class Exposure(unittest.TestCase):
    def test_packet_winner_and_replaced_reply(self):
        rx = [T+1,T+STEP+1,T+2*STEP+1]
        rows = [call(0,rx[2],0,2),call(1,rx[1],3),call(2,rx[2],6)]
        self.assertEqual(u.schedule(rows, rx, rx), ([(rx[2], T)], []))
        r = check(([0,T,rx[2]+2],[0,3,4]),rows,rx)['all']
        self.assertEqual((r['received_q0'], r['intervals_received']), (1,1))
        self.assertEqual((r['q0_ns'], r['intervals_visible']), (0,0))

    def test_delivery_on_boundary_and_split(self):
        rx = [T+1,T+STEP+1]
        rows = [call(0,rx[0],0), call(1,rx[1],0)]
        result = check(([0,T,T+2*D],[2,3,0]),rows,rx)
        a,b = result['first'],result['rest']
        self.assertEqual((a['q0_ns'], b['q0_ns']), (D-1,STEP))
        self.assertEqual((a['received_q0'], b['received_q0']), (2,0))
        self.assertEqual((a['received_q0_fresh'], b['intervals_visible']), (1,1))
        self.assertEqual(a['q0_from_older_requests_ns'], STEP)
        self.assertEqual(result['all'], result['before_return'])

    def test_old_held_into_q3_without_delivery(self):
        rx = [T+5]
        part = check(([0,T+10,T+200],[0,3,0]),[call(0,rx[0],0)],rx)
        r = part['all']
        self.assertEqual((r['q0_ns'],r['q0_from_older_requests_ns']), (190,190))
        self.assertEqual((r['intervals_visible'],r['received_q0']), (1,0))
        self.assertEqual(part['rest']['intervals'], 0)

    def test_no_following_q0_for_horizon(self):
        self.assertEqual(list(u.periods(([1,u.HORIZON],[3,0]))),[(1,u.HORIZON,False)])
        self.assertEqual(list(u.periods(([1],[3]))),[(1,u.HORIZON,False)])
        self.assertFalse(list(u.periods(([1,u.HORIZON],[4,3]))))

    def test_fractional_transition_and_distinct_intervals(self):
        rx = [T+5]
        start = Decimal(T)+Decimal('5.004')
        stop = Decimal(T)+Decimal('9.009')
        r = check(([0,start,stop,T+10,T+15],[0,3,4,3,0]),[call(0,rx[0],0)],rx)
        self.assertEqual(r['all']['intervals_visible'],2)
        self.assertEqual(r['all']['q0_ns'],Decimal('9.005'))
        self.assertEqual(r['before_return']['q0_ns'],5)
        self.assertEqual(r['all']['received_q0'],0)

    def test_client_marks_half_open(self):
        rx = [T+5,T+STEP]
        markers = dict(legit=[T+4,T+5,T+STEP],agent=[T+10,T+STEP-1])
        v = check(([0,T,T+2*STEP],[0,3,4]),[call(0,rx[0],0),call(1,rx[1],3)],
                  rx,markers)['all']
        self.assertEqual((v['legit_returns'],v['legit_q0'],v['agent_returns'],v['agent_q0']),
                         (3,1,2,2))
        self.assertEqual((v['grid'], v['grid_q0']), (2,1))

    def test_expired_on_arrival_and_nonzero_window(self):
        rx = [T+D]
        part = check(([0,T,T+D+1],[0,3,1]),[call(0,rx[0],0)],rx)
        self.assertEqual((part['rest']['received_q0'],part['rest']['q0_ns']),(1,0))
        self.assertEqual(part['all']['intervals_visible'],0)

    def test_time_binding(self):
        with self.assertRaises(ValueError):
            u.schedule([call(0,T+6,0)], [T+5], [T+5])
        with self.assertRaises(ValueError):
            u.schedule([call(0,T+6,0,1)], [T+6], [T+6])

    def test_arbitrary_mode_and_two_clocks(self):
        raw = [[1,10] for i in range(477)]
        calls = [call(i,(i+4)*STEP+10,0 if i == 0 else 6) for i in range(477)]
        rec = dict(run_id='mock',observation_end_s=24,
                   truth=[dict(time_s=t, state=q) for t,q in [(0,0),(.2,3),(.200000007,0)]])
        group = [(rec, {'future':calls},raw)]
        out = u.aggregate(group, ['future'])
        self.assertEqual(Decimal(out['parsed']['future']['all']['q0_ns']),6)
        self.assertEqual(Decimal(out['total']['future']['all']['q0_ns']),0)
        with self.assertRaises(ValueError):
            u.aggregate(group+group,['future'])

    def test_saved_grid_and_count_consistency(self):
        for mode, data in u.st.read('unsafe120_result').items():
            old = u.st.read(mode+'119_result')
            self.assertEqual(data['trace'], old['trace'])
            for name in u.NAMES:
                cell = data['total'][name]
                all_q3 = cell['all']
                self.assertEqual(all_q3['grid'],
                                 sum(old['measured']['results'][name]['grid']['phase'][3].values()))
                self.assertEqual(cell['before_return']['intervals'],102)
                for term in ('received_q0','grid_q0','q0_ns'):
                    self.assertEqual(Decimal(all_q3[term]),
                                     Decimal(cell['first'][term])+Decimal(cell['rest'][term]))


if __name__ == '__main__':
    unittest.main()
