import unittest

import score142 as s


class PairedTiming(unittest.TestCase):
    def test_pins_and_counts(self):
        data = s.read('score142')
        self.assertEqual(data['trace'],s.TRACE)
        self.assertEqual(s.digest(s.HERE/'times142.json'),s.TRACE)
        tape = s.read('times142')
        self.assertEqual(tape['pins'],s.bench.pins())
        self.assertEqual(len(tape['batches']),96)
        self.assertEqual(sum(r['control']['n'] for r in data['ns'].values()),3*48704)
        self.assertEqual(len(data['groups']),8*3*2*7)
        frozen = s.read('stream141')['totals']
        for key,row in data['groups'].items():
            size,mode,way,kind,phase = key.split('/')
            ref = frozen[f'{mode}/{phase}/{kind}']
            for field in ('n','right','excluded','ambiguous'):
                self.assertEqual(row[field],ref[field])
            self.assertLessEqual(row['timely'],row['right'])
            self.assertEqual(row['both'],row['timely']*5>=row['n']*4 and row['excluded']*20<=row['n'])
            if phase=='all':
                paired = data['paired'][f'{size}/{mode}/{kind}']
                self.assertEqual(sum(paired.values()),row['right'])
                self.assertEqual(sum(n for k,n in paired.items() if k[s.WAYS.index(way)]=='1'),
                                 row['timely'])

    def test_series_and_serial_queue(self):
        data = s.read('score142')
        for tag,cost in data['ns'].items():
            self.assertEqual(cost['cold']['n'],12)
            self.assertEqual(cost['finish']['n'],5120)
            self.assertEqual(cost['total']['n'],6088)
            counts = []
            for factor in (1,10,100):
                row = data['queue'][tag+'/'+str(factor)]
                self.assertEqual(row['intervals'],5108)
                counts.append(row['no_margin'])
            self.assertEqual(counts,sorted(counts))

    def test_exact_tie_and_debt(self):
        row = s.queues([0,5,10,25],[5,11,1,1],1)
        self.assertEqual((row['no_margin'],row['lag_max_scaled']),(2,6))
        self.assertEqual(s.queues([0,6,9],[5,1,1],2)['no_margin'],2)

    def test_update_once_per_group_after_all_calls(self):
        blocks = [(1,('a','b')),(2,('c',))]
        trace = [[100,1,2,3,4,5,6]]*3
        times,jobs = s.durations(blocks,trace,[[1,2,3],[7,8,9]])
        self.assertEqual(times,[1,2])
        self.assertEqual(jobs,[[5,9],[10,12],[15,15]])
