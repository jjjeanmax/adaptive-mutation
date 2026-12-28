import unittest

import capture294 as capture
from fit294 import interval, load


class Interval(unittest.TestCase):
    def test_endpoints(self):
        stamps = [0,1.01,1.016,1.016000001,1.017]
        rec = {'events':[{'received_s':1.0}],
               'truth':[{'state':k} for k in range(5)],'observation_end_s':1.1}
        self.assertEqual(interval(rec,stamps,1,0,0),7)
        self.assertEqual(interval(rec,stamps,0,0,0),1)
        rec['observation_end_s'] = 1.016
        self.assertEqual(interval(rec,stamps,1,0,0),3)

    def test_at_change(self):
        rec = {'events':[{'received_s':1.0}],
               'truth':[{'state':k} for k in range(3)],'observation_end_s':2}
        self.assertEqual(interval(rec,[0,1.0,1.017],1,0,1),2)

    def test_clock_and_source(self):
        for extra in (False,True):
            for protected in (False,True):
                stream = capture.schedule((0,5),1,4,extra,protected)
                gaps,early,failures,read = [],0,0,0
                for t,q,*_ in stream:
                    result,bit,size,source = next(stream)
                    gaps.append(t)
                    early += int(q.service == 1)
                    read += int(q.kind == capture.CATALOG)
                    if result.status == 401:
                        self.assertIs(source,protected)
                        failures += 1
                self.assertEqual((early,read,failures),(2*extra,128,5))
                self.assertTrue(all(v-u==4_000_000 for u,v in zip(gaps,gaps[1:])))

    def test_altered_archive(self):
        packet = capture.pack([(1,)*len(capture.ARMS)])
        self.assertEqual(capture.unpack(packet),((1,)*6,))
        packet[-1] = 'invalid'
        with self.assertRaises((ValueError,RuntimeError,AssertionError)):
            capture.unpack(packet)

    def test_no_current_result(self):
        setup = capture.base.f.model(),capture.new.fit.load(),load({})
        counter = []
        def stream():
            while True:
                yield 1,capture.Call('id','task','GET',0,capture.CATALOG),(),None,None,()
                counter.append(1)
                raise AssertionError('read beyond current call')
        output = next(capture.replay(stream(),*setup))
        self.assertEqual(len(output[1]),6)
        self.assertFalse(counter)


if __name__ == '__main__':
    unittest.main()
