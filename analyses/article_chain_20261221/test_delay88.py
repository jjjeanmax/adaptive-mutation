import unittest

from delay88 import project,summarize,WAIT,GRID,timeline


def msg(at,arrival):
    return dict(occurred_s=at,received_s=arrival,source='auth',success=True)


class TimeProjectionTests(unittest.TestCase):
    def test_strict_boundaries(self):
        wait = WAIT['occurrence']
        with self.assertRaises(ValueError):
            project([msg(.2,.251)],[],0.,.2,wait)
        now,later = project([msg(.198,.248),msg(.2,.25)],[],0.,.2,wait)
        self.assertEqual([x[0] for x in now],[.198])
        self.assertEqual([x[0] for x in later],[.2])
        self.assertEqual(project([],later,.2,.4,wait),(later,[]))
        with self.assertRaises(ValueError):
            project([msg(.1,.152)],[],0.,.2,wait)
        with self.assertRaises(ValueError):
            project([msg(.15,.2)],[],0.,.2,0)

    def test_wait_is_charged_and_old_call_rechecked(self):
        r = dict(truth=[dict(time_s=0.,state=0),dict(time_s=.22,state=1)],
                 family='example',scenario=1)
        row = timeline(r,GRID,[(1,0)]+[(1,1)]*(len(GRID)-1))
        a = summarize([row])
        self.assertEqual(a['cut']['timely'][0],1)
        self.assertEqual(a['at_use']['wrong'],0)
        row['arrivals'] = [t+WAIT['occurrence'] for t in row['arrivals']]
        b = summarize([row])
        self.assertEqual(b['cut']['timely'][0],0)
        self.assertEqual(b['at_use']['wrong'],1)
        self.assertEqual(b['at_use']['false_routine'],1)
        self.assertEqual(b['at_use']['stale_routine'],1)
        self.assertEqual(b['at_use']['at_cut_vs_at_use'][0][1],1)
        self.assertEqual(b['at_use']['classes'][0]['n'],0)
        self.assertFalse(b['at_use']['classes'][0]['met'])
        self.assertEqual(b['at_use']['classes'][1]['excluded'],1)
        self.assertEqual(b['at_use']['beyond_horizon'],1)

    def test_deliveries_must_be_sorted(self):
        with self.assertRaises(ValueError):
            project([msg(.14,.19),msg(.13,.18)],[],0.,.2,WAIT['occurrence'])
        early,tail = project([msg(.141,.19),msg(.14,.191)],[],0.,.2,WAIT['occurrence'])
        self.assertEqual([t for t,_ in early],[.14,.141])
        self.assertFalse(tail)


if __name__=='__main__':
    unittest.main()
