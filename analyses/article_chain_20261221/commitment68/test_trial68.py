"""Logic only. The timing trial uses different records and clocks."""
from itertools import product
import unittest

from audit68 import answers, recompute
from guest68 import Trial, Entry, Book, lookup


def record():
    return dict(attempt=list('1234567'),accounts=list('abc'),route=list('ab'),
                budget=list('ac'),need='a',destination='a',cut=30,received=15)


class Contract(unittest.TestCase):
    def test_six_categories_and_measurement_order(self):
        for addr,prior,current,rev,k in product('abc',('a','b',None),('a','b',None),(True,False),range(5)):
            p=dict(record(),destination=addr)
            model=Trial(p,prior,current)
            measurements=[('properties','1100' if k<3 else '0011'),
                          ('changes',('0100','0001','1100','0000','0011')[k])]
            if rev:
                measurements.reverse()
            signals={}
            for i,(src,pattern) in enumerate(measurements):
                signals[src]=[c=='1' for c in pattern]
                model.base.observe(dict(attempt=p['attempt'],source=src,values=signals[src],at=33),34+i)
                self.assertEqual(model.answers(),answers(p,prior,current,signals))
            self.assertEqual(model.answers()['papers']['phases'],['q0' if addr=='a' else 'q'+str(k+1)])

    def test_no_late_cancellation_at_early_cut(self):
        p=record()
        book=Book()
        def event(now,withdrawn):
            return Entry(tuple(p['attempt']),'line','1','b',now,now+250_000_000,now,str(now),withdrawn)
        e,w=event(2,False),event(30,True)
        book.add(e)
        for t in (30,31):
            if t==31:
                book.add(w)
            self.assertEqual(lookup(book,p['attempt'],t,20),recompute(p,[vars(e),vars(w)],t,20))
            self.assertEqual(lookup(book,p['attempt'],t,20)['unit'],'b' if t==30 else None)

    def test_shared_future_and_invalid(self):
        p=record()
        model=Trial(p,'a','a')
        model.base.observe(dict(attempt=p['attempt'],source='changes',values=[True]*4,at=51),50)
        self.assertTrue(all(len(v['phases'])==6 for v in model.answers().values()))
        self.assertTrue(all(not v['automatic_defender_action_authorized'] for v in model.answers().values()))

    def test_silent_cancel_not_imputed_from_truth(self):
        p=record()
        self.assertEqual(Trial(p,'a','a').answers()['checked']['phases'],['q0'])
        self.assertEqual(Trial(p,'a',None).answers()['opening']['phases'],['q0'])
        self.assertEqual(len(Trial(p,'a',None).answers()['checked']['phases']),6)
