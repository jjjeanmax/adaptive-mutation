import unittest

from .fit import fit_head
from .model import NAMES, Sensor, Session, logit


class CausalInputs(unittest.TestCase):
    def test_symmetric_bins_strict_tick_and_scoped_admission(self):
        state=Sensor('s','e')
        items=[['A','t',2,['s','e','A','t',4,1,1]],['B','u',3,['wrong','e','B','u',3,2,2]]]
        self.assertEqual(state.receive('x','e',2,3,4,items),'foreign_binding')
        self.assertEqual(state.receive('s','e',2,3,4,items),'queued')
        self.assertEqual(state.features(4)['A'],[0]*10)
        xs=state.features(5)
        self.assertEqual(xs['A'],[1,0,0,1,0,0,0,0,0,1])
        self.assertEqual(xs['B'],[1,1,0,0,1,0,0,0,0,0])
        self.assertEqual(state.features(19_000_000)['A'],[0]*10)

    def test_obligatory_response_can_be_positive_without_sensor(self):
        head={'mean':[0]*10,'scale':[1]*10,'weights':[0]*10,'intercept':2,'temperature':1,'threshold':0.5}
        state=Session('s','e',{'profile':'W-Q4-L/1','features':NAMES,'heads':{'A':head,'B':head}})
        result=state.decide(1)
        self.assertEqual(result['point'],{'A':1,'B':1})
        self.assertEqual(result['basis']['A'],'no_fresh_census')

    def test_fit_learns_direction_and_constant_column_scale(self):
        x0=tuple([1]+[0]*9)
        x1=tuple([1,1]+[0]*8)
        rows=[('s',i,x1 if i%2 else x0,i%2,False) for i in range(10)]
        h=fit_head(rows)
        self.assertGreater(logit(h,x1),0)
        self.assertLess(logit(h,x0),0)
        self.assertEqual(h['scale'][0],1)
        self.assertLessEqual(h['max_absolute_gradient'],1e-9)
