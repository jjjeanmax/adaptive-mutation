"""Local synthetic groups only. No archived data or external services."""
from importlib.util import find_spec
from time import perf_counter_ns
import unittest

import capture185 as r
from phase_request_series import Link
from test_early181 import item,token,stream,masked


@unittest.skipUnless(find_spec('_phase_local_catalog') and find_spec('_phase_frontier'),
                     'optional local CPython catalog')
class Local(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import _phase_local_catalog
        cls.native = _phase_local_catalog

    def setUp(self):
        self.native.start()
        self.addCleanup(self.native.stop)

    def invoke(self,k,obs,gen,first,inputs,*,hide=False,n=1,wire=None):
        fields=tuple(map(masked,inputs)) if hide else inputs
        links=tuple(Link(x.query.request,x.query.before) for x in inputs)
        return r.run(self.native,obs,k,gen,first,n,gen,fields if wire is None else wire,inputs,links)

    def test_equal_service(self):
        calls=(item(1,0,0),item(2,2,255,1,'POST'))
        for i,k in enumerate((0,1,2,3,4),1):
            obs=(stream(r.Prepared if k==3 else r.Confirmed) if k in r.LIVE else None)
            arm,back,payload,_,results=self.invoke(k,obs,i,2*i,calls,n=256,hide=True)
            self.assertEqual([x.first for x in results],[1,393217-256])
            if obs:
                self.assertEqual(obs.restored,2)
                self.assertEqual(payload,[63,63])
            r.a.validate(arm,2 if obs else 0,payload or (63,63),back)

    def test_same_history(self):
        records=[]
        for i,k in enumerate((1,2,3)):
            obs=stream(r.Prepared if k==3 else r.Confirmed)
            v=[]
            for j,x in enumerate((item(0),item(1,2),item(2,2),item(3,2))):
                g=4*i+j+1
                v.append(self.invoke(k,obs,g,g,(x,),hide=j==3)[2])
            self.assertEqual(obs.restored,1)
            records.append(v)
        self.assertEqual(records[0],records[1])
        self.assertEqual(records[0][1],[2])
        self.assertEqual(records[1],records[2])

    def test_crossed_sensor(self):
        with self.assertRaises(ValueError):
            self.invoke(2,stream(r.Confirmed),1,1,(item(0),),wire=(masked(item(1)),))

    def test_invalid_key(self):
        with self.assertRaises(ValueError):
            self.invoke(0,None,1,1,(item(0,3,0),))
        with self.assertRaises(ValueError):
            self.invoke(1,stream(r.Confirmed),1,1,(item(0,1,256),))

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            self.invoke(2,stream(r.Confirmed),1,1,(item(0),item(0)))

    def test_empty_and_oversize(self):
        for width in (0,9):
            with self.assertRaises(ValueError):
                self.invoke(0,None,1,1,tuple(item(j) for j in range(width)))

    def test_old_serial(self):
        self.invoke(0,None,1,2,(item(0),))
        for gen,serial in ((1,3),(2,2)):
            with self.assertRaises(ValueError):
                self.invoke(0,None,gen,serial,(item(1),))

    def test_missing_table(self):
        obs=stream(r.Confirmed)
        self.invoke(2,obs,1,1,(item(0),))
        obs.obs.tables.clear()
        with self.assertRaises(ValueError):
            self.invoke(2,obs,2,2,(item(1),))

    def test_opposite_history(self):
        from phase_request_frontier import Rule,Frontier
        obs=stream(r.Prepared)
        self.invoke(3,obs,1,1,(item(0),))
        q0=Rule(1,1,())
        obs.obs.tables[token(0)]=Frontier(1,q0,(q0,q0),{})
        obs.history.last[token(0)]=(False,False)
        model=obs.obs.model
        calls=(item(1),)
        _,_,_,raw,guarded=self.native.execute(calls,calls,2,model.last,obs.obs.tables,
            obs.recent,model.seen,model.closed,model.objects,True,3,2,2,1,
            perf_counter_ns(),obs.history.last)
        self.assertEqual(raw,bytes([1]))
        self.assertEqual(guarded,bytes([63]))

    def test_reentry(self):
        with self.assertRaises(ValueError):
            self.native.start()
