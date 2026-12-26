"""Direct CPython dispatch exercises. No private inputs."""
from importlib.util import find_spec
from time import perf_counter_ns
import unittest

import capture190 as r
from score190_order import validate
from phase_request_series import Link
from test_early181 import item,token,stream,masked


@unittest.skipUnless(all(map(find_spec,('_phase_cursor_catalog','_phase_direct_catalog','_phase_frontier','_phase_local_catalog'))),
                     'optional Windows CPython probes')
class Cursor(unittest.TestCase):
    def setUp(self):
        import _phase_direct_catalog
        import _phase_local_catalog
        import _phase_cursor_catalog
        self.native=(_phase_local_catalog,_phase_direct_catalog,_phase_cursor_catalog,
                     _phase_cursor_catalog,_phase_local_catalog)
        for mod in self.native[:3]:
            mod.start()
            self.addCleanup(mod.stop)

    def invoke(self,items,gen=1,k=3,*,obs=None,hidden=False,wire=None,n=256,first=None):
        if obs is None and k in r.LIVE:
            obs=stream(r.Confirmed)
        fields=tuple(map(masked,items)) if hidden else items
        links=tuple(Link(x.query.request,x.query.before) for x in items)
        return r.run(self.native,obs,k,gen,gen if first is None else first,n,gen,
                     fields if wire is None else wire,items,links)

    def test_controls_and_cross_implementation(self):
        calls=(item(1,0,0),item(2,2,255,1,'POST'))
        for k in range(5):
            arm,back,payload,_,results=self.invoke(calls,k+1,k,hidden=True,first=2*k+1)
            self.assertEqual([x.first for x in results],[1,393217-256])
            validate(k,arm,2 if k in r.LIVE else 0,payload or (63,63),back)
            self.assertEqual(payload,[63,63] if k in r.LIVE else [])

    def test_restore_with_identical_answers(self):
        answers=[]
        for k in (1,3):
            obs=stream(r.Confirmed)
            observed=[]
            for j,x in enumerate((item(0),item(1,2),item(2,2),item(3,2))):
                observed.append(self.invoke((x,),j+1,k,obs=obs,hidden=j==3,n=1)[2])
            self.assertEqual(obs.restored,1)
            answers.append(observed)
        self.assertEqual(answers[0],answers[1])
        self.assertEqual(answers[1][1],[2])

    def test_invalid_key_both_paths(self):
        for x in (item(0,3,0),item(0,1,256),item(1,True),item(2,1,-1),
                  item(0,verb='other'),item(4,1,True)):
            for k in (2,3):
                with self.assertRaises((OverflowError,ValueError)):
                    self.invoke((x,),k=k)
        with self.assertRaises(ValueError):
            x=item(1)
            self.invoke((x._replace(query=x.query._replace(request='x'*32)),))

    def test_lineage_and_group_errors(self):
        for calls in ((),tuple(item(j) for j in range(9)),(item(0),item(0)),
                      (item(0),item(1),item(2))):
            with self.assertRaises(ValueError):
                self.invoke(calls)
        for wrong in (masked(item(1)),item(0),masked(item(0))._replace(before=token(1))):
            with self.assertRaises(ValueError):
                self.invoke((item(0),),wire=(wrong,))
        self.invoke(tuple(item(i,name=i) for i in range(8)))

    def test_reject_retired_and_missing_history(self):
        obs=stream(r.Confirmed)
        self.invoke((item(0),),obs=obs)
        with self.assertRaises(ValueError):
            self.invoke((item(0),),2,obs=obs)
        obs.obs.tables.clear()
        with self.assertRaises(ValueError):
            self.invoke((item(1),),2,obs=obs)

    def test_generation_serial_and_lifetime(self):
        self.invoke((item(0),),first=2)
        for gen,serial in ((1,3),(2,2)):
            with self.assertRaises(ValueError):
                self.invoke((item(1),),gen,k=2,first=serial)
        with self.assertRaises(ValueError):
            self.native[3].start()

    def test_bad_mode_before_dispatch(self):
        for mode in (True,1,3):
            with self.assertRaises(ValueError):
                self.native[3].execute((item(0),),(item(0),),1,None,None,None,None,None,None,
                                       True,mode,1,1,256,perf_counter_ns(),None)

    def test_all_bytes_in_both_tokens(self):
        for name in ('request','before'):
            for pos in range(32):
                for invalid in ('/',':','A','`','g','\0','é'):
                    x=item(1)
                    bad='a'*pos+invalid+'a'*(31-pos)
                    x=x._replace(query=x.query._replace(**{name:bad}))
                    with self.assertRaises(ValueError):
                        self.invoke((x,),k=2)

    def test_full_group_and_reuse(self):
        for i,k in enumerate((2,3,2,3)):
            calls=tuple(item(j,1,j,name=j) for j in range(8))
            arm,back,payload,_,results=self.invoke(calls,i+1,k,n=1 if i<2 else 256,first=8*i+1)
            validate(k,arm,2 if k in r.LIVE else 0,payload or (63,)*8,back)
            self.assertEqual(len(results),8)
            self.assertEqual(len(set(x.first for x in results)),8)
