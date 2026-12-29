from unittest import TestCase

from phase_lane_admission import select
from phase_lane_context import Context, associate, features
from phase_lane_forecast import Forecast
from phase_lane_links import MS


class AdmissionTests(TestCase):
    def choose(self,table=(0,1,2,3),cut=100,ready=101,now=102,slot=1,method=0,bound=True):
        return select(table,cut*MS,ready*MS,now*MS,slot,method,bound=bound)

    def test_cells(self):
        for i in range(4):
            self.assertEqual(self.choose(slot=i//2,method=i%2),i)

    def test_fail_closed(self):
        for kwargs in (dict(slot=-1),dict(slot=True),dict(slot=2),dict(method=0.0),
                dict(method=2),dict(bound=False),dict(bound=1),dict(table=None),
                dict(table=(0,1,2,7)),dict(table=(0,1,2)),dict(table=(0,1,False,4))):
            self.assertEqual(self.choose(**kwargs),6)

    def test_lifetime(self):
        for kwargs in (dict(ready=99),dict(cut=-1),dict(now=101),dict(now=350)):
            self.assertEqual(self.choose(**kwargs),6)
        self.assertEqual(self.choose(now=349),2)

    def test_nested(self):
        h=[(100*MS,200,0,3,1,MS),(102*MS,200,0,5,0,5*MS)]
        e=associate(h,[[(103*MS,200)],[]])
        self.assertEqual(e,{(0,0):(0,5,1,102*MS)})

    def test_wrong_service_or_method(self):
        for method,service,duration in ((0,1,5),(1,0,5),(0,0,2)):
            h=[(100*MS,200,0,3,1,MS),(102*MS,200,method,5,service,duration*MS)]
            self.assertEqual(associate(h,[[(103*MS,200)],[]]),{})

    def test_two_clients_same_result(self):
        h=[(100*MS,200,0,3,1,MS),(102*MS,200,0,5,0,5*MS)]
        self.assertEqual(associate(h,[[(103*MS,200)],[(104*MS,200)]]),{})

    def test_server_aliases_never_in_features(self):
        def row(id1,id2,rev):
            h=[[100*MS,200,0,3,id1,MS],[102*MS,200,0,id2,id2,5*MS]]
            replies=[[[103*MS,200]],[]]
            return Context().update(200*MS,h,replies[::-1] if rev else replies)[1][int(rev)]
        self.assertEqual(row(1,5,False),row(989,777,True))

    def test_bad_duration_closes_session(self):
        x=Context()
        with self.assertRaises(ValueError):
            x.update(200*MS,[[10*MS,200,0,0,1,-1]],[[],[]])
        with self.assertRaises(ValueError):
            x.update(200*MS,[],[[],[]])

    def test_no_visible_data(self):
        self.assertEqual(Forecast(None,None,None).update(200*MS,[],[[],[]]),
                         ((6,)*8,(0,)*8))

    def test_stretched(self):
        self.assertIsNone(features(0,[(100*MS,200)],{},300*MS,stretch=True))

    def test_history_cleared_on_outage(self):
        x=Context()
        x.update(200*MS,[[100*MS,200,0,1,1,MS]],[[[102*MS,200]],[]])
        self.assertEqual(x.update(250*MS,[],[[],[]],False)[1],[None,None])
        self.assertEqual(x.update(300*MS,[],[[],[]])[1],[None,None])
        self.assertEqual(x.http,[])

    def test_strict_delivery(self):
        with self.assertRaises(ValueError):
            Context().update(200*MS,[],[[[190*MS,200]],[]])
