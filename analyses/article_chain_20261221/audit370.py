"""Clock, censoring, twin and provenance checks with made-up observations."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture370 as h
import score370 as s
from score369b import Call
from calibration369 import require
from phase_request_exclusions import Calibration
sys.path.insert(0,str(h.a.LAB/'tests'))
from test_phase_request_channel import build


def main():
    fake = Call(101,102,105,107,109,113,('A','GET','/items'),200,(1,1,1,1),0)
    def assess(q,lim,at):
        return s.evaluate(fake,fake,q,lim,90,90,2,(at,8))
    require(assess(3,110,99)['strict']==1)
    require(assess(0,110,99)['excluded']==1)
    require(assess(3,110,101)['early']==0)
    require(assess(3,99,99)['own']==0)
    require(assess(0,102,101)['own']==0)
    orphan = s.evaluate(None,None,3,200,90,90,2,(99,8))
    require(orphan['own'] and not orphan['strict'])
    require(s.evaluate(None,None,0,200,90,90,2)['missing'])
    require(s.evaluate(fake,fake,0,200,80,90,2)['relative'])
    require(not s.evaluate(fake,fake,0,200,80,90,2)['absolute'])
    items = [('O',401,(4,)*4),('O',200,(4,)*4)]
    require(s.expected(items,False,0)==(8,8,8))
    require(s.expected(items,False,19)==(8,8,None))
    require(s.expected(items,True,0)==(None,)*3)
    require(s.expected(items[1:],False,0)==(8,None,None))
    require(len(set(h.schedule()))==12)
    def record(active):
        result = fake.estimates if active else ()
        return dict(origin=90,stop=200,truth=[(99,0,'start'),(120,1,'change')],episodes=0,
            clients=[(115,'legit',200)],service=[(110,fake.route,200)],
            jobs=([dict(opened=100,closed=118,calls=[('A',fake.route,101,102,113,200,result)],
                        pauses=[(1,116,(None,)*3 if active else (),117)])],[]),
            checked={'A':(fake.route,105,(result,107),109)})
    pair = {'0':record(False),'1':record(True)}
    archive = s.archive_stress
    try:
        s.archive_stress = lambda records: {}
        doc = s.score([(0,1,pair)],build(),Calibration().freeze(),[])
        require(doc['monitor']['groups']['fast/guarded/first/all']['missing']==1)
        require(doc['wait_bound']['n']==1)
        pair['1']['jobs'][0][0]['pauses'][0] = (1,116,(8,None,None),117)
        try:
            s.score([(0,1,pair)],build(),Calibration().freeze(),[])
        except ValueError:
            pass
        else:
            raise ValueError('accepted false provenance')
    finally:
        s.archive_stress = archive
    print('Independent clocks, orphaned predictions, identical inputs, task and code boundaries OK')


if __name__=='__main__':
    main()
