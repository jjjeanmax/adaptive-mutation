"""Boundary checks without service traffic or labels from any run."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture369b as h
from score369b import Call, counters, paired_deadline, check
from calibration369 import require
from phase_request_exclusions import Calibration
sys.path.insert(0,str(h.a.LAB/'tests'))
from test_phase_request_channel import build


def main():
    fake = Call(101,102,105,107,109,113,('A','GET','/items'),200,(1,1,1,1),0)
    require(counters(fake,0,0,108,True)['strict']==1)
    require(counters(fake,0,0,107,True)['own']==0)
    require(counters(fake._replace(process=107),0,0,120,True)['own']==0)
    require(counters(None,0,0,108)['missing']==1)
    require(counters(fake,0,1,108,True)['excluded']==1)
    require(paired_deadline(fake,fake,100,100))
    require(not paired_deadline(fake,fake,98,100))
    require(not paired_deadline(fake,fake._replace(sent=103),100,100))
    record = dict(origin=90,stop=200,truth=[(99,0,'start')],episodes=0,
        clients=[(115,'legit',200)],service=[(110,fake.route,200)],
        jobs=([dict(opened=100,closed=118,calls=[('A',fake.route,101,102,113,200,fake.estimates)])],[]),
        checked={'A':(fake.route,105,(fake.estimates,107),109)})
    require(check(record,(build(),Calibration().freeze()))==[[fake],[]])
    record['service'][0]=(120,fake.route,200)
    try:
        check(record,(build(),Calibration().freeze()))
    except ValueError:
        pass
    else:
        raise ValueError('accepted post-return observation')
    require(len(set(h.schedule()))==12)
    print('Strict comparison, missing trigger, correspondence and both origins OK')


if __name__=='__main__':
    main()
