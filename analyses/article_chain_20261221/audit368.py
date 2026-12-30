"""A small artificial admission series. No data files or phase references."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import channel368 as c
from phase_request_channel import Outputs
from phase_request_dual_suffix import DualSuffix
from phase_request_calibrated import Filter
from phase_request_adjacent_errors import Errors


def check():
    a = [(('C', 200, 0), ('D', 200, 1))]*23
    b = [(('G', 200, 0), ('D', 200, 3))]*17
    source = DualSuffix(a,b,Filter(frozenset()),Errors())
    updated = Outputs(source,a+b)
    lines = [[(('GET',x),200) for x in line] for line in ['CD','GD']]
    order = [((1,0),False),((0,1),True)]
    for arm in c.ARMS:
        obs = c.asyncio.run(c.run(updated if arm=='channel' else source,lines,order,arm))
        match = c.join(obs,lines,order)
        c.require(len(match)==4)
        if arm=='control':
            continue
        for k,q in ((0,1),(1,3)):
            start,admit,arrival,ready,read,end,early,result,s,stale = match[k,1]
            c.require(result==(k,1,1<<q) and s!=k)
            if arm=='intake':
                continue
            c.require(early==result and stale[0]==s and stale[2]!=result[2])
    def score(owner,at,limit):
        return c.assess((owner,1,2),(0,1),1,at,100,200,300,limit,190)
    c.require(score(0,104,10)['before_read']==1)
    c.require(score(0,110,10)['before_read']==0)
    c.require(score(0,200,120)['before_read']==0)
    c.require(score(1,104,10)['exact']==0 and score(1,104,10)['mask_only']==1)
    c.require(score(0,99,10)['before_read']==0)
    print('Four arms, swapped D with different histories, binding and strict deadlines OK')


if __name__=='__main__':
    check()
