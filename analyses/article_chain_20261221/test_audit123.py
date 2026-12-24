import unittest
from hashlib import sha256
from measure122 import encode,pack
import audit123 as a

MS=a.MS


def points(times):
    return [[t*MS,200] for t in times]


def part(times):
    return None if times is None else dict(count=len(times),tail=points(times[-4:]))


def choose(lines,tick,left,right,fresh=1,prev=1):
    frame=dict(parts=[part(left),part(right)],until=(tick*50-10)*MS)
    return a.classify(lines,prev,tick,frame,fresh)


def empty():
    return [(0,-1,[]),(0,-1,[])]


def repeated(n,age):
    # At tick 44 the snapshot ends at 2190 ms.
    tail=2190-age
    return [tail-(n-1-i)*60-d for i in range(n) for d in (4,0)]


class Recount(unittest.TestCase):
    def test_strict_25_and_inclusive_200(self):
        for seq,expected in [([1,25,50,51],2),([1,26],0),([1,2,202,203],2),
                              ([1,2,203,204],1),([1,2,53,55,56],0),([1,2,53],0),
                              ([1,2,3,80,81],1)]:
            self.assertEqual(a.streak(points(seq),(seq[-1]+1)*MS),expected)
        self.assertEqual(a.streak(points([1,2]),202*MS),1)
        self.assertEqual(a.streak(points([1,2]),202*MS+1),0)

    def test_quiet_lower_boundary(self):
        self.assertEqual(choose(empty(),4,[80,81,138,140],[]),[1,6,1,1,1])
        self.assertEqual(choose(empty(),4,[80,81,138,139],[]),[6,6,1,1,1])
        self.assertEqual(choose(empty(),4,[80,81,138,139],[177]),[1,6,1,1,1])
        self.assertEqual(choose(empty(),4,[],[],4,4),[6,4,4,4,4])
        self.assertEqual(choose(empty(),4,[],[],4,1),[4]*5)
        self.assertEqual(choose(empty(),4,[],[],2,2),[2]*5)

    def test_thresholds(self):
        for n,age,expected in [(1,100,[6,1,1,1,1]),(2,100,[6,6,1,1,1]),
                 (8,100,[6,6,1,6,1]),(15,100,[6,6,1,6,1]),
                 (16,49,[1,1,1,1,6]),(16,50,[1,6,6,6,6]),
                 (16,200,[6]*5),(16,201,[6,1,1,1,1])]:
            seq=repeated(n,age)
            h=empty()
            for tick in range(4,45):
                row=choose(h,tick,[t for t in seq if t<tick*50-10],[])
            self.assertEqual(row,expected,(n,age))

    def test_tied_and_stale_leaders(self):
        for left,right,expected in [(repeated(4,75),repeated(4,110),[6,1,1,1,1]),
                                      (repeated(4,201),repeated(3,110),[6,6,1,1,1]),
                                      (repeated(4,15),repeated(3,110),[1]*5)]:
            for x,y in ((left,right),(right,left)):
                h=empty()
                for tick in range(4,45):
                    row=choose(h,tick,*[[t for t in seq if t<tick*50-10] for seq in (x,y)])
                self.assertEqual(row,expected)

    def test_partial_packets_and_lost_history(self):
        h=empty()
        seq=[10,20,50,51,100,101,150,151]
        self.assertEqual(choose(h,4,seq,None),[1]*5)
        self.assertEqual(h[0][2],points(seq[-4:]))
        self.assertEqual(choose(h,5,None,[]),[1]*5)
        seq+=[238,239,280,281]
        choose(h,6,seq,[])
        self.assertEqual(len(h[0][2]),8)
        seq+=[293,295,297,330,331]
        choose(h,7,seq,[])
        self.assertEqual(h[0][2],points(seq[-4:]))

    def test_reject_invalid_telemetry(self):
        for seq in ([3],[3,4,5],[2,4,215],[3,4,240],[3,4,195,195]):
            h=empty()
            choose(h,4,[3,4],[])
            with self.assertRaises(ValueError):
                choose(h,5,seq,[])


def stream():
    calls={'fresh':[]}
    messages=[]
    codes=[]
    seal=sha256()
    for t in a.TICKS:
        frame={'until':(50*t-10)*MS,'parts':[part([]),part([])]}
        calls['fresh'].append((t*50*MS,t*50*MS+1,6,0,1))
        messages.append((t,None,frame,None,None,None))
        codes.append(([1] if t==4 else [6])+[1]*4)
        seal.update(pack([t,frame,1,t==480]))
        seal.update(pack(codes[-1]))
    return calls,messages,[seal.hexdigest(),encode(codes),encode([1]*477)]


class Verify(unittest.TestCase):
    def test_entire_sealed_stream(self):
        self.assertEqual(a.check(*stream()),{'quiet':476})

    def test_partial_frames_and_carry_over_stream(self):
        calls,messages,_=stream()
        seal=sha256()
        choices=[]
        seq=[10,20,50,51]
        for i,t in enumerate(a.TICKS):
            frame=messages[i][2]
            frame['parts']=[part(seq),part(None if t==4 else [])]
            # At ticks 5 and 6 the final pair is 189 and 239 ms old.
            row=([1]*5 if t==4 else [6,6,1,1,1] if t==5 else [6,1,1,1,1])
            choices.append(row)
            seal.update(pack([t,frame,1,t==480]))
            seal.update(pack(row))
        saved=[seal.hexdigest(),encode(choices),encode([10]*477)]
        self.assertEqual(a.check(calls,messages,saved),{'quiet':476,'rhythm':1})

    def test_reject_wrong_projection_and_seal(self):
        for index,value in [(0,'wrong'),(1,encode([[1]*5]*477)),(2,encode([0]*477)),
                            (2,encode([1]*476)),(1,encode([[True]*5]+[[6,1,1,1,1]]*476))]:
            c,m,s=stream()
            s[index]=value
            with self.assertRaises(ValueError):
                a.check(c,m,s)
