"""Finite sensitivity analysis on the approval49 archive, not a learned predictor."""
from collections import Counter, defaultdict
from fractions import Fraction
from itertools import product
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent/'closed_loop'))
from approval49 import audit,independent,replay
from reservation.sink import check
from reservation import monitor


def count_pairs():
    totals, clear, conflict, twins = Counter(), Counter(), Counter(), defaultdict(list)
    for who,arm,_,records,packet,frame,q in replay.inputs(replay.load(audit,independent.INDEX)):
        if arm!='ledger_phase':
            continue
        totals[q]+=1
        grant,work,receipt=[r['reply']['answer'] for r in records]
        code,=monitor.classify(who['operation'],work['service'])
        check(q in ('q0',code))
        # Equal task-normalized inputs within a matched pair, including all
        # movements, even amounts. Ignore UUID values and timing fluctuations.
        if work['target']!=receipt['box']:
            check(frame['answer']['phases']==['q0',code])
            conflict[q]+=1
            continue
        h=packet['history']
        a,b=h['events'][0][3],h['events'][1][3]
        pos={a:1,b:2,None:0}
        moves=tuple(sorted((pos[k],*rest) for k,*rest in packet['movements'] or []))
        key=(code,tuple(map(tuple,work['history'])),tuple(map(tuple,work['refresh'])),
             moves,h['version'],tuple((i,j,e,pos[d]) for i,j,e,d in h['events']),
             pos[grant['grant']],pos[work['target']],pos[receipt['box']])
        twins[key].append(q)
    # Give the best possible result even to single-role cells. If a mixed
    # cell has several routine tasks, let the extra ones be *perfectly* known.
    pairs=Counter()
    for key,labels in twins.items():
        code=key[0]
        c=Counter(labels)
        n=min(c['q0'],c[code])
        pairs[code]+=n
        clear['q0']+=c['q0']-n
        clear[code]+=c[code]-n
    check(sum(totals.values())==320 and sum(conflict.values())==40)
    return totals,clear,conflict,pairs


def frontier(totals,clear,pairs):
    # Enumerate (both known, assign q0, assign qj, or retain ambiguity)
    # among four pairs of each mechanism. Track the best minimum qj rate
    # for equal budget use. Assigning qj to a twin always costs one q0 loss.
    states={(0,0,0):Fraction(1)}
    for q,n in sorted(pairs.items()):
        updated={}
        for (used,gain,lost),rate in states.items():
            for split,routine,other in product(range(n+1),repeat=3):
                if (split+routine+other>n or 20*routine>totals[q]
                        or 20*(lost+other)>totals['q0']):
                    continue
                new=used+split,gain+split+routine,lost+other
                value=min(rate,Fraction(clear[q]+split+other,totals[q]))
                updated[new]=max(value,updated.get(new,Fraction(0)))
        states=updated
    best=defaultdict(Fraction)
    for (used,gain,_),rate in states.items():
        best[used]=max(best[used],min(rate,Fraction(clear['q0']+gain,totals['q0'])))
    return dict(best)


class Conditions(unittest.TestCase):
    def test_limit(self):
        totals,clear,conflict,pairs=count_pairs()
        self.assertEqual(len(pairs),5)
        self.assertEqual(set(pairs.values()),{4})
        self.assertEqual((totals['q0'],clear['q0'],conflict['q0']),(160,120,20))
        self.assertEqual({(totals[q],clear[q],conflict[q]) for q in pairs},{(32,24,4)})
        values=frontier(totals,clear,pairs)
        self.assertEqual(values[0],Fraction(25,32))
        self.assertEqual(min(k for k,v in values.items() if v>=Fraction(4,5)),3)
        print('Best minimum with 0 through 3 additional resolved pairs:',
              [str(values[k]) for k in range(4)])

    def test_enumeration(self):
        totals={'q0':20,'q1':20,'q2':20}
        pairs={'q1':2,'q2':2}
        known={'q0':14,'q1':12,'q2':13}
        expected=defaultdict(Fraction)
        for allocation in product(('both','hold','routine','other'),repeat=4):
            scores=Counter(known)
            lost=Counter()
            for q,v in zip(('q1','q1','q2','q2'),allocation):
                scores['q0']+=v in ('both','routine')
                scores[q]+=v in ('both','other')
                lost[q]+=v=='routine'
                lost['q0']+=v=='other'
            if max(lost.values())<=1:
                k=allocation.count('both')
                expected[k]=max(expected[k],Fraction(min(scores.values()),20))
        self.assertEqual(frontier(totals,known,pairs),expected)


if __name__=='__main__':
    unittest.main()
