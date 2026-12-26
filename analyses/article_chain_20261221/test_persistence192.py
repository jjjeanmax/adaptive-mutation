import unittest

import predict192b as run
from phase_request_persistence import Target, learn, project, acceptance, Answers
from phase_request_prior_shape import train


def sample(i, session, verb='GET'):
    return (i,(str(i),session,(0,'/'),verb),(session,200))


class Stability(unittest.TestCase):
    def test_following_same_line_only(self):
        rows = [sample(1,'x'), sample(2,'y'), sample(3,'x')]
        a,b,c = reversed(list(run.targets(rows,[1,5,2],0)))
        self.assertEqual((a.following,b.following,c.following),(2,None,None))

    def test_censoring_is_not_support(self):
        context = ('POST',(('GET',200,(0,0)),))
        base = train((context,2,i%3) for i in range(20))
        stable = learn(Target(context,2,2 if i else None,i%3) for i in range(20))
        self.assertEqual(project(context,7,base,98,stable),Answers(7,4,4,7))
        self.assertEqual(project(context,7,base,98,{}),Answers(7,4,7,7))
        self.assertEqual(project(context,3,base,98,stable),Answers(3,3,3,3))
        self.assertEqual(project(context,63,base,98,stable),Answers(63,63,63,63))
        self.assertEqual(acceptance(4,(18,20)),(False,False))
        self.assertEqual(acceptance(4,(19,20)),(True,False))
        self.assertEqual(acceptance(4,(20,20)),(True,True))

    def test_no_current_or_later_outcome(self):
        context = ('POST',(('GET',200,(0,0)),))
        base = train((context,2,i%3) for i in range(20))
        stable = learn(Target(context,2,2,i%3) for i in range(20))
        seq = [sample(1,'x'), sample(2,'x','POST'), sample(3,'x')]
        def score(raw,split,loss=(False,)*3):
            return run.replay(raw,split,loss,[7]*3,(base,98,stable))[1]
        answer = score(seq,[0,3])
        self.assertEqual(answer.persistent100,4)
        self.assertEqual(score(seq,[0,1,3]).persistent100,7)
        self.assertEqual(score(seq,[0,3],[True,False,False]).persistent100,7)
        seq[1] = seq[1][:2]+(('x',404),)
        seq[2] = sample(10,'y','POST')
        self.assertEqual(answer,score(seq,[0,3]))

    def test_unknown_breaks_both(self):
        events = [dict(source='http',target='direct',received_s=i) for i in range(5)]
        record = dict(events=events,observation_end_s=5)
        raw = [(i*10**9,sample(i,l)[1],sample(i,l)[2]) for i,l in
               [(0,'x'),(1,'y'),(3,'y'),(4,'x')]]
        self.assertEqual(run.cuts(record,raw),([0,2,4],1))

    def test_exclusion_and_ambiguity_are_distinct(self):
        import score192
        row = score192.counts(7,7,5)
        self.assertEqual((row['excluded'],row['ambiguous'],row['wrong'],
                          row['compatible_unknown']),(1,1,0,0))
        row = score192.counts(4,7,1)
        self.assertEqual((row['introduced'],row['wrong'],row['ambiguous']),(1,1,0))


if __name__ == '__main__':
    unittest.main()
