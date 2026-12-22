from datetime import datetime, timezone
from functools import lru_cache
import itertools
import unittest

from prefix import stream, paired, audit, HERE, json


def event(stamp,role='staff',error=False,source='one'):
    result=dict(eventTime=datetime.fromtimestamp(stamp,tz=timezone.utc).isoformat(),
                eventSource=source,eventName='check',label=role)
    if error:
        result.update(errorCode='unavailable')
    return result


class HistoryTests(unittest.TestCase):
    def test_preceding_minute_inclusive_left_exclusive_right(self):
        rows=[event(0,'responder',True),event(0),event(60),event(61),event(61,source='two')]
        self.assertEqual([x[1][-1][-2:] for x in stream(rows)],
                         [(False,False),(False,False),(True,True),(True,False),(False,False)])

    def test_no_use_of_labels_or_future(self):
        rows=[event(1),event(3,'attacker',True),event(5)]
        baseline=[x[1] for x in stream(rows)]
        self.assertEqual(baseline,[x[1] for x in stream([dict(row,label='x') for row in rows]+
                                                     [event(5),event(6)])][:3])
        with self.assertRaises(ValueError):
            list(stream(reversed(rows)))

    def test_maximum_matching(self):
        @lru_cache(None)
        def brute(a,b):
            if not a:
                return 0
            return max([brute(a[1:],b)]+[1+brute(a[1:],b[:i]+b[i+1:]) for i,v in enumerate(b)
                                        if abs(v-a[0])<=1])
        choices=list(itertools.combinations_with_replacement(range(5),3))
        for a,b in itertools.product(choices,repeat=2):
            self.assertEqual(paired(a,b,1),brute(a,b))
        self.assertEqual(paired([0,5],[300,306]),1)

    def test_chronological_denominators(self):
        result=json.loads((HERE/'prefix_totals.json').read_text('utf8'))
        self.assertEqual(audit(result),[1866,891])
        self.assertEqual(result['history']['test']['staff'],[0,257,634])
        self.assertEqual(result['history']['pairs'],76)
        self.assertEqual(result['operation']['within'],0)
        result['operation']['test']['staff'][0]+=1
        with self.assertRaises(ValueError):
            audit(result)
