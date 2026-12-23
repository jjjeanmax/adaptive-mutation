import unittest
from itertools import product
from .task_source_agreement import compatible, Finding, SOURCES, SINGLE, SHARED, UNRESTRICTED


class Sources(unittest.TestCase):
    def result(self,values,groups=SHARED,expires=(10,11,12),at=9):
        readings={k:Finding(v,'ok',e) for k,v,e in zip(SOURCES,values,expires)}
        return compatible(['A','B'],readings,groups,at=at)

    def test_common_parent(self):
        self.assertEqual(self.result(['A','A','B'],SINGLE).unit,'A')
        self.assertIsNone(self.result(['A','A','B']).unit)
        self.assertIsNone(self.result(['A','A',None]).unit)
        self.assertEqual(self.result(['A',None,'A']).unit,'A')
        self.assertEqual(self.result(['A','B','B']).unit,'B')
        self.assertEqual(self.result(['A','B','B']).valid_until,10)
        self.assertIsNone(self.result(['A',None,'A'],at=10).unit)
        self.assertIsNone(self.result(['A','A','A'],UNRESTRICTED).unit)
        self.assertIsNone(self.result(['C','A','A']).unit)
        self.assertIsNone(self.result(['A','A','A'],(('unknown',),)).unit)

    def test_enum(self):
        for votes in product(('A','B',None),repeat=3):
            maps=[SINGLE,SHARED,UNRESTRICTED]
            for fault in maps:
                plausible=set()
                for target in ('A','B'):
                    conflict={i for i,v in enumerate(votes) if v and v!=target}
                    if fault==UNRESTRICTED or len(conflict)<=1 or (fault==SHARED and conflict=={0,1}):
                        plausible.add(target)
                r=self.result(votes,fault)
                self.assertEqual(r.unit,next(iter(plausible)) if len(plausible)==1 else None)
