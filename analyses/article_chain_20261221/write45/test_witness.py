"""Timing, cross-task mixups, and safe defaults. Actual outcomes are in test_bytes."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from replay import HERE, AGE, replay
from witness import marker, observe


class Inputs(unittest.TestCase):
    def setUp(self):
        plan = json.loads((HERE/'internal/grid.json').read_bytes())
        records = (HERE/'internal/issued.jsonl').read_bytes().splitlines()
        idx = next(i for i,row in enumerate(plan) if row[:4]==[5,1,0,'clean'])
        sample = json.loads(records[idx])
        self.obs = sample['obs']
        self.grant,self.output = sample['grant'],sample['output']
        self.start,self.tick = sample['begin'],sample['result']['tick']
        self.key = self.obs['key']
        self.args = [self.obs,self.grant,self.output,self.start,self.tick]

    def test_default_and_exercise(self):
        self.assertTrue(all(v==['q0','q5'] for v in observe(*self.args).values()))
        self.assertTrue(all(v==['q5'] for v in observe(*self.args,exercise=True).values()))
        self.assertTrue(all(v==['q0','q5'] for v in observe(*self.args,exercise=1).values()))

    def test_generation_or_clock_conflict(self):
        for item,field,invalid in [(1,'at',self.obs['seen']), (2,'at',self.tick),
                                   (1,'at',False),(2,'at',self.obs['seen']-1),
                                   (1,'object',''),(2,'kind','order'),
                                   (2,'key',self.key[:-1]+[self.key[-1]+1])]:
            args = deepcopy(self.args)
            args[item][field] = invalid
            result = observe(*args,exercise=True)
            self.assertEqual(result['direct_local'],['q0','q5'])
            self.assertEqual(result['veto'],['q0','q5'])
            self.assertEqual(result['local'],['q5'])

    def test_marker_deadline_generation_and_defaults(self):
        args = [['q5'],self.key,self.key,0,10,AGE-1]
        self.assertEqual(marker(*args),0)
        self.assertEqual(marker(*args,exercise=True),6)
        for pos,bad in [(5,AGE),(5,9),(0,['q0','q5']),(0,[]),(0,['q7']),
                        (2,self.key[:-1]+[True]),(2,self.key[:-1]+[self.key[-1]+1])]:
            altered = deepcopy(args)
            altered[pos] = bad
            self.assertEqual(marker(*altered,exercise=True),0)

    def test_whole_archive(self):
        for name in ('internal','mtd'):
            data = replay(HERE/name)
            self.assertEqual(sum(data['local_vs_direct'].values()),400)
            self.assertEqual(data,json.loads((HERE/(name+'.json')).read_bytes()))

    def test_altered_archive_is_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            for path in (HERE/'internal').iterdir():
                (folder/path.name).write_bytes(path.read_bytes())
            with (folder/'left.bin').open('ab') as f:
                f.write(b'x')
            with self.assertRaises(ValueError):
                replay(folder)
