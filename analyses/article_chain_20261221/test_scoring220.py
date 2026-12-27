from pathlib import Path
import json
import unittest

import capture220 as c
import score220 as s


def item(key,task,source='one',prefix=()):
    raw = 'pyautogui.write("example")'
    action,fields = c.parse(raw)
    return c.Item((key,1),source,task,raw,action,prefix,fields,frozenset())


class StaticObservations(unittest.TestCase):
    def test_partial_or_unsupported(self):
        for raw in ('pyautogui.write(variable)','pyautogui.write("ok")\nother.call()',
                    'pyautogui.click(*values)','pyautogui.write("a",message="a")',
                    'import pyautogui as value','time.sleep(2)','pyautogui.write('):
            self.assertEqual(c.parse(raw),(None,()))

    def test_sleep_removed_and_types_separate(self):
        x = 'pyautogui.click(-1, True)\npyautogui.typewrite(message="abc")'
        self.assertEqual(c.parse(x),c.parse('import time\ntime.sleep(2)\n'+x))
        self.assertEqual(c.parse(x)[1],('abc',))
        self.assertNotEqual(c.parse(x),c.parse(x.replace('True','1')))

    def test_history_is_past_only(self):
        steps = {str(i):{'agent_output':v,'step_idx':i} for i,v in enumerate(
            ('pyautogui.write("apple")','pyautogui.write("orange")','bad',
             'pyautogui.click(0,0)'),1)}
        d = {'a':dict(trajectory_id='a',instruction='use',steps=steps,metadata={'source':'one'})}
        a,b,_,e = list(c.observations(d))
        self.assertEqual(a.prior,frozenset())
        self.assertEqual(b.prior,frozenset(['apple']))
        self.assertIsNone(e.prefix)
        steps.pop('1')
        self.assertIsNone(next(c.observations(d)).prior)

    def test_source_purge_and_no_grading_access(self):
        a,b,d = item('A','red'),item('B','red','two'),item('D','blue','two')
        self.assertEqual(c.split([a,b,d],'one'),([d],[a]))
        self.assertRaises(ValueError,c.forecast,[d],{a.uid:1},[a])
        self.assertRaises(ValueError,c.forecast,[b],{},[a])
        self.assertEqual(c.forecast([d],{},[a])[0][a.uid][1]['weighted_task'],3)

    def test_reassign_for_maximum(self):
        a,b,d,e = item('a','x'),item('b','y'),item('d','z'),item('e','y')
        target = [(a,e),(b,d)]
        self.assertEqual(s.matching([a,b],[d,e],lambda x,y:x.task!=y.task),target)
        labels = {a.uid:0,b.uid:0,d.uid:1,e.uid:1}
        self.assertEqual(list(s.pair_rows([b,d,e,a],labels,'exact','different')),target)

    def test_eligibility(self):
        a,b = item('a','x'),item('b','x',prefix=None)
        labels = {a.uid:0,b.uid:1}
        self.assertEqual(list(s.pair_rows([a,b],labels,'exact','same')),[(a,b)])
        self.assertEqual(list(s.pair_rows([a,b],labels,'exact','same_prefix')),[])
        self.assertEqual(list(s.pair_rows([a,b._replace(source='two')],labels,'raw','same')),[])
        b = b._replace(uid=('a',3))
        self.assertEqual(list(s.pair_rows([a,b],{a.uid:0,b.uid:1},'types','same')),[])

    def test_saved_denominators(self):
        doc = json.loads((c.HERE/'score220.json').read_bytes())
        self.assertEqual(c.pin(c.SEAL.read_bytes().replace(b'\r\n',b'\n')),s.SEAL)
        self.assertEqual(doc['seal'],s.SEAL)
        self.assertEqual(doc['script'],c.pin(Path(s.__file__).read_bytes().replace(b'\r\n',b'\n')))
        for row in doc['sections'].values():
            for by_class in row['methods'].values():
                self.assertEqual(sum(m['n'] for m in by_class.values())+row['unlabelled'],row['n'])
                for m in by_class.values():
                    self.assertEqual(m['n'],m['correct']+m['wrong']+m['ambiguous'])
        for row in doc['pairs'].values():
            self.assertEqual(row['all']['n'],sum(v['n'] for v in row['sources'].values()))
            for order in row['all']['order'].values():
                self.assertEqual(row['all']['n'],sum(order.values()))
        self.assertEqual(doc['pairs']['exact/different']['all']['n'],63)
        self.assertEqual(doc['sections']['all']['unlabelled'],1565)
