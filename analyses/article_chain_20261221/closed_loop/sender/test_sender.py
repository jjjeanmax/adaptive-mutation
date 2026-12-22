import unittest

from observe import task_sender as s


class Attribution(unittest.TestCase):
    def setUp(self):
        self.logs = [s.Message('x','read','left',5),s.Message('x','use','left',6),
                     s.Message('y','read','right',4),s.Message('y','use','right',7)]
        self.keys = {'left':'first','right':'second'}

    def links(self, entries, tick=10):
        return s.bind(['x','y'],self.keys,entries,tick)

    def test_strict_causal_attribution(self):
        self.assertEqual(self.links(self.logs,6)['x'],(None,'incomplete'))
        self.assertEqual(self.links(self.logs,7)['x'],('first','same_sender'))
        self.assertEqual(self.links(reversed(self.logs)),self.links(self.logs))
        self.assertEqual(self.links(self.logs,7)['y'],(None,'incomplete'))

    def test_handoff(self):
        self.logs[1]=s.Message('x','use','right',9)
        self.assertEqual(self.links(self.logs)['x'],(None,'different_sender'))
        self.assertEqual(self.links(self.logs)['y'],('second','same_sender'))

    def test_untrusted_or_reordered(self):
        for msg in (s.Message('x','read','left',1),s.Message('x','use','left',7),
                    s.Message('x','use','other',7),s.Message('x','other','left',7)):
            self.assertIsNone(self.links(self.logs+[msg])['x'][0])
        self.logs[1]=s.Message('x','use','left',5)
        self.assertIsNone(self.links(self.logs)['x'][0])

    def test_shared_instance(self):
        self.logs[2] = s.Message('y','read','left',4)
        self.assertTrue(all(v[0] is None for v in self.links(self.logs).values()))
        self.keys['right']='first'
        self.assertTrue(all(v==(None,'ambiguous_roster') for v in self.links(self.logs).values()))

    def test_unobserved_message_cannot_change_past(self):
        extra = s.Message('y','use','other',10)
        self.assertEqual(self.links(self.logs+[extra]),self.links(self.logs))
        self.assertEqual(self.links(self.logs+[extra],11)['y'][0],None)
