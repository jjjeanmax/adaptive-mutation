from unittest import TestCase

import operation_control as control


def messages(grant='b', box='a', fields='items', stored=None, history=('s', 'e')):
    service = dict(request=dict(fields=[fields]), secondary=None)
    if fields == 'content':
        service['secondary'] = [{}, dict(stored_digest=stored)]
    first = dict(target='a', history=[['use', history[0], 200], ['advertise', history[1], 200]],
                 service=service)
    return [dict(arrived=i, reply=dict(answer=r))
            for i, r in enumerate((dict(grant=grant), first, dict(box=box)), 1)]


class DirectCheck(TestCase):
    def test_strict_prefix(self):
        for tick in (1, 2, 3):
            with self.assertRaises(ValueError):
                control.direct(messages(), tick)
        self.assertEqual(control.direct(messages(), 4), 'aE')

    def test_assignment_gate(self):
        for kw in (dict(grant=None), dict(grant='a'), dict(box='c')):
            self.assertEqual(control.direct(messages(**kw), 4), 'a0')

    def test_no_phase_inputs(self):
        for history, used, advertised in ((('s', 'e'), 'aS', 'aE'), (('e', 's'), 'aE', 'aS')):
            for field in ('content', 'items', 'access'):
                self.assertEqual(control.direct(messages(fields=field, history=history), 4), advertised)
            self.assertEqual(control.direct(messages(fields='channel', history=history), 4), 'a0')
            self.assertEqual(control.direct(messages(fields='content', stored='abc', history=history), 4), used)

    def test_archive(self):
        self.assertEqual(control.report(), dict(tasks=160, matches=160, matches_after_veto=50,
                                               a0=120, aE=20, aS=20,
                                               recorded_favourable=12, recorded_routine_losses=4))
