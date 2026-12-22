from unittest import TestCase

import safeguard as s


class Audit(TestCase):
    def test_only_mechanism_retained(self):
        for bad in (None, {}, dict(valid=True,mechanism='q0'), dict(valid=False,mechanism='q2')):
            self.assertEqual(s.guard(bad)['phases'],list(s.PHASES))
        for q in s.PHASES[1:]:
            for reason in ('different','match','absent','conflict'):
                r=s.guard(dict(valid=True,mechanism=q,reason=reason))
                self.assertEqual(r['phases'],['q0',q])
                self.assertEqual(r['action'],'a0')

    def test_strictly_observed_options(self):
        result=s.report()
        self.assertEqual(result['unconfirmed'],dict(n=160,excluded=0,singleton=0,changed=0))
        options=result['maximum_extra_at_exact_routine_losses']
        self.assertEqual(options,[[k,min(8+k,14)] for k in range(11)])
        self.assertEqual(sum(r['n'] for r in result['cells']),160)

    def test_do_not_silently_drop_mismatched_policy(self):
        with self.assertRaises(ValueError):
            s.frontier([])
        with self.assertRaises(ValueError):
            s.frontier([dict(arm='phase',applied='a0',selected='a0',errors=0,late=0,
                             mechanism='q1',why='different',facts='both',predicted='e',
                             case='steady',block=0,extra=True,y=0)])
