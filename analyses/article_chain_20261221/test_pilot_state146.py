"""Only dummy local clocks and invented receipts. No policy or network."""
from copy import deepcopy
import unittest

import pilot_state146 as s


class SeparateAxes(unittest.TestCase):
    def setUp(self):
        self.a = s.Attempt('s'*12,'a'*12,1,object())
        self.snapshot = dict(session=self.a.session,until_ns=835_000_000,tasks=[
            dict(task=t*12,complete=True,events=[]) for t in 'ab'])
        self.reply = dict(session=self.a.session,until_ns=835_000_000,tasks=[
            dict(task=t*12,possible=[0],label='quiet',request_ns=800_000_000,
                 reason='immediate') for t in 'ab'])

    def take(self,read,begin=60_000_000,end=60_000_000,expected=None):
        return s.at_use(expected or self.a,self.snapshot,self.reply,0,read,
                        clock=iter((begin,end)).__next__)

    def sample(self,state='active',at=60_000_000,**changes):
        return lambda c:s.Reading(c,self.a._replace(**changes),at,state)

    def test_six_phases_with_all_work_states(self):
        for q in range(6):
            self.reply['tasks'][0].update(possible=[q],label='active' if q else 'quiet')
            for state in ('active','queued','finished'):
                result = self.take(self.sample(state))
                self.assertEqual((result.work,result.phases),(state,(q,)))
                self.assertEqual(result.phase_age_bound_ns,95_000_000)
            self.assertEqual(self.take(None).work,'unknown')

    def test_context_is_task_bound_even_if_order_differs(self):
        self.reply['tasks'][1].update(possible=[5],label='active')
        self.reply['tasks'].reverse()
        self.assertEqual(self.take(self.sample()).phases,(0,))

    def test_foreign_reading_does_not_change_q(self):
        for change in (dict(session='y'*12),dict(task='b'*12),dict(version=True),
                       dict(version=0),dict(version=2),dict(token=object())):
            result = self.take(self.sample(**change))
            self.assertEqual((result.work,result.work_reason,result.phases),
                             ('unknown','unbound',(0,)))

    def test_invalid_expected_binding(self):
        for change in (dict(session=''),dict(task='bad'),dict(version=False),dict(token=None)):
            result = self.take(self.sample(),expected=self.a._replace(**change))
            self.assertEqual((result.work,result.phases),('unknown',s.ALL))

    def test_callback_fault_and_unrecognized_status(self):
        def offline(_):
            raise OSError()
        for reader in (None,offline,self.sample('quiet'),self.sample(True),lambda c:True):
            result = self.take(reader)
            self.assertEqual((result.work,result.phases),('unknown',(0,)))

    def test_no_reuse_even_same_binding_and_identical_clocks(self):
        saved = []
        def read(c):
            saved.append(self.sample()(c))
            return saved[0]
        self.assertEqual(self.take(read).work,'active')
        self.assertEqual(self.take(read).work_reason,'unbound')

    def test_w_time_must_be_inside_current_invocation(self):
        for time in (59_999_999,60_000_001,True,60_000_000.0):
            r = self.take(self.sample(at=time))
            self.assertEqual((r.work,r.work_reason,r.phases),('unknown','clock',(0,)))

    def test_age_includes_receiver_callback(self):
        before = self.take(self.sample(),end=214_999_999)
        after = self.take(self.sample(),end=215_000_000)
        self.assertEqual(before.phases,(0,))
        self.assertEqual(before.phase_age_bound_ns,s.pilot.DUE-1)
        self.assertEqual((after.phases,after.phase_reason),(s.ALL,'expired'))
        self.assertEqual((after.work,after.work_age_ns),('active',155_000_000))

    def test_exact_work_deadline(self):
        self.assertEqual(self.take(self.sample(),end=309_999_999).work,'active')
        r = self.take(self.sample(),end=310_000_000)
        self.assertEqual((r.work,r.work_reason,r.work_age_ns),('unknown','expired',s.pilot.DUE))

    def test_bad_clock(self):
        for end in (12,True,None):
            self.assertEqual(self.take(self.sample(),end=end),
                             s.Report(work_reason='clock',phase_reason='clock'))

    def test_reply_invalid_does_not_mask_receiver(self):
        original = deepcopy(self.reply)
        for changes in (dict(label='active'),dict(task='b'*12),dict(request_ns=800_000_000.0),
                        dict(possible=[True]),dict(reason='bad'),dict(other=10)):
            self.reply = deepcopy(original)
            self.reply['tasks'][0].update(changes)
            result = self.take(self.sample('finished'))
            self.assertEqual((result.work,result.phases,result.phase_reason),
                             ('finished',s.ALL,'invalid_reply'))
        self.reply = None
        self.assertEqual(self.take(self.sample()).work,'active')

    def test_missing_visibility_and_ambiguous_response(self):
        for reason in ('no_followup','missing_source'):
            self.snapshot['tasks'][0]['complete'] = reason!='missing_source'
            self.reply['tasks'][0].update(reason=reason,possible=list(s.ALL),label=None)
            r = self.take(self.sample('queued'))
            self.assertEqual((r.work,r.phases,r.phase_reason),('queued',s.ALL,reason))

    def test_receiver_never_reads_lengths_or_order(self):
        old = self.take(self.sample())
        self.snapshot['tasks'].reverse()
        self.snapshot['tasks'][1]['events'] = [
            dict(received_ns=k,occurred_ns=k,bytes=1000+k) for k in range(20)]
        self.assertEqual(self.take(self.sample()),old)
