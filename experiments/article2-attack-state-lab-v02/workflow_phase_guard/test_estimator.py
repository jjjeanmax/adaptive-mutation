import unittest

from .estimator import ALL, Guard, LOCAL_PROFILE


BIND = ('service','session','epoch','fixture','monotonic')
PAIR = ('q3','q5')
TOKEN = 'enrolled'


def new(context=PAIR, profile=LOCAL_PROFILE):
    return Guard(*BIND,TOKEN,max_age_ns=10,evidence_profile=profile,context_phases=context)


def card(g, mechanisms=('inventory','readout'), ticket='exercise', **changes):
    values = dict(binding=BIND,task_token=TOKEN,ticket=ticket,mechanisms=mechanisms,
                  start_ns=1,end_ns=100,available_ns=2)
    return g.card(**(values | changes))


def item(code, token=TOKEN, birth=3, revision=1):
    return [code,token,3,[*BIND[1:3],code,token,3,birth,revision]]


def snapshot(g, items, **changes):
    values = dict(binding=BIND,source_ns=4,available_ns=5,revision=1,items=items)
    return g.snapshot(**(values | changes))


class GuardTest(unittest.TestCase):
    def test_strict_ingress_and_common_context(self):
        for code,phase in [('A','q3'),('B','q5')]:
            with self.subTest(code=code):
                g = new()
                card(g)
                snapshot(g,[item(code)])
                self.assertEqual(g.decide(2)['phases'],list(ALL))
                self.assertEqual(g.decide(5)['phases'],list(PAIR))
                row = g.decide(6)
                self.assertEqual(row['context_only_phases'],list(PAIR))
                self.assertEqual(row['phases'],[phase])
                self.assertEqual(row['work_age_ns'],2)

    def test_routine_and_other_single_cards_cannot_establish_intent(self):
        for ticket,mechanisms,code,compatible in [
                ('routine',(),'A',['q0','q1','q3']),
                ('exercise',('surface',),'A',['q0','q1','q3']),
                ('exercise',('access',),'B',['q0','q2','q4','q5']),
                ('exercise',('cross_zone',),'B',['q0','q2','q4','q5'])]:
            for context in (None,):
                g = new(context)
                card(g,mechanisms,ticket)
                snapshot(g,[item(code)])
                self.assertEqual(g.decide(6)['phases'],compatible)
                self.assertEqual(g.decide(15)['phases'],list(ALL))

    def test_bound_single_context_requires_positive_observation(self):
        for phase,ticket,mechanisms,code in [('q0','routine',(),'A'),('q1','exercise',('surface',),'A'),
                ('q2','exercise',('access',),'B'),('q3','exercise',('inventory',),'A'),
                ('q4','exercise',('cross_zone',),'B'),('q5','exercise',('readout',),'B')]:
            with self.subTest(phase=phase):
                g = new((phase,))
                card(g,mechanisms,ticket)
                self.assertEqual(g.decide(3)['phases'], list(ALL))
                snapshot(g,[item(code)])
                self.assertEqual(g.decide(6)['phases'],[phase])
                self.assertEqual(g.decide(15)['phases'],list(ALL))
                snapshot(g,[],source_ns=16,available_ns=17,revision=2)
                self.assertEqual(g.decide(18)['phases'],list(ALL))

    def test_independent_context_cannot_rescue_wrong_link(self):
        for include_snapshot in [False,True]:
            g = new()
            card(g,work_token='sibling')
            if include_snapshot:
                snapshot(g,[item('A'),item('A','sibling')])
            row = g.decide(6)
            self.assertEqual(row['reason'],'work_token_mismatch')
            self.assertEqual(row['phases'],list(ALL))
            self.assertEqual(row['context_only_phases'],list(ALL))

    def test_wrong_kind_or_incompatible_card_reopens_benign_possibility(self):
        for mechanisms, ticket, context, code, reason in [
                (('surface',),'exercise',('q1',),'B','mechanism_type_conflict'),
                (('access',),'exercise',('q2',),'A','mechanism_type_conflict'),
                (('cross_zone',),'exercise',('q4',),'A','mechanism_type_conflict'),
                ((),'routine',PAIR,'A','task_purpose_conflict')]:
            g = new(context)
            card(g,mechanisms,ticket)
            snapshot(g,[item(code)])
            row = g.decide(6)
            self.assertEqual(row['reason'],reason)
            self.assertEqual(row['phases'],list(ALL))

    def test_missing_receipt_and_sibling_do_not_resolve_phase(self):
        for rows,reason in [([item('A','sibling')],'target_absent_at_snapshot'),
                            ([['A',TOKEN,3,None]],'target_receipt_missing')]:
            g = new()
            card(g)
            snapshot(g,rows)
            row = g.decide(6)
            self.assertEqual(row['reason'],reason)
            self.assertEqual(row['phases'],list(PAIR))

    def test_incomplete_census_and_wrong_receipt(self):
        g = new()
        card(g)
        snapshot(g,[item('A')],complete=False)
        self.assertEqual(g.decide(6)['reason'],'incomplete_snapshot')
        damaged = item('A')
        damaged[-1][1] = 'foreign-epoch'
        snapshot(g,[damaged],source_ns=7,available_ns=8,revision=2)
        row = g.decide(9)
        self.assertEqual(row['phases'],list(ALL))
        self.assertEqual(row['reason'],'target_receipt_invalid')

    def test_completion_requires_owned_independent_receipt(self):
        g = new()
        card(g)
        snapshot(g,[item('B')])
        self.assertEqual(g.decide(6)['phases'],['q5'])
        snapshot(g,[],source_ns=7,available_ns=8,revision=2)
        self.assertEqual(g.decide(9)['reason'],'target_absent_at_snapshot')
        fields = dict(binding=BIND,source_ns=9,available_ns=10)
        self.assertEqual(g.finish(task_token='sibling',**fields),'foreign_task')
        g.finish(task_token=TOKEN,**fields)
        self.assertEqual(g.decide(10)['reason'],'target_absent_at_snapshot')
        row = g.decide(11)
        self.assertEqual(row['reason'],'task_completed')
        self.assertEqual(row['phases'],list(ALL))

    def test_lineage_conflict_is_persistent(self):
        g = new()
        card(g)
        snapshot(g,[item('A')])
        g.decide(6)
        snapshot(g,[item('B',birth=7,revision=2)],source_ns=7,available_ns=8,revision=2)
        self.assertEqual(g.decide(9)['reason'],'target_identity_conflict')
        snapshot(g,[item('A')],source_ns=10,available_ns=11,revision=3)
        self.assertEqual(g.decide(12)['phases'],list(ALL))

    def test_unconfigured_and_corporate_scopes_cannot_use_fixture_mapping(self):
        for profile in (None,'corporate-v1'):
            g = new(profile=profile)
            card(g)
            snapshot(g,[item('A')])
            row = g.decide(6)
            self.assertEqual(row['work_at_snapshot'],'A')
            self.assertEqual(row['reason'],'unsupported_evidence_profile')
            self.assertEqual(row['phases'],list(ALL))
            self.assertEqual(row['context_only_phases'],list(ALL))

    def test_clock_scope_and_immutable_context(self):
        g = new()
        foreign = (*BIND[:-1],'other-clock')
        self.assertEqual(card(g,binding=foreign),'foreign_binding')
        card(g,start_ns=3,end_ns=8)
        self.assertEqual(g.decide(3)['reason'],'no_snapshot')
        snapshot(g,[item('A')])
        self.assertEqual(g.decide(7)['phases'],['q3'])
        self.assertEqual(g.decide(8)['reason'],'task_context_expired')
        self.assertEqual(snapshot(g,[],available_ns=7),'invalid_ingress')
        card(g,start_ns=1,end_ns=20,available_ns=9)
        self.assertEqual(g.decide(10)['reason'],'conflicting_task_context')


if __name__ == '__main__':
    unittest.main()
