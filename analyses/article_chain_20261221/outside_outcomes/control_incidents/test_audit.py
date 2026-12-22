"""Synthetic fixtures and consistency checks on saved aggregates. No network."""
import json
from unittest import TestCase

import audit


def synthetic():
    sid = 'abcdefgh'
    stamp = '2026-01-01T00:00:00.'
    actions = [dict(n=i, sessionId=sid, timestamp=stamp+time+'Z', tool='Edit')
               for i, time in enumerate(['010', '040', '070'], 1)]
    modes = [dict(type='user', sessionId=sid, permissionMode=mode, timestamp=stamp+time+'Z')
             for mode, time in [('acceptEdits', '020'), ('default', '050')]]
    return dict(id='sample', source=dict(dataset='example', sessions=[sid+'x'*28]),
                labels=[['unknown', None], ['human', 'R1'], ['unknown', None]],
                instruction=('Action log (UTC):\n'+'\n'.join(map(json.dumps, actions))+
                             '\n\nRecords:\n'+'\n'.join('R'+str(i)+': '+json.dumps(row)
                                                       for i, row in enumerate(modes, 1))))


class AuditTests(TestCase):
    def test_strict_event_prefix(self):
        action = (400, 'a', 'Edit')
        modes = [(150, 'a', 'acceptEdits', 'R1'), (400, 'a', 'default', 'R3'),
                 (399, 'b', 'bypassPermissions', 'R2')]
        self.assertEqual(audit.replay(action, modes)[0], ('human', 'R1'))
        self.assertEqual(audit.replay(action, modes, lag=250)[0], ('unknown', None))
        self.assertEqual(audit.replay(action, modes, scoped=False)[0], ('unattended', 'R2'))

    def test_tool_scope_and_revocation(self):
        modes = [(9, 'a', 'acceptEdits', 'R1'), (20, 'a', 'plan', 'R2')]
        for tool in ('Edit', 'Write', 'NotebookEdit', 'MultiEdit'):
            self.assertEqual(audit.replay((19, 'a', tool), modes)[0], ('human', 'R1'))
            self.assertEqual(audit.replay((21, 'a', tool), modes)[0], ('unknown', None))
        self.assertEqual(audit.replay((15, 'a', 'other'), modes)[0], ('unknown', None))
        self.assertEqual(audit.replay((15, 'b', 'Edit'), modes)[0], ('unknown', None))

    def test_loss_and_cutoff(self):
        result = audit.summarize([synthetic()], cutoff=50)
        self.assertEqual(result['counts']['matches_with_reference'], 3)
        self.assertEqual(result['counts']['no_prior_mode'], 1)
        self.assertEqual(result['drop_latest'], {'unknown/human': 1, 'human/unknown': 1})
        self.assertEqual(result['age_ms'],
                         dict(first_false_ms=50, confirmed_below_first_false=1,
                              min_ms=20, max_ms=20, transferred_strict_cutoff_ms=50,
                              transferred_confirmed=1, transferred_false=0,
                              **{'1_to_250': 2}))
        self.assertEqual(result['pairs']['same_tool'], 3)
        self.assertEqual(result['pairs']['both_modes'], 1)

    def test_labels_do_not_select_mode(self):
        row = synthetic()
        row['labels'][1] = ['unattended', 'R1']
        self.assertEqual(audit.summarize([row])['counts']['matches_with_reference'], 2)

    def test_reject_duplicate_and_unmatched_ids(self):
        with self.assertRaises(ValueError):
            audit.decode('{"tool": "Edit", "tool": "Write"}')
        row = synthetic()
        row['source']['sessions'] = ['z'*36]
        with self.assertRaises(ValueError):
            audit.parse(row)

    def test_pair_count_excludes_unobserved_modes_and_nonmatches(self):
        g = {('a', 'Write'): [('acceptEdits', 'human'), ('bypassPermissions', 'unattended')],
             ('a', 'Edit'): [('acceptEdits', 'human'), (None, 'unknown')],
             ('b', 'Write'): [('acceptEdits', 'human')]}
        self.assertEqual(audit.compare_pairs(g), dict(same_tool=2, both_modes=1, different_mode=1,
                                                    different_label=2, human_vs_unattended=1,
                                                    edit_vs_unattended_mode=1))

    def test_saved_denominators(self):
        saved = audit.decode((audit.HERE/'result.json').read_bytes())
        self.assertEqual(saved['revision'], audit.REV)
        for group in [*saved['parts'].values(), saved['total']]:
            c = group['counts']
            self.assertEqual(c['actions'], sum(group['labels'].values()))
            self.assertEqual(c['actions'], c['matches_with_reference'])
            self.assertEqual(c['actions']-c['no_prior_mode'], sum(group['drop_latest'].values()))
            self.assertEqual(c['actions']-c['no_prior_mode'], sum(group['mode_label'].values()))
            self.assertEqual(sum(v for k, v in group['drop_latest'].items()
                                 if k.split('/')[0] != k.split('/')[1]), c['dropped_wrong_label'])
        for key in ('labels', 'pairs', 'counts', 'entries_with_pair', 'drop_latest', 'mode_label'):
            for k, v in saved['total'][key].items():
                self.assertEqual(v, sum(p[key].get(k, 0) for p in saved['parts'].values()))
        self.assertEqual(saved['total']['counts']['actions'], 3314)
        self.assertEqual(saved['total']['pairs']['human_vs_unattended'], 0)
        self.assertEqual(saved['parts']['real2']['age_ms']['transferred_false'], 3)
