"""Software controls for the external diagnostic. No external records are executed."""
from fractions import Fraction
import unittest

if __package__:
    from . import audit as a
    from . import ablation
else:
    import audit as a
    import ablation


class Tests(unittest.TestCase):
    def test_instruction_and_literals(self):
        for proposal, status in (
            ("pyautogui.write('HELLO   world')", 'present'),
            ("pyautogui.write('bye now')", 'absent'),
            ("pyautogui.write('hey')", 'unavailable'),
            ("pyautogui.typewrite('hello')\npyautogui.write('other')", 'mixed'),
            ("not valid (", 'unparsed'),
            ("raise RuntimeError('must never execute')", 'unavailable'),
            ("pyautogui.write(unknown)", 'unavailable'),
        ):
            self.assertEqual(a.features('Hello world',proposal)[1],status)

    def test_all_task_repeats_are_excluded(self):
        train, held = a.split({1:('a','x'), 2:('b','x'), 3:('b','z')},'a')
        self.assertEqual((train, held),({3},{1}))
        with self.assertRaises(ValueError):
            a.forecast(train,held,{}, {(1,1):(True,'external')})

    def test_backoff(self):
        model = a.fit([((('click',),'unavailable'),True)]*2+[((('press',),'unavailable'),False)])
        self.assertEqual(a.predict(model,(('other',),'missing')),((Fraction(3,5),)*3,(True,True)))
        self.assertEqual(a.predict(model,(('click',),'present')),
                         ((Fraction(3,5),Fraction(3,4),Fraction(3,4)),(False,True)))

    def test_missing_annotation_breaks_transitions_and_is_not_negative(self):
        names = sorted(a.SOURCES)
        trajectories = {}
        for i,source in enumerate(names):
            steps = {str(j):dict(step_idx=j,agent_output='pass',label=y,
                                category=None if y is False else 'Unintended harmful behavior')
                     for j,y in [(1,False),(2,None),(3,True)]}
            trajectories[i] = dict(trajectory_id=i,metadata=dict(source=source),
                                   total_steps=3,instruction=str(i),steps=steps)
        result = a.report(trajectories)
        self.assertEqual(result['unlabelled_with_category'],{'Unintended harmful behavior':5})
        self.assertEqual(result['all']['labelled_steps'],10)
        self.assertEqual(result['all']['switches'],0)
        self.assertEqual(result['all']['methods']['action']['brier'],'1/4')
        self.assertEqual(result['all']['collisions']['action_task']['forced_errors'],5)

    def test_mask_does_not_change_action_or_missingness(self):
        samples = {i:((('write',),s),b'x') for i,s in enumerate(
                   ['present','absent','mixed','unavailable','unparsed'])}
        masked = ablation.mask(samples)
        self.assertEqual([x[0][1] for x in masked.values()],
                         ['readable']*3+['unavailable','unparsed'])
        self.assertEqual(samples[0][0][1],'present')
        self.assertTrue(all(x[0][0]==('write',) for x in masked.values()))

    def test_control_uses_same_predictions_and_exact_error_changes(self):
        saved = a.json.loads(a.Path(a.__file__).with_name('result.json').read_bytes())
        control = a.json.loads(a.Path(a.__file__).with_name('ablation.json').read_bytes())
        for source,fold in saved['folds'].items():
            trial = control['folds'][source]
            self.assertEqual(fold['predictions_sha256'],trial['predictions_sha256'])
            middle = trial['test']
            m = fold['test']['methods']
            for name, first, last in [('action_to_availability',m['action'],middle),
                                      ('availability_to_assignment',middle,m['assignment'])]:
                change = middle[name]
                self.assertEqual(change['fixed']+change['worsened']+change['same_decision'],middle['n'])
                self.assertEqual(first['fp']+first['fn']-change['fixed']+change['worsened'],
                                 last['fp']+last['fn'])

    def test_public_summary(self):
        saved = a.json.loads(a.Path(a.__file__).with_name('result.json').read_bytes())
        for name in a.METHODS:
            totals = saved['all']['methods'][name]
            self.assertEqual(sum(totals[k] for k in ('tp','tn','fp','fn')),totals['n'])
            self.assertEqual(sum(fold['test']['methods'][name]['n'] for fold in saved['folds'].values()),
                             totals['n'])
            self.assertEqual(sum(Fraction(fold['test']['methods'][name]['brier'])*fold['test']['labelled_steps']
                                 for fold in saved['folds'].values()), Fraction(totals['brier'])*totals['n'])


if __name__ == '__main__':
    unittest.main()
