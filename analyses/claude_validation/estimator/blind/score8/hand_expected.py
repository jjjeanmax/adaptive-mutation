"""F: hand-derived changes of expected.json after the fixes of the verifier findings (CHANGES.md).

Takes B's hand-written expected.json (checked by V) and adds the new fields with values written here by hand.
It never runs score8.py. Fields that follow mechanically from B's bound 1 numbers (cells without attributed null
windows: penalty = bound 1, both sensitivity flags false; roles: not_opened = 0) are filled by rule; every other
new value is spelled out below. Run: python -I hand_expected.py  (writes F/examples/<case>/expected.json)
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
B = HERE.parent / 'B' / 'examples'

# closures: (boundary, partial_label, partial_denominator) per task in plan order
CLOSURES = {
    'base': [('transition', 0, 'q0/closure_partial'), ('merged', 0, 'q0/routine')],
    'k1_schedules': [('transition', 0, 'q0/closure_partial'), ('merged', 0, 'q0/routine'),
                     ('merged', 0, 'q0/routine'), ('transition', 0, 'q0/closure_partial')],
    'k2_whole_tasks': [('transition', 0, 'q0/closure_partial'), ('inside_null', None, 'null/whole_task'),
                       ('merged', 0, 'q0/routine'), ('inside_null', None, 'null/whole_task'),
                       ('inside_null', None, 'null/whole_task'), ('merged', 0, 'q0/routine')],
    'k2_partial_gaps': [('transition', 0, 'q0/closure_partial'), ('inside_null', None, 'null/gaps'),
                        ('merged', 0, 'q0/routine')],
    'k2_routine_blocks': [('merged', 0, 'q0/routine')] * 4 + [('transition', 0, 'q0/closure_partial')],
    'k3_tail_at_cut': [('transition', None, None)],
    'k3_closure_between': [('transition', 0, 'q0/closure_partial')],
    'k3_merge_q0': [('merged', 0, 'q0/closure_partial')],
    'k3_missing_closure': [('missing', None, None)],
    'k4_receipts': [('transition', 0, 'q0/closure_partial'), ('merged', 0, 'q0/routine')],
    'k4_integrity': [('merged', 0, 'q0/routine')],
}


def bc(**kw):
    """class -> (boundaries, null_adjacent); key n_ stands for null."""
    return {('null' if k == 'n_' else k[1:]): dict(boundaries=v[0], null_adjacent=v[1]) for k, v in kw.items()}


# Ts. 6 by class (state_after) and null-adjacent boundaries by the reason of the adjacent null interval
BOUNDARIES = {
    ('base', 'u1'): (bc(q0=(1, 0), q1=(1, 0), q2=(1, 0), q3=(1, 0)), {}),
    ('k1_schedules', 'u1'): (bc(q0=(2, 0), q1=(1, 0), q2=(1, 0), q3=(1, 0), q4=(1, 0), q5=(1, 0)), {}),
    ('k2_whole_tasks', 'u1'): (bc(q0=(1, 0), q1=(1, 0)), {}),
    ('k2_whole_tasks', 'u2'): ({}, {}),
    ('k2_partial_gaps', 'u1'): (bc(q0=(1, 0), q2=(3, 2), q3=(2, 1), q4=(1, 0), n_=(4, 4)),
                                {'З6': 2, '5.4': 2, 'З12': 2, 'Ш3': 1}),
    ('k2_partial_gaps', 'u2'): (bc(q0=(1, 1), n_=(1, 1)), {'5.4': 2}),
    ('k2_routine_blocks', 'u1'): (bc(q0=(1, 0), q1=(1, 0)), {}),
    ('k3_tail_at_cut', 'u1'): (bc(q0=(1, 0), q2=(1, 0), q5=(1, 0)), {}),
    ('k3_closure_between', 'u1'): (bc(q0=(1, 0), q1=(1, 0), q3=(1, 0)), {}),
    ('k3_merge_q0', 'u1'): ({}, {}),
    ('k3_missing_closure', 'u1'): (bc(q2=(1, 0), n_=(1, 1)), {'Ш7': 1}),
    ('k4_receipts', 'u1'): (bc(q0=(1, 0), q2=(1, 0), q3=(1, 0)), {}),
    ('k4_integrity', 'u1'): ({}, {}),
}

# cells with attributed null windows: (exclusions added, six-phase answers added, status, status_wrong_only)
PENALTY = {
    # u1: null windows a4, a5 (q2, q4), a9, a10 (q3), b2, b3 (q0); ordered a4 = a5 = 6, a9 = a10 = 3, b2 = 0, b3 = 6
    ('k2_partial_gaps', 'u1', 'ordered', '0'): (1, 1, 'fail', 'fail'),
    ('k2_partial_gaps', 'u1', 'ordered', '2'): (0, 2, 'fail', 'fail'),
    ('k2_partial_gaps', 'u1', 'ordered', '3'): (2, 0, 'fail', 'fail'),
    ('k2_partial_gaps', 'u1', 'ordered', '4'): (0, 2, 'fail', 'fail'),
    # background a4 = a5 = 4, a9 = a10 = 3, b2 = b3 = 0: all unambiguous
    ('k2_partial_gaps', 'u1', 'background', '0'): (2, 0, 'fail', 'fail'),
    ('k2_partial_gaps', 'u1', 'background', '2'): (2, 0, 'fail', 'fail'),
    ('k2_partial_gaps', 'u1', 'background', '3'): (2, 0, 'fail', 'fail'),
    ('k2_partial_gaps', 'u1', 'background', '4'): (2, 0, 'fail', 'fail'),
    # u2: r21, r22 answered 0 by both; n2 = 24, timely 22: 40 > 24 -> fail; wrong only: 110 >= 96 -> met_counts
    ('k2_partial_gaps', 'u2', 'ordered', '0'): (2, 0, 'fail', 'met_counts'),
    ('k2_partial_gaps', 'u2', 'background', '0'): (2, 0, 'fail', 'met_counts'),
    # a4 = 2, a5 = 6 (ordered), a4 = a5 = 2 (background); n2 = 5, upper 3: 15 < 20 -> fail either way
    ('k3_missing_closure', 'u1', 'ordered', '2'): (1, 1, 'fail', 'fail'),
    ('k3_missing_closure', 'u1', 'background', '2'): (2, 0, 'fail', 'fail'),
}

ROLES = {('k1_schedules', 'u1', 'routine'): dict(total=2, unverified=0, whole_null=0, both=0, not_opened=1,
                                                 limit_exceeded=False)}


def patch(case, e):
    for c, entry in zip(e['closures'], CLOSURES[case]):
        c['boundary'], c['partial_label'], c['partial_denominator'] = entry
    assert len(e['closures']) == len(CLOSURES[case])
    for cond, part in e['conditions'].items():
        by_class, by_reason = BOUNDARIES[case, cond]
        assert sum(v['boundaries'] for v in by_class.values()) == part['gaps']['boundaries']
        assert sum(v['null_adjacent'] for v in by_class.values()) == part['gaps']['null_adjacent']
        assert sum(by_reason.values()) == part['gaps']['null_adjacent']
        part['gaps']['boundaries_by_class'] = by_class
        part['gaps']['null_adjacent_by_reason'] = by_reason
        for role, v in part['tasks'].items():
            v.update(ROLES.get((case, cond, role), dict(not_opened=0)))
        for m, mp in part['models'].items():
            for q, cell in mp['cells'].items():
                del cell['penalty_status']
                n2 = cell['n'] + cell['null_windows']
                if cell['null_windows']:
                    ex, amb, st, st_wo = PENALTY.pop((case, cond, m, q))
                else:
                    ex, amb, st, st_wo = cell['excluded'], cell['ambiguous'], cell['status'], cell['status']
                cell['penalty'] = dict(n=n2, timely_lower=cell['timely_lower'], timely_upper=cell['timely_upper'],
                                       excluded=cell['excluded'] + ex if cell['null_windows'] else ex,
                                       ambiguous=cell['ambiguous'] + amb if cell['null_windows'] else amb,
                                       status=st, status_wrong_only=st_wo)
                cell['sensitive'] = dict(unambiguous_excludes=st != cell['status'],
                                         wrong_only=st_wo != cell['status'])
    return e


def main():
    for case in CLOSURES:
        e = json.loads((B / case / 'expected.json').read_text(encoding='utf-8'))
        out = HERE / 'examples' / case / 'expected.json'
        out.write_text(json.dumps(patch(case, e), ensure_ascii=False, indent=1) + '\n', encoding='utf-8',
                       newline='\n')
    assert not PENALTY, PENALTY



def k3_null_edges():
    """Whole expected.json of the new example, written by hand (README of the example gives the derivation)."""
    S, T = 'sessb1000000', 'taska0000000'
    M = 1_000_000

    def cell(n, low, up, ex, amb, null, pen_ex, pen_amb, trans):
        return dict(n=n, timely_lower=low, timely_upper=up, excluded=ex, ambiguous=amb, blocks=1, null_windows=null,
                    status='met_counts', tolerance=0, conclusion='open', open=['null_limit'],
                    penalty=dict(n=n + null, timely_lower=low, timely_upper=up, excluded=ex + pen_ex,
                                 ambiguous=amb + pen_amb, status='fail', status_wrong_only='fail'),
                    sensitive=dict(unambiguous_excludes=True, wrong_only=True), transitions=trans)
    none = dict(changes=0, within=0, late=0, uncertain=0, no_match=0)
    one = dict(changes=1, within=1, late=0, uncertain=0, no_match=0)

    def counts(n, low, up, ex, amb, **kw):
        return dict(n=n, timely_lower=low, timely_upper=up, excluded=ex, ambiguous=amb, **kw)

    def model(pen0, pen2, tail0):
        strict0 = {k: v + tail0[k] for k, v in counts(3, 3, 3, 0, 0).items()}
        return dict(cells={'0': cell(3, 3, 3, 0, 0, 3, *pen0, none), '2': cell(2, 2, 2, 0, 0, 2, *pen2, one)},
                    routine_blocks=None,
                    strict=dict(classes={'0': dict(strict0, status='incomplete'),
                                         '2': counts(2, 2, 2, 0, 0, status='incomplete')},
                                incomplete=True, changes=1, transition_lower=1, transition_upper=1),
                    diff=dict(tail={'0': tail0}, closure=dict(changes=0, transition_lower=0, transition_upper=0),
                              status={'0': ['incomplete', 'met_counts'], '2': ['incomplete', 'met_counts']}))
    hit = dict(first_possible_ns=119_998_000, first_guaranteed_ns=120_002_000, status='within',
               obs_to_receipt_ns=[109_998_000, 110_002_000])
    return {
        'version': 'score8/1',
        'schedule': dict(registered=1, used=0, shortage=[[['u1', 1], ['u1', 3], ['u1', 4], ['u1', 5]]], unopened=[]),
        'receipts': dict(lines=12, clock_records=19, undelivered=dict(ordered=2, background=1),
                         mismatched=[dict(session=S, task=T, window=6, model='ordered')],
                         integrity=[dict(line=10, session=S, task=T, window=10, kind='duplicate'),
                                    dict(line=11, session=S, task=T, window=10, kind='duplicate')]),
        'whole_null': [],
        'closures': [dict(session=S, task=T, t_close_ns=1500 * M, boundary='null_adjacent', partial_window=8,
                          partial_label=0, partial_denominator='q0/closure_partial', tail=[9, 11])],
        'transitions': [{'session': S, 'task': T, 't_change_ns': 700 * M, 'from': 0, 'to': 2, 'closure': False,
                         'obs_lag_ns': 10 * M, 'models': dict(ordered=hit, background=hit)}],
        'conditions': {'u1': dict(
            tasks=dict(incident=dict(total=1, unverified=0, whole_null=0, both=0, not_opened=0,
                                     limit_exceeded=False)),
            open=[],
            q0_parts=dict(routine=0, incident_start=2, closure_partial=1, incident_other=0, tail=3),
            gaps=dict(null_windows=3, tail_null_windows=0, by_reason={'5.4': 1, 'З6': 2},
                      intervals=[dict(session=S, task=T, start_ns=250 * M, stop_ns=450 * M, reason='5.4', windows=1,
                                      left=0, right=0),
                                 dict(session=S, task=T, start_ns=1100 * M, stop_ns=1500 * M, reason='З6',
                                      windows=2, left=2, right=0)],
                      boundaries=5, null_adjacent=4, by_class={'0': 3, '2': 2},
                      boundaries_by_class={'null': dict(boundaries=2, null_adjacent=2),
                                           '0': dict(boundaries=2, null_adjacent=2),
                                           '2': dict(boundaries=1, null_adjacent=0)},
                      null_adjacent_by_reason={'5.4': 2, 'З6': 2}),
            models=dict(ordered=model((2, 1), (1, 1), counts(3, 0, 0, 0, 3)),
                        background=model((3, 0), (2, 0), counts(3, 1, 1, 0, 0))))},
    }


def write_new():
    for case, e in (('k3_null_edges', k3_null_edges()),
                    ('k1_needless_topup', {'error': 'schedule_1 used although schedule_0 had no shortage'})):
        (HERE / 'examples' / case / 'expected.json').write_text(json.dumps(e, ensure_ascii=False, indent=1) + '\n',
                                                                 encoding='utf-8', newline='\n')


if __name__ == '__main__':
    main()
    write_new()
