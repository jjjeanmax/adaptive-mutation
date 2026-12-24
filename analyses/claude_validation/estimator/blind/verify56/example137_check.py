"""Own recomputation of LABEL_RULES.md 13.7 (times in ms on the task scale of tau)."""
import json, math
CUT = 200
spans = [(0, 120, 0), (120, 1460, 2), (1460, 2000, 3)]
t_close = 2000
N = math.ceil(t_close / CUT) + 3
spans.append((2000, N * CUT, 0))
ends = [b for _, b, _ in spans]
def label(k):  # last state strictly before k*CUT (blind_review.py:118 uses bisect_left on ends)
    import bisect
    return spans[bisect.bisect_left(ends, k * CUT)][2]
labels = [label(k) for k in range(1, N + 1)]
ops = [dict(k='K120', acc=120, ans=131), dict(k='K690', acc=690, ans=702), dict(k='K1460', acc=1460, ans=1478)]
t_change = 1460
prev = max((o for o in ops if o['acc'] < t_change), key=lambda o: o['ans'])
t_prev_end, t_new = prev['ans'], t_change
events_tau = [(133, 'http', 'K120'), (705, 'http', 'K690'), (1475, 'auth', 'K690'), (1486, 'http', 'K1460')]
first_task = min((e for e in events_tau if e[0] >= t_change), key=lambda e: e[0])
first_op = min((e for e in events_tau if e[0] >= t_change and e[2] == 'K1460'), key=lambda e: e[0])
win = lambda t: t // CUT + 1
pause_windows = [k for k in range(1, N + 1) if (k - 1) * CUT >= t_prev_end and k * CUT <= t_new]
empty = [k for k in range(1, N + 1) if not any(win(e[0]) == k for e in events_tau)]
print(json.dumps(dict(N=N, labels=labels, prev_op=prev['k'], t_prev_end=t_prev_end, pause=t_new - t_prev_end,
    pause_windows=pause_windows, window_change=win(t_change), first_task=first_task, lag_task=first_task[0] - t_change,
    first_task_window=win(first_task[0]), first_op=first_op, lag_op=first_op[0] - t_change, cut_after_change=win(t_change) * CUT - t_change,
    auth_delay=1475 - 698, empty_windows=empty)))
