"""REVIEWER VARIANTS (W1, m51) -- not Codex results. Runs the frozen Codex HTTP model from the personal copy
(06c4f705) on alternative window alignments of the same 1305 C6 episodes. Codex code is not modified.

Usage (python -I): variants_w1.py <codex lab dir in copy> <r04 root> <out.json>
"""
from collections import Counter
import json
import sys
from pathlib import Path

LAB = Path(sys.argv[1])
ROOT = Path(sys.argv[2])
OUT = Path(sys.argv[3])
sys.path.insert(0, str(LAB))
from phase_replay.benign_transfer import rows  # noqa: E402
from phase_replay.http_only import decisions, frozen, windows, GRID  # noqa: E402
from phase_replay.http_transfer import PIN  # noqa: E402

model = frozen(PIN)


def shifted(events, shift):
    out, dropped = [], 0
    for e in events:
        t = round(e['received_s'] - shift, 12)
        o = round(e['occurred_s'] - shift, 12)
        if t < 0 or o < 0:
            dropped += 1
            continue
        out.append(dict(e, received_s=t, occurred_s=o))
    return out, dropped


def run(name, make):
    hist = {'forced': Counter(), 'checked': Counter()}
    by_series = {}
    meta = Counter()
    for r in rows(ROOT):
        events, ends, info = make(r)
        meta.update(info)
        frame = list(windows(events, ends))
        meta['last_' + frame[-1][1]] += 1
        meta['nodes_%d' % len(ends)] += 1
        pred = decisions(model, frame)
        for k in ('forced', 'checked'):
            q = int(pred[k][0][-1])
            hist[k][q] += 1
            meta['%s_nodes%d_q%d' % (k, len(ends), q)] += 1
            by_series.setdefault(r['series'], {'forced': Counter(), 'checked': Counter()})[k][q] += 1
    res = dict(variant=name, last={k: [hist[k][i] for i in range(7)] for k in hist},
               by_series={s: {k: [v[k][i] for i in range(7)] for k in v} for s, v in sorted(by_series.items())},
               meta=dict(meta))
    print(json.dumps(res, ensure_ascii=False))
    return res


def codex(r):
    return r['events'], [t for t in GRID if t <= r['end']], {}


def cut_anchored(r):
    # shift the clock so that the cut lands on a grid node; all events before the cut are used
    n = int((r['end'] + 1e-12) // .2)
    s = r['end'] - .2 * n
    ev, dropped = shifted(r['events'], s)
    return ev, GRID[:n], {'dropped_pre_shift': dropped}


def cut_anchored_keep(r):
    # cut on a grid node, clock delayed by (0.2 - s) so that no pre-cut event is lost
    n = int((r['end'] + 1e-12) // .2)
    s = r['end'] - .2 * n
    ev, dropped = shifted(r['events'], s - .2)
    return ev, GRID[:n + 1], {'dropped_pre_shift': dropped}


def epoch_anchored(r, epochs):
    # grid from the client start (epoch), like lab02 where clients start at the clock zero
    s = epochs[(r['series'], r['run'])]
    ev, dropped = shifted(r['events'], s)
    ends = [t for t in GRID if t <= r['end'] - s]
    return ev, ends, {'dropped_pre_shift': dropped}


def no_session(r):
    ev = [e for e in r['events'] if not (e['method'] == 'POST' and e is r['events'][0])]
    return ev, [t for t in GRID if t <= r['end']], {'dropped_session': 1}


def main():
    # epoch from the run records (evaluation metadata, used only to place the reviewer grid)
    epochs = {}
    rec = json.loads(Path(sys.argv[4]).read_text(encoding='utf-8'))['rows'] if len(sys.argv) > 4 else None
    if rec:
        epochs = {(x['series'], x['run']): x['epoch'] for x in rec}
    out = [run('V0_codex_grid_from_stand_zero', codex),
           run('V1_reviewer_cut_anchored', cut_anchored),
           run('V1b_reviewer_cut_anchored_all_events', cut_anchored_keep),
           run('V3_reviewer_codex_grid_without_session_open', no_session)]
    if epochs:
        out.append(run('V2_reviewer_grid_from_client_epoch', lambda r: epoch_anchored(r, epochs)))
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding='utf-8')


main()
