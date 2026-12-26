"""What can the *reported* sets distinguish? Offline, with no control calls."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import ack178 as ack
import trial157 as source
from trial157 import event, need, one, sha

HERE = Path(__file__).resolve().parent
ALL = tuple(range(6))


def upper_bound(rows):
    """Input is two unordered signals and an index for scoring, never a task ID.

    The reference is None when neither task needs attention, or the index of
    the continuing target. Relabelling the two tasks must permute the output.
    For equal observations only 'neither' and 'both' respect this constraint.
    The reference never requests 'both'. For unequal observations, optimally
    select a rank, or neither, independently for each cell.
    """
    cells = defaultdict(Counter)
    for signals, target in rows:
        need(len(signals) == 2 and
             (target is None or (type(target) is int and target in (0, 1))))
        key = tuple(sorted(signals))
        vote = 'neither' if target is None else (
            'indistinguishable' if key[0] == key[1] else
            'lower' if signals[target] == key[0] else 'upper')
        cells[key][vote] += 1
    need(bool(cells))
    best = sum(max(c[k] for k in ('neither', 'lower', 'upper')) for c in cells.values())
    tied = sum(c['indistinguishable'] for c in cells.values())
    n = sum(c.total() for c in cells.values())
    return dict(blocks=n, max_exact=best, min_wrong=n-best, target_ties=tied,
                other_conflicts=n-best-tied, distinct_inputs=len(cells))


def history(raw):
    for run in json.loads(raw['runs.json'])['runs']:
        folder = run['run'] + '/'

        def journal(path):
            src = one(v for k, v in raw.items()
                      if k.startswith(folder + path) and k.endswith('.jsonl'))
            return [json.loads(line) for line in src.splitlines()]

        coord, rec, ctl = map(journal, ('journals/coordinator', 'journals/recipient-',
                                        'loop/controller-'))
        ack.clock(rec)
        for decl in (d for d in coord if d['event'] == 'declare_block'):
            block = decl['block']
            start = event(rec, 'clock_start', block)
            obs = event(rec, 'observe', block)
            est = event(ctl, 'estimate', block)
            decision = event(ctl, 'decision', block)
            tasks = [d for d in coord if d['event'] == 'declare' and d['block'] == block]
            stats, phases = source.check_packet(est, obs, decision, tasks, rec, start)
            rules = source.actions(decision, phases)
            need(rules['K'] == rules['F'] and decision['execute'] is False)
            high = decl['rate'] == 'high'
            need(decl['rate'] in ('high', 'low'))
            need(set(rules['P'].values()) == {'switch_variant' if high else 'no_change'})
            cut = start['perf_ns'] + ack.LIMIT
            signals, reasons, progress, ref = [], [], [], []
            for t in tasks:
                client = journal('journals/client-' + t['task'] + '.jsonl')
                ack.clock(client)
                role = source.LABELS[t['side']]
                parts = ack.joined(client, rec, t)
                before = [ack.classify(ack.offset(cut, *p), 100) for p in parts]
                need(before in (['prior']*3, ['prior', 'prior', 'later']))
                count = before.count('prior')
                running = count == 2
                need(running == (stats[role]['state'] == 'running'))
                if role == 'B' and running:
                    ref.append(len(signals))
                alias = one(a for a,k in est['aliases'].items() if k == t['key'])
                reply = one(r for r in est['reply']['tasks'] if r['task'] == alias)
                phase_set = tuple(reply['possible'])
                need(reply['request_ns'] == ack.LIMIT and phase_set in ((0,), ALL))
                need(reply['label'] == ('quiet' if phase_set == (0,) else None))
                signals.append(phase_set)
                reasons.append(reply['reason'])
                progress.append(count)
            need(len(signals) == 2 and len(ref) <= 1)
            yield high, (ref[0] if ref else None), signals, reasons, progress


def run(root, manifest):
    ack.prefix150.verify(manifest)
    stem = Path(root) / 'stage2_trial_20261225'
    raw = source.read_path(str(stem)+'_evidence.zip')
    verified = source.audit(raw, Path(str(stem)+'_SHA256SUMS.json').read_bytes())
    need(verified == json.loads((HERE/'trial157.json').read_bytes()))
    table, groups = Counter(), defaultdict(list)
    for high, target, signals, reasons, progress in history(raw):
        paired = 'both_running' if target is not None else 'target_finished'
        state = '_'.join(sorted('q0' if s == (0,) else 'unknown' for s in signals))
        table[('high' if high else 'low') + '/' + paired + '/' + state] += 1
        if not high:
            continue
        for key, fields in (('sets', [signals]), ('sets_reason', [signals, reasons]),
                            ('progress', [progress]), ('sets_progress', [signals, progress]),
                            ('all', [signals, reasons, progress])):
            groups[key].append((tuple(zip(*fields, strict=True)), target))
    need(table.total() == 144 and len(groups['sets']) == 72)
    need(sum(t is not None for _,t in groups['sets']) == 36)
    return dict(source=source.TRIAL, program=source.PROGRAM, by_state=table,
                high={k:upper_bound(v) for k,v in groups.items()},
                measured_actuation=None, corporate_validation=None)


if __name__ == '__main__':
    text = json.dumps(run(*sys.argv[1:3]), indent=2, sort_keys=True)+'\n'
    filename = HERE/'ambiguity183.json'
    if sys.argv[3:] == ['--write']:
        with filename.open('x', encoding='utf-8', newline='\n') as f:
            f.write(text)
    else:
        need(len(sys.argv)==3 and text==filename.read_text('utf-8'))
    print('matched', sha(text.encode()))
