"""Test of Codex message 65: a block without log whose windows have valid receipts. Synthetic.

The rule of message 65: with all valid receipts a cell may pass by its windows if its own criteria hold; the result
of the block itself stays stream_unknown; such blocks are shown apart and are not among the confirmed complete runs;
if an obligatory receipt is missing, the cell stays open by the reconciliation rules. score8.py is not changed for
this rule: these tests pin the behaviour of score8.py 4f2e90b1... (STREAM63.md, section 9).

The example: s63_receipt_dropped (block b1: task a, one receipt dropped; block b2: task b, 8 windows, every window
answered on the stream and receipted). Block b2 is turned into a block without log.

Run: python -I -B test_rule65.py   (temporary copies are made inside this directory and removed)
"""
import json
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_stream63 as t  # noqa: E402
sys.path.remove(str(HERE))

TASK_B = 'taskb0000000'


def without_log(test, drop_windows=()):
    """Copy of s63_receipt_dropped with block b2 without log; receipt lines of task b dropped for drop_windows."""
    c = t.Copy(test, 's63_receipt_dropped')
    st = c.stream()
    (i,) = [k for k, b in enumerate(st['blocks']) if b['block'] == 'b2']
    (j,) = [k for k, x in enumerate(st['tasks']) if x['task'] == TASK_B]
    test.assertEqual((st['tasks'][j]['block'], st['tasks'][j]['planned'], st['tasks'][j]['status']), ('b2', 8, 'complete'))
    st['blocks'][i].update(log_present=False, signals=dict.fromkeys(t.s8.SIGNALS), received_windows=0,
                           interruption='unknown', **{'break': False})
    st['tasks'][j].update(received=[], status='unknown', first_missing=None)
    if drop_windows:
        lines = [x for x in (c.dir / 'receipts.jsonl').read_bytes().splitlines(keepends=True)
                 if json.loads(x)['task'] != TASK_B or json.loads(x)['window'] not in drop_windows]
        (c.dir / 'receipts.jsonl').write_bytes(b''.join(lines))
        for name in ('clock.json', 'mismatches.json'):
            (c.dir / name).unlink()
        r = subprocess.run([sys.executable, '-I', str(HERE / 'score8.py'), 'derive', str(c.dir)], capture_output=True)
        test.assertEqual(r.returncode, 0, r.stderr.decode('utf-8', 'replace')[-2000:])
        c.register(clock_pin=t.s8.sha((c.dir / 'clock.json').read_bytes()),
                   mismatches_sha256=t.s8.sha((c.dir / 'mismatches.json').read_bytes()))
    c.put_stream(st)
    receipts_b = sum(1 for x in (c.dir / 'receipts.jsonl').read_bytes().splitlines() if json.loads(x)['task'] == TASK_B)
    return c, receipts_b


def cells(rep):
    return {m: {q: (v['open'], v['stream_unknown'], v['n'], v['timely_lower'], v['conclusion'])
                for q, v in rep['conditions']['u1']['models'][m]['cells'].items()} for m in t.s8.MODELS}


class Rule65(unittest.TestCase):
    def test_all_receipts_cell_may_pass_block_stays_unknown_and_apart(self):
        c, receipts_b = without_log(self)
        self.assertEqual(receipts_b, 8)
        code, rep, _ = t.run(c.dir)
        self.assertEqual(code, 0, rep)
        for m in t.s8.MODELS:
            a = rep['stream']['availability']['u1'][m]
            self.assertEqual((a['failures'], a['unknown'], a['channel'], a['estimator']),
                             (0, dict(blocks=1, windows=0), dict(blocks=0, windows=0), dict(blocks=0, windows=0)))
            self.assertEqual(cells(rep)[m], {'0': ([], 0, 12, 11, 'pass'), '1': ([], 0, 3, 3, 'pass')})
        blocks = {b['block']: (b['log_present'], b['interruption']) for b in rep['stream']['blocks']}
        self.assertEqual(blocks, {'b1': (True, None), 'b2': (False, 'unknown')})
        # confirmed complete runs = blocks with a log and no interruption: the block without log is not among them
        self.assertEqual([n for n, (log, kind) in sorted(blocks.items()) if log and kind is None], ['b1'])
        self.assertEqual({x['task']: x['status'] for x in rep['stream']['tasks']},
                         {'taska0000000': 'single_missing', TASK_B: 'unknown'})
        self.assertEqual(rep['stream']['violations'], [])

    def test_missing_obligatory_receipt_keeps_the_cell_open(self):
        c, receipts_b = without_log(self, drop_windows=(4,))
        self.assertEqual(receipts_b, 7)
        code, rep, _ = t.run(c.dir)
        self.assertEqual(code, 0, rep)
        (v,) = rep['stream']['violations']
        self.assertEqual((v['task'], v['kind'], v['status'], v['unconfirmed_windows'], v['lost_windows']),
                         (TASK_B, 'stream_unknown', 'unknown', [4], []))
        for m in t.s8.MODELS:
            self.assertEqual(rep['stream']['availability']['u1'][m]['unknown'], dict(blocks=1, windows=1))
            q1 = cells(rep)[m]['1']
            self.assertEqual((q1[0], q1[1], q1[4]), (['stream_unknown'], 1, 'open'))


if __name__ == '__main__':
    unittest.main()
