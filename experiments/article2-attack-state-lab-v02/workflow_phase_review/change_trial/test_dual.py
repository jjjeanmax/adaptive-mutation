"""Virtual-clock checks of the paired pipeline, with no live collection."""
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from ..task_receiver import receive
from ..task_stream import InputCapture
from . import dual, run


class Clock:
    def __init__(self):
        self.stamp = 0

    def now(self):
        return self.stamp

    def wait(self, now, end):
        self.stamp = max(end, self.stamp)


def archive(root, cfg, wire):
    key = run.binding(cfg, task_bound=True)
    source = cfg['sources']
    grid = (0, run.PERIOD, run.TICKS, (run.TICKS + 1) * run.PERIOD)
    events = [(run.parse(line)['body']['asof_ns'] + 1, line) for line in wire.splitlines()]
    capture = InputCapture()
    observer = run.TaskPhaseObserver(key, source, measured_work=True)
    batches = capture.observe(run.archived_batches(grid, events))
    output = run.encode(dict(cfg, type='ready', observer_profile=run.WORK_VERSION, config_sha256='abc',
                             clock_function='virtual', clock_implementation='virtual', started_ns=0))
    for row in run.decisions(observer, source, batches, measured=True):
        output += run.encode(dict(row, type='decision', observer_profile=run.WORK_VERSION,
                                  issued_ns=row['tick_ns'] + 1))
    readings = iter(run.PERIOD * i + 2 for i in range(1, run.TICKS + 1))
    clock = SimpleNamespace(domain='clock', function='virtual', implementation='virtual',
                            now_ns=lambda: next(readings))
    (root / 'input').mkdir(parents=True)
    (root / 'output').mkdir()
    pins = receive(BytesIO(output), clock, cfg, 'abc', 'receiver', root / 'output')
    pins.update(observations_sha256=capture.write(root / 'input', cfg, 0))
    files = {f.relative_to(root).as_posix(): f.read_bytes().decode() for f in root.rglob('*') if f.is_file()}
    files['config.json'] = run.encode(cfg).decode()
    return dict(pins=pins, files=files)


def example(assignment, condition):
    cfg = dict(binding=['test', 'sid', 'one', 'pages', 'clock'], task_id='task', profile=run.WORK_CONFIG,
               origin_ns=0, period_ns=run.PERIOD, tick_count=run.TICKS)
    clock = Clock()
    pipes = {m: BytesIO() for m in dual.METHODS}
    with TemporaryDirectory() as work, patch.object(run, 'wait_until', clock.wait):
        root = Path(work)
        pages = root / 'pages'
        pages.mkdir()
        for i in range(3):
            (pages / f'part{i}').write_bytes(run.PAYLOAD)
        ledger = dual.execute(clock.now, cfg, pipes, pages, assignment, condition)
        captures = {m: archive(root / m, dict(cfg, sources=dual.SOURCES[m]), pipes[m].getvalue())
                    for m in dual.METHODS}
    return dict(assignment=assignment, condition=condition, ledger=ledger, captures=captures)


class DualTests(unittest.TestCase):
    def test_virtual_paired_switches_include_cost_of_conflict(self):
        for condition, outcome in zip(dual.CONDITIONS, ('both', 'dual_only', 'neither', 'queue_only'), strict=True):
            with self.subTest(condition=condition):
                observed = dual.validate(example('exercise', condition))
                counts = dual.paired_changes([observed])
                self.assertEqual(sum(counts.values()), 2)
                self.assertEqual(counts[outcome], 2)
                control = dual.validate(example('routine', condition))
                self.assertEqual(sum(dual.paired_changes([control]).values()), 0)
                for m in dual.METHODS:
                    report = run.score_group([control[m]], sources=dual.SOURCES[m])
                    self.assertEqual(report['task_changes']['all']['combined']['current_correct'], 18)

    def test_reject_edited_registry_even_when_both_messages_are_suppressed(self):
        record = example('exercise', 'both_lost')
        record['ledger'][1]['registry']['observed_ns'] = record['ledger'][1]['end_ns']
        with self.assertRaisesRegex(ValueError, 'invalid actual runtime sample'):
            dual.validate(record)

    def test_foreign_arm_cannot_substitute_for_same_task(self):
        record = example('exercise', 'queue_loss')
        record['captures']['dual'] = example('exercise', 'healthy')['captures']['dual']
        with self.assertRaises(ValueError):
            dual.validate(record)
