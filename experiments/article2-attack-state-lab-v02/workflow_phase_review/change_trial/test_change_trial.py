"""Virtual-clock checks of the archive path. No local timed experiment in unit tests."""
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from ..task_receiver import receive
from ..task_stream import InputCapture
from . import run


def fixture(assignment, condition):
    key = dict(binding=['test', 'sid', 'one', 'pages', 'clock'], task_id='task')
    cfg = dict(key, profile=run.WORK_CONFIG, origin_ns=0, period_ns=run.PERIOD,
               tick_count=run.TICKS, sources=run.SOURCES)
    queue, ledger = [], []
    for i, resource in enumerate(run.RESOURCES):
        start = 25 * run.MS + run.TTL * i
        units = []
        for u in range(3):
            data = f'part{u}'.encode() if i < 2 else run.PAYLOAD[64*u:64*(u+1)]
            units.append(dict(finished_ns=start + u * 100 * run.MS, sha256=run.digest(data)))
        ledger.append(dict(operation_id=str(i), resource=resource, start_ns=start,
                           end_ns=start + run.TTL, units=units))
        for event in run.events(key, assignment, condition, i, start, str(i)):
            slow = i and condition == 'delayed' and event['body']['kind'] == run.QUEUE
            queue.append((start + (120 * run.MS if slow else 0) + 1, run.encode(event)))
    capture = InputCapture()
    observer = run.TaskPhaseObserver(run.binding(cfg, task_bound=True), run.SOURCES, measured_work=True)
    batches = capture.observe(run.archived_batches((0, run.PERIOD, run.TICKS, (run.TICKS + 1) * run.PERIOD), queue))
    wire = run.encode(dict(cfg, type='ready', observer_profile=run.WORK_VERSION, config_sha256='abc',
                           clock_function='virtual', clock_implementation='virtual', started_ns=0))
    for row in run.decisions(observer, run.SOURCES, batches, measured=True):
        wire += run.encode(dict(row, type='decision', observer_profile=run.WORK_VERSION,
                                issued_ns=row['tick_ns'] + 1))
    readings = iter(run.PERIOD * i + 2 for i in range(1, run.TICKS + 1))
    clock = SimpleNamespace(domain='clock', function='virtual', implementation='virtual',
                            now_ns=lambda: next(readings))
    with TemporaryDirectory() as work:
        path = Path(work)
        (path / 'input').mkdir()
        (path / 'output').mkdir()
        pins = receive(BytesIO(wire), clock, cfg, 'abc', 'receiver', path / 'output')
        pins.update(observations_sha256=capture.write(path / 'input', cfg, 0))
        files = {f.relative_to(path).as_posix(): f.read_bytes().decode() for f in path.rglob('*') if f.is_file()}
        files['config.json'] = run.encode(cfg).decode()
    return dict(assignment=assignment, condition=condition, ledger=ledger, pins=pins, files=files)


class TrialTests(unittest.TestCase):
    def test_receipt_on_each_side_and_ambiguity_by_condition(self):
        for condition, identified, ambiguous in [('healthy', 2, 0), ('silent_loss', 0, 12), ('delayed', 2, 4)]:
            for assignment in run.ASSIGNMENTS:
                with self.subTest(condition=condition, assignment=assignment):
                    record = fixture(assignment, condition)
                    group = run.score_group([(record, run.validate_lane(record))])
                    changes = group['task_changes']['all']
                    exercise = assignment == 'exercise'
                    self.assertEqual(changes['changes'], 2 if exercise else 0)
                    self.assertEqual(changes['combined']['both_current'], identified if exercise else 0)
                    self.assertEqual(changes['context']['both_current'], 0)
                    self.assertEqual(changes['combined']['ambiguous'], ambiguous if exercise else 0)
                    self.assertEqual(changes['ticks'], 18)

    def test_reject_reassigned_task_and_edited_read_or_receipt(self):
        record = fixture('exercise', 'healthy')
        with self.assertRaises(ValueError):
            run.validate_lane(dict(record, assignment='routine'))
        record['files']['output/receiver.json'] += ' '
        with self.assertRaisesRegex(ValueError, 'changed capture'):
            run.validate_lane(record)
        record['ledger'][0]['units'][0]['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'unexpected unit'):
            run.validate_lane(record)
