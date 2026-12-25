"""Optional in-memory timing and binding checks for the local Windows build."""
from itertools import count
from multiprocessing import get_context
import os
from pathlib import Path
from time import perf_counter_ns as clock
import unittest

from phase_request_sqlite_probe import Native, U, MAX, WIDTH, FIELDS


BUILD = Path(__file__).resolve().parents[3] / '.venv' / 'native164' / 'probe164.dll'
PROBE = Path(os.environ.get('LAB02_LOCAL_PROBE') or '.')
ENABLED = (os.name == 'nt' and PROBE.is_absolute() and PROBE == BUILD and BUILD.is_file())


def read_group(cell, pipe):
    """Run the executor in a separate process, as in the actual timing harness."""
    receiver = Native(PROBE, cell, executor=True)
    try:
        pipe.send('ready')
        gen, first, opened = pipe.recv()
        pipe.send(receiver.read(3, gen, first, 256, opened, 0, bytes(3)))
    finally:
        receiver.close()
        pipe.close()


@unittest.skipUnless(ENABLED, 'LAB02_LOCAL_PROBE must name the absolute local probe164.dll build')
class SQLiteProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The DLL retains counters for its lifetime. Never recycle a range across cases.
        cls.generations = count(1 << 33)
        cls.attempts = count(1 << 34, WIDTH)
        cell = get_context('spawn').RawArray(U, WIDTH + 6)
        cls.executor = Native(PROBE, cell, executor=True)
        cls.addClassCleanup(cls.executor.close)
        cls.sender = Native(PROBE, cell, executor=False)
        cls.addClassCleanup(cls.sender.close)

    def fresh(self):
        return next(self.generations), next(self.attempts), clock()

    def check_rows(self, rows, first, opened, mode, answers, present):
        end = clock()
        last = opened
        self.assertEqual(len(rows), len(answers))
        for index, (row, answer) in enumerate(zip(rows, answers)):
            self.assertEqual(len(row), FIELDS)
            attempt, begin, start, sample, leave, at, returned, fetched, low, high, done, mask, used = row
            self.assertEqual(attempt, first + index)
            self.assertEqual((mask, used), (answer, int(present)))
            marks = [last, begin]
            if mode:
                marks.extend((start, sample, leave, at))
            else:
                self.assertEqual((start, sample, leave, at), (0, 0, 0, 0))
            marks.extend((returned, fetched, low, high, done, end))
            # The clock may tie. Strict success is a separate scoring condition.
            self.assertEqual(marks, sorted(marks))
            last = done

    def test_control_and_instrumented_control(self):
        for size in (1, 256):
            for mode in (0, 1):
                gen, first, opened = self.fresh()
                rows = self.executor.read(mode, gen, first, size, opened, 0, bytes(3))
                self.check_rows(rows, first, opened, mode, (0, 0, 0), False)

    def test_shared_clock_and_position_binding_across_processes(self):
        context = get_context('spawn')
        cell = context.RawArray(U, WIDTH + 6)
        sender = Native(PROBE, cell, executor=False)
        self.addCleanup(sender.close)
        parent, worker = context.Pipe()
        child = context.Process(target=read_group, args=(cell, worker))
        child.start()
        worker.close()
        try:
            self.assertTrue(parent.poll(30))
            self.assertEqual(parent.recv(), 'ready')
            gen, first, opened = self.fresh()
            ready = sender.publish(gen, first, opened, clock(), (4, 8, 1))
            after = clock()
            parent.send((gen, first, opened))
            self.assertTrue(parent.poll(30))
            rows = parent.recv()
            child.join(10)
            self.assertEqual(child.exitcode, 0)
            self.assertTrue(opened <= ready <= after <= rows[0][1])
            self.check_rows(rows, first, opened, 3, (4, 8, 1), True)
        finally:
            parent.close()
            if child.is_alive():
                child.terminate()
                child.join()
            child.close()

    def test_inline_and_shared_answers_for_each_position(self):
        masks = (1, 32, 63)
        for size in (256, 1):
            for mode in (2, 3):
                gen, first, opened = self.fresh()
                issued = clock()
                if mode == 3:
                    ready = self.sender.publish(gen, first, opened, issued, masks)
                    self.assertTrue(issued <= ready <= clock())
                    rows = self.executor.read(mode, gen, first, size, opened, 0, bytes(len(masks)))
                    self.assertLessEqual(ready, rows[0][2])
                else:
                    rows = self.executor.read(mode, gen, first, size, opened, issued, bytes(masks))
                    self.assertLessEqual(issued, rows[0][2])
                self.check_rows(rows, first, opened, mode, masks, True)

    def test_shared_missing_and_previous_generation(self):
        gen, first, opened = self.fresh()
        self.sender.publish(gen, first, opened, clock(), (4,))
        with self.assertRaises(ValueError):
            self.sender.publish(gen, first, opened, clock(), (8,))
        gen = next(self.generations)
        rows = self.executor.read(3, gen, first, 1, opened, 0, bytes(1))
        self.check_rows(rows, first, opened, 3, (63,), False)
        # Publication after this attempt has finished cannot change its output.
        self.sender.publish(gen, first, opened, clock(), (16,))
        with self.assertRaises(ValueError):
            self.executor.read(3, gen, first, 1, opened, 0, bytes(1))
        self.assertEqual(rows[0][-2:], [63, 0])

    def test_mismatch_in_first_attempt_opening_or_group_width(self):
        for wrong in ('first', 'opened', 'width'):
            gen, first, opened = self.fresh()
            self.sender.publish(gen, first + int(wrong == 'first'), opened - int(wrong == 'opened'),
                                clock(), (2, 4) if wrong == 'width' else (2,))
            rows = self.executor.read(3, gen, first, 1, opened, 0, bytes(1))
            self.check_rows(rows, first, opened, 3, (63,), False)

    def test_expired_answer_is_missing_even_if_published(self):
        for mode in (2, 3):
            gen, first, issued = self.fresh()
            opened = issued - 250_000_000
            if mode == 3:
                self.sender.publish(gen, first, opened, issued, (1, 2))
            rows = self.executor.read(mode, gen, first, 256, opened,
                                      issued if mode == 2 else 0,
                                      bytes((1, 2)) if mode == 2 else bytes(2))
            self.check_rows(rows, first, opened, mode, (63, 63), False)

    def test_consumed_generation_and_overlapping_attempts_are_rejected(self):
        gen, first, opened = self.fresh()
        self.executor.read(0, gen, first, 1, opened, 0, bytes(3))
        with self.assertRaises(ValueError):
            self.executor.read(1, gen, first + 3, 1, opened, 0, bytes(1))
        with self.assertRaises(ValueError):
            self.executor.read(1, next(self.generations), first + 2, 1, opened, 0, bytes(1))

    def test_invalid_publication_does_not_consume_generation(self):
        gen, first, opened = self.fresh()
        for masks in ((), (0,), (64,), (True,), [1], (1,) * (WIDTH + 1)):
            with self.assertRaises(ValueError):
                self.sender.publish(gen, first, opened, clock(), masks)
        for issued in (opened - 1, MAX):
            with self.assertRaises(ValueError):
                self.sender.publish(gen, first, opened, issued, (2,))
        self.sender.publish(gen, first, opened, clock(), (2,))
        rows = self.executor.read(3, gen, first, 1, opened, 0, bytes(1))
        self.check_rows(rows, first, opened, 3, (2,), True)

    def test_reject_invalid_width_command_time_and_payload(self):
        gen, first, opened = self.fresh()
        for mode, size, issue, payload in (
            (4, 1, 0, bytes(1)), (0, 2, 0, bytes(1)), (0, 1, 0, b''),
            (1, 1, 0, bytes(WIDTH + 1)), (2, 1, opened, bytes((1, 0))),
            (2, 1, opened, bytes((64,))), (3, 1, 0, bytes((1,))),
            (2, 1, opened - 1, bytes((1,))), (2, 1, MAX, bytes((1,))),
            (3, 1, opened, bytes(1)), (False, 1, 0, bytes(1)),
        ):
            with self.assertRaises(ValueError):
                self.executor.read(mode, gen, first, size, opened, issue, payload)
        with self.assertRaises(ValueError):
            self.executor.read(1, gen, MAX, 1, opened, 0, bytes(2))

    def test_separate_roles_and_closed_writer(self):
        gen, first, opened = self.fresh()
        with self.assertRaises(ValueError):
            self.executor.publish(gen, first, opened, clock(), (1,))
        with self.assertRaises(ValueError):
            self.sender.read(1, gen, first, 1, opened, 0, bytes(1))
        other = Native(PROBE, (U * (WIDTH + 6))(), executor=False)
        other.close()
        other.close()
        with self.assertRaises(ValueError):
            other.publish(gen, first, opened, clock(), (1,))


if __name__ == '__main__':
    unittest.main()
