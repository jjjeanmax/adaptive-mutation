"""Keep synthetic observation schedules independent of real filesystem latency."""
import time


def pace_software_clock(harness):
    """For the J/K quality fixtures only. Retain the injected source handoff gap.

    The genuine FIFO writer must complete its original durable publication.
    Let the OS run that thread without advancing the simulated source clock.
    Live collectors and tests of writer backpressure use their own clocks.
    """
    class PacedWriter(harness.writer_class):
        def submit(self, query, pair, *, deadline_monotonic):
            super().submit(query, pair, deadline_monotonic=deadline_monotonic)
            limit = time.monotonic() + 15.0
            while query not in self.completed():
                if time.monotonic() >= limit:
                    raise TimeoutError('software retention did not complete')
                time.sleep(.002)

    harness.writer_class = PacedWriter
