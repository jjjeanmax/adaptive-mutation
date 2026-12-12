"""Time variations for four new cohorts of neutral local filesystem operations."""
import hashlib

from workflow_queue_lineage import workload as base


BASE_SCHEDULE = base.schedule
SPLITS = ("TRAIN", "CALIBRATION", "POLICY", "TEST")


def schedule(split, group, actor):
    if split not in SPLITS:
        raise ValueError("unregistered cohort")
    result = []
    for index, (offset, code, delays) in enumerate(BASE_SCHEDULE(group, actor)):
        seed = f"admission-fit-1/{split}/{group}/{actor}/{index}".encode("ascii")
        values = hashlib.sha256(seed).digest()
        jitter = (values[0] % 19) - 9
        scale = (values[1] % 21) + 90
        result.append((offset + jitter, code, tuple(max(1, (ms * scale + 50) // 100) for ms in delays)))
    return sorted(result)


def caller(connection, endpoint, split, group, actor):
    # Each client is a separately spawned process and has its own module state.
    base.schedule = lambda group, actor: schedule(split, group, actor)
    base.caller(connection, endpoint, group, actor)
