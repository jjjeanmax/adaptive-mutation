"""Only R04/R05 training positions may populate the new output table."""
import sys
import json
from pathlib import Path
from time import perf_counter_ns

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from equality367 import models, verify, read_set, require, verify_or_write
from phase_request_channel import Outputs


def setup():
    reference, compiled, timing = models()
    start = perf_counter_ns()
    lines = (line for *_, streams in read_set('train') for line in streams)
    prepared = Outputs(compiled, lines)
    timing.update(output_ns=perf_counter_ns()-start, states=len(prepared.rows))
    return reference, compiled, prepared, timing


if __name__ == '__main__':
    source, fast, prepared, times = setup()
    print(times, flush=True)
    summary = verify(source, prepared)
    require(summary == json.loads((HERE/'equality367.json').read_bytes()))
    verify_or_write('equality368.json', dict(states=len(prepared.rows), archives=summary))
