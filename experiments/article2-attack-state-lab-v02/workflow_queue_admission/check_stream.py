"""Verify the W-Q4 command's scheduled output against the physical capture."""
import json
from pathlib import Path

from workflow_queue_lineage.check_stream import verify
from .stream import AdmissionStream


if __name__ == '__main__':
    result = verify(Path(__file__).with_name('measured'), AdmissionStream, 'q4')
    print(json.dumps(result))
