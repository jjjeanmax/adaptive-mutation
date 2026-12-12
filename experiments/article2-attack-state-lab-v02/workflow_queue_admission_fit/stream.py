"""Emit scheduled W-Q4-L predictions from the sealed on-disk model."""
import hashlib
import json
from pathlib import Path

from workflow_queue_lineage.stream import DecisionStream, main
from .model import Session


HERE = Path(__file__).resolve().parent


def load_model(folder):
    registration = json.loads((folder / 'test-registration.json').read_bytes())
    raw = (folder / 'frozen.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != registration['files']['frozen.json']:
        raise ValueError('model differs from the pre-test registration')
    return json.loads(raw)


class FittedStream(DecisionStream):
    version = 'W-Q4-L-local-stream/1'

    @staticmethod
    def observer(sid, epoch):
        return Session(sid, epoch, load_model(HERE))


if __name__ == '__main__':
    main(FittedStream)
