"""Periodic local operator output for the W-Q4 observer with admission receipts."""
from workflow_queue_lineage.stream import DecisionStream, main
from .method import Session


class AdmissionStream(DecisionStream):
    version = 'W-Q4-local-stream/1'
    observer = Session


if __name__ == '__main__':
    main(AdmissionStream)
