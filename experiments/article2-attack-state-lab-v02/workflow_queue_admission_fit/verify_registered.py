"""Pass the two recorded counts from the W-Q4 physical auditor to the frozen test verifier."""
import json

from workflow_queue_admission.independent_check import audit_physical_births
from workflow_queue_admission_fit import independent_test


def verify():
    original=independent_test.audit_physical_births
    try:
        # The auditor also returns its per-request intervals. The pinned analysis consumes the counts.
        independent_test.audit_physical_births=lambda group: audit_physical_births(group)[:2]
        return independent_test.verify()
    finally:
        independent_test.audit_physical_births=original


if __name__=="__main__":
    print(json.dumps(verify(),indent=2,sort_keys=True))
