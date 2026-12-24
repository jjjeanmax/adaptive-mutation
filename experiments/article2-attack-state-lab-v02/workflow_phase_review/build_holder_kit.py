"""Export only the registered observer, scorer, documentation and synthetic self-tests."""
import argparse
from hashlib import sha256
import io
from pathlib import Path
import re
import subprocess
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
MODULES = """
blind_capture compare_context delivery_endpoint evaluate external_gate holder_report
joint_controls matched_controls matched_risk primary_records receipt_work receipts relation
secondary_controls shared_operations task_accumulation task_assignment task_changes task_fields task_lineage
task_mandate task_product task_receiver task_replay task_secondary task_service task_stream
task_support task_usage test_external_gate test_joint_controls test_primary_records
test_secondary_flow test_service_queue test_task_archive test_task_service transition_endpoint
usage_stream test_task_lineage test_attribution_origins test_lineage_receipt
test_lineage_namespaces test_task_routing
incident_requirements test_incident_requirements test_incident_gate test_incident_use test_lineage_progress
operation_validation test_operation_gate test_operation_origins test_service_prefix test_operation_validation test_service_map
test_current_at_receipt
test_operation_continuity test_partial_origin task_cohort test_task_cohort test_unresolved_cohort test_receipt_all test_receipt_ledger
task_delegation test_task_delegation task_command test_task_command task_sender test_task_sender
autonomy_review test_autonomy_review
application_review test_application_review
task_intake test_task_intake test_intake_peers test_side_records
task_instruction test_task_instruction
task_handoff test_task_handoff test_delegation_roots
task_enrollment task_checkpoint task_live_object task_pool test_task_pool
task_organization test_task_organization
task_reservation task_commitment test_task_commitment
task_pool_async test_task_pool_async
task_acceptance test_task_acceptance task_accepted_scope test_task_accepted_scope
""".split()
SUPPORT = """
workflow_queue_admission/method workflow_queue_context/fitted workflow_queue_context/score
workflow_queue_lineage/method workflow_queue_v1/runtime workflow_queue_v2/operator_view workflow_queue_v2/runtime
workflow_queue_v2/stream
""".split()
DOCUMENTS = """
JOINT_VALIDATION PRIMARY_RECORDS EXTERNAL_PHASE_PROTOCOL TRANSITION_PROTOCOL LINEAGE_VALIDATION
INCIDENT_VALIDATION OPERATION_VALIDATION COHORT_VALIDATION DELEGATION COMMAND
AUTONOMY_REVIEW
APPLICATION_REVIEW
INTAKE
INSTRUCTION
COMMITMENT
ACCEPTANCE
POOL_ASYNC
HANDOFF
POOL
""".split()


def build(method):
    if not re.fullmatch('[a-f0-9]{40}', method):
        raise ValueError('use a full lower-case Git commit ID')
    # Avoid Windows CRLF conversion of runtime.py, whose Git bytes are pinned at import.
    base = ['git', '-c', 'core.autocrlf=false', '-c', 'core.eol=lf', '-C', str(ROOT)]
    if subprocess.check_output(base + ['cat-file', '-t', method]).strip() != b'commit':
        raise ValueError('not a commit')
    paths = ['workflow_phase_review/' + name + '.py' for name in MODULES]
    paths.extend(name + '.py' for name in SUPPORT)
    paths.extend('workflow_phase_review/' + name + '.md' for name in DOCUMENTS)
    paths.append('workflow_phase_review/HOLDER_START.md')
    # Read the named tree only. This never packages files from an experiment or a working copy.
    raw = subprocess.check_output(base + ['archive', '--format=zip', method, '--', *paths])
    with ZipFile(io.BytesIO(raw)) as archive:
        files = {path: archive.read(path) for path in paths}
    files['README.md'] = files.pop('workflow_phase_review/HOLDER_START.md')
    files['METHOD.txt'] = (method + '\n').encode('ascii')
    files['SHA256SUMS'] = ''.join(f'{sha256(data).hexdigest()}  {name}\n'
                                  for name, data in sorted(files.items())).encode('ascii')
    buffer = io.BytesIO()
    with ZipFile(buffer, 'w') as archive:
        for name, data in sorted(files.items()):
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data, compress_type=ZIP_DEFLATED, compresslevel=9)
    return buffer.getvalue()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--method', required=True)
    args = parser.parse_args()
    payload = build(args.method)
    with args.destination.open('xb') as f:
        f.write(payload)
    print(sha256(payload).hexdigest(), args.destination)
