"""Closed Linux descriptor-position schema with the original W5 row guards."""
from hashlib import sha256
from pathlib import Path
import sys

LEGACY_PATH = Path(__file__).resolve().parents[1] / 'deployment' / 'corporate-services-v4'
sys.path.insert(0, str(LEGACY_PATH))
import workflow_dev_dataset_v5 as core

MODULE_SHA = sha256(Path(__file__).read_bytes()).hexdigest()
DatasetContractError = core.DatasetContractError
WorkflowDevDatasetV5 = core.WorkflowDevDatasetV5
FD_SCHEMA_ID = 'W5-owned-linux-fd-position-counts-v2'
FD_SCHEMA = {
    'feature_names': ('directory_fd_count', 'file_fd_count',
                      'directory_progressed_fd_count', 'file_progressed_fd_count'),
    'source_contract_version': 'owned-linux-pid-fdinfo-observer-v2',
    'target_contract_version': 'independent-controller-task-interval-v1',
    'source_families': ('owned_linux_fd_position',),
    'dataset_origins': ('measured_owned_linux_process_descriptor_positions',),
    'software_only': False,
    'semantics': 'Counts of matching descriptors, and of those with positive kernel position.'
}


def build_owned_linux_fd_dataset(root, split, *, with_truth=False):
    from .admission import read_partition

    rows, provenance = read_partition(root, split, with_truth=with_truth)
    names = FD_SCHEMA['feature_names']
    return WorkflowDevDatasetV5({
        'schema_version': 5, 'kind': 'measured_linux_fd_position_workflow_dataset',
        'software_fixture': False, 'origin': FD_SCHEMA['dataset_origins'][0],
        'feature_schema_id': FD_SCHEMA_ID, 'feature_names': list(names),
        'source_contract_version': FD_SCHEMA['source_contract_version'],
        'target_contract_version': FD_SCHEMA['target_contract_version'],
        'codes': ['A', 'B'], 'rows': core._checked_rows(rows, names, ('A', 'B')),
        'provenance': provenance, 'implementation_sha256': MODULE_SHA,
        'row_validation_sha256': core.MODULE_SHA
    }, _authority=core._TOKEN)
