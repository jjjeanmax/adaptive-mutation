"""Fit the registered W5 heads and reproduce a calibrated score at each tick."""
from hashlib import sha256
import json
from pathlib import Path

from .admission import datasets, load_partition
import workflow_binary_head_v5 as heads


def fit_calibrated(root):
    support = dict(min_components=5, min_positive_components=5, min_negative_components=5,
                   min_positive_ticks=5, min_negative_ticks=5)
    spec = datasets.FD_SCHEMA
    config = heads.WorkflowBinaryConfigurationV5(
        profile_id='scoped_linux_fd_w5_v1', configuration_origin='registered FD study v1',
        source_contract_version=spec['source_contract_version'],
        target_contract_version=spec['target_contract_version'],
        feature_schema_id=datasets.FD_SCHEMA_ID, feature_names=spec['feature_names'],
        codes=('A', 'B'), C=1., max_iter=3000, tolerance=1e-8,
        training_source_eligibility='eligible_only', **support)
    cal_config = heads.WorkflowTemperatureConfigurationV5(
        profile_id='scoped_linux_fd_w5_cal_v1', configuration_origin=config.configuration_origin,
        minimum_temperature=.2, maximum_temperature=8., optimizer_tolerance=1e-8, **support)
    trained = heads.fit(load_partition(root, 'TRAIN', with_truth=True), config)
    return heads.calibrate(trained, load_partition(root, 'CALIBRATION', with_truth=True), cal_config)


def save_model(path, model):
    raw = json.dumps(model.record(), allow_nan=False, sort_keys=True, separators=(',', ':')).encode()
    with Path(path).open('xb') as handle:
        handle.write(raw)
    return sha256(raw).hexdigest()


def load_model(path, expected_sha256):
    return heads.WorkflowBinaryHeadV5.restore_fd_model(Path(path).read_bytes(), expected_sha256)


def probabilities(model, dataset):
    return {row['tick_id']: {k: v['r_known_temperature_scaled'] for k, v in row['scores'].items()}
            for row in model.predict(dataset)['rows']}
