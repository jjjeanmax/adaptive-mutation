"""G+K TRAIN orchestration over original V4 numerical and support rules.

No import fits a model. A caller must separately reserve original/selected
TRAIN digests and crossfit recipes. CALIBRATION/POLICY/TEST are never fit here.
"""
from __future__ import annotations
import hashlib
from pathlib import Path
import entity_runtime_v4gk as runtime

PARENT_TRAIN_SHA='df9961e16aee486e89ce70c199f2aa75f4b6887a57f43bc50245ea7b1a8d3fc4'
path=runtime.G.PUBLIC/'corporate-services-v4/entity_training_v4j.py'
if hashlib.sha256(path.read_bytes()).hexdigest()!=PARENT_TRAIN_SHA:
    raise ValueError('unchanged_reviewed_V4_TRAIN_driver_required')
source=path.read_text(encoding='utf-8')
old='import entity_runtime_v4j as runtime'
if source.count(old)!=1:raise ValueError('one_explicit_G_K_TRAIN_runtime_boundary_required')
source=source.replace(old,'import entity_runtime_v4gk as runtime')
source=source.replace('J_public_source_gap_discontinuities_v1','API_G_native_K_source_opportunity_breaks_v1')
source=source.replace('V4j','V4gk').replace('v4j','v4gk').replace('J_','G_K_')
exec(compile(source,'<same_V4_TRAIN_fit_with_explicit_G_K_quality_and_lineage>', 'exec'),globals())
