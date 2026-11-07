"""Genuine-event oracle candidates with the corrected native session format.

Original V4 stays frozen. No authority, phase or event time is synthesized.
"""
import hashlib
from pathlib import Path

_path=Path(__file__).with_name('outcome_oracle_v4.py')
_raw=_path.read_bytes()
if hashlib.sha256(_raw).hexdigest()!='b52c3ccda04280d7cc05077c84ebbfbbb76cc0654ec6bddc26b3ad70b3caa099':raise ValueError('frozen_V4_outcome_oracle_changed')
_source=_raw.decode('utf-8');_old='import execution_contract_v4 as contract'
if _source.count(_old)!=1:raise ValueError('frozen_oracle_contract_import_changed')
exec(compile(_source.replace(_old,'import execution_contract_v4b as contract'),'frozen_V4_outcome_oracle_with_actual_native_session_format_V4b','exec'),globals())
