"""V4b oracle metadata accepts the actual source-specific session namespaces.

The native listener generates secrets.token_hex(32); API V2/V3 uses UUIDs.
Both are preserved verbatim. Original V4 code/receipts remain unchanged.
Only this source-format boundary is corrected; state, role, linkage, clock,
review-authority and refusal semantics are the frozen V4 implementation.
"""
import hashlib
from pathlib import Path

_path=Path(__file__).with_name('execution_contract_v4.py')
_raw=_path.read_bytes()
if hashlib.sha256(_raw).hexdigest()!='370fdd7b34e15431d7af594b1bcec8eb20b3b99d584aca3a7cb15c27b9f485d8':raise ValueError('frozen_V4_oracle_contract_changed')
_old=" for k in('source_boot_id','source_producer_id','actual_server_session_id'):plan.identifier(e[k])"
_new=" for k in('source_boot_id','source_producer_id'):plan.identifier(e[k])\n if e['source_asset']in('DMZ','INTERNAL'):plan.need(type(e['actual_server_session_id'])is str and re.fullmatch('[0-9a-f]{64}',e['actual_server_session_id'])is not None,'actual_native_64hex_server_session_required')\n else:plan.identifier(e['actual_server_session_id'])"
_source=_raw.decode('utf-8')
if _source.count(_old)!=1:raise ValueError('frozen_session_namespace_boundary_changed')
exec(compile(_source.replace(_old,_new),'frozen_V4_oracle_with_actual_source_session_namespaces_V4b','exec'),globals())
