"""Passively audit one published controller transition. Emit no original identifiers or content."""
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re

from .ait_mail import URL, directory, extract


CONTROLLER = 'gather/attacker_0/logs/ait.aecid.attacker.wpdiscuz/sm.log'
SERVICE = 'gather/vpn/logs/openvpn.log'
ANNOTATIONS = 'labels/vpn/logs/openvpn.log'
ASSIGNMENT = re.compile(rb'(?i)(?:,|\s)ifconfig (\d{1,3}(?:\.\d{1,3}){3}) (\d{1,3}(?:\.\d{1,3}){3})')
PEER = re.compile(rb'(?i)\bpeer-id (\d+)')
TLS_SID = re.compile(rb'(?i)\bsid=([0-9a-f]{8}\s+[0-9a-f]{8})')
REMOTE = re.compile(rb'(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3}:\d+)\b')


def only(items):
    rows = list(items)
    if len(rows) != 1:
        raise ValueError('expected one eligible record')
    return rows[0]


def assignment(data):
    ip, peer = ASSIGNMENT.search(data), PEER.search(data)
    return (ip[1], ip[2], peer[1]) if ip and peer else None


def stamp(line):
    return datetime.fromisoformat(line[:19].decode('ascii')).replace(tzinfo=timezone.utc).timestamp()


def audit():
    members = directory()
    archives = {key: extract(members[name]) for key, name in
                [('controller', CONTROLLER), ('gateway', SERVICE), ('authors_labels', ANNOTATIONS)]}
    controller = [json.loads(row) for row in archives['controller'].splitlines()]
    service = archives['gateway'].splitlines()
    labels = [json.loads(row) for row in archives['authors_labels'].splitlines()]
    relevant = {r['line'] for r in labels if {'attacker_vpn', 'foothold'} <= set(r['labels'])}
    connected = [r for r in controller if r.get('transition') == 'vpn_connect']
    begin = only(r for r in connected if r['message'] == 'Connecting to VPN')
    end = only(r for r in connected if r['message'] == 'Connected to VPN')
    owner = begin['run']
    key = begin['transition_id']
    if not owner or not key or any((r['run'], r['transition_id']) != (owner, key) for r in connected):
        raise ValueError('inconsistent controller ownership')
    start, stop = begin['timestamp'], end['timestamp']
    if stop <= start:
        raise ValueError('invalid controller boundaries')
    client_state = only(r for r in connected if r.get('new_state') == 'vpn_connected')
    disconnected = [r for r in controller if r.get('transition') == 'vpn_disconnect' and r.get('run') == owner]
    leave = only(r for r in disconnected if r['message'] == 'Moved to new state')
    if leave['transition_id'] == key or not stop <= client_state['timestamp'] < leave['timestamp']:
        raise ValueError('inconsistent controller transitions')
    # Both processes log the negotiated assignment. Values stay in memory.
    bundle = only(assignment(str(r.get('stdout', '')).encode()) for r in connected
                  if assignment(str(r.get('stdout', '')).encode()) is not None)
    options = [(i, stamp(row)) for i,row in enumerate(service, 1) if assignment(row) == bundle]
    candidates = [(i,t) for i,t in options if t < stop and start < t+1]
    chosen, at = only(candidates)
    if chosen not in relevant:
        raise ValueError('uniquely matched observation lacks authors annotation')
    address = only(set(REMOTE.findall(service[chosen-1])))
    within_gateway = [(i,row) for i,row in enumerate(service,1) if address in REMOTE.findall(row)]
    open_id, opened = only((i,row) for i,row in within_gateway if b'peer connection initiated' in row.lower())
    end_id, timeout = only((i,row) for i,row in within_gateway if b'inactivity timeout' in row.lower())
    if not open_id < chosen < end_id or open_id not in relevant:
        raise ValueError('gateway events out of order or not labeled')
    cli_tls = {sid for r in connected for sid in TLS_SID.findall(str(r.get('stdout','')).encode())}
    srv_tls = {sid for line_no in relevant for sid in TLS_SID.findall(service[line_no-1])}
    # Native IDs never enter the exported record or a filename.
    service_refs = {r[k].encode('ascii') for r in connected for k in ('run','transition_id')}
    direct = any(raw in archives['gateway'] for raw in service_refs)
    relative = lambda t: round((t-start)*1_000_000)
    seconds_bin = lambda t: [relative(t), relative(t)+1_000_000]
    span = int(stamp(timeout)-stamp(opened))
    return {
        'schema': 'Lab02-AIT-documented-VPN-transition/1',
        'record': 'https://zenodo.org/records/5789064', 'archive': URL,
        'member_sha256': {k:sha256(data).hexdigest() for k,data in archives.items()},
        'member_compressed_bytes_total': sum(members[n].compress_size for n in (CONTROLLER,SERVICE,ANNOTATIONS)),
        'scope': 'one selected author-labeled action in one externally published simulated attack scenario',
        'reference_source': 'independent controller action and response; authors gateway annotations independently exported, derived from service log labeling rules',
        'eligibility': {'controller_records':len(controller),'controller_nonempty_transition_ids':
                        len({r['transition_id'] for r in controller if r.get('transition_id')}),
                        'selected_connect_records':len(connected),'control_runs_selected':1,'connect_task_ids':1,
                        'gateway_records':len(service),'author_labeled_gateway_records':len(relevant),
                        'author_labels': ['attacker_vpn','foothold'],
                        'service_records_with_matching_assignment_all_times':len(options),
                        'matching_assignment_and_overlapping_client_action':len(candidates),
                        'assigned_record_second_fully_inside_client_action':start<=at and at+1<=stop,
                        'selected_assignment_carries_both_authors_labels': True,
                        'direct_same_controller_run_or_task_id_in_gateway':direct,
                        'client_visible_tls_ids':len(cli_tls),'service_labeled_tls_ids':len(srv_tls),
                        'identical_tls_ids_across_sources':len(cli_tls & srv_tls)},
        'timeline_us_relative_to_client_action_begin': {
            'client_begins_connect':0, 'client_reports_connected':relative(stop),
            'controller_commits_connected_state':relative(client_state['timestamp']),
            'controller_commits_disconnect_transition':relative(leave['timestamp']),
            'gateway_peer_connection_second':seconds_bin(stamp(opened)),
            'gateway_unique_assignment_second':seconds_bin(at), 'gateway_inactivity_timeout_second':seconds_bin(stamp(timeout))},
        'durations': {'connect_action_us':relative(stop),'controller_connected_to_disconnect_state_commits_us':
                      round((leave['timestamp']-client_state['timestamp'])*1_000_000),
                      'gateway_peer_to_timeout_seconds_difference':span,
                      'gateway_peer_to_timeout_elapsed_seconds_open_lower_upper':[span-1,span+1],
                      'gateway_records_matching_full_peer_endpoint':len(within_gateway),
                      'timeout_author_labeled':end_id in relevant, 'end_of_actual_network_connectivity':None},
        'assumptions': ['source seconds on gateway interpreted as UTC; cross-clock offset bound unreported',
                        'address allocation plus peer number is repeatable over the scenario',
                        'controller binding uses one run and one task UUID; gateway match is conditional on clock alignment and negotiated assignment',
                        'peer initiation to inactivity timeout measures gateway bookkeeping; retention or continuous reachability is unknown'],
        'confirmed_corporate_incident':False,'lab02_phase_ground_truth':None,'guard_decisions_measured':0,
    }


if __name__ == '__main__':
    result = audit()
    path = Path(__file__).with_suffix('.json')
    if path.exists():
        if json.loads(path.read_bytes()) != result:
            raise ValueError('published aggregate differs')
    else:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
